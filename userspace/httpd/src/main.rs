#![no_std]
#![no_main]
#![deny(unsafe_code)]

//! Cairn OS standalone capability-sandboxed async HTTP/1.1 server (`httpd`).
//!
//! Built directly on `#[cairn::main] async fn main()`, `cairn::task::io::{AsyncTcpListener,
//! AsyncTcpStream, AsyncBufReader}`, `cairn::std::{fs, store, thread}`, and RFC 9112
//! `httparse` with zero `unsafe` and no raw PCI/IOMMU authority.
//!
//! Usage:
//!   `httpd [port] [--once|-1] [--quiet|-q] [--workers N] [--root <dir>] [--allow-upload]`
//!   `PORT=8080 httpd`

extern crate alloc;

mod bench;
mod http;
mod tls;

use alloc::sync::Arc;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use cairn::lifecycle;
use cairn::prelude::*;
use cairn::std::{env, fs, io, net, store, sync::Mutex, time};
use cairn::task::{self, AsyncTcpListener, AsyncTcpStream, Either, oneshot};

use crate::http::{
    BodyFraming, ChunkedDecoder, ChunkedError, DEFAULT_INDEX_BODY, HEALTH_BODY, HttpMethod,
    KEEPALIVE_TIMEOUT_SECS, MAX_KEEPALIVE_REQUESTS, MAX_UPLOAD_BYTES, ParseOutcome, ParsedRequest,
    build_bench_16k_payload, compute_etag, format_human_size, html_escape, is_safe_path,
    join_root_path, mime_type_for_path, parse_http_request, write_entity_response_into,
    write_entity_response_split, write_simple_response_into,
};
use crate::tls::{
    AsyncHttpStream, AsyncTlsServerStream, DEFAULT_TLS_KEY_OBJ, HttpBufReader, TlsServerConfig,
};

const USAGE: &str = "usage: httpd [port] [--once|-1] [--quiet|-q] [--workers N] [--bench-local] [--profile] [--root <dir>] [--allow-upload] [--tls] [--cert <store_obj>] [--key <store_obj>] [--vault-key <key_id>]";
const KEEPALIVE_TIMEOUT_NS: u64 = KEEPALIVE_TIMEOUT_SECS * 1_000_000_000;
const MAX_WORKERS: usize = 4;

pub(crate) struct ServerState {
    pub(crate) root: Option<String>,
    pub(crate) allow_upload: bool,
    pub(crate) quiet: bool,
    pub(crate) once: bool,
    pub(crate) index_etag: String,
    pub(crate) health_etag: String,
    pub(crate) bench_16k: Vec<u8>,
    pub(crate) bench_16k_etag: String,
    pub(crate) tls: Option<TlsServerConfig>,
    pub(crate) tls_key_obj: Option<String>,
}

impl ServerState {
    pub(crate) fn is_protected_store_obj(&self, obj_name: &str) -> bool {
        let trimmed = obj_name.trim_start_matches('/');
        // Reject raw `#<id>` object-ID lookups so clients cannot bypass name-based ACLs
        // to read or overwrite private keys, secrets, or system-owned objects.
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.contains('\0')
            || trimmed == DEFAULT_TLS_KEY_OBJ
            || trimmed == "host-ed25519"
        {
            return true;
        }
        if let Some(ref key_name) = self.tls_key_obj
            && trimmed == key_name.trim_start_matches('/')
        {
            return true;
        }
        false
    }

    pub(crate) fn is_secret_store_obj(&self, obj_name: &str) -> bool {
        if self.is_protected_store_obj(obj_name) {
            return true;
        }
        let filter = format!("name={obj_name}");
        if let Ok(objs) = store::query(Some(&filter)) {
            for obj in objs {
                if obj.name == obj_name
                    && obj.tags.iter().any(|(k, v)| {
                        (k == "kind" && (v == "secret" || v == "key"))
                            || (k == "role" && (v == "tls-key" || v == "host-key"))
                    })
                {
                    return true;
                }
            }
        }
        false
    }
}

fn render_fs_dir_listing(url_path: &str, fs_path: &str, entries: &[fs::DirEntry]) -> Vec<u8> {
    let mut sorted: Vec<&fs::DirEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));

    let base_href = if url_path.ends_with('/') {
        String::from(url_path)
    } else {
        format!("{url_path}/")
    };
    let escaped_title = html_escape(url_path);

    let mut html = String::with_capacity(512 + sorted.len() * 96);
    let _ = write!(
        html,
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Index of {escaped_title}</title>\
        <style>body{{font-family:monospace;max-width:52rem;margin:2rem auto;padding:0 1rem;}}\
        table{{width:100%;border-collapse:collapse;}}th,td{{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #ddd;}}\
        td.sz{{text-align:right;color:#555;}}</style></head><body><h1>Index of {escaped_title}</h1>\
        <p><small>Filesystem path: {}</small></p><table><thead><tr><th>Name</th><th style=\"text-align:right\">Size</th></tr></thead><tbody>",
        html_escape(fs_path)
    );

    if url_path != "/" {
        let trimmed = url_path.trim_end_matches('/');
        let parent = match trimmed.rsplit_once('/') {
            Some(("", _)) | None => "/",
            Some((p, _)) => p,
        };
        let _ = write!(
            html,
            "<tr><td><a href=\"{}\">../</a></td><td class=\"sz\">-</td></tr>",
            html_escape(parent)
        );
    }

    for entry in sorted {
        let name_esc = html_escape(&entry.name);
        let slash = if entry.is_dir { "/" } else { "" };
        let href = format!("{base_href}{name_esc}{slash}");
        let sz = if entry.is_dir {
            String::from("-")
        } else {
            format_human_size(entry.size)
        };
        let _ = write!(
            html,
            "<tr><td><a href=\"{href}\">{name_esc}{slash}</a></td><td class=\"sz\">{sz}</td></tr>"
        );
    }

    html.push_str("</tbody></table></body></html>\n");
    html.into_bytes()
}

fn render_store_listing(objs: &[store::StoreObjectInfo], state: &ServerState) -> Vec<u8> {
    let mut sorted: Vec<&store::StoreObjectInfo> = objs
        .iter()
        .filter(|obj| !state.is_protected_store_obj(&obj.name))
        .collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));

    let mut html = String::with_capacity(512 + sorted.len() * 96);
    html.push_str(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>cairn-store objects</title>\
        <style>body{font-family:monospace;max-width:52rem;margin:2rem auto;padding:0 1rem;}\
        table{width:100%;border-collapse:collapse;}th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #ddd;}\
        td.sz{text-align:right;color:#555;}</style></head><body><h1>cairn-store</h1>\
        <p><a href=\"/ext4/\">Browse /ext4</a></p>\
        <table><thead><tr><th>Object</th><th>State</th><th style=\"text-align:right\">Size</th></tr></thead><tbody>",
    );

    for obj in sorted {
        let name_esc = html_escape(&obj.name);
        let state = if obj.sealed { "sealed" } else { "mutable" };
        let sz = format_human_size(obj.size);
        let _ = write!(
            html,
            "<tr><td><a href=\"/store/{name_esc}\">{name_esc}</a></td><td>{state}</td><td class=\"sz\">{sz}</td></tr>"
        );
    }

    html.push_str("</tbody></table></body></html>\n");
    html.into_bytes()
}

fn serve_fs_path(
    req: &ParsedRequest,
    fs_path: &str,
    keep_alive: bool,
    out: &mut Vec<u8>,
) -> &'static str {
    let omit_body = req.method == HttpMethod::Head;
    let normalized = if fs_path.len() > 1 {
        fs_path.trim_end_matches('/')
    } else {
        fs_path
    };
    match fs::metadata(normalized) {
        Ok(meta) if meta.is_dir => match fs::read_dir(normalized) {
            Ok(entries) => {
                let body = render_fs_dir_listing(&req.path, normalized, &entries);
                write_entity_response_into(
                    out,
                    req,
                    "text/html; charset=utf-8",
                    &body,
                    None,
                    keep_alive,
                )
            }
            Err(_) => write_text_error(
                out,
                "500 Internal Server Error",
                &format!("500 Internal Server Error: failed to list '{normalized}'\n"),
                keep_alive,
                omit_body,
            ),
        },
        Ok(_) => match fs::read(normalized) {
            Ok(data) => {
                let ctype = mime_type_for_path(normalized);
                write_entity_response_into(out, req, ctype, &data, None, keep_alive)
            }
            Err(_) => write_text_error(
                out,
                "500 Internal Server Error",
                &format!("500 Internal Server Error: failed to read '{normalized}'\n"),
                keep_alive,
                omit_body,
            ),
        },
        Err(_) => write_text_error(
            out,
            "404 Not Found",
            &format!("404 Not Found: '{normalized}' does not exist\n"),
            keep_alive,
            omit_body,
        ),
    }
}

fn serve_store_object(
    req: &ParsedRequest,
    obj_name: &str,
    state: &ServerState,
    keep_alive: bool,
    out: &mut Vec<u8>,
) -> &'static str {
    let omit_body = req.method == HttpMethod::Head;
    if state.is_secret_store_obj(obj_name) {
        return write_text_error(
            out,
            "403 Forbidden",
            "403 Forbidden: access to protected store object is denied\n",
            keep_alive,
            omit_body,
        );
    }
    match store::get(obj_name) {
        Ok(data) => {
            let ctype = mime_type_for_path(obj_name);
            write_entity_response_into(out, req, ctype, &data, None, keep_alive)
        }
        Err(_) => write_text_error(
            out,
            "404 Not Found",
            &format!("404 Not Found: store object '{obj_name}' does not exist\n"),
            keep_alive,
            omit_body,
        ),
    }
}

fn write_text_error(
    out: &mut Vec<u8>,
    status: &'static str,
    msg: &str,
    keep_alive: bool,
    omit_body: bool,
) -> &'static str {
    write_simple_response_into(
        out,
        status,
        "text/plain",
        msg.as_bytes(),
        "",
        keep_alive,
        omit_body,
    )
}

async fn read_fixed_body(
    stream: &mut AsyncHttpStream,
    reader: &mut HttpBufReader,
    content_len: usize,
) -> core::result::Result<Vec<u8>, &'static str> {
    let mut body = Vec::with_capacity(content_len);
    let deadline = Some(time::now_ns().saturating_add(KEEPALIVE_TIMEOUT_NS));
    while body.len() < content_len {
        let avail = reader.available();
        if !avail.is_empty() {
            let take = avail.len().min(content_len - body.len());
            body.extend_from_slice(&avail[..take]);
            reader.consume(take);
            continue;
        }
        match reader.read_more(stream, deadline).await {
            Ok(0) | Err(_) => return Err("400 Bad Request"),
            Ok(_) => {}
        }
    }
    Ok(body)
}

async fn read_chunked_body(
    stream: &mut AsyncHttpStream,
    reader: &mut HttpBufReader,
) -> core::result::Result<Vec<u8>, &'static str> {
    let mut decoder = ChunkedDecoder::new(MAX_UPLOAD_BYTES);
    let deadline = Some(time::now_ns().saturating_add(KEEPALIVE_TIMEOUT_NS));
    loop {
        if !reader.available().is_empty() {
            match decoder.feed(reader.available()) {
                Ok((consumed, done)) => {
                    reader.consume(consumed);
                    if done {
                        return Ok(decoder.into_bytes());
                    }
                }
                Err(ChunkedError::TooLarge) => return Err("413 Payload Too Large"),
                Err(ChunkedError::Malformed) => return Err("400 Bad Request"),
            }
        }
        match reader.read_more(stream, deadline).await {
            Ok(0) | Err(_) => return Err("400 Bad Request"),
            Ok(_) => {}
        }
    }
}

async fn handle_put(
    stream: &mut AsyncHttpStream,
    reader: &mut HttpBufReader,
    req: &ParsedRequest,
    state: &ServerState,
    keep_alive: bool,
    out: &mut Vec<u8>,
) -> (&'static str, bool) {
    if !state.allow_upload {
        let st = write_text_error(
            out,
            "403 Forbidden",
            "403 Forbidden: upload disabled (start httpd with --allow-upload)\n",
            false,
            false,
        );
        return (st, false);
    }

    enum PutTarget {
        Fs(String),
        Store(String),
    }

    let target = if let Some(rel) = req.path.strip_prefix("/ext4/") {
        let rel = rel.trim_start_matches('/');
        if rel.is_empty() || rel.ends_with('/') {
            return (
                write_text_error(
                    out,
                    "400 Bad Request",
                    "400 Bad Request: PUT /ext4/<path> requires a file path\n",
                    false,
                    false,
                ),
                false,
            );
        }
        PutTarget::Fs(format!("/ext4/{rel}"))
    } else if let Some(obj) = req.path.strip_prefix("/store/") {
        if obj.is_empty() {
            return (
                write_text_error(
                    out,
                    "400 Bad Request",
                    "400 Bad Request: PUT /store/<name> requires an object name\n",
                    false,
                    false,
                ),
                false,
            );
        }
        if state.is_secret_store_obj(obj) {
            return (
                write_text_error(
                    out,
                    "403 Forbidden",
                    "403 Forbidden: overwriting protected store object is denied\n",
                    false,
                    false,
                ),
                false,
            );
        }
        PutTarget::Store(String::from(obj))
    } else {
        return (
            write_text_error(
                out,
                "400 Bad Request",
                "400 Bad Request: PUT target must be /ext4/<path> or /store/<name>\n",
                false,
                false,
            ),
            false,
        );
    };

    let body = match req.framing {
        BodyFraming::None => {
            return (
                write_text_error(
                    out,
                    "411 Length Required",
                    "411 Length Required: Content-Length or Transfer-Encoding: chunked required for PUT\n",
                    false,
                    false,
                ),
                false,
            );
        }
        BodyFraming::ContentLength(content_len) => {
            if content_len > MAX_UPLOAD_BYTES {
                return (
                    write_text_error(
                        out,
                        "413 Payload Too Large",
                        &format!("413 Payload Too Large: max upload size is {MAX_UPLOAD_BYTES} bytes\n"),
                        false,
                        false,
                    ),
                    false,
                );
            }
            if req.expect_continue && reader.available().len() < content_len {
                let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
            }
            match read_fixed_body(stream, reader, content_len).await {
                Ok(b) => b,
                Err(status) => {
                    return (
                        write_text_error(
                            out,
                            status,
                            &format!("{status}: unexpected EOF while reading PUT body\n"),
                            false,
                            false,
                        ),
                        false,
                    );
                }
            }
        }
        BodyFraming::Chunked => {
            if req.expect_continue && reader.available().is_empty() {
                let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
            }
            match read_chunked_body(stream, reader).await {
                Ok(b) => b,
                Err(status) => {
                    return (
                        write_text_error(
                            out,
                            status,
                            &format!("{status}: invalid or oversized chunked PUT body\n"),
                            false,
                            false,
                        ),
                        false,
                    );
                }
            }
        }
    };

    let status = match target {
        PutTarget::Fs(fs_path) => match fs::write(&fs_path, &body) {
            Ok(()) => write_text_error(
                out,
                "201 Created",
                &format!("201 Created: wrote {} bytes to {fs_path}\n", body.len()),
                keep_alive,
                false,
            ),
            Err(e) => write_text_error(
                out,
                "500 Internal Server Error",
                &format!("500 Internal Server Error: failed to write {fs_path} ({e})\n"),
                keep_alive,
                false,
            ),
        },
        PutTarget::Store(obj_name) => match store::put(&obj_name, &body) {
            Ok(()) => write_text_error(
                out,
                "201 Created",
                &format!("201 Created: stored {} bytes in {obj_name}\n", body.len()),
                keep_alive,
                false,
            ),
            Err(e) => write_text_error(
                out,
                "500 Internal Server Error",
                &format!("500 Internal Server Error: failed to store {obj_name} ({e})\n"),
                keep_alive,
                false,
            ),
        },
    };
    (status, keep_alive)
}

fn route_get_or_head<'a>(
    req: &ParsedRequest,
    state: &'a ServerState,
    keep_alive: bool,
    wbuf: &mut Vec<u8>,
) -> (&'static str, Option<&'a [u8]>) {
    if req.path == "/health" {
        write_entity_response_split(
            wbuf,
            req,
            "text/plain; charset=utf-8",
            HEALTH_BODY,
            Some(&state.health_etag),
            keep_alive,
        )
    } else if req.path == "/bench/16k" {
        write_entity_response_split(
            wbuf,
            req,
            "text/plain; charset=utf-8",
            &state.bench_16k,
            Some(&state.bench_16k_etag),
            keep_alive,
        )
    } else if req.path == "/ext4" || req.path.starts_with("/ext4/") {
        (serve_fs_path(req, &req.path, keep_alive, wbuf), None)
    } else if req.path == "/store" || req.path == "/store/" {
        let status = match store::list() {
            Ok(objs) => {
                let body = render_store_listing(&objs, state);
                write_entity_response_into(
                    wbuf,
                    req,
                    "text/html; charset=utf-8",
                    &body,
                    None,
                    keep_alive,
                )
            }
            Err(_) => write_text_error(
                wbuf,
                "500 Internal Server Error",
                "500 Internal Server Error: failed to list cairn-store\n",
                keep_alive,
                req.method == HttpMethod::Head,
            ),
        };
        (status, None)
    } else if let Some(obj_name) = req.path.strip_prefix("/store/") {
        (serve_store_object(req, obj_name, state, keep_alive, wbuf), None)
    } else if let Some(ref root) = state.root {
        let fs_path = join_root_path(root, &req.path);
        (serve_fs_path(req, &fs_path, keep_alive, wbuf), None)
    } else if req.path == "/" {
        write_entity_response_split(
            wbuf,
            req,
            "text/plain; charset=utf-8",
            DEFAULT_INDEX_BODY,
            Some(&state.index_etag),
            keep_alive,
        )
    } else {
        (
            serve_store_object(req, req.path.trim_start_matches('/'), state, keep_alive, wbuf),
            None,
        )
    }
}

pub(crate) async fn handle_client(
    stream: AsyncTcpStream,
    peer_ip: net::Ipv4Addr,
    peer_port: u16,
    state: Arc<ServerState>,
) {
    let mut stream = if let Some(ref tls_cfg) = state.tls {
        let hs_deadline = Some(time::now_ns().saturating_add(KEEPALIVE_TIMEOUT_NS));
        match AsyncTlsServerStream::accept(stream, tls_cfg, hs_deadline).await {
            Ok(tls_stream) => AsyncHttpStream::Tls(tls_stream),
            Err(_) => {
                if !state.quiet {
                    println!("httpd: {peer_ip}:{peer_port} <tls handshake failed>");
                    io::flush();
                }
                return;
            }
        }
    } else {
        AsyncHttpStream::Plain(stream)
    };

    let mut reader = HttpBufReader::new();
    let mut wbuf = Vec::with_capacity(20 * 1024);
    let mut requests_served = 0usize;

    loop {
        let deadline = Some(time::now_ns().saturating_add(KEEPALIVE_TIMEOUT_NS));

        let req = loop {
            if !reader.available().is_empty() {
                match parse_http_request(reader.available()) {
                    ParseOutcome::Complete(parsed) => {
                        reader.consume(parsed.header_len);
                        break parsed;
                    }
                    ParseOutcome::Error(err) => {
                        let msg = format!("{}\n", err.status);
                        write_simple_response_into(
                            &mut wbuf,
                            err.status,
                            "text/plain",
                            msg.as_bytes(),
                            err.extra_headers,
                            false,
                            false,
                        );
                        let _ = stream.write_all(&wbuf).await;
                        let _ = stream.close().await;
                        if !state.quiet {
                            println!("httpd: {peer_ip}:{peer_port} <invalid> -> {}", err.status);
                            io::flush();
                        }
                        return;
                    }
                    ParseOutcome::Partial => {}
                }
            }

            match reader.read_more(&mut stream, deadline).await {
                Ok(0) | Err(_) => {
                    if !reader.available().is_empty() {
                        write_text_error(&mut wbuf, "400 Bad Request", "400 Bad Request\n", false, false);
                        let _ = stream.write_all(&wbuf).await;
                    }
                    let _ = stream.close().await;
                    return;
                }
                Ok(_) => {}
            }
        };

        requests_served += 1;
        let mut keep_alive =
            req.keep_alive && !state.once && requests_served < MAX_KEEPALIVE_REQUESTS;
        if req.method != HttpMethod::Put
            && !matches!(req.framing, BodyFraming::None | BodyFraming::ContentLength(0))
        {
            keep_alive = false;
        }

        let (status, tail_body, keep_open) = if req.method == HttpMethod::Put {
            let (st, ko) =
                handle_put(&mut stream, &mut reader, &req, &state, keep_alive, &mut wbuf).await;
            (st, None, ko)
        } else {
            let (st, tail) = route_get_or_head(&req, &state, keep_alive, &mut wbuf);
            (st, tail, keep_alive)
        };

        let write_res = match tail_body {
            Some(body) => stream.write_all_pair(&wbuf, body).await,
            None => stream.write_all(&wbuf).await,
        };
        if write_res.is_err() {
            let _ = stream.close().await;
            return;
        }

        if !state.quiet {
            println!(
                "httpd: {peer_ip}:{peer_port} {} {} -> {status}",
                req.method.as_str(),
                req.path
            );
            io::flush();
        }

        if !keep_open {
            let _ = stream.close().await;
            return;
        }
    }
}

async fn accept_loop_primary(
    listener: AsyncTcpListener,
    state: Arc<ServerState>,
    stop: Arc<AtomicBool>,
) {
    loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        match task::select2(listener.accept(), lifecycle::next()).await {
            Either::Left(Ok((stream, peer_ip, peer_port))) => {
                let handle = task::spawn(handle_client(stream, peer_ip, peer_port, state.clone()));
                if state.once {
                    handle.await;
                    stop.store(true, Ordering::Release);
                    return;
                }
            }
            Either::Left(Err(_)) => task::sleep_ms(1).await,
            Either::Right(ev) => match ev.event() {
                LifecycleEvent::Interrupt
                | LifecycleEvent::Stop { .. }
                | LifecycleEvent::Shutdown { .. } => {
                    ev.ack(LifecycleState::Draining);
                    stop.store(true, Ordering::Release);
                    return;
                }
                LifecycleEvent::Upgrade { generation, .. } => {
                    if !state.quiet {
                        println!("httpd: upgrade (generation {generation})");
                        io::flush();
                    }
                    ev.ack(LifecycleState::Running);
                }
                LifecycleEvent::Reload { generation } => {
                    if !state.quiet {
                        println!("httpd: reload (generation {generation})");
                        io::flush();
                    }
                    ev.ack(LifecycleState::Running);
                }
                LifecycleEvent::MemoryPressure { .. } => {
                    ev.ack(LifecycleState::Running);
                }
            },
        }
    }
}

struct ShutdownGuard {
    stop: Arc<AtomicBool>,
    txs: Vec<oneshot::Sender<()>>,
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for tx in self.txs.drain(..) {
            let _ = tx.send(());
        }
    }
}

async fn accept_loop_worker(
    listener: AsyncTcpListener,
    state: Arc<ServerState>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    loop {
        match task::select2(listener.accept(), &mut shutdown_rx).await {
            Either::Left(Ok((stream, peer_ip, peer_port))) => {
                let _ = task::spawn(handle_client(stream, peer_ip, peer_port, state.clone()));
            }
            Either::Left(Err(_)) => task::sleep_ms(1).await,
            Either::Right(_) => return,
        }
    }
}

#[cairn::main]
fn main() -> cairn::Result<()> {
    let mut port: u16 = env::var_or("PORT", 8080u32).clamp(1, 65535) as u16;
    let mut once = false;
    let mut quiet = false;
    let mut bench_local = false;
    let mut profile = false;
    let mut workers: Option<usize> = None;
    let mut root: Option<String> = None;
    let mut allow_upload = false;
    let mut tls_enabled = false;
    let mut cert_obj: Option<String> = None;
    let mut key_obj: Option<String> = None;
    let mut vault_key: Option<String> = None;

    let args = env::args();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--once" | "-1" => once = true,
            "--quiet" | "-q" => quiet = true,
            "--bench-local" => {
                bench_local = true;
                quiet = true;
            }
            "--profile" => {
                profile = true;
                quiet = true;
            }
            "--allow-upload" => allow_upload = true,
            "--tls" => tls_enabled = true,
            "--cert" => {
                i += 1;
                let obj = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("httpd: --cert requires a store object name ({USAGE})"))
                })?;
                if obj.is_empty() {
                    return Err(Error::exit_with(1, format!("httpd: empty --cert name ({USAGE})")));
                }
                cert_obj = Some(obj.clone());
            }
            other if other.starts_with("--cert=") => {
                let obj = &other["--cert=".len()..];
                if obj.is_empty() {
                    return Err(Error::exit_with(1, format!("httpd: empty --cert name ({USAGE})")));
                }
                cert_obj = Some(String::from(obj));
            }
            "--key" => {
                i += 1;
                let obj = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("httpd: --key requires a store object name ({USAGE})"))
                })?;
                if obj.is_empty() {
                    return Err(Error::exit_with(1, format!("httpd: empty --key name ({USAGE})")));
                }
                key_obj = Some(obj.clone());
            }
            other if other.starts_with("--key=") => {
                let obj = &other["--key=".len()..];
                if obj.is_empty() {
                    return Err(Error::exit_with(1, format!("httpd: empty --key name ({USAGE})")));
                }
                key_obj = Some(String::from(obj));
            }
            "--vault-key" => {
                i += 1;
                let id = args.get(i).ok_or_else(|| {
                    Error::exit_with(
                        1,
                        format!("httpd: --vault-key requires a vault key ID or name ({USAGE})"),
                    )
                })?;
                if id.is_empty() {
                    return Err(Error::exit_with(
                        1,
                        format!("httpd: empty --vault-key selector ({USAGE})"),
                    ));
                }
                vault_key = Some(id.clone());
            }
            other if other.starts_with("--vault-key=") => {
                let id = &other["--vault-key=".len()..];
                if id.is_empty() {
                    return Err(Error::exit_with(
                        1,
                        format!("httpd: empty --vault-key selector ({USAGE})"),
                    ));
                }
                vault_key = Some(String::from(id));
            }
            "--workers" | "-w" => {
                i += 1;
                let n_str = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("httpd: --workers requires a count ({USAGE})"))
                })?;
                workers = Some(
                    n_str
                        .parse::<usize>()
                        .map_err(|_| Error::exit_with(1, format!("httpd: invalid --workers '{n_str}'")))?
                        .clamp(1, MAX_WORKERS),
                );
            }
            "--root" => {
                i += 1;
                let dir = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("httpd: --root requires a directory path ({USAGE})"))
                })?;
                if !dir.starts_with('/') || !is_safe_path(dir) {
                    return Err(Error::exit_with(
                        1,
                        format!("httpd: invalid --root directory '{dir}' (expected absolute path e.g. /ext4)"),
                    ));
                }
                root = Some(dir.clone());
            }
            other if other.starts_with("--root=") => {
                let dir = &other["--root=".len()..];
                if !dir.starts_with('/') || !is_safe_path(dir) {
                    return Err(Error::exit_with(
                        1,
                        format!("httpd: invalid --root directory '{dir}' (expected absolute path e.g. /ext4)"),
                    ));
                }
                root = Some(String::from(dir));
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => {
                if let Ok(p) = other.parse::<u16>()
                    && p > 0
                {
                    port = p;
                } else {
                    return Err(Error::exit_with(
                        1,
                        format!("httpd: unknown argument '{other}' ({USAGE})"),
                    ));
                }
            }
        }
        i += 1;
    }

    if vault_key.is_some() && key_obj.is_some() {
        return Err(Error::exit_with(
            1,
            format!("httpd: --vault-key and --key are mutually exclusive ({USAGE})"),
        ));
    }

    let tls = if tls_enabled || vault_key.is_some() {
        let (cfg, source) = TlsServerConfig::load_or_generate(
            cert_obj.as_deref(),
            key_obj.as_deref(),
            vault_key.as_deref(),
        )?;
        println!("httpd: TLS 1.3 enabled (Ed25519, {source})");
        io::flush();
        Some(cfg)
    } else {
        None
    };

    let bench_16k = build_bench_16k_payload();
    let bench_16k_etag = compute_etag(&bench_16k);
    let state = Arc::new(ServerState {
        root,
        allow_upload,
        quiet,
        once,
        index_etag: compute_etag(DEFAULT_INDEX_BODY),
        health_etag: compute_etag(HEALTH_BODY),
        bench_16k,
        bench_16k_etag,
        tls,
        tls_key_obj: key_obj,
    });

    let worker_count = if once { 1 } else { workers.unwrap_or(1) };

    if profile {
        return task::block_on(bench::run_profile(port, state));
    }
    if bench_local {
        return task::block_on(bench::run_local_bench(port, state, worker_count));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let mut tx_list = Vec::with_capacity(worker_count.saturating_sub(1));
    let mut rx_list = Vec::with_capacity(worker_count.saturating_sub(1));
    for _ in 1..worker_count {
        let (tx, rx) = oneshot::channel::<()>();
        tx_list.push(tx);
        rx_list.push(Some(rx));
    }
    let shutdown_txs = Arc::new(Mutex::new(tx_list));
    let shutdown_rxs = Arc::new(Mutex::new(rx_list));

    let mode_desc = Arc::new(match (&state.root, state.allow_upload, state.quiet) {
        (Some(r), true, true) => format!("root={r}, /store, /ext4, PUT uploads, quiet"),
        (Some(r), true, false) => format!("root={r}, /store, /ext4, PUT uploads enabled"),
        (Some(r), false, true) => format!("root={r}, /store, /ext4, quiet"),
        (Some(r), false, false) => format!("root={r}, /store, /ext4"),
        (None, true, true) => String::from("cairn-store, /ext4, PUT uploads, quiet"),
        (None, true, false) => String::from("cairn-store, /ext4, PUT uploads enabled"),
        (None, false, true) => String::from("cairn-store, /ext4, quiet"),
        (None, false, false) => String::from("cairn-store, /ext4"),
    });

    let run_res = task::run_workers(worker_count, move |worker_id| {
        let state = state.clone();
        let stop = stop.clone();
        let shutdown_txs = shutdown_txs.clone();
        let shutdown_rxs = shutdown_rxs.clone();
        let mode_desc = mode_desc.clone();
        async move {
            if worker_id == 0 {
                let txs = core::mem::take(&mut *shutdown_txs.lock());
                let _shutdown_guard = ShutdownGuard {
                    stop: stop.clone(),
                    txs,
                };
                let listener = AsyncTcpListener::bind(port)?;
                let proto = if state.tls.is_some() {
                    "HTTPS/1.1 TLS 1.3"
                } else {
                    "HTTP/1.1"
                };
                if worker_count > 1 {
                    println!(
                        "httpd: listening on 0.0.0.0:{port} ({proto} keep-alive, {worker_count} workers, {mode_desc}; press Ctrl+C to stop)"
                    );
                } else {
                    println!(
                        "httpd: listening on 0.0.0.0:{port} ({proto} keep-alive, {mode_desc}; press Ctrl+C to stop)"
                    );
                }
                io::flush();
                accept_loop_primary(listener, state, stop).await;
                Ok(())
            } else {
                let shutdown_rx = shutdown_rxs
                    .lock()
                    .get_mut(worker_id - 1)
                    .and_then(Option::take);
                let Some(shutdown_rx) = shutdown_rx else {
                    return Ok(());
                };
                if stop.load(Ordering::Acquire) {
                    return Ok(());
                }
                cairn::rt::open_vcore_net_channel()?;
                let listener = AsyncTcpListener::bind(port)?;
                accept_loop_worker(listener, state, shutdown_rx).await;
                Ok(())
            }
        }
    });

    run_res?;

    if !once {
        println!("httpd: stopped");
        io::flush();
    }
    Ok(())
}
