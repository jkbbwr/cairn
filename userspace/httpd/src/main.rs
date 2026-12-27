#![no_std]
#![no_main]
#![forbid(unsafe_code)]

//! Cairn OS standalone capability-sandboxed async HTTP/1.1 server (`httpd`).
//!
//! Built purely on top of `#[cairn::main] async fn main()`, `cairn::task::spawn`,
//! `cairn::std::net::TcpListener`, `cairn::std::fs`, `cairn::std::store`, and
//! `httparse` (RFC 9112 compliant HTTP/1.1 with persistent keep-alive connections,
//! `Transfer-Encoding: chunked` PUT uploads, `Range` partial content, and `ETag`
//! conditional `304 Not Modified`) with zero `unsafe` and zero PCI/IOMMU authority.
//!
//! Usage:
//!   `httpd [port] [--once|-1] [--quiet|-q] [--root <dir>] [--allow-upload]`
//!   `PORT=8080 httpd`

extern crate alloc;

mod http;

use alloc::rc::Rc;
use core::cell::Cell;
use core::fmt::Write as _;

use cairn::abi::errno;
use cairn::prelude::*;
use cairn::std::{env, fs, io, net, store, time};
use cairn::task;

use crate::http::{
    BodyFraming, ChunkedDecoder, ChunkedError, DEFAULT_INDEX_BODY, HEALTH_BODY, HttpMethod,
    KEEPALIVE_TIMEOUT_SECS, MAX_KEEPALIVE_REQUESTS, MAX_UPLOAD_BYTES, ParseOutcome, ParsedRequest,
    build_bench_16k_payload, compute_etag, format_human_size, html_escape, is_safe_path,
    join_root_path, mime_type_for_path, parse_http_request, write_entity_response_into,
    write_simple_response_into,
};

const USAGE: &str =
    "usage: httpd [port] [--once|-1] [--quiet|-q] [--bench-local] [--root <dir>] [--allow-upload]";
const IPC_WRITE_CHUNK: usize = 32 * 1024;
const KEEPALIVE_TIMEOUT_NS: u64 = KEEPALIVE_TIMEOUT_SECS * 1_000_000_000;
const ACCEPT_BURST_MAX: usize = 16;

struct ServerState {
    root: Option<String>,
    allow_upload: bool,
    quiet: bool,
    once: bool,
    index_etag: String,
    health_etag: String,
    bench_16k: Vec<u8>,
    bench_16k_etag: String,
    active_conns: Cell<usize>,
}

struct ConnGuard {
    state: Rc<ServerState>,
}

impl ConnGuard {
    fn new(state: Rc<ServerState>) -> Self {
        state.active_conns.set(state.active_conns.get() + 1);
        Self { state }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.state
            .active_conns
            .set(self.state.active_conns.get().saturating_sub(1));
    }
}

enum ReadStatus {
    Data(usize),
    Eof,
    Timeout,
    Error,
}

/// Low-latency adaptive async read over a non-blocking Cairn `TcpStream`.
///
/// Tries immediately without yielding when buffered data is already ready (fast keep-alive /
/// pipelined path), yields cooperatively for a short burst, and backs off smoothly to
/// tickless `sleep_ns` while enforcing the keep-alive idle deadline.
async fn fast_read(
    stream: &mut net::TcpStream,
    buf: &mut [u8],
    idle_deadline_ns: Option<u64>,
) -> ReadStatus {
    let mut quick_yields: u32 = 0;
    let mut backoff_ns: u64 = 80_000; // 80 us (honored by high-res one-shot timer)
    loop {
        match stream.try_read(buf) {
            Ok(0) => return ReadStatus::Eof,
            Ok(n) => return ReadStatus::Data(n),
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                if let Some(deadline) = idle_deadline_ns
                    && time::now_ns() >= deadline
                {
                    return ReadStatus::Timeout;
                }
                if quick_yields < 8 {
                    quick_yields += 1;
                    task::yield_now().await;
                } else {
                    task::sleep_ns(backoff_ns).await;
                    backoff_ns = (backoff_ns * 2).min(500_000);
                }
            }
            Err(_) => return ReadStatus::Error,
        }
    }
}

/// Coalesced async write: blasts multi-chunk responses directly into the pipelined
/// VirtIO-net TX ring, yielding cooperatively if the peer TCP window temporarily fills.
async fn fast_write_all(stream: &mut net::TcpStream, mut buf: &[u8]) -> Result<()> {
    let mut quick_yields: u32 = 0;
    let mut backoff_ns: u64 = 80_000;
    while !buf.is_empty() {
        let chunk = &buf[..buf.len().min(IPC_WRITE_CHUNK)];
        match stream.write(chunk) {
            Ok(0) => {
                if quick_yields < 16 {
                    quick_yields += 1;
                    task::yield_now().await;
                } else {
                    task::sleep_ns(backoff_ns).await;
                    backoff_ns = (backoff_ns * 2).min(500_000);
                }
            }
            Ok(n) => {
                quick_yields = 0;
                backoff_ns = 80_000;
                buf = &buf[n..];
            }
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                if quick_yields < 16 {
                    quick_yields += 1;
                    task::yield_now().await;
                } else {
                    task::sleep_ns(backoff_ns).await;
                    backoff_ns = (backoff_ns * 2).min(500_000);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

struct ReadBuffer {
    buf: Vec<u8>,
    pos: usize,
}

impl ReadBuffer {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
            pos: 0,
        }
    }

    #[inline]
    fn available(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    #[inline]
    fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.buf.len());
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 4096 && self.pos * 2 >= self.buf.len() {
            let rem = self.buf.len() - self.pos;
            self.buf.copy_within(self.pos.., 0);
            self.buf.truncate(rem);
            self.pos = 0;
        }
    }

    async fn read_more(
        &mut self,
        stream: &mut net::TcpStream,
        idle_deadline_ns: Option<u64>,
    ) -> ReadStatus {
        let mut tmp = [0u8; 4096];
        match fast_read(stream, &mut tmp, idle_deadline_ns).await {
            ReadStatus::Data(n) => {
                self.buf.extend_from_slice(&tmp[..n]);
                ReadStatus::Data(n)
            }
            other => other,
        }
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

fn render_store_listing(objs: &[store::StoreObjectInfo]) -> Vec<u8> {
    let mut sorted: Vec<&store::StoreObjectInfo> = objs.iter().collect();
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
            Err(_) => {
                let body = format!("500 Internal Server Error: failed to list '{normalized}'\n");
                write_simple_response_into(
                    out,
                    "500 Internal Server Error",
                    "text/plain",
                    body.as_bytes(),
                    "",
                    keep_alive,
                    omit_body,
                )
            }
        },
        Ok(_) => match fs::read(normalized) {
            Ok(data) => {
                let ctype = mime_type_for_path(normalized);
                write_entity_response_into(out, req, ctype, &data, None, keep_alive)
            }
            Err(_) => {
                let body = format!("500 Internal Server Error: failed to read '{normalized}'\n");
                write_simple_response_into(
                    out,
                    "500 Internal Server Error",
                    "text/plain",
                    body.as_bytes(),
                    "",
                    keep_alive,
                    omit_body,
                )
            }
        },
        Err(_) => {
            let body = format!("404 Not Found: '{normalized}' does not exist\n");
            write_simple_response_into(
                out,
                "404 Not Found",
                "text/plain",
                body.as_bytes(),
                "",
                keep_alive,
                omit_body,
            )
        }
    }
}

fn serve_store_object(
    req: &ParsedRequest,
    obj_name: &str,
    keep_alive: bool,
    out: &mut Vec<u8>,
) -> &'static str {
    let omit_body = req.method == HttpMethod::Head;
    match store::get(obj_name) {
        Ok(data) => {
            let ctype = mime_type_for_path(obj_name);
            write_entity_response_into(out, req, ctype, &data, None, keep_alive)
        }
        Err(_) => {
            let body = format!("404 Not Found: store object '{obj_name}' does not exist\n");
            write_simple_response_into(
                out,
                "404 Not Found",
                "text/plain",
                body.as_bytes(),
                "",
                keep_alive,
                omit_body,
            )
        }
    }
}

/// Read an exact `content_len` body from `rbuf` + `stream`, preserving any trailing pipelined bytes.
async fn read_fixed_body(
    stream: &mut net::TcpStream,
    rbuf: &mut ReadBuffer,
    content_len: usize,
) -> core::result::Result<Vec<u8>, &'static str> {
    let mut body = Vec::with_capacity(content_len);
    let deadline = time::now_ns().saturating_add(KEEPALIVE_TIMEOUT_NS);
    while body.len() < content_len {
        let avail = rbuf.available();
        if !avail.is_empty() {
            let take = avail.len().min(content_len - body.len());
            body.extend_from_slice(&avail[..take]);
            rbuf.consume(take);
            continue;
        }
        match rbuf.read_more(stream, Some(deadline)).await {
            ReadStatus::Data(_) => {}
            ReadStatus::Eof | ReadStatus::Timeout | ReadStatus::Error => {
                return Err("400 Bad Request");
            }
        }
    }
    Ok(body)
}

/// Read and decode a `Transfer-Encoding: chunked` body, preserving any trailing pipelined bytes.
async fn read_chunked_body(
    stream: &mut net::TcpStream,
    rbuf: &mut ReadBuffer,
) -> core::result::Result<Vec<u8>, &'static str> {
    let mut decoder = ChunkedDecoder::new(MAX_UPLOAD_BYTES);
    let deadline = time::now_ns().saturating_add(KEEPALIVE_TIMEOUT_NS);
    loop {
        if !rbuf.available().is_empty() {
            match decoder.feed(rbuf.available()) {
                Ok((consumed, done)) => {
                    rbuf.consume(consumed);
                    if done {
                        return Ok(decoder.into_bytes());
                    }
                }
                Err(ChunkedError::TooLarge) => return Err("413 Payload Too Large"),
                Err(ChunkedError::Malformed) => return Err("400 Bad Request"),
            }
        }
        match rbuf.read_more(stream, Some(deadline)).await {
            ReadStatus::Data(_) => {}
            ReadStatus::Eof | ReadStatus::Timeout | ReadStatus::Error => {
                return Err("400 Bad Request");
            }
        }
    }
}

async fn handle_put(
    stream: &mut net::TcpStream,
    rbuf: &mut ReadBuffer,
    req: &ParsedRequest,
    state: &ServerState,
    keep_alive: bool,
    out: &mut Vec<u8>,
) -> (&'static str, bool) {
    if !state.allow_upload {
        let body = b"403 Forbidden: upload disabled (start httpd with --allow-upload)\n";
        let st = write_simple_response_into(
            out,
            "403 Forbidden",
            "text/plain",
            body,
            "",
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
            let body = b"400 Bad Request: PUT /ext4/<path> requires a file path\n";
            let st = write_simple_response_into(
                out,
                "400 Bad Request",
                "text/plain",
                body,
                "",
                false,
                false,
            );
            return (st, false);
        }
        PutTarget::Fs(format!("/ext4/{rel}"))
    } else if let Some(obj) = req.path.strip_prefix("/store/") {
        if obj.is_empty() {
            let body = b"400 Bad Request: PUT /store/<name> requires an object name\n";
            let st = write_simple_response_into(
                out,
                "400 Bad Request",
                "text/plain",
                body,
                "",
                false,
                false,
            );
            return (st, false);
        }
        PutTarget::Store(String::from(obj))
    } else {
        let body = b"400 Bad Request: PUT target must be /ext4/<path> or /store/<name>\n";
        let st = write_simple_response_into(
            out,
            "400 Bad Request",
            "text/plain",
            body,
            "",
            false,
            false,
        );
        return (st, false);
    };

    let body = match req.framing {
        BodyFraming::None => {
            let msg = b"411 Length Required: Content-Length or Transfer-Encoding: chunked required for PUT\n";
            let st = write_simple_response_into(
                out,
                "411 Length Required",
                "text/plain",
                msg,
                "",
                false,
                false,
            );
            return (st, false);
        }
        BodyFraming::ContentLength(content_len) => {
            if content_len > MAX_UPLOAD_BYTES {
                let msg = format!(
                    "413 Payload Too Large: max upload size is {} bytes\n",
                    MAX_UPLOAD_BYTES
                );
                let st = write_simple_response_into(
                    out,
                    "413 Payload Too Large",
                    "text/plain",
                    msg.as_bytes(),
                    "",
                    false,
                    false,
                );
                return (st, false);
            }
            if req.expect_continue && rbuf.available().len() < content_len {
                let _ = fast_write_all(stream, b"HTTP/1.1 100 Continue\r\n\r\n").await;
            }
            match read_fixed_body(stream, rbuf, content_len).await {
                Ok(b) => b,
                Err(status) => {
                    let msg = format!("{status}: unexpected EOF while reading PUT body\n");
                    let st = write_simple_response_into(
                        out,
                        status,
                        "text/plain",
                        msg.as_bytes(),
                        "",
                        false,
                        false,
                    );
                    return (st, false);
                }
            }
        }
        BodyFraming::Chunked => {
            if req.expect_continue && rbuf.available().is_empty() {
                let _ = fast_write_all(stream, b"HTTP/1.1 100 Continue\r\n\r\n").await;
            }
            match read_chunked_body(stream, rbuf).await {
                Ok(b) => b,
                Err(status) => {
                    let msg = format!("{status}: invalid or oversized chunked PUT body\n");
                    let st = write_simple_response_into(
                        out,
                        status,
                        "text/plain",
                        msg.as_bytes(),
                        "",
                        false,
                        false,
                    );
                    return (st, false);
                }
            }
        }
    };

    let status = match target {
        PutTarget::Fs(fs_path) => match fs::write(&fs_path, &body) {
            Ok(()) => {
                let msg = format!("201 Created: wrote {} bytes to {fs_path}\n", body.len());
                write_simple_response_into(
                    out,
                    "201 Created",
                    "text/plain",
                    msg.as_bytes(),
                    "",
                    keep_alive,
                    false,
                )
            }
            Err(e) => {
                let msg = format!("500 Internal Server Error: failed to write {fs_path} ({e})\n");
                write_simple_response_into(
                    out,
                    "500 Internal Server Error",
                    "text/plain",
                    msg.as_bytes(),
                    "",
                    keep_alive,
                    false,
                )
            }
        },
        PutTarget::Store(obj_name) => match store::put(&obj_name, &body) {
            Ok(()) => {
                let msg = format!("201 Created: stored {} bytes in {obj_name}\n", body.len());
                write_simple_response_into(
                    out,
                    "201 Created",
                    "text/plain",
                    msg.as_bytes(),
                    "",
                    keep_alive,
                    false,
                )
            }
            Err(e) => {
                let msg = format!("500 Internal Server Error: failed to store {obj_name} ({e})\n");
                write_simple_response_into(
                    out,
                    "500 Internal Server Error",
                    "text/plain",
                    msg.as_bytes(),
                    "",
                    keep_alive,
                    false,
                )
            }
        },
    };
    (status, keep_alive)
}

async fn handle_client(
    mut stream: net::TcpStream,
    peer_ip: net::Ipv4Addr,
    peer_port: u16,
    state: Rc<ServerState>,
) {
    let _guard = ConnGuard::new(state.clone());
    let mut rbuf = ReadBuffer::new();
    let mut wbuf = Vec::with_capacity(4096);
    let mut requests_served: usize = 0;

    loop {
        let idle_deadline = Some(time::now_ns().saturating_add(KEEPALIVE_TIMEOUT_NS));

        // Parse next HTTP/1.x request head from buffered bytes (or read more from stream).
        let req = loop {
            if !rbuf.available().is_empty() {
                match parse_http_request(rbuf.available()) {
                    ParseOutcome::Complete(parsed) => {
                        rbuf.consume(parsed.header_len);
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
                        let _ = fast_write_all(&mut stream, &wbuf).await;
                        if !state.quiet {
                            println!("httpd: {peer_ip}:{peer_port} <invalid> -> {}", err.status);
                            io::flush();
                        }
                        return;
                    }
                    ParseOutcome::Partial => {}
                }
            }

            match rbuf.read_more(&mut stream, idle_deadline).await {
                ReadStatus::Data(_) => {}
                ReadStatus::Eof | ReadStatus::Timeout | ReadStatus::Error => {
                    if !rbuf.available().is_empty() {
                        let msg = b"400 Bad Request\n";
                        write_simple_response_into(
                            &mut wbuf,
                            "400 Bad Request",
                            "text/plain",
                            msg,
                            "",
                            false,
                            false,
                        );
                        let _ = fast_write_all(&mut stream, &wbuf).await;
                    }
                    return;
                }
            }
        };

        requests_served += 1;
        let mut keep_alive =
            req.keep_alive && !state.once && requests_served < MAX_KEEPALIVE_REQUESTS;

        // If a GET/HEAD request unexpectedly carries a request body, close after responding
        // so pipelined framing cannot desynchronize.
        if req.method != HttpMethod::Put && !matches!(req.framing, BodyFraming::None | BodyFraming::ContentLength(0)) {
            keep_alive = false;
        }

        let (status, keep_open) = if req.method == HttpMethod::Put {
            handle_put(&mut stream, &mut rbuf, &req, &state, keep_alive, &mut wbuf).await
        } else {
            let st = if req.path == "/health" {
                write_entity_response_into(
                    &mut wbuf,
                    &req,
                    "text/plain; charset=utf-8",
                    HEALTH_BODY,
                    Some(&state.health_etag),
                    keep_alive,
                )
            } else if req.path == "/bench/16k" {
                write_entity_response_into(
                    &mut wbuf,
                    &req,
                    "text/plain; charset=utf-8",
                    &state.bench_16k,
                    Some(&state.bench_16k_etag),
                    keep_alive,
                )
            } else if req.path == "/ext4" || req.path.starts_with("/ext4/") {
                serve_fs_path(&req, &req.path, keep_alive, &mut wbuf)
            } else if req.path == "/store" || req.path == "/store/" {
                match store::list() {
                    Ok(objs) => {
                        let body = render_store_listing(&objs);
                        write_entity_response_into(
                            &mut wbuf,
                            &req,
                            "text/html; charset=utf-8",
                            &body,
                            None,
                            keep_alive,
                        )
                    }
                    Err(_) => {
                        let body = b"500 Internal Server Error: failed to list cairn-store\n";
                        write_simple_response_into(
                            &mut wbuf,
                            "500 Internal Server Error",
                            "text/plain",
                            body,
                            "",
                            keep_alive,
                            req.method == HttpMethod::Head,
                        )
                    }
                }
            } else if let Some(obj_name) = req.path.strip_prefix("/store/") {
                serve_store_object(&req, obj_name, keep_alive, &mut wbuf)
            } else if let Some(ref root) = state.root {
                let fs_path = join_root_path(root, &req.path);
                serve_fs_path(&req, &fs_path, keep_alive, &mut wbuf)
            } else if req.path == "/" {
                write_entity_response_into(
                    &mut wbuf,
                    &req,
                    "text/plain; charset=utf-8",
                    DEFAULT_INDEX_BODY,
                    Some(&state.index_etag),
                    keep_alive,
                )
            } else {
                let obj_name = req.path.trim_start_matches('/');
                serve_store_object(&req, obj_name, keep_alive, &mut wbuf)
            };
            (st, keep_alive)
        };

        if fast_write_all(&mut stream, &wbuf).await.is_err() {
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
            return;
        }
    }
}

async fn recv_http_response(
    stream: &mut net::TcpStream,
    buf: &mut Vec<u8>,
    scratch: &mut [u8],
) -> cairn::Result<usize> {
    buf.clear();
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    loop {
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let hend = pos + 4;
                header_end = Some(hend);
                if let Ok(hdr_str) = core::str::from_utf8(&buf[..pos]) {
                    for line in hdr_str.split("\r\n").skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                            && let Ok(cl) = v.trim().parse::<usize>()
                        {
                            content_len = cl;
                        }
                    }
                }
            }
        }
        if let Some(hend) = header_end
            && buf.len() >= hend + content_len
        {
            return Ok(hend + content_len);
        }
        match fast_read(stream, scratch, None).await {
            ReadStatus::Data(n) => buf.extend_from_slice(&scratch[..n]),
            ReadStatus::Eof => {
                if let Some(hend) = header_end {
                    return Ok(buf.len().saturating_sub(hend));
                }
                return Err(Error::Errno(errno::ERR_AGAIN));
            }
            ReadStatus::Timeout | ReadStatus::Error => {
                return Err(Error::Errno(errno::ERR_TIMEOUT));
            }
        }
    }
}

async fn run_local_bench(port: u16, state: Rc<ServerState>) -> cairn::Result<()> {
    let listener = net::TcpListener::bind(port)?;
    let stop = Rc::new(Cell::new(false));
    let stop_srv = stop.clone();
    let state_srv = state.clone();

    let server_task = task::spawn(async move {
        while !stop_srv.get() {
            let mut got = false;
            for _ in 0..8 {
                if let Ok((stream, ip, p)) = listener.accept_timeout(0) {
                    got = true;
                    task::spawn(handle_client(stream, ip, p, state_srv.clone()));
                } else {
                    break;
                }
            }
            if !got {
                task::yield_now().await;
            }
        }
    });

    let run_case = |label: &'static str,
                    req_bytes: &'static [u8],
                    iters_per_client: usize,
                    clients: usize,
                    keep_alive: bool| {
        let label_owned = label;
        async move {
            let total_iters = iters_per_client * clients;
            let lats = Rc::new(core::cell::RefCell::new(Vec::<u64>::with_capacity(
                total_iters,
            )));
            let bytes_sum = Rc::new(Cell::new(0u64));
            let err_flag = Rc::new(Cell::new(false));

            let t0 = time::now_ns();
            let mut handles = Vec::with_capacity(clients);
            for _ in 0..clients {
                let lats_c = lats.clone();
                let bytes_c = bytes_sum.clone();
                let err_c = err_flag.clone();
                handles.push(task::spawn(async move {
                    let mut resp_buf = Vec::with_capacity(20 * 1024);
                    let mut scratch = alloc::vec![0u8; 32 * 1024];
                    if keep_alive {
                        let Ok(mut cli) = net::TcpStream::connect(net::Ipv4Addr::LOCALHOST, port)
                        else {
                            err_c.set(true);
                            return;
                        };
                        task::yield_now().await;
                        for _ in 0..iters_per_client {
                            let s0 = time::now_ns();
                            if fast_write_all(&mut cli, req_bytes).await.is_err() {
                                err_c.set(true);
                                return;
                            }
                            match recv_http_response(&mut cli, &mut resp_buf, &mut scratch).await {
                                Ok(n) => {
                                    bytes_c.set(bytes_c.get() + n as u64);
                                    lats_c.borrow_mut().push(time::now_ns().saturating_sub(s0));
                                }
                                Err(_) => {
                                    err_c.set(true);
                                    return;
                                }
                            }
                        }
                        let _ = cli.close();
                    } else {
                        for _ in 0..iters_per_client {
                            let s0 = time::now_ns();
                            let Ok(mut cli) =
                                net::TcpStream::connect(net::Ipv4Addr::LOCALHOST, port)
                            else {
                                err_c.set(true);
                                return;
                            };
                            task::yield_now().await;
                            if fast_write_all(&mut cli, req_bytes).await.is_err() {
                                err_c.set(true);
                                return;
                            }
                            match recv_http_response(&mut cli, &mut resp_buf, &mut scratch).await {
                                Ok(n) => {
                                    bytes_c.set(bytes_c.get() + n as u64);
                                    let _ = cli.close();
                                    lats_c.borrow_mut().push(time::now_ns().saturating_sub(s0));
                                }
                                Err(_) => {
                                    err_c.set(true);
                                    return;
                                }
                            }
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.await;
            }
            if err_flag.get() {
                return Err(Error::Errno(errno::ERR_INVAL));
            }

            let elapsed_ns = time::now_ns().saturating_sub(t0).max(1);
            let mut lats_ns = lats.borrow_mut();
            let completed = lats_ns.len().max(1);
            lats_ns.sort_unstable();
            let p50_us = lats_ns[completed / 2] / 1_000;
            let p99_us = lats_ns[(completed * 99) / 100] / 1_000;
            let total_bytes = bytes_sum.get();
            let req_s_x10 = (completed as u128 * 10_000_000_000u128) / (elapsed_ns as u128);
            let mib_s_x100 = (total_bytes as u128 * 100_000_000_000u128)
                / ((elapsed_ns as u128) * 1_048_576u128);
            println!(
                "LOCAL-BENCH|{label_owned}|req_s={}.{}|p50_ms={}.{:03}|p99_ms={}.{:03}|mib_s={}.{:02}|ok={completed}",
                req_s_x10 / 10,
                req_s_x10 % 10,
                p50_us / 1000,
                p50_us % 1000,
                p99_us / 1000,
                p99_us % 1000,
                mib_s_x100 / 100,
                mib_s_x100 % 100,
            );
            io::flush();
            Ok::<(), Error>(())
        }
    };

    run_case(
        "Keep-Alive GET /",
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        400,
        4,
        true,
    )
    .await?;
    run_case(
        "Keep-Alive GET /bench/16k",
        b"GET /bench/16k HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        250,
        4,
        true,
    )
    .await?;
    run_case(
        "Conn:close GET /",
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        100,
        4,
        false,
    )
    .await?;

    stop.set(true);
    let _ = server_task.await;
    Ok(())
}

#[cairn::main]
async fn main() -> cairn::Result<()> {
    let mut port: u16 = env::var_or("PORT", 8080u32).clamp(1, 65535) as u16;
    let mut once = false;
    let mut quiet = false;
    let mut bench_local = false;
    let mut root: Option<String> = None;
    let mut allow_upload = false;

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
            "--allow-upload" => allow_upload = true,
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

    let bench_16k = build_bench_16k_payload();
    let bench_16k_etag = compute_etag(&bench_16k);
    let state = Rc::new(ServerState {
        root,
        allow_upload,
        quiet,
        once,
        index_etag: compute_etag(DEFAULT_INDEX_BODY),
        health_etag: compute_etag(HEALTH_BODY),
        bench_16k,
        bench_16k_etag,
        active_conns: Cell::new(0),
    });

    if bench_local {
        return run_local_bench(port, state).await;
    }

    let listener = net::TcpListener::bind(port)?;
    let mode_desc = match (&state.root, state.allow_upload, state.quiet) {
        (Some(r), true, true) => format!("root={r}, /store, /ext4, PUT uploads, quiet"),
        (Some(r), true, false) => format!("root={r}, /store, /ext4, PUT uploads enabled"),
        (Some(r), false, true) => format!("root={r}, /store, /ext4, quiet"),
        (Some(r), false, false) => format!("root={r}, /store, /ext4"),
        (None, true, true) => String::from("cairn-store, /ext4, PUT uploads, quiet"),
        (None, true, false) => String::from("cairn-store, /ext4, PUT uploads enabled"),
        (None, false, true) => String::from("cairn-store, /ext4, quiet"),
        (None, false, false) => String::from("cairn-store, /ext4"),
    };
    println!(
        "httpd: listening on 0.0.0.0:{port} (HTTP/1.1 keep-alive, {mode_desc}; press q or Ctrl+C to stop)"
    );
    io::flush();

    let mut idle_backoff_ns: u64 = 100_000; // 100 us
    let mut last_stdin_check_ns: u64 = 0;
    const STDIN_POLL_INTERVAL_NS: u64 = 25_000_000; // 25 ms
    loop {
        let now_ns = time::now_ns();
        if now_ns.saturating_sub(last_stdin_check_ns) >= STDIN_POLL_INTERVAL_NS {
            last_stdin_check_ns = now_ns;
            if let Some(b) = io::read_byte()
                && matches!(b, b'q' | b'Q' | 0x03)
            {
                println!("httpd: stopped");
                io::flush();
                break;
            }
        }

        // Drain all ready connections in a tight burst without sleeping between accepts.
        let mut accepted_any = false;
        for _ in 0..ACCEPT_BURST_MAX {
            match listener.accept_timeout(0) {
                Ok((stream, peer_ip, peer_port)) => {
                    accepted_any = true;
                    idle_backoff_ns = 100_000;
                    let handle =
                        task::spawn(handle_client(stream, peer_ip, peer_port, state.clone()));
                    if state.once {
                        handle.await;
                        return Ok(());
                    }
                }
                Err(_) => break,
            }
        }

        if accepted_any {
            task::yield_now().await;
        } else if state.active_conns.get() > 0 {
            task::yield_now().await;
            task::sleep_ns(150_000).await;
        } else {
            task::sleep_ns(idle_backoff_ns).await;
            idle_backoff_ns = (idle_backoff_ns * 2).min(1_000_000);
        }
    }

    Ok(())
}
