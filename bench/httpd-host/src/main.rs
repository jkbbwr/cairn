#![forbid(unsafe_code)]

//! Equivalent macOS / POSIX reference HTTP/1.1 server for apples-to-apples benchmarking
//! against Cairn OS `userspace/httpd`.
//!
//! Uses the exact same `#![no_std]` `httparse` HTTP/1.1 protocol engine
//! (`userspace/httpd/src/http.rs`) over `std::net::TcpListener` on macOS.
//!
//! Usage:
//!   `httpd-host [port] [--bind <ip>] [--once|-1] [--quiet|-q] [--root <dir>] [--allow-upload]`

extern crate alloc;

#[path = "../../../userspace/httpd/src/http.rs"]
mod http;

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::http::{
    BodyFraming, ChunkedDecoder, ChunkedError, DEFAULT_INDEX_BODY, HEALTH_BODY, HttpMethod,
    KEEPALIVE_TIMEOUT_SECS, MAX_KEEPALIVE_REQUESTS, MAX_UPLOAD_BYTES, ParseOutcome, ParsedRequest,
    build_bench_16k_payload, compute_etag, format_human_size, html_escape, is_safe_path,
    mime_type_for_path, parse_http_request, write_entity_response_into,
    write_simple_response_into,
};

const USAGE: &str =
    "usage: httpd-host [port] [--bind <ip>] [--once|-1] [--quiet|-q] [--root <dir>] [--allow-upload]";

struct ServerState {
    root: Option<PathBuf>,
    allow_upload: bool,
    quiet: bool,
    once: bool,
    index_etag: String,
    health_etag: String,
    bench_16k: Vec<u8>,
    bench_16k_etag: String,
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

    fn read_more(&mut self, stream: &mut TcpStream) -> io::Result<usize> {
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp)?;
        if n > 0 {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }
}

fn render_fs_dir_listing(url_path: &str, fs_path: &Path) -> io::Result<Vec<u8>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(fs_path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        let name = entry.file_name().to_string_lossy().into_owned();
        entries.push((name, meta.is_dir(), meta.len()));
    }
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let base_href = if url_path.ends_with('/') {
        String::from(url_path)
    } else {
        format!("{url_path}/")
    };
    let escaped_title = html_escape(url_path);
    let fs_str = fs_path.to_string_lossy();

    let mut html = String::with_capacity(512 + entries.len() * 96);
    let _ = write!(
        html,
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Index of {escaped_title}</title>\
        <style>body{{font-family:monospace;max-width:52rem;margin:2rem auto;padding:0 1rem;}}\
        table{{width:100%;border-collapse:collapse;}}th,td{{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #ddd;}}\
        td.sz{{text-align:right;color:#555;}}</style></head><body><h1>Index of {escaped_title}</h1>\
        <p><small>Filesystem path: {}</small></p><table><thead><tr><th>Name</th><th style=\"text-align:right\">Size</th></tr></thead><tbody>",
        html_escape(&fs_str)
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

    for (name, is_dir, size) in entries {
        let name_esc = html_escape(&name);
        let slash = if is_dir { "/" } else { "" };
        let href = format!("{base_href}{name_esc}{slash}");
        let sz = if is_dir {
            String::from("-")
        } else {
            format_human_size(size)
        };
        let _ = write!(
            html,
            "<tr><td><a href=\"{href}\">{name_esc}{slash}</a></td><td class=\"sz\">{sz}</td></tr>"
        );
    }

    html.push_str("</tbody></table></body></html>\n");
    Ok(html.into_bytes())
}

fn resolve_under_root(root: &Path, url_path: &str) -> PathBuf {
    let rel = url_path.trim_start_matches('/');
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    }
}

fn serve_fs_path(
    req: &ParsedRequest,
    fs_path: &Path,
    keep_alive: bool,
    out: &mut Vec<u8>,
) -> &'static str {
    let omit_body = req.method == HttpMethod::Head;
    match fs::metadata(fs_path) {
        Ok(meta) if meta.is_dir() => match render_fs_dir_listing(&req.path, fs_path) {
            Ok(body) => write_entity_response_into(
                out,
                req,
                "text/html; charset=utf-8",
                &body,
                None,
                keep_alive,
            ),
            Err(_) => {
                let body = format!(
                    "500 Internal Server Error: failed to list '{}'\n",
                    fs_path.display()
                );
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
        Ok(_) => match fs::read(fs_path) {
            Ok(data) => {
                let ctype = mime_type_for_path(&fs_path.to_string_lossy());
                write_entity_response_into(out, req, ctype, &data, None, keep_alive)
            }
            Err(_) => {
                let body = format!(
                    "500 Internal Server Error: failed to read '{}'\n",
                    fs_path.display()
                );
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
            let body = format!("404 Not Found: '{}' does not exist\n", req.path);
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

fn read_fixed_body(
    stream: &mut TcpStream,
    rbuf: &mut ReadBuffer,
    content_len: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::with_capacity(content_len);
    while body.len() < content_len {
        let avail = rbuf.available();
        if !avail.is_empty() {
            let take = avail.len().min(content_len - body.len());
            body.extend_from_slice(&avail[..take]);
            rbuf.consume(take);
            continue;
        }
        match rbuf.read_more(stream) {
            Ok(0) | Err(_) => return Err("400 Bad Request"),
            Ok(_) => {}
        }
    }
    Ok(body)
}

fn read_chunked_body(
    stream: &mut TcpStream,
    rbuf: &mut ReadBuffer,
) -> Result<Vec<u8>, &'static str> {
    let mut decoder = ChunkedDecoder::new(MAX_UPLOAD_BYTES);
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
        match rbuf.read_more(stream) {
            Ok(0) | Err(_) => return Err("400 Bad Request"),
            Ok(_) => {}
        }
    }
}

fn handle_put(
    stream: &mut TcpStream,
    rbuf: &mut ReadBuffer,
    req: &ParsedRequest,
    state: &ServerState,
    keep_alive: bool,
    out: &mut Vec<u8>,
) -> (&'static str, bool) {
    if !state.allow_upload {
        let body = b"403 Forbidden: upload disabled (start httpd-host with --allow-upload)\n";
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

    let Some(ref root) = state.root else {
        let body = b"400 Bad Request: PUT requires --root <dir>\n";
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

    let rel = req.path.trim_start_matches('/');
    if rel.is_empty() || rel.ends_with('/') {
        let body = b"400 Bad Request: PUT requires a file path\n";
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
    let fs_path = root.join(rel);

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
                let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            }
            match read_fixed_body(stream, rbuf, content_len) {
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
                let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            }
            match read_chunked_body(stream, rbuf) {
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

    if let Some(parent) = fs_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let status = match fs::write(&fs_path, &body) {
        Ok(()) => {
            let msg = format!(
                "201 Created: wrote {} bytes to {}\n",
                body.len(),
                fs_path.display()
            );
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
            let msg = format!(
                "500 Internal Server Error: failed to write {} ({e})\n",
                fs_path.display()
            );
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
    };
    (status, keep_alive)
}

fn handle_client(mut stream: TcpStream, peer: SocketAddr, state: Arc<ServerState>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(KEEPALIVE_TIMEOUT_SECS)));

    let mut rbuf = ReadBuffer::new();
    let mut wbuf = Vec::with_capacity(4096);
    let mut requests_served: usize = 0;

    loop {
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
                        let _ = stream.write_all(&wbuf);
                        if !state.quiet {
                            println!("httpd-host: {peer} <invalid> -> {}", err.status);
                        }
                        return;
                    }
                    ParseOutcome::Partial => {}
                }
            }

            match rbuf.read_more(&mut stream) {
                Ok(0) | Err(_) => {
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
                        let _ = stream.write_all(&wbuf);
                    }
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

        let (status, keep_open) = if req.method == HttpMethod::Put {
            handle_put(&mut stream, &mut rbuf, &req, &state, keep_alive, &mut wbuf)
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
            } else if let Some(ref root) = state.root {
                let fs_path = resolve_under_root(root, &req.path);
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
                let body = format!("404 Not Found: '{}' does not exist\n", req.path);
                write_simple_response_into(
                    &mut wbuf,
                    "404 Not Found",
                    "text/plain",
                    body.as_bytes(),
                    "",
                    keep_alive,
                    req.method == HttpMethod::Head,
                )
            };
            (st, keep_alive)
        };

        if stream.write_all(&wbuf).is_err() {
            return;
        }

        if !state.quiet {
            println!("httpd-host: {peer} {} {} -> {status}", req.method.as_str(), req.path);
        }

        if !keep_open {
            return;
        }
    }
}

fn main() -> io::Result<()> {
    let mut port: u16 = env::var("PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(8080);
    let mut bind_ip = String::from("127.0.0.1");
    let mut once = false;
    let mut quiet = false;
    let mut root: Option<PathBuf> = None;
    let mut allow_upload = false;

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--once" | "-1" => once = true,
            "--quiet" | "-q" => quiet = true,
            "--allow-upload" => allow_upload = true,
            "--bind" => {
                i += 1;
                let ip = args.get(i).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("--bind requires an IP ({USAGE})"))
                })?;
                bind_ip = ip.clone();
            }
            "--root" => {
                i += 1;
                let dir = args.get(i).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("--root requires a path ({USAGE})"))
                })?;
                if !is_safe_path(dir) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid --root directory '{dir}'"),
                    ));
                }
                root = Some(PathBuf::from(dir));
            }
            other if other.starts_with("--root=") => {
                let dir = &other["--root=".len()..];
                if !is_safe_path(dir) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid --root directory '{dir}'"),
                    ));
                }
                root = Some(PathBuf::from(dir));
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
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unknown argument '{other}' ({USAGE})"),
                    ));
                }
            }
        }
        i += 1;
    }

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
    });

    let addr = format!("{bind_ip}:{port}");
    let listener = TcpListener::bind(&addr)?;
    println!(
        "httpd-host: listening on {addr} (HTTP/1.1 keep-alive, quiet={})",
        state.quiet
    );
    let _ = io::stdout().flush();

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let peer = stream
                    .peer_addr()
                    .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                let st = Arc::clone(&state);
                if st.once {
                    handle_client(stream, peer, st);
                    break;
                }
                thread::spawn(move || handle_client(stream, peer, st));
            }
            Err(e) => {
                if !state.quiet {
                    eprintln!("httpd-host: accept error: {e}");
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::http::*;

    #[test]
    fn parse_valid_http11_get_defaults_keep_alive() {
        let raw = b"GET /bench/16k?foo=1 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nUser-Agent: test\r\n\r\n";
        let ParseOutcome::Complete(req) = parse_http_request(raw) else {
            panic!("expected Complete");
        };
        assert_eq!(req.method, HttpMethod::Get);
        assert_eq!(req.minor_version, 1);
        assert_eq!(req.path, "/bench/16k");
        assert_eq!(req.framing, BodyFraming::None);
        assert!(req.keep_alive);
        assert_eq!(req.header_len, raw.len());
    }

    #[test]
    fn parse_partial_and_pipelined_requests() {
        let partial = b"GET / HTTP/1.1\r\nHost: local";
        assert_eq!(parse_http_request(partial), ParseOutcome::Partial);

        let pipelined = b"GET /health HTTP/1.1\r\nHost: local\r\n\r\nGET / HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n";
        let ParseOutcome::Complete(first) = parse_http_request(pipelined) else {
            panic!("expected first request");
        };
        assert_eq!(first.path, "/health");
        assert!(first.keep_alive);

        let rest = &pipelined[first.header_len..];
        let ParseOutcome::Complete(second) = parse_http_request(rest) else {
            panic!("expected second pipelined request");
        };
        assert_eq!(second.path, "/");
        assert!(!second.keep_alive);
        assert_eq!(second.header_len, rest.len());
    }

    #[test]
    fn parse_http10_connection_semantics() {
        let close_default = b"GET / HTTP/1.0\r\n\r\n";
        let ParseOutcome::Complete(r1) = parse_http_request(close_default) else {
            panic!("expected HTTP/1.0 without Host to succeed");
        };
        assert_eq!(r1.minor_version, 0);
        assert!(!r1.keep_alive);

        let ka_opt_in = b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n";
        let ParseOutcome::Complete(r2) = parse_http_request(ka_opt_in) else {
            panic!("expected HTTP/1.0 keep-alive to succeed");
        };
        assert!(r2.keep_alive);
    }

    #[test]
    fn enforce_rfc9112_host_cl_te_method_and_version_rules() {
        // Missing Host on HTTP/1.1 -> 400
        assert_eq!(
            parse_http_request(b"GET / HTTP/1.1\r\n\r\n"),
            ParseOutcome::Error(HttpError::bad_request())
        );

        // Duplicate Host -> 400
        assert_eq!(
            parse_http_request(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
            ParseOutcome::Error(HttpError::bad_request())
        );

        // Duplicate / conflicting Content-Length -> 400
        assert_eq!(
            parse_http_request(
                b"PUT /store/a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n"
            ),
            ParseOutcome::Error(HttpError::bad_request())
        );
        assert_eq!(
            parse_http_request(
                b"PUT /store/a HTTP/1.1\r\nHost: x\r\nContent-Length: 4, 8\r\n\r\n"
            ),
            ParseOutcome::Error(HttpError::bad_request())
        );

        // Transfer-Encoding + Content-Length smuggling -> 400
        assert_eq!(
            parse_http_request(
                b"PUT /store/a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"
            ),
            ParseOutcome::Error(HttpError::bad_request())
        );

        // Unsupported method -> 405 with Allow: GET, HEAD, PUT
        let ParseOutcome::Error(err_405) =
            parse_http_request(b"POST / HTTP/1.1\r\nHost: x\r\n\r\n")
        else {
            panic!("expected 405");
        };
        assert_eq!(err_405.status, "405 Method Not Allowed");
        assert_eq!(err_405.extra_headers, "Allow: GET, HEAD, PUT\r\n");

        // Unsupported HTTP version -> 505
        assert_eq!(
            parse_http_request(b"GET / HTTP/2.0\r\nHost: x\r\n\r\n"),
            ParseOutcome::Error(HttpError::version_not_supported())
        );

        // Path traversal -> 400
        assert_eq!(
            parse_http_request(b"GET /ext4/%2e%2e/secret HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseOutcome::Error(HttpError::bad_request())
        );
    }

    #[test]
    fn chunked_decoder_handles_streaming_extensions_trailers_and_pipelining() {
        let wire = b"5;ext=1\r\nHello\r\n7\r\n, Cairn\r\n0\r\nX-Trailer: ok\r\n\r\nGET /next HTTP/1.1\r\n";
        let mut dec = ChunkedDecoder::new(1024);
        let mut offset = 0;
        let mut done = false;
        // Feed 3 bytes at a time to verify incremental state transitions.
        while offset < wire.len() && !done {
            let end = (offset + 3).min(wire.len());
            let (consumed, finished) = dec.feed(&wire[offset..end]).expect("valid chunked stream");
            offset += consumed;
            done = finished;
        }
        assert!(done);
        assert_eq!(dec.into_bytes(), b"Hello, Cairn");
        assert_eq!(&wire[offset..], b"GET /next HTTP/1.1\r\n");
    }

    #[test]
    fn chunked_decoder_rejects_malformed_and_oversized() {
        let mut dec = ChunkedDecoder::new(4);
        assert_eq!(dec.feed(b"5\r\n12345\r\n0\r\n\r\n"), Err(ChunkedError::TooLarge));

        let mut bad_crlf = ChunkedDecoder::new(64);
        assert_eq!(bad_crlf.feed(b"3\r\nabcXX0\r\n\r\n"), Err(ChunkedError::Malformed));

        let mut bad_hex = ChunkedDecoder::new(64);
        assert_eq!(bad_hex.feed(b"ZZ\r\n"), Err(ChunkedError::Malformed));
    }

    #[test]
    fn byte_range_parsing_covers_rfc9110_forms() {
        assert_eq!(
            parse_byte_range("bytes=0-9", 100),
            RangeResult::Satisfiable(ByteRange { start: 0, end: 9 })
        );
        assert_eq!(
            parse_byte_range("bytes=90-999", 100),
            RangeResult::Satisfiable(ByteRange { start: 90, end: 99 })
        );
        assert_eq!(
            parse_byte_range("bytes=95-", 100),
            RangeResult::Satisfiable(ByteRange { start: 95, end: 99 })
        );
        assert_eq!(
            parse_byte_range("bytes=-10", 100),
            RangeResult::Satisfiable(ByteRange { start: 90, end: 99 })
        );
        assert_eq!(
            parse_byte_range("bytes=-500", 100),
            RangeResult::Satisfiable(ByteRange { start: 0, end: 99 })
        );
        assert_eq!(parse_byte_range("bytes=100-105", 100), RangeResult::Unsatisfiable);
        assert_eq!(parse_byte_range("bytes=-0", 100), RangeResult::Unsatisfiable);
        assert_eq!(parse_byte_range("bytes=0-0", 0), RangeResult::Unsatisfiable);
        assert_eq!(parse_byte_range("bytes=20-10", 100), RangeResult::Invalid);
        assert_eq!(parse_byte_range("items=0-5", 100), RangeResult::Invalid);
    }

    #[test]
    fn etag_and_conditional_304_and_206_response_formatting() {
        let payload = b"hello world from cairn";
        let tag = compute_etag(payload);
        assert!(etag_matches_if_none_match(&tag, &tag));
        assert!(etag_matches_if_none_match(&tag, &format!("W/{tag}")));
        assert!(etag_matches_if_none_match(&tag, &format!("\"other\", {tag}")));
        assert!(etag_matches_if_none_match(&tag, "*"));
        assert!(!etag_matches_if_none_match(&tag, "\"mismatch\""));

        let req_304_raw = format!("GET / HTTP/1.1\r\nHost: x\r\nIf-None-Match: {tag}\r\n\r\n");
        let ParseOutcome::Complete(req_304) = parse_http_request(req_304_raw.as_bytes()) else {
            panic!("parse 304 req");
        };
        let mut out = Vec::new();
        let st = write_entity_response_into(&mut out, &req_304, "text/plain", payload, Some(&tag), true);
        assert_eq!(st, "304 Not Modified");
        let resp_str = core::str::from_utf8(&out).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 304 Not Modified\r\n"));
        assert!(resp_str.contains(&format!("ETag: {tag}\r\n")));
        assert!(resp_str.contains("Connection: keep-alive\r\nKeep-Alive: timeout=5, max=1000\r\n"));
        assert!(resp_str.ends_with("\r\n\r\n"));

        let req_206_raw = b"GET / HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\n\r\n";
        let ParseOutcome::Complete(req_206) = parse_http_request(req_206_raw) else {
            panic!("parse 206 req");
        };
        let st = write_entity_response_into(&mut out, &req_206, "text/plain", payload, Some(&tag), true);
        assert_eq!(st, "206 Partial Content");
        let resp_str = core::str::from_utf8(&out).unwrap();
        assert!(resp_str.contains("Content-Range: bytes 0-4/22\r\n"));
        assert!(resp_str.contains("Content-Length: 5\r\n"));
        assert!(resp_str.ends_with("\r\n\r\nhello"));

        // Unsatisfiable range -> 416 Range Not Satisfiable
        let req_416_raw = b"GET / HTTP/1.1\r\nHost: x\r\nRange: bytes=999-1000\r\n\r\n";
        let ParseOutcome::Complete(req_416) = parse_http_request(req_416_raw) else {
            panic!("parse 416 req");
        };
        let st = write_entity_response_into(&mut out, &req_416, "text/plain", payload, Some(&tag), true);
        assert_eq!(st, "416 Range Not Satisfiable");
        let resp_str = core::str::from_utf8(&out).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 416 Range Not Satisfiable\r\n"));
        assert!(resp_str.contains("Content-Range: bytes */22\r\n"));

        // HEAD keeps Content-Length but omits body
        let req_head_raw = b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n";
        let ParseOutcome::Complete(req_head) = parse_http_request(req_head_raw) else {
            panic!("parse HEAD req");
        };
        let st = write_entity_response_into(&mut out, &req_head, "text/plain", payload, Some(&tag), true);
        assert_eq!(st, "200 OK");
        let resp_str = core::str::from_utf8(&out).unwrap();
        assert!(resp_str.contains("Content-Length: 22\r\n"));
        assert!(resp_str.ends_with("\r\n\r\n"));
    }

    #[test]
    fn path_helpers_and_oversized_headers() {
        assert_eq!(join_root_path("/ext4", "/foo/bar"), "/ext4/foo/bar");
        assert_eq!(join_root_path("/ext4/", "/"), "/ext4");
        assert_eq!(percent_decode("/hello%20world").as_deref(), Some("/hello world"));
        assert_eq!(percent_decode("/bad%2"), None);

        let mut too_many = String::from("GET / HTTP/1.1\r\nHost: x\r\n");
        for i in 0..70 {
            let _ = std::fmt::Write::write_fmt(&mut too_many, format_args!("X-H{i}: v\r\n"));
        }
        too_many.push_str("\r\n");
        assert_eq!(
            parse_http_request(too_many.as_bytes()),
            ParseOutcome::Error(HttpError::header_too_large())
        );

        let bench_16k = build_bench_16k_payload();
        assert_eq!(bench_16k.len(), BENCH_16K_SIZE);
    }
}
