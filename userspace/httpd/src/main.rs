#![no_std]
#![no_main]

//! Cairn OS standalone capability-sandboxed async HTTP/1.1 server (`httpd`).
//!
//! Built purely on top of `#[cairn::main] async fn main()`, `cairn::select!`,
//! `cairn::task::spawn`, `cairn::task::io`, `cairn::std::net::TcpListener`,
//! `cairn::std::fs`, and `cairn::std::store` with zero `unsafe`, zero PCI/IOMMU
//! authority, and zero HTTP logic inside the `cairn` runtime.
//!
//! Usage:
//!   `httpd [port] [--once] [--root <dir>] [--allow-upload]`
//!   `PORT=8080 httpd`

use core::fmt::Write as _;

use cairn::prelude::*;
use cairn::std::{env, fs, io, net, store};
use cairn::task;
use cairn::task::io::{accept_nonblocking, read_async, stdin_read_byte, write_all_async};

const USAGE: &str = "usage: httpd [port] [--once] [--root <dir>] [--allow-upload]";
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_UPLOAD_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
struct ServerConfig {
    root: Option<String>,
    allow_upload: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HttpMethod {
    Get,
    Head,
    Put,
}

impl HttpMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Put => "PUT",
        }
    }
}

struct ParsedRequest {
    method: HttpMethod,
    path: String,
    content_length: Option<usize>,
    expect_continue: bool,
    body_prefix: Vec<u8>,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn is_safe_path(path: &str) -> bool {
    if path.contains('\0') || path.contains('\r') || path.contains('\n') || path.contains('\\') {
        return false;
    }
    !path.split('/').any(|seg| seg == "..")
}

fn mime_type_for_path(path: &str) -> &'static str {
    let basename = path.rsplit('/').next().unwrap_or(path);
    let Some((_, ext)) = basename.rsplit_once('.') else {
        return "application/octet-stream";
    };
    if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
        "text/html; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("css") {
        "text/css; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("js") {
        "application/javascript; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("json") {
        "application/json"
    } else if ext.eq_ignore_ascii_case("svg") {
        "image/svg+xml"
    } else if ext.eq_ignore_ascii_case("png") {
        "image/png"
    } else if ext.eq_ignore_ascii_case("txt") {
        "text/plain; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("md") {
        "text/markdown; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("rs") {
        "text/x-rust; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("c") {
        "text/x-c; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("wasm") {
        "application/wasm"
    } else if ext.eq_ignore_ascii_case("elf") {
        "application/x-elf"
    } else {
        "application/octet-stream"
    }
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_human_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        format!("{}.{} MiB", bytes / MIB, ((bytes % MIB) * 10) / MIB)
    } else if bytes >= KIB {
        format!("{}.{} KiB", bytes / KIB, ((bytes % KIB) * 10) / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn build_http_response(status: &str, content_type: &str, body: &[u8], omit_body: bool) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nServer: cairn-httpd/0.2\r\n\r\n",
        body.len()
    );
    let cap = if omit_body {
        header.len()
    } else {
        header.len() + body.len()
    };
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(header.as_bytes());
    if !omit_body {
        out.extend_from_slice(body);
    }
    out
}

fn parse_request_headers(raw_headers: &[u8], body_prefix: Vec<u8>) -> core::result::Result<ParsedRequest, &'static str> {
    let text = core::str::from_utf8(raw_headers).map_err(|_| "400 Bad Request")?;
    let mut lines = text.split("\r\n");
    let first_line = lines.next().ok_or("400 Bad Request")?;
    let mut parts = first_line.split_whitespace();
    let method_str = parts.next().ok_or("400 Bad Request")?;
    let method = match method_str {
        "GET" => HttpMethod::Get,
        "HEAD" => HttpMethod::Head,
        "PUT" => HttpMethod::Put,
        _ => return Err("405 Method Not Allowed"),
    };
    let raw_target = parts.next().ok_or("400 Bad Request")?;
    let raw_path = raw_target.split('?').next().unwrap_or(raw_target);
    let path = percent_decode(raw_path).ok_or("400 Bad Request")?;
    if !path.starts_with('/') || !is_safe_path(&path) {
        return Err("400 Bad Request");
    }

    let mut content_length: Option<usize> = None;
    let mut expect_continue = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim();
            let val = value.trim();
            if key.eq_ignore_ascii_case("content-length") {
                let parsed = val.parse::<usize>().map_err(|_| "400 Bad Request")?;
                content_length = Some(parsed);
            } else if key.eq_ignore_ascii_case("expect")
                && val.eq_ignore_ascii_case("100-continue")
            {
                expect_continue = true;
            }
        }
    }

    Ok(ParsedRequest {
        method,
        path,
        content_length,
        expect_continue,
        body_prefix,
    })
}

async fn read_request(stream: &mut net::TcpStream) -> core::result::Result<Option<ParsedRequest>, &'static str> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            let body_prefix = buf[pos + 4..].to_vec();
            return parse_request_headers(&buf[..pos], body_prefix).map(Some);
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("431 Request Header Fields Too Large");
        }
        let max_read = chunk.len().min(MAX_HEADER_BYTES - buf.len());
        match read_async(stream, &mut chunk[..max_read]).await {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err("400 Bad Request");
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return Ok(None),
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

fn serve_fs_path(url_path: &str, fs_path: &str, omit_body: bool) -> (&'static str, Vec<u8>) {
    let normalized = if fs_path.len() > 1 {
        fs_path.trim_end_matches('/')
    } else {
        fs_path
    };
    match fs::metadata(normalized) {
        Ok(meta) if meta.is_dir => match fs::read_dir(normalized) {
            Ok(entries) => {
                let body = render_fs_dir_listing(url_path, normalized, &entries);
                (
                    "200 OK",
                    build_http_response("200 OK", "text/html; charset=utf-8", &body, omit_body),
                )
            }
            Err(_) => {
                let body = format!("500 Internal Server Error: failed to list '{normalized}'\n");
                (
                    "500 Internal Server Error",
                    build_http_response("500 Internal Server Error", "text/plain", body.as_bytes(), omit_body),
                )
            }
        },
        Ok(_) => match fs::read(normalized) {
            Ok(data) => {
                let ctype = mime_type_for_path(normalized);
                (
                    "200 OK",
                    build_http_response("200 OK", ctype, &data, omit_body),
                )
            }
            Err(_) => {
                let body = format!("500 Internal Server Error: failed to read '{normalized}'\n");
                (
                    "500 Internal Server Error",
                    build_http_response("500 Internal Server Error", "text/plain", body.as_bytes(), omit_body),
                )
            }
        },
        Err(_) => {
            let body = format!("404 Not Found: '{normalized}' does not exist\n");
            (
                "404 Not Found",
                build_http_response("404 Not Found", "text/plain", body.as_bytes(), omit_body),
            )
        }
    }
}

fn serve_store_object(obj_name: &str, omit_body: bool) -> (&'static str, Vec<u8>) {
    match store::get(obj_name) {
        Ok(data) => {
            let ctype = mime_type_for_path(obj_name);
            (
                "200 OK",
                build_http_response("200 OK", ctype, &data, omit_body),
            )
        }
        Err(_) => {
            let body = format!("404 Not Found: store object '{obj_name}' does not exist\n");
            (
                "404 Not Found",
                build_http_response("404 Not Found", "text/plain", body.as_bytes(), omit_body),
            )
        }
    }
}

fn join_root_path(root: &str, url_path: &str) -> String {
    let clean_root = root.trim_end_matches('/');
    let rel = url_path.trim_start_matches('/');
    if rel.is_empty() {
        if clean_root.is_empty() {
            String::from("/")
        } else {
            String::from(clean_root)
        }
    } else {
        format!("{clean_root}/{rel}")
    }
}

async fn handle_put(
    stream: &mut net::TcpStream,
    req: ParsedRequest,
    cfg: &ServerConfig,
) -> (&'static str, Vec<u8>) {
    if !cfg.allow_upload {
        let body = b"403 Forbidden: upload disabled (start httpd with --allow-upload)\n";
        return (
            "403 Forbidden",
            build_http_response("403 Forbidden", "text/plain", body, false),
        );
    }

    let Some(content_len) = req.content_length else {
        let body = b"411 Length Required: Content-Length header is required for PUT\n";
        return (
            "411 Length Required",
            build_http_response("411 Length Required", "text/plain", body, false),
        );
    };

    if content_len > MAX_UPLOAD_BYTES {
        let body = format!(
            "413 Payload Too Large: max upload size is {} bytes\n",
            MAX_UPLOAD_BYTES
        );
        return (
            "413 Payload Too Large",
            build_http_response("413 Payload Too Large", "text/plain", body.as_bytes(), false),
        );
    }

    enum PutTarget {
        Fs(String),
        Store(String),
    }

    let target = if let Some(rel) = req.path.strip_prefix("/ext4/") {
        let rel = rel.trim_start_matches('/');
        if rel.is_empty() || rel.ends_with('/') {
            let body = b"400 Bad Request: PUT /ext4/<path> requires a file path\n";
            return (
                "400 Bad Request",
                build_http_response("400 Bad Request", "text/plain", body, false),
            );
        }
        PutTarget::Fs(format!("/ext4/{rel}"))
    } else if let Some(obj) = req.path.strip_prefix("/store/") {
        if obj.is_empty() {
            let body = b"400 Bad Request: PUT /store/<name> requires an object name\n";
            return (
                "400 Bad Request",
                build_http_response("400 Bad Request", "text/plain", body, false),
            );
        }
        PutTarget::Store(String::from(obj))
    } else {
        let body = b"400 Bad Request: PUT target must be /ext4/<path> or /store/<name>\n";
        return (
            "400 Bad Request",
            build_http_response("400 Bad Request", "text/plain", body, false),
        );
    };

    let mut body = Vec::with_capacity(content_len);
    let prefix_take = req.body_prefix.len().min(content_len);
    body.extend_from_slice(&req.body_prefix[..prefix_take]);

    if req.expect_continue && body.len() < content_len {
        let _ = write_all_async(stream, b"HTTP/1.1 100 Continue\r\n\r\n").await;
    }

    let mut chunk = [0u8; 4096];
    while body.len() < content_len {
        let want = chunk.len().min(content_len - body.len());
        match read_async(stream, &mut chunk[..want]).await {
            Ok(0) | Err(_) => {
                let msg = b"400 Bad Request: unexpected EOF while reading PUT body\n";
                return (
                    "400 Bad Request",
                    build_http_response("400 Bad Request", "text/plain", msg, false),
                );
            }
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }

    match target {
        PutTarget::Fs(fs_path) => match fs::write(&fs_path, &body) {
            Ok(()) => {
                let msg = format!("201 Created: wrote {} bytes to {fs_path}\n", body.len());
                (
                    "201 Created",
                    build_http_response("201 Created", "text/plain", msg.as_bytes(), false),
                )
            }
            Err(e) => {
                let msg = format!("500 Internal Server Error: failed to write {fs_path} ({e})\n");
                (
                    "500 Internal Server Error",
                    build_http_response("500 Internal Server Error", "text/plain", msg.as_bytes(), false),
                )
            }
        },
        PutTarget::Store(obj_name) => match store::put(&obj_name, &body) {
            Ok(()) => {
                let msg = format!("201 Created: stored {} bytes in {obj_name}\n", body.len());
                (
                    "201 Created",
                    build_http_response("201 Created", "text/plain", msg.as_bytes(), false),
                )
            }
            Err(e) => {
                let msg = format!("500 Internal Server Error: failed to store {obj_name} ({e})\n");
                (
                    "500 Internal Server Error",
                    build_http_response("500 Internal Server Error", "text/plain", msg.as_bytes(), false),
                )
            }
        },
    }
}

async fn handle_client(
    mut stream: net::TcpStream,
    peer_ip: net::Ipv4Addr,
    peer_port: u16,
    cfg: ServerConfig,
) {
    let req = match read_request(&mut stream).await {
        Ok(Some(req)) => req,
        Ok(None) => return,
        Err(err_status) => {
            let msg = format!("{err_status}\n");
            let resp = build_http_response(err_status, "text/plain", msg.as_bytes(), false);
            let _ = write_all_async(&mut stream, &resp).await;
            println!("httpd: {peer_ip}:{peer_port} <invalid> -> {err_status}");
            io::flush();
            return;
        }
    };

    let method_str = req.method.as_str();
    let path_log = req.path.clone();

    let (status, resp) = if req.method == HttpMethod::Put {
        handle_put(&mut stream, req, &cfg).await
    } else {
        let omit_body = req.method == HttpMethod::Head;
        if req.path == "/ext4" || req.path.starts_with("/ext4/") {
            serve_fs_path(&req.path, &req.path, omit_body)
        } else if req.path == "/store" || req.path == "/store/" {
            match store::list() {
                Ok(objs) => {
                    let body = render_store_listing(&objs);
                    (
                        "200 OK",
                        build_http_response("200 OK", "text/html; charset=utf-8", &body, omit_body),
                    )
                }
                Err(_) => {
                    let body = b"500 Internal Server Error: failed to list cairn-store\n";
                    (
                        "500 Internal Server Error",
                        build_http_response("500 Internal Server Error", "text/plain", body, omit_body),
                    )
                }
            }
        } else if let Some(obj_name) = req.path.strip_prefix("/store/") {
            serve_store_object(obj_name, omit_body)
        } else if let Some(ref root) = cfg.root {
            let fs_path = join_root_path(root, &req.path);
            serve_fs_path(&req.path, &fs_path, omit_body)
        } else {
            let obj_name = req.path.trim_start_matches('/');
            if obj_name.is_empty() {
                let body = b"Cairn OS httpd (capability-sandboxed store & ext4 server)\nGET /<store-object> or /store/ for cairn-store, GET /ext4/ for ext4 files.\n";
                (
                    "200 OK",
                    build_http_response("200 OK", "text/plain; charset=utf-8", body, omit_body),
                )
            } else {
                serve_store_object(obj_name, omit_body)
            }
        }
    };

    let _ = write_all_async(&mut stream, &resp).await;
    println!("httpd: {peer_ip}:{peer_port} {method_str} {path_log} -> {status}");
    io::flush();
}

#[cairn::main]
async fn main() -> cairn::Result<()> {
    let mut port: u16 = env::var_or("PORT", 8080u32).clamp(1, 65535) as u16;
    let mut once = false;
    let mut root: Option<String> = None;
    let mut allow_upload = false;

    let args = env::args();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--once" | "-1" => once = true,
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

    let cfg = ServerConfig { root, allow_upload };
    let listener = net::TcpListener::bind(port)?;
    let mode_desc = match (&cfg.root, cfg.allow_upload) {
        (Some(r), true) => format!("root={r}, /store, /ext4, PUT uploads enabled"),
        (Some(r), false) => format!("root={r}, /store, /ext4"),
        (None, true) => String::from("cairn-store, /ext4, PUT uploads enabled"),
        (None, false) => String::from("cairn-store, /ext4"),
    };
    println!(
        "httpd: listening on 0.0.0.0:{port} ({mode_desc}; press q or Ctrl+C to stop)"
    );
    io::flush();

    loop {
        cairn::select! {
            conn = accept_nonblocking(&listener) => {
                match conn {
                    Ok((stream, peer_ip, peer_port)) => {
                        let handle = task::spawn(handle_client(stream, peer_ip, peer_port, cfg.clone()));
                        if once {
                            handle.await;
                            break;
                        }
                    }
                    Err(_) => {
                        task::sleep_ms(10).await;
                    }
                }
            }
            b = stdin_read_byte() => {
                if matches!(b, b'q' | b'Q' | 0x03) {
                    println!("httpd: stopped");
                    io::flush();
                    break;
                }
            }
        }
    }

    Ok(())
}
