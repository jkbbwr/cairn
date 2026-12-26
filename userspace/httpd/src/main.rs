#![no_std]
#![no_main]

//! Cairn OS standalone capability-sandboxed HTTP/1.1 server (`httpd`).
//!
//! Built purely on top of `cairn::std::net::TcpListener` and `cairn::std::store` with zero
//! `unsafe`, zero PCI/IOMMU authority, and zero HTTP logic inside the `cairn` runtime.
//!
//! Usage:
//!   `httpd [port] [--once]`
//!   `PORT=8080 httpd`

use cairn::prelude::*;
use cairn::std::{env, io, net, store, time};

const USAGE: &str = "usage: httpd [port] [--once]";

fn parse_request_path(req: &[u8]) -> Option<&str> {
    let text = core::str::from_utf8(req).ok()?;
    let first_line = text.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    if method != "GET" && method != "HEAD" {
        return None;
    }
    let raw_path = parts.next()?;
    Some(raw_path.split('?').next().unwrap_or(raw_path))
}

fn build_http_response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nServer: cairn-httpd/0.1\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(header.len() + body.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body);
    out
}

fn handle_client(mut stream: net::TcpStream, peer_ip: net::Ipv4Addr, peer_port: u16) {
    let mut req_buf = [0u8; 2048];
    let n = match stream.read(&mut req_buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };

    let Some(path) = parse_request_path(&req_buf[..n]) else {
        let resp = build_http_response("400 Bad Request", "text/plain", b"400 Bad Request\n");
        let _ = stream.write_all(&resp);
        return;
    };

    let obj_name = path.trim_start_matches('/');
    let (status, resp) = if obj_name.is_empty() {
        let body = b"Cairn OS httpd (capability-sandboxed store server)\nGET /<store-object> to fetch an object from cairn-store.\n";
        ("200 OK", build_http_response("200 OK", "text/plain; charset=utf-8", body))
    } else if let Ok(data) = store::get(obj_name) {
        let ctype = if obj_name.ends_with(".html") {
            "text/html; charset=utf-8"
        } else if obj_name.ends_with(".json") {
            "application/json"
        } else {
            "text/plain; charset=utf-8"
        };
        ("200 OK", build_http_response("200 OK", ctype, &data))
    } else {
        let body = format!("404 Not Found: store object '{obj_name}' does not exist\n");
        (
            "404 Not Found",
            build_http_response("404 Not Found", "text/plain", body.as_bytes()),
        )
    };

    let _ = stream.write_all(&resp);
    println!("httpd: {peer_ip}:{peer_port} GET {path} -> {status}");
    io::flush();
}

#[cairn::main(heap = "1M")]
fn main() -> Result<()> {
    let mut port: u16 = env::var_or("PORT", 8080u32).clamp(1, 65535) as u16;
    let mut once = false;

    for arg in env::args() {
        match arg.as_str() {
            "--once" | "-1" => once = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => {
                if let Ok(p) = other.parse::<u16>()
                    && p > 0
                {
                    port = p;
                }
            }
        }
    }

    let listener = net::TcpListener::bind(port)?;
    println!("httpd: listening on 0.0.0.0:{port} (serving cairn-store objects; press q or Ctrl+C to stop)");
    io::flush();

    loop {
        if let Some(b) = io::read_byte()
            && matches!(b, b'q' | b'Q' | 0x03)
        {
            println!("httpd: stopped");
            break;
        }
        match listener.accept_timeout(200) {
            Ok((stream, peer_ip, peer_port)) => {
                handle_client(stream, peer_ip, peer_port);
                if once {
                    break;
                }
            }
            Err(_) => {
                time::sleep_ms(10);
            }
        }
    }

    Ok(())
}
