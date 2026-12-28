#![no_std]
#![no_main]

//! Cairn OS native HTTP/HTTPS client (`curl.elf`).
//!
//! Supports `http://` and `https://` (TLS 1.3 via `cairn::std::net::TlsStream` and
//! `cairn_net::Tls13Client`), IPv4 and bracketed IPv6 URLs, custom methods (`-X`),
//! custom headers (`-H`), request bodies (`-d`), `HEAD` (`-I`), header inclusion (`-i`),
//! insecure TLS opt-out (`-k`), silent mode (`-s`), redirect following (`-L`), and
//! saving output to `/ext4/...`, `/tmp/...`, or `store:<name>` (`-o`).

use core::fmt::Write as _;

use cairn::abi::errno;
use cairn::prelude::*;
use cairn::std::net::{Ipv4Addr, TcpStream, TlsStream};
use cairn::std::{env, fs, io, net, random, store, time};
use cairn_net::{
    IpAddr, ParsedUrl, Sha256, Tls13Client, TlsState, TlsVerifyMode, default_root_ca_ders,
    parse_url,
};

const RESET: &str = "\x1b[0m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_RED: &str = "\x1b[1;31m";
const DIM_GRAY: &str = "\x1b[90m";

const MAX_RESPONSE_BYTES: usize = 128 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

fn print_help() {
    println!("{BOLD_CYAN}curl{RESET} — Cairn OS native HTTP/HTTPS client");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  curl [OPTIONS] <URL>");
    println!();
    println!("{BOLD_WHITE}OPTIONS:{RESET}");
    println!("  -X, --request <METHOD>   HTTP request method (default: GET, or POST with -d)");
    println!("  -H, --header <K: V>      Add custom HTTP request header (repeatable)");
    println!("  -d, --data <DATA>        Send request body data (implies POST unless -X given)");
    println!("  -i, --include            Include HTTP response status line and headers");
    println!("  -I, --head               Send HEAD request and print response headers");
    println!("  -k, --insecure           Skip TLS 1.3 X.509 certificate verification");
    println!("  -o, --output <DEST>      Write output to /ext4/..., /tmp/..., or store:<name>");
    println!("  -L, --location           Follow HTTP 3xx redirects (up to 5 hops)");
    println!("  -s, --silent             Silent mode (suppress status summary)");
    println!("  -h, --help               Show this help message");
}

struct DirectTcp {
    conn_id: u32,
    closed: bool,
}

impl DirectTcp {
    fn connect_v6(ip: [u8; 16], port: u16) -> Result<Self> {
        let conn_id = cairn::__rt::with_net_direct(|net, sys| {
            net.tcp_connect_v6(sys, ip, port, 200_000)
        })
        .ok_or(Error::NotAvailable("direct net-svc channel"))??;
        Ok(Self {
            conn_id,
            closed: false,
        })
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.closed {
            return Ok(0);
        }
        let res =
            cairn::__rt::with_net_direct(|net, sys| net.tcp_recv(sys, self.conn_id, 0, buf))
                .ok_or(Error::NotAvailable("direct net-svc channel"))?;
        match res {
            Err(errno::ERR_TIMEOUT) => Err(Error::Errno(errno::ERR_AGAIN)),
            other => Ok(other?),
        }
    }

    fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = cairn::__rt::with_net_direct(|net, sys| net.tcp_send(sys, self.conn_id, buf))
                .ok_or(Error::NotAvailable("direct net-svc channel"))??;
            if n == 0 {
                return Err(Error::Errno(errno::ERR_AGAIN));
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    fn close_inner(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ =
                cairn::__rt::with_net_direct(|net, sys| net.tcp_close(sys, self.conn_id));
        }
    }
}

impl Drop for DirectTcp {
    fn drop(&mut self) {
        self.close_inner();
    }
}

struct TlsOverV6 {
    tcp: DirectTcp,
    tls: Tls13Client,
    rx_buf: Vec<u8>,
}

impl TlsOverV6 {
    fn connect(ip: [u8; 16], sni_host: &str, port: u16, insecure: bool) -> Result<Self> {
        let mut tcp = DirectTcp::connect_v6(ip, port)?;
        let mut raw = [0u8; 64];
        random::fill_bytes(&mut raw);
        let mut h1 = Sha256::new();
        h1.update(b"cairn-curl-tls13-random");
        h1.update(&raw[..32]);
        h1.update(&port.to_le_bytes());
        h1.update(sni_host.as_bytes());
        let client_random = h1.finalize();

        let mut h2 = Sha256::new();
        h2.update(b"cairn-curl-tls13-ephemeral");
        h2.update(&raw[32..64]);
        h2.update(&port.to_le_bytes());
        h2.update(sni_host.as_bytes());
        let ephemeral_secret = h2.finalize();

        let roots = default_root_ca_ders();
        let mode = if insecure {
            TlsVerifyMode::InsecureNoVerify
        } else {
            TlsVerifyMode::Strict {
                root_cas_der: &roots,
                now_unix_secs: time::wall_clock_unix_secs(),
            }
        };
        let mut tls = Tls13Client::new_with_mode(sni_host, client_random, ephemeral_secret, mode);
        let ch = tls.build_client_hello();
        tcp.write_all(&ch)?;

        let mut wire = [0u8; 4096];
        let deadline = time::now_ns().saturating_add(15_000_000_000);
        while !tls.is_established() {
            match tcp.read(&mut wire) {
                Ok(0) => return Err(Error::Errno(errno::ERR_INVAL)),
                Ok(n) => {
                    if let Some(fin) = tls.process_server_bytes(&wire[..n])? {
                        tcp.write_all(&fin)?;
                    }
                }
                Err(Error::Errno(errno::ERR_AGAIN)) => {
                    if time::now_ns() >= deadline {
                        return Err(Error::Errno(errno::ERR_TIMEOUT));
                    }
                    time::sleep_ms(5);
                }
                Err(e) => return Err(e),
            }
        }

        Ok(Self {
            tcp,
            tls,
            rx_buf: Vec::new(),
        })
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let record = self.tls.encrypt_app_data(buf)?;
        self.tcp.write_all(&record)
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.rx_buf.is_empty() {
            let n = buf.len().min(self.rx_buf.len());
            buf[..n].copy_from_slice(&self.rx_buf[..n]);
            self.rx_buf.drain(..n);
            return Ok(n);
        }
        if self.tls.state() == TlsState::Closed {
            return Ok(0);
        }
        let mut wire = [0u8; 4096];
        match self.tcp.read(&mut wire) {
            Ok(0) => {
                let (app, _) = self.tls.process_app_bytes(&[])?;
                if app.is_empty() {
                    return Ok(0);
                }
                let take = buf.len().min(app.len());
                buf[..take].copy_from_slice(&app[..take]);
                if take < app.len() {
                    self.rx_buf.extend_from_slice(&app[take..]);
                }
                Ok(take)
            }
            Ok(n) => {
                let (app, closed) = self.tls.process_app_bytes(&wire[..n])?;
                if !app.is_empty() {
                    let take = buf.len().min(app.len());
                    buf[..take].copy_from_slice(&app[..take]);
                    if take < app.len() {
                        self.rx_buf.extend_from_slice(&app[take..]);
                    }
                    return Ok(take);
                }
                if closed {
                    Ok(0)
                } else {
                    Err(Error::Errno(errno::ERR_AGAIN))
                }
            }
            Err(e) => Err(e),
        }
    }

    fn close(mut self) {
        if self.tls.is_established()
            && let Ok(alert) = self.tls.build_close_notify()
        {
            let _ = self.tcp.write_all(&alert);
        }
        self.tcp.close_inner();
    }
}

enum HttpTransport {
    PlainV4(TcpStream),
    PlainV6(DirectTcp),
    TlsV4(TlsStream),
    TlsV6(TlsOverV6),
}

impl HttpTransport {
    fn connect(parsed: &ParsedUrl<'_>, insecure: bool) -> Result<Self> {
        let target_ip = match parsed.ip {
            Some(ip) => ip,
            None => match net::resolve(parsed.host) {
                Ok(v4) => IpAddr::V4(v4.0),
                Err(v4_err) => {
                    if let Some(Ok(v6)) = cairn::__rt::with_net_direct(|n, sys| {
                        n.dns_resolve_aaaa(sys, parsed.host, None)
                    }) {
                        IpAddr::V6(v6)
                    } else {
                        return Err(v4_err);
                    }
                }
            },
        };

        match (parsed.is_https, target_ip) {
            (false, IpAddr::V4(v4)) => Ok(Self::PlainV4(TcpStream::connect(
                Ipv4Addr(v4),
                parsed.port,
            )?)),
            (false, IpAddr::V6(v6)) => Ok(Self::PlainV6(DirectTcp::connect_v6(v6, parsed.port)?)),
            (true, IpAddr::V4(_)) => {
                let tls = if insecure {
                    TlsStream::connect_insecure(parsed.host, parsed.port)?
                } else {
                    TlsStream::connect(parsed.host, parsed.port)?
                };
                Ok(Self::TlsV4(tls))
            }
            (true, IpAddr::V6(v6)) => Ok(Self::TlsV6(TlsOverV6::connect(
                v6,
                parsed.host,
                parsed.port,
                insecure,
            )?)),
        }
    }

    fn write_all(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Self::PlainV4(s) => s.write_all(data),
            Self::PlainV6(s) => s.write_all(data),
            Self::TlsV4(s) => s.write_all(data),
            Self::TlsV6(s) => s.write_all(data),
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::PlainV4(s) => s.read(buf),
            Self::PlainV6(s) => s.read(buf),
            Self::TlsV4(s) => s.read(buf),
            Self::TlsV6(s) => s.read(buf),
        }
    }

    fn close(self) {
        match self {
            Self::PlainV4(s) => {
                let _ = s.close();
            }
            Self::PlainV6(mut s) => s.close_inner(),
            Self::TlsV4(s) => {
                let _ = s.close();
            }
            Self::TlsV6(s) => s.close(),
        }
    }
}

fn has_header(headers: &[(String, String)], target: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(target))
}

fn build_http_request(
    method: &str,
    parsed: &ParsedUrl<'_>,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let mut req = String::with_capacity(256);
    let _ = write!(req, "{method} {} HTTP/1.1\r\n", parsed.path);
    if !has_header(headers, "Host") {
        let _ = write!(req, "Host: {}\r\n", parsed.host_header());
    }
    if !has_header(headers, "User-Agent") {
        req.push_str("User-Agent: cairn-curl/0.1\r\n");
    }
    if !has_header(headers, "Accept") {
        req.push_str("Accept: */*\r\n");
    }
    if !has_header(headers, "Connection") {
        req.push_str("Connection: close\r\n");
    }
    for (name, value) in headers {
        let _ = write!(req, "{name}: {value}\r\n");
    }
    if let Some(b) = body {
        if !has_header(headers, "Content-Length") {
            let _ = write!(req, "Content-Length: {}\r\n", b.len());
        }
        if !has_header(headers, "Content-Type") {
            req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        }
    }
    req.push_str("\r\n");

    let mut out = req.into_bytes();
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    out
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, i + 4));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, i + 2));
        }
    }
    None
}

struct ResponseMeta {
    status_code: u16,
    content_length: Option<usize>,
    is_chunked: bool,
    location: Option<String>,
}

fn parse_response_meta(header_bytes: &[u8]) -> ResponseMeta {
    let text = core::str::from_utf8(header_bytes).unwrap_or("");
    let mut lines = text.lines();
    let status_code = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);

    let mut content_length = None;
    let mut is_chunked = false;
    let mut location = None;

    for line in lines {
        let line = line.trim_end_matches('\r');
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("Content-Length") {
            content_length = val.parse::<usize>().ok();
        } else if key.eq_ignore_ascii_case("Transfer-Encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        } else if key.eq_ignore_ascii_case("Location") {
            location = Some(String::from(val));
        }
    }

    ResponseMeta {
        status_code,
        content_length,
        is_chunked,
        location,
    }
}

fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|p| pos + p)?;
        let size_line = core::str::from_utf8(&raw[pos..line_end]).ok()?;
        let hex_part = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).ok()?;
        pos = line_end + 2;
        if chunk_len == 0 {
            return Some(out);
        }
        let data_end = pos.checked_add(chunk_len)?;
        let next_pos = data_end.checked_add(2)?;
        if next_pos > raw.len() || &raw[data_end..next_pos] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&raw[pos..data_end]);
        pos = next_pos;
    }
}

fn read_http_response(
    transport: &mut HttpTransport,
    is_head: bool,
) -> Result<(Vec<u8>, Vec<u8>, ResponseMeta)> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut last_rx = time::now_ns();
    let mut header_split: Option<(usize, usize)> = None;
    let mut meta: Option<ResponseMeta> = None;

    loop {
        match transport.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                last_rx = time::now_ns();
                let room = MAX_RESPONSE_BYTES.saturating_sub(raw.len());
                let take = n.min(room);
                raw.extend_from_slice(&buf[..take]);

                if header_split.is_none()
                    && let Some((hdr_end, body_start)) = find_header_end(&raw)
                {
                    let parsed_meta = parse_response_meta(&raw[..hdr_end]);
                    header_split = Some((hdr_end, body_start));
                    meta = Some(parsed_meta);
                    if is_head {
                        break;
                    }
                }

                if let (Some((_, body_start)), Some(m)) = (header_split, &meta) {
                    let body_len = raw.len() - body_start;
                    if let Some(cl) = m.content_length
                        && body_len >= cl
                    {
                        break;
                    }
                    if m.is_chunked && decode_chunked_body(&raw[body_start..]).is_some() {
                        break;
                    }
                }

                if raw.len() >= MAX_RESPONSE_BYTES {
                    break;
                }
            }
            Err(Error::Errno(errno::ERR_AGAIN)) | Err(Error::Errno(errno::ERR_TIMEOUT)) => {
                let elapsed_ns = time::now_ns().saturating_sub(last_rx);
                let idle_limit = if raw.is_empty() {
                    15_000_000_000 // 15s waiting for first response byte
                } else {
                    2_000_000_000 // 2s idle after receiving data
                };
                if elapsed_ns >= idle_limit {
                    if raw.is_empty() {
                        return Err(Error::Errno(errno::ERR_TIMEOUT));
                    }
                    break;
                }
                time::sleep_ms(5);
            }
            Err(e) => {
                if raw.is_empty() {
                    return Err(e);
                }
                break;
            }
        }
    }

    if let Some((hdr_end, body_start)) = header_split {
        let hdrs = raw[..hdr_end].to_vec();
        let m = meta.unwrap_or_else(|| parse_response_meta(&hdrs));
        let mut body = if is_head {
            Vec::new()
        } else {
            let raw_body = &raw[body_start..];
            if m.is_chunked {
                decode_chunked_body(raw_body).unwrap_or_else(|| raw_body.to_vec())
            } else if let Some(cl) = m.content_length {
                raw_body[..raw_body.len().min(cl)].to_vec()
            } else {
                raw_body.to_vec()
            }
        };
        if is_head {
            body.clear();
        }
        Ok((hdrs, body, m))
    } else {
        let m = ResponseMeta {
            status_code: 0,
            content_length: None,
            is_chunked: false,
            location: None,
        };
        Ok((Vec::new(), raw, m))
    }
}

fn normalize_url(raw: &str) -> String {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        String::from(raw)
    } else {
        format!("http://{raw}")
    }
}

fn resolve_redirect(current: &ParsedUrl<'_>, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        return String::from(location);
    }
    let scheme = if current.is_https { "https" } else { "http" };
    let host_hdr = current.host_header();
    if location.starts_with('/') {
        format!("{scheme}://{host_hdr}{location}")
    } else {
        format!("{scheme}://{host_hdr}/{location}")
    }
}

fn parse_header_arg(raw: &str) -> Result<(String, String)> {
    if raw.contains('\r') || raw.contains('\n') {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}curl:{RESET} header must not contain CR/LF"),
        ));
    }
    let (name, val) = raw.split_once(':').ok_or_else(|| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}curl:{RESET} invalid header '{raw}' (expected 'Name: Value')"),
        )
    })?;
    let name = name.trim();
    if name.is_empty() {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}curl:{RESET} empty header name in '{raw}'"),
        ));
    }
    Ok((String::from(name), String::from(val.trim())))
}

fn write_destination(dest: &str, data: &[u8]) -> Result<()> {
    if let Some(obj_name) = dest.strip_prefix("store:") {
        if obj_name.is_empty() {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}curl:{RESET} empty store object name"),
            ));
        }
        store::put(obj_name, data).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}curl:{RESET} failed to write store:{obj_name}: {e}"),
            )
        })
    } else {
        fs::write(dest, data).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}curl:{RESET} failed to write '{dest}': {e}"),
            )
        })
    }
}

#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    if args.is_empty() {
        print_help();
        return Ok(());
    }

    let mut method_override: Option<String> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut body_parts: Vec<String> = Vec::new();
    let mut include_headers = false;
    let mut head_only = false;
    let mut insecure = false;
    let mut silent = false;
    let mut follow_redirects = false;
    let mut output_dest: Option<String> = None;
    let mut url_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            print_help();
            return Ok(());
        } else if arg == "-X" || arg == "--request" {
            i += 1;
            let m = args.get(i).ok_or_else(|| {
                Error::exit_with(1, format!("{BOLD_RED}curl:{RESET} -X requires an HTTP method"))
            })?;
            method_override = Some(m.to_ascii_uppercase());
        } else if let Some(val) = arg.strip_prefix("--request=").or_else(|| arg.strip_prefix("-X"))
            && !val.is_empty()
        {
            method_override = Some(val.to_ascii_uppercase());
        } else if arg == "-H" || arg == "--header" {
            i += 1;
            let raw = args.get(i).ok_or_else(|| {
                Error::exit_with(1, format!("{BOLD_RED}curl:{RESET} -H requires 'Name: Value'"))
            })?;
            headers.push(parse_header_arg(raw)?);
        } else if let Some(val) = arg.strip_prefix("--header=") {
            headers.push(parse_header_arg(val)?);
        } else if arg == "-d" || arg == "--data" || arg == "--data-raw" {
            i += 1;
            let d = args.get(i).ok_or_else(|| {
                Error::exit_with(1, format!("{BOLD_RED}curl:{RESET} -d requires body data"))
            })?;
            body_parts.push(d.clone());
        } else if let Some(val) = arg
            .strip_prefix("--data=")
            .or_else(|| arg.strip_prefix("--data-raw="))
        {
            body_parts.push(String::from(val));
        } else if arg == "-o" || arg == "--output" {
            i += 1;
            let dest = args.get(i).ok_or_else(|| {
                Error::exit_with(1, format!("{BOLD_RED}curl:{RESET} -o requires a path"))
            })?;
            output_dest = Some(dest.clone());
        } else if let Some(val) = arg.strip_prefix("--output=") {
            output_dest = Some(String::from(val));
        } else if arg == "--include" {
            include_headers = true;
        } else if arg == "--head" {
            head_only = true;
        } else if arg == "--insecure" {
            insecure = true;
        } else if arg == "--silent" {
            silent = true;
        } else if arg == "--location" {
            follow_redirects = true;
        } else if arg.starts_with('-') && arg.len() > 1 && !arg.starts_with("--") {
            for ch in arg[1..].chars() {
                match ch {
                    'i' => include_headers = true,
                    'I' => head_only = true,
                    'k' => insecure = true,
                    's' => silent = true,
                    'L' => follow_redirects = true,
                    other => {
                        return Err(Error::exit_with(
                            1,
                            format!("{BOLD_RED}curl:{RESET} unknown flag '-{other}' (run 'curl --help')"),
                        ));
                    }
                }
            }
        } else if arg.starts_with("--") {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}curl:{RESET} unknown option '{arg}' (run 'curl --help')"),
            ));
        } else if url_arg.is_none() {
            url_arg = Some(String::from(arg));
        } else {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}curl:{RESET} unexpected extra argument '{arg}'"),
            ));
        }
        i += 1;
    }

    let raw_url = url_arg.ok_or_else(|| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}curl:{RESET} missing URL (run 'curl --help')"),
        )
    })?;

    let body_joined = if body_parts.is_empty() {
        None
    } else {
        Some(body_parts.join("&").into_bytes())
    };

    let mut method = if let Some(m) = method_override {
        m
    } else if head_only {
        String::from("HEAD")
    } else if body_joined.is_some() {
        String::from("POST")
    } else {
        String::from("GET")
    };
    let mut req_body = body_joined;

    let mut current_url = normalize_url(&raw_url);

    let mut final_headers = Vec::new();
    let mut final_body = Vec::new();
    let mut final_meta = ResponseMeta {
        status_code: 0,
        content_length: None,
        is_chunked: false,
        location: None,
    };

    for hop in 0..=MAX_REDIRECTS {
        let parsed = parse_url(&current_url).map_err(|_| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}curl:{RESET} invalid URL '{current_url}'"),
            )
        })?;

        let is_head = method.eq_ignore_ascii_case("HEAD");
        let req_bytes = build_http_request(&method, &parsed, &headers, req_body.as_deref());

        let mut transport = HttpTransport::connect(&parsed, insecure).map_err(|e| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}curl:{RESET} failed to connect to {}:{} ({e})",
                    parsed.host_header(),
                    parsed.port
                ),
            )
        })?;

        transport.write_all(&req_bytes).map_err(|e| {
            Error::exit_with(1, format!("{BOLD_RED}curl:{RESET} send failed: {e}"))
        })?;

        let (resp_hdrs, resp_body, resp_meta) =
            read_http_response(&mut transport, is_head).map_err(|e| {
                Error::exit_with(1, format!("{BOLD_RED}curl:{RESET} read failed: {e}"))
            })?;
        transport.close();

        let is_redirect = matches!(resp_meta.status_code, 301 | 302 | 303 | 307 | 308);
        if follow_redirects
            && is_redirect
            && hop < MAX_REDIRECTS
            && let Some(ref loc) = resp_meta.location
        {
            current_url = resolve_redirect(&parsed, loc);
            if resp_meta.status_code == 303 {
                method = String::from("GET");
                req_body = None;
            }
            continue;
        }

        final_headers = resp_hdrs;
        final_body = resp_body;
        final_meta = resp_meta;
        break;
    }

    if let Some(dest) = output_dest {
        let mut to_save = Vec::new();
        if include_headers || head_only {
            to_save.extend_from_slice(&final_headers);
            to_save.extend_from_slice(b"\r\n\r\n");
        }
        if !head_only {
            to_save.extend_from_slice(&final_body);
        }
        write_destination(&dest, &to_save)?;
        if !silent {
            println!(
                "{DIM_GRAY}curl: HTTP {} — wrote {} bytes to {dest}{RESET}",
                final_meta.status_code,
                to_save.len()
            );
            io::flush();
        }
        return Ok(());
    }

    if (include_headers || head_only) && !final_headers.is_empty() {
        let hdr_text = core::str::from_utf8(&final_headers).unwrap_or("");
        let normalized = io::to_crlf(hdr_text);
        io::write_str(&normalized);
        io::write_str("\r\n\r\n");
    }

    if !head_only && !final_body.is_empty() {
        if env::is_interactive()
            && let Ok(text) = core::str::from_utf8(&final_body)
        {
            let normalized = io::to_crlf(text);
            io::write_str(&normalized);
            if !normalized.ends_with('\n') {
                io::write_str("\r\n");
            }
        } else {
            io::write_bytes(&final_body);
        }
    }

    io::flush();
    Ok(())
}
