#![no_std]
#![no_main]

//! Cairn OS native `#![no_std]` Git CLI (`git.elf`).
//!
//! Powered by `cairn-git` (pure-Rust SHA-1, RFC 1950/1951 zlib/DEFLATE, loose objects,
//! Packfile v2 with OFS_DELTA/REF_DELTA reconstruction, `.git/index` v2, and Smart HTTP(S))
//! and `cairn-net` (TCP + TLS 1.3).

use core::fmt::Write as _;

use cairn::abi::errno;
use cairn::prelude::*;
use cairn::std::net::{Ipv4Addr, TcpStream, TlsStream};
use cairn::std::{env, fs, io, net, random, time};
use cairn_git::{
    FsDirEntry, GitError, GitFs, GitResult, HeadState, ObjectKind, Repository, ShowOutput,
    build_upload_pack_request, default_clone_dir, format_unified_diff, info_refs_url,
    is_safe_branch_name, parse_ref_advertisement, parse_tree, parse_upload_pack_response,
    upload_pack_url,
};
use cairn_net::{
    IpAddr, ParsedUrl, Sha256, Tls13Client, TlsState, TlsVerifyMode, default_root_ca_ders,
    parse_url,
};

const VERSION: &str = "git version 0.1.0 (cairn-native)";

const RESET: &str = "\x1b[0m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_RED: &str = "\x1b[1;31m";
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const YELLOW: &str = "\x1b[33m";
const DIM_GRAY: &str = "\x1b[90m";

const MAX_HTTP_RESPONSE_BYTES: usize = 128 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

fn print_help() {
    println!("{BOLD_CYAN}git{RESET} — Cairn OS native Git client ({VERSION})");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  git <command> [args...]");
    println!();
    println!("{BOLD_WHITE}COMMANDS:{RESET}");
    println!("  init [dir]                                  Initialize an empty Git repository");
    println!("  status                                      Show working tree and staging status");
    println!("  add <path...>                               Stage files or directories into .git/index");
    println!("  commit -m <msg> [--author N] [--email E]    Record changes to the repository");
    println!("  log [-n <count>] [--oneline]                Show commit history");
    println!("  diff [--cached|--staged]                    Show changes between index and worktree");
    println!("  show [rev]                                  Show commit, tree, blob, or tag");
    println!("  branch [name]                               List branches or create a new branch");
    println!("  checkout <branch|oid>                       Switch branches or checkout a commit");
    println!("  hash-object [-w] <file>                     Compute SHA-1 blob OID (optionally write)");
    println!("  cat-file <-p|-t|-s> <oid>                   Inspect object content, type, or size");
    println!("  ls-tree <rev>                               List entries of a tree or commit");
    println!("  clone [-k|--insecure] <http(s)://url> [dir] Clone a remote repository over Smart HTTP(S)");
    println!("  --help | --version                          Show help or version information");
}

// ---------------------------------------------------------------------------
// Cairn OS filesystem adapter implementing `cairn_git::GitFs`
// ---------------------------------------------------------------------------

struct CairnGitFs;

fn ensure_dir_all_fs(path: &str) -> GitResult<()> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return Ok(());
    }
    if fs::exists(trimmed) {
        return Ok(());
    }
    let mut cur = String::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        cur.push('/');
        cur.push_str(seg);
        if !fs::exists(&cur) {
            fs::create_dir(&cur).map_err(|e| GitError::Io(format!("mkdir '{cur}': {e}")))?;
        }
    }
    Ok(())
}

impl GitFs for CairnGitFs {
    fn read_file(&self, path: &str) -> GitResult<Vec<u8>> {
        fs::read(path).map_err(|e| GitError::Io(format!("read '{path}': {e}")))
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> GitResult<()> {
        if let Some((parent, _)) = path.rsplit_once('/')
            && !parent.is_empty()
        {
            ensure_dir_all_fs(parent)?;
        }
        fs::write(path, data).map_err(|e| GitError::Io(format!("write '{path}': {e}")))
    }

    fn remove_file(&mut self, path: &str) -> GitResult<()> {
        fs::remove(path).map_err(|e| GitError::Io(format!("remove '{path}': {e}")))
    }

    fn create_dir_all(&mut self, path: &str) -> GitResult<()> {
        ensure_dir_all_fs(path)
    }

    fn exists(&self, path: &str) -> bool {
        fs::exists(path)
    }

    fn is_dir(&self, path: &str) -> bool {
        fs::metadata(path).map(|m| m.is_dir).unwrap_or(false)
    }

    fn list_dir(&self, path: &str) -> GitResult<Vec<FsDirEntry>> {
        let entries =
            fs::read_dir(path).map_err(|e| GitError::Io(format!("read_dir '{path}': {e}")))?;
        Ok(entries
            .into_iter()
            .map(|e| FsDirEntry {
                name: e.name,
                is_dir: e.is_dir,
                size: e.size,
            })
            .collect())
    }
}

fn current_pwd() -> String {
    env::var::<String>("PWD").unwrap_or_else(|| String::from("/ext4"))
}

fn resolve_abs_path(base: &str, path: &str) -> String {
    let raw = if path.starts_with('/') {
        String::from(path)
    } else if path == "." || path.is_empty() {
        String::from(base)
    } else {
        format!("{}/{}", base.trim_end_matches('/'), path)
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn find_repo_root(start: &str) -> Option<String> {
    let mut cur = resolve_abs_path("/", start);
    loop {
        let head = if cur == "/" {
            String::from("/.git/HEAD")
        } else {
            format!("{cur}/.git/HEAD")
        };
        if fs::exists(&head) {
            return Some(cur);
        }
        if cur == "/" {
            return None;
        }
        match cur.rfind('/') {
            Some(0) => cur = String::from("/"),
            Some(idx) => cur.truncate(idx),
            None => return None,
        }
    }
}

fn open_current_repo() -> Result<Repository<CairnGitFs>> {
    let pwd = current_pwd();
    let root = find_repo_root(&pwd).ok_or_else(|| {
        Error::exit_with(
            128,
            format!("{BOLD_RED}fatal:{RESET} not a git repository (or any parent up to /)"),
        )
    })?;
    Repository::open(CairnGitFs, &root)
        .map_err(|e| Error::exit_with(128, format!("{BOLD_RED}fatal:{RESET} {e}")))
}

fn git_err(e: GitError) -> Error {
    Error::exit_with(1, format!("{BOLD_RED}git:{RESET} {e}"))
}

// ---------------------------------------------------------------------------
// Smart HTTP(S) transport over `cairn::std::net` + `cairn-net` TLS 1.3
// ---------------------------------------------------------------------------

struct DirectTcpV6 {
    conn_id: u32,
    closed: bool,
}

impl DirectTcpV6 {
    fn connect(ip: [u8; 16], port: u16) -> Result<Self> {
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

impl Drop for DirectTcpV6 {
    fn drop(&mut self) {
        self.close_inner();
    }
}

struct TlsOverV6 {
    tcp: DirectTcpV6,
    tls: Tls13Client,
    rx_buf: Vec<u8>,
}

impl TlsOverV6 {
    fn connect(ip: [u8; 16], sni_host: &str, port: u16, insecure: bool) -> Result<Self> {
        let mut tcp = DirectTcpV6::connect(ip, port)?;
        let mut raw = [0u8; 64];
        random::fill_bytes(&mut raw);
        let mut h1 = Sha256::new();
        h1.update(b"cairn-git-tls13-random");
        h1.update(&raw[..32]);
        h1.update(&port.to_le_bytes());
        h1.update(sni_host.as_bytes());
        let client_random = h1.finalize();

        let mut h2 = Sha256::new();
        h2.update(b"cairn-git-tls13-ephemeral");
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
    PlainV6(DirectTcpV6),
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
            (false, IpAddr::V6(v6)) => Ok(Self::PlainV6(DirectTcpV6::connect(v6, parsed.port)?)),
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

struct HttpMeta {
    status_code: u16,
    content_length: Option<usize>,
    is_chunked: bool,
    location: Option<String>,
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

fn parse_http_meta(header_bytes: &[u8]) -> HttpMeta {
    let text = core::str::from_utf8(header_bytes).unwrap_or("");
    let mut lines = text.lines();
    let status_code = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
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

    HttpMeta {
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
        if chunk_len > MAX_HTTP_RESPONSE_BYTES
            || out
                .len()
                .checked_add(chunk_len)
                .is_none_or(|n| n > MAX_HTTP_RESPONSE_BYTES)
        {
            return None;
        }
        let chunk_end = pos.checked_add(chunk_len)?;
        let next_pos = chunk_end.checked_add(2)?;
        if next_pos > raw.len() || &raw[chunk_end..next_pos] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&raw[pos..chunk_end]);
        pos = next_pos;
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

fn http_request(
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
    insecure: bool,
) -> Result<(u16, Vec<u8>)> {
    let mut current_url = String::from(url);

    for hop in 0..=MAX_REDIRECTS {
        let parsed = parse_url(&current_url).map_err(|_| {
            Error::exit_with(1, format!("{BOLD_RED}git:{RESET} invalid URL '{current_url}'"))
        })?;

        let mut hdr = String::with_capacity(256);
        let _ = write!(hdr, "{method} {} HTTP/1.1\r\n", parsed.path);
        let _ = write!(hdr, "Host: {}\r\n", parsed.host_header());
        hdr.push_str("User-Agent: git/cairn-0.1\r\n");
        hdr.push_str("Connection: close\r\n");
        for &(k, v) in extra_headers {
            let _ = write!(hdr, "{k}: {v}\r\n");
        }
        if let Some(b) = body {
            let _ = write!(hdr, "Content-Length: {}\r\n", b.len());
        }
        hdr.push_str("\r\n");

        let mut req_bytes = hdr.into_bytes();
        if let Some(b) = body {
            req_bytes.extend_from_slice(b);
        }

        let mut transport = HttpTransport::connect(&parsed, insecure).map_err(|e| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}git:{RESET} connect to {}:{} failed: {e}",
                    parsed.host_header(),
                    parsed.port
                ),
            )
        })?;

        transport
            .write_all(&req_bytes)
            .map_err(|e| Error::exit_with(1, format!("{BOLD_RED}git:{RESET} send failed: {e}")))?;

        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let mut last_rx = time::now_ns();
        let mut header_split: Option<(usize, usize)> = None;
        let mut meta: Option<HttpMeta> = None;

        loop {
            match transport.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    last_rx = time::now_ns();
                    let room = MAX_HTTP_RESPONSE_BYTES.saturating_sub(raw.len());
                    raw.extend_from_slice(&buf[..n.min(room)]);
                    if header_split.is_none()
                        && let Some((he, bs)) = find_header_end(&raw)
                    {
                        meta = Some(parse_http_meta(&raw[..he]));
                        header_split = Some((he, bs));
                    }
                    if let (Some((_, bs)), Some(m)) = (header_split, &meta) {
                        let blen = raw.len() - bs;
                        if let Some(cl) = m.content_length
                            && blen >= cl
                        {
                            break;
                        }
                        if m.is_chunked && decode_chunked_body(&raw[bs..]).is_some() {
                            break;
                        }
                    }
                    if raw.len() >= MAX_HTTP_RESPONSE_BYTES {
                        break;
                    }
                }
                Err(Error::Errno(errno::ERR_AGAIN)) | Err(Error::Errno(errno::ERR_TIMEOUT)) => {
                    let elapsed = time::now_ns().saturating_sub(last_rx);
                    let limit = if raw.is_empty() {
                        15_000_000_000
                    } else {
                        2_000_000_000
                    };
                    if elapsed >= limit {
                        if raw.is_empty() {
                            transport.close();
                            return Err(Error::exit_with(
                                1,
                                format!("{BOLD_RED}git:{RESET} HTTP request timed out"),
                            ));
                        }
                        break;
                    }
                    time::sleep_ms(5);
                }
                Err(e) => {
                    if raw.is_empty() {
                        transport.close();
                        return Err(Error::exit_with(
                            1,
                            format!("{BOLD_RED}git:{RESET} HTTP read error: {e}"),
                        ));
                    }
                    break;
                }
            }
        }
        transport.close();

        let (he, bs) = header_split.ok_or_else(|| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}git:{RESET} malformed HTTP response from {current_url}"),
            )
        })?;
        let m = meta.unwrap_or_else(|| parse_http_meta(&raw[..he]));
        let is_redirect = matches!(m.status_code, 301 | 302 | 303 | 307 | 308);
        if is_redirect
            && hop < MAX_REDIRECTS
            && let Some(ref loc) = m.location
        {
            current_url = resolve_redirect(&parsed, loc);
            continue;
        }

        let raw_body = &raw[bs..];
        let resp_body = if m.is_chunked {
            decode_chunked_body(raw_body).unwrap_or_else(|| raw_body.to_vec())
        } else if let Some(cl) = m.content_length {
            raw_body[..raw_body.len().min(cl)].to_vec()
        } else {
            raw_body.to_vec()
        };
        return Ok((m.status_code, resp_body));
    }

    Err(Error::exit_with(
        1,
        format!("{BOLD_RED}git:{RESET} too many HTTP redirects"),
    ))
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

fn cmd_init(args: &[String]) -> Result<()> {
    let pwd = current_pwd();
    let target = match args.first() {
        Some(dir) => resolve_abs_path(&pwd, dir),
        None => pwd,
    };
    let repo = Repository::init(CairnGitFs, &target).map_err(git_err)?;
    println!("Initialized empty Git repository in {}/.git/", repo.root());
    Ok(())
}

fn cmd_status() -> Result<()> {
    let repo = open_current_repo()?;
    let st = repo.status().map_err(git_err)?;
    match (&st.branch, st.head_oid) {
        (Some(b), _) => println!("On branch {BOLD_CYAN}{b}{RESET}"),
        (None, Some(o)) => println!("HEAD detached at {YELLOW}{}{RESET}", o.short_hex()),
        (None, None) => println!("On branch main"),
    }
    if st.head_oid.is_none() {
        println!();
        println!("No commits yet");
    }

    let has_staged = !st.staged_added.is_empty()
        || !st.staged_modified.is_empty()
        || !st.staged_deleted.is_empty();
    if has_staged {
        println!();
        println!("Changes to be committed:");
        for p in &st.staged_added {
            println!("  {GREEN}new file:   {p}{RESET}");
        }
        for p in &st.staged_modified {
            println!("  {GREEN}modified:   {p}{RESET}");
        }
        for p in &st.staged_deleted {
            println!("  {GREEN}deleted:    {p}{RESET}");
        }
    }

    let has_unstaged = !st.unstaged_modified.is_empty() || !st.unstaged_deleted.is_empty();
    if has_unstaged {
        println!();
        println!("Changes not staged for commit:");
        for p in &st.unstaged_modified {
            println!("  {RED}modified:   {p}{RESET}");
        }
        for p in &st.unstaged_deleted {
            println!("  {RED}deleted:    {p}{RESET}");
        }
    }

    if !st.untracked.is_empty() {
        println!();
        println!("Untracked files:");
        for p in &st.untracked {
            println!("  {RED}{p}{RESET}");
        }
    }

    if st.is_clean() {
        println!("nothing to commit, working tree clean");
    }
    Ok(())
}

fn cmd_add(args: &[String]) -> Result<()> {
    if args.is_empty() {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}git add:{RESET} nothing specified, nothing added (try 'git add .')"),
        ));
    }
    let mut repo = open_current_repo()?;
    let pwd = current_pwd();
    for raw in args {
        let target = if raw == "." || raw == "-A" || raw == "--all" {
            String::from(".")
        } else {
            resolve_abs_path(&pwd, raw)
        };
        repo.add(&target).map_err(git_err)?;
    }
    Ok(())
}

fn cmd_commit(args: &[String]) -> Result<()> {
    let mut message: Option<String> = None;
    let mut author = env::var::<String>("GIT_AUTHOR_NAME")
        .or_else(|| env::var::<String>("USER"))
        .unwrap_or_else(|| String::from("Cairn User"));
    let mut email = env::var::<String>("GIT_AUTHOR_EMAIL")
        .unwrap_or_else(|| String::from("user@cairn.local"));

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-m" | "--message" => {
                i += 1;
                let m = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}git commit:{RESET} -m requires a message"))
                })?;
                message = Some(m.clone());
            }
            "--author" => {
                i += 1;
                let a = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}git commit:{RESET} --author requires a name"))
                })?;
                author = a.clone();
            }
            "--email" => {
                i += 1;
                let e = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}git commit:{RESET} --email requires an address"))
                })?;
                email = e.clone();
            }
            other => {
                if let Some(m) = other.strip_prefix("-m")
                    && !m.is_empty()
                {
                    message = Some(String::from(m));
                } else {
                    return Err(Error::exit_with(
                        1,
                        format!("{BOLD_RED}git commit:{RESET} unknown option '{other}'"),
                    ));
                }
            }
        }
        i += 1;
    }

    let msg = message.ok_or_else(|| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}git commit:{RESET} commit message required (-m <msg>)"),
        )
    })?;

    let mut repo = open_current_repo()?;
    let ts = time::wall_clock_unix_secs() as i64;
    let oid = repo.commit(&author, &email, ts, &msg).map_err(git_err)?;
    let branch_label = match repo.head_state().map_err(git_err)? {
        HeadState::Branch { name, .. } => name,
        HeadState::Detached(_) => String::from("detached HEAD"),
    };
    let summary = msg.lines().next().unwrap_or("");
    println!("[{branch_label} {}] {summary}", oid.short_hex());
    Ok(())
}

fn cmd_log(args: &[String]) -> Result<()> {
    let mut max_count: usize = 0;
    let mut oneline = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--oneline" => oneline = true,
            "-n" | "--max-count" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}git log:{RESET} -n requires a number"))
                })?;
                max_count = val.parse::<usize>().map_err(|_| {
                    Error::exit_with(1, format!("{BOLD_RED}git log:{RESET} invalid count '{val}'"))
                })?;
            }
            other => {
                if let Some(n) = other.strip_prefix("-n")
                    && let Ok(v) = n.parse::<usize>()
                {
                    max_count = v;
                } else if let Some(n) = other.strip_prefix('-')
                    && let Ok(v) = n.parse::<usize>()
                {
                    max_count = v;
                } else {
                    return Err(Error::exit_with(
                        1,
                        format!("{BOLD_RED}git log:{RESET} unknown option '{other}'"),
                    ));
                }
            }
        }
        i += 1;
    }

    let repo = open_current_repo()?;
    let commits = repo.log(max_count).map_err(git_err)?;
    if commits.is_empty() {
        println!("{DIM_GRAY}(no commits yet){RESET}");
        return Ok(());
    }
    for (idx, (oid, commit)) in commits.iter().enumerate() {
        if oneline {
            println!("{YELLOW}{}{RESET} {}", oid.short_hex(), commit.summary());
        } else {
            if idx > 0 {
                println!();
            }
            println!("{YELLOW}commit {}{RESET}", oid.to_hex());
            println!("Author: {} <{}>", commit.author.name, commit.author.email);
            println!(
                "Date:   {} {}",
                commit.author.timestamp, commit.author.tz_offset
            );
            println!();
            for line in commit.message.lines() {
                println!("    {line}");
            }
        }
    }
    Ok(())
}

fn print_colored_diff(diff_text: &str) {
    for line in diff_text.lines() {
        if line.starts_with("diff --git") || line.starts_with("---") || line.starts_with("+++") {
            println!("{BOLD_WHITE}{line}{RESET}");
        } else if line.starts_with("@@") {
            println!("{BOLD_CYAN}{line}{RESET}");
        } else if line.starts_with('+') {
            println!("{GREEN}{line}{RESET}");
        } else if line.starts_with('-') {
            println!("{RED}{line}{RESET}");
        } else {
            println!("{line}");
        }
    }
}

fn cmd_diff(args: &[String]) -> Result<()> {
    let staged = args
        .iter()
        .any(|a| a == "--cached" || a == "--staged");
    let repo = open_current_repo()?;
    let diffs = if staged {
        repo.diff_staged().map_err(git_err)?
    } else {
        repo.diff().map_err(git_err)?
    };
    for d in &diffs {
        let text = format_unified_diff(d);
        print_colored_diff(&text);
    }
    Ok(())
}

fn cmd_show(args: &[String]) -> Result<()> {
    let rev = args.first().map(String::as_str).unwrap_or("HEAD");
    let repo = open_current_repo()?;
    match repo.show(rev).map_err(git_err)? {
        ShowOutput::Commit { oid, commit, diffs } => {
            println!("{YELLOW}commit {}{RESET}", oid.to_hex());
            println!("Author: {} <{}>", commit.author.name, commit.author.email);
            println!(
                "Date:   {} {}",
                commit.author.timestamp, commit.author.tz_offset
            );
            println!();
            for line in commit.message.lines() {
                println!("    {line}");
            }
            if !diffs.is_empty() {
                println!();
                for d in &diffs {
                    print_colored_diff(&format_unified_diff(d));
                }
            }
        }
        ShowOutput::Tree { oid, entries } => {
            println!("{YELLOW}tree {}{RESET}", oid.to_hex());
            println!();
            for e in entries {
                let kind = if e.is_tree() { "tree" } else { "blob" };
                println!("{:06o} {kind} {}    {}", e.mode, e.oid.to_hex(), e.name);
            }
        }
        ShowOutput::Blob { data, .. } | ShowOutput::Tag { data, .. } => {
            io::write_bytes(&data);
        }
    }
    Ok(())
}

fn cmd_branch(args: &[String]) -> Result<()> {
    let mut repo = open_current_repo()?;
    if let Some(name) = args.first() {
        repo.create_branch(name).map_err(git_err)?;
        return Ok(());
    }
    let branches = repo.branches().map_err(git_err)?;
    if branches.is_empty() {
        println!("{DIM_GRAY}(no branches yet — create a commit first){RESET}");
        return Ok(());
    }
    for (name, _oid, is_cur) in branches {
        if is_cur {
            println!("* {GREEN}{name}{RESET}");
        } else {
            println!("  {name}");
        }
    }
    Ok(())
}

fn cmd_checkout(args: &[String]) -> Result<()> {
    let target = args.first().ok_or_else(|| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}git checkout:{RESET} expected <branch|oid>"),
        )
    })?;
    let mut repo = open_current_repo()?;
    let oid = repo.checkout(target).map_err(git_err)?;
    match repo.head_state().map_err(git_err)? {
        HeadState::Branch { name, .. } => println!("Switched to branch '{name}'"),
        HeadState::Detached(_) => println!("HEAD is now at {}", oid.short_hex()),
    }
    Ok(())
}

fn cmd_hash_object(args: &[String]) -> Result<()> {
    let mut write = false;
    let mut file_arg: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "-w" => write = true,
            other if !other.starts_with('-') => file_arg = Some(other),
            other => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}git hash-object:{RESET} unknown option '{other}'"),
                ));
            }
        }
    }
    let file = file_arg.ok_or_else(|| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}git hash-object:{RESET} missing <file>"),
        )
    })?;
    let pwd = current_pwd();
    let abs = resolve_abs_path(&pwd, file);
    let data = fs::read(&abs).map_err(|e| {
        Error::exit_with(1, format!("{BOLD_RED}git hash-object:{RESET} cannot read '{abs}': {e}"))
    })?;

    if write {
        let mut repo = open_current_repo()?;
        let oid = repo
            .hash_object(ObjectKind::Blob, &data, true)
            .map_err(git_err)?;
        println!("{}", oid.to_hex());
    } else {
        let oid = cairn_git::Oid::hash_object("blob", &data);
        println!("{}", oid.to_hex());
    }
    Ok(())
}

fn cmd_cat_file(args: &[String]) -> Result<()> {
    if args.len() < 2 {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}git cat-file:{RESET} usage: git cat-file <-p|-t|-s> <oid>"),
        ));
    }
    let mode = args[0].as_str();
    let rev = args[1].as_str();
    let repo = open_current_repo()?;
    let obj = repo.cat_file(rev).map_err(git_err)?;
    match mode {
        "-t" => println!("{}", obj.kind.as_str()),
        "-s" => println!("{}", obj.data.len()),
        "-p" => match obj.kind {
            ObjectKind::Tree => {
                let entries = parse_tree(&obj.data).map_err(git_err)?;
                for e in entries {
                    let kind = if e.is_tree() { "tree" } else { "blob" };
                    println!("{:06o} {kind} {}\t{}", e.mode, e.oid.to_hex(), e.name);
                }
            }
            _ => {
                io::write_bytes(&obj.data);
            }
        },
        other => {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}git cat-file:{RESET} unknown flag '{other}' (expected -p, -t, or -s)"),
            ));
        }
    }
    Ok(())
}

fn cmd_ls_tree(args: &[String]) -> Result<()> {
    let rev = args.first().map(String::as_str).unwrap_or("HEAD");
    let repo = open_current_repo()?;
    let entries = repo.ls_tree(rev).map_err(git_err)?;
    for e in entries {
        let kind = if e.is_tree() { "tree" } else { "blob" };
        println!("{:06o} {kind} {}\t{}", e.mode, e.oid.to_hex(), e.name);
    }
    Ok(())
}

fn cmd_clone(args: &[String]) -> Result<()> {
    let mut insecure = false;
    let mut positional: Vec<&str> = Vec::new();
    for a in args {
        match a.as_str() {
            "-k" | "--insecure" => insecure = true,
            other if other.starts_with('-') => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}git clone:{RESET} unknown option '{other}'"),
                ));
            }
            other => positional.push(other),
        }
    }

    let url = positional.first().copied().ok_or_else(|| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}git clone:{RESET} usage: git clone [-k] <http(s)://url> [dir]"),
        )
    })?;
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}git clone:{RESET} only http:// and https:// Smart HTTP URLs are supported"),
        ));
    }

    let pwd = current_pwd();
    let dest_name = positional
        .get(1)
        .map(|s| String::from(*s))
        .unwrap_or_else(|| default_clone_dir(url));
    let dest_abs = resolve_abs_path(&pwd, &dest_name);

    println!("Cloning into '{dest_abs}'...");
    io::flush();

    // 1. Discover refs via Smart HTTP `/info/refs?service=git-upload-pack`.
    let refs_url = info_refs_url(url);
    let (status, refs_body) = http_request("GET", &refs_url, &[], None, insecure)?;
    if status != 200 {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}git clone:{RESET} HTTP {status} fetching {refs_url}"),
        ));
    }
    let adv = parse_ref_advertisement(&refs_body).map_err(git_err)?;

    let mut repo = Repository::init(CairnGitFs, &dest_abs).map_err(git_err)?;
    // Record origin remote in `.git/config`.
    let cfg = format!(
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n[remote \"origin\"]\n\turl = {url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
    );
    repo.fs_mut()
        .write_file(&format!("{dest_abs}/.git/config"), cfg.as_bytes())
        .map_err(git_err)?;

    let Some((branch_name, head_oid)) = adv.default_branch() else {
        println!("warning: You appear to have cloned an empty repository.");
        return Ok(());
    };

    // 2. Request packfile via `POST /git-upload-pack`.
    let mut caps: Vec<&str> = Vec::new();
    if adv.has_capability("side-band-64k") {
        caps.push("side-band-64k");
    } else if adv.has_capability("side-band") {
        caps.push("side-band");
    }
    if adv.has_capability("ofs-delta") {
        caps.push("ofs-delta");
    }
    caps.push("agent=cairn-git/0.1");

    let req_body = build_upload_pack_request(&[head_oid], &caps);
    let pack_url = upload_pack_url(url);
    let (p_status, pack_resp_body) = http_request(
        "POST",
        &pack_url,
        &[
            ("Content-Type", "application/x-git-upload-pack-request"),
            ("Accept", "application/x-git-upload-pack-result"),
        ],
        Some(&req_body),
        insecure,
    )?;
    if p_status != 200 {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}git clone:{RESET} HTTP {p_status} from {pack_url}"),
        ));
    }

    let upload_resp = parse_upload_pack_response(&pack_resp_body).map_err(git_err)?;
    for line in &upload_resp.progress {
        print!("{DIM_GRAY}remote: {}{RESET}", line.trim_end_matches('\r'));
        if !line.ends_with('\n') {
            println!();
        }
    }

    // 3. Unpack Packfile v2 into loose objects and checkout default branch.
    let unpacked = repo.unpack_packfile(&upload_resp.pack).map_err(git_err)?;
    for (ref_name, oid) in &adv.refs {
        if let Some(short) = ref_name.strip_prefix("refs/heads/")
            && is_safe_branch_name(short)
        {
            let _ = repo.write_ref(&format!("refs/remotes/origin/{short}"), *oid);
        }
    }
    if !is_safe_branch_name(&branch_name) {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}git clone:{RESET} remote advertised unsafe branch name '{branch_name}'"),
        ));
    }
    repo.checkout_commit_tree(head_oid, Some(&branch_name))
        .map_err(git_err)?;

    println!(
        "Cloned {} object(s) onto branch '{branch_name}' ({}).",
        unpacked.len(),
        head_oid.short_hex()
    );
    Ok(())
}

#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    if args.is_empty() {
        print_help();
        io::flush();
        return Ok(());
    }

    let sub = args[0].as_str();
    let rest = &args[1..];

    let res = match sub {
        "-h" | "--help" | "help" => {
            print_help();
            Ok(())
        }
        "-v" | "-V" | "--version" | "version" => {
            println!("{VERSION}");
            Ok(())
        }
        "init" => cmd_init(rest),
        "status" => cmd_status(),
        "add" => cmd_add(rest),
        "commit" => cmd_commit(rest),
        "log" => cmd_log(rest),
        "diff" => cmd_diff(rest),
        "show" => cmd_show(rest),
        "branch" => cmd_branch(rest),
        "checkout" => cmd_checkout(rest),
        "hash-object" => cmd_hash_object(rest),
        "cat-file" => cmd_cat_file(rest),
        "ls-tree" => cmd_ls_tree(rest),
        "clone" => cmd_clone(rest),
        other => Err(Error::exit_with(
            1,
            format!("{BOLD_RED}git:{RESET} '{other}' is not a git command. See 'git --help'."),
        )),
    };

    io::flush();
    res
}
