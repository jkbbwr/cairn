//! Shared `#![no_std]` RFC-9112 HTTP/1.1 protocol engine powered by `httparse`.
//!
//! Compiled identically into both Cairn OS `userspace/httpd` (`#![no_std]`, zero `unsafe`)
//! and the macOS reference server `bench/httpd-host` so benchmarks exercise the exact same
//! HTTP parser, validator, chunked decoder, byte-range engine, ETag matcher, and serializer.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HEADER_COUNT: usize = 64;
pub const MAX_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_KEEPALIVE_REQUESTS: usize = 1000;
pub const KEEPALIVE_TIMEOUT_SECS: u64 = 5;
pub const SERVER_HEADER: &str = "cairn-httpd/0.3";
pub const BENCH_16K_SIZE: usize = 16 * 1024;
pub const DEFAULT_INDEX_BODY: &[u8] = b"Cairn OS httpd (capability-sandboxed store & ext4 server)\nGET /<store-object> or /store/ for cairn-store, GET /ext4/ for ext4 files.\n";
pub const HEALTH_BODY: &[u8] = b"ok\n";

const MAX_TRAILER_BYTES: usize = 4 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Head,
    Put,
}

impl HttpMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Put => "PUT",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRequest {
    pub method: HttpMethod,
    pub minor_version: u8,
    pub path: String,
    pub framing: BodyFraming,
    pub keep_alive: bool,
    pub expect_continue: bool,
    pub range: Option<String>,
    pub if_none_match: Option<String>,
    pub header_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpError {
    pub status: &'static str,
    pub extra_headers: &'static str,
    pub close_connection: bool,
}

impl HttpError {
    pub const fn bad_request() -> Self {
        Self {
            status: "400 Bad Request",
            extra_headers: "",
            close_connection: true,
        }
    }

    pub const fn method_not_allowed() -> Self {
        Self {
            status: "405 Method Not Allowed",
            extra_headers: "Allow: GET, HEAD, PUT\r\n",
            close_connection: true,
        }
    }

    pub const fn header_too_large() -> Self {
        Self {
            status: "431 Request Header Fields Too Large",
            extra_headers: "",
            close_connection: true,
        }
    }

    pub const fn not_implemented() -> Self {
        Self {
            status: "501 Not Implemented",
            extra_headers: "",
            close_connection: true,
        }
    }

    pub const fn version_not_supported() -> Self {
        Self {
            status: "505 HTTP Version Not Supported",
            extra_headers: "",
            close_connection: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseOutcome {
    Partial,
    Complete(ParsedRequest),
    Error(HttpError),
}

/// Inspect a failed `httparse::Error::Version` request line to distinguish a syntactically valid
/// unsupported `HTTP/X.Y` version (`505`) from a malformed token (`400`).
fn looks_like_unsupported_http_version(buf: &[u8]) -> bool {
    let line_end = buf
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(buf.len());
    let Ok(line) = core::str::from_utf8(&buf[..line_end]) else {
        return false;
    };
    let mut parts = line.split(' ');
    let _method = parts.next();
    let _target = parts.next();
    let Some(ver) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let Some(rest) = ver.strip_prefix("HTTP/") else {
        return false;
    };
    let Some((major, minor)) = rest.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
        && !(major == "1" && (minor == "0" || minor == "1"))
}

/// Parse an HTTP/1.x request head from `buf` using `httparse` and enforce RFC 9112 rules.
pub fn parse_http_request(buf: &[u8]) -> ParseOutcome {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
    let mut req = httparse::Request::new(&mut headers);

    let header_len = match req.parse(buf) {
        Ok(httparse::Status::Partial) => {
            if buf.len() >= MAX_HEADER_BYTES {
                return ParseOutcome::Error(HttpError::header_too_large());
            }
            return ParseOutcome::Partial;
        }
        Ok(httparse::Status::Complete(len)) => {
            if len > MAX_HEADER_BYTES {
                return ParseOutcome::Error(HttpError::header_too_large());
            }
            len
        }
        Err(httparse::Error::TooManyHeaders) => {
            return ParseOutcome::Error(HttpError::header_too_large());
        }
        Err(httparse::Error::Version) => {
            if looks_like_unsupported_http_version(buf) {
                return ParseOutcome::Error(HttpError::version_not_supported());
            }
            return ParseOutcome::Error(HttpError::bad_request());
        }
        Err(_) => {
            return ParseOutcome::Error(HttpError::bad_request());
        }
    };

    let minor_version = match req.version {
        Some(0) => 0u8,
        Some(1) => 1u8,
        Some(_) => return ParseOutcome::Error(HttpError::version_not_supported()),
        None => return ParseOutcome::Error(HttpError::bad_request()),
    };

    let method = match req.method {
        Some("GET") => HttpMethod::Get,
        Some("HEAD") => HttpMethod::Head,
        Some("PUT") => HttpMethod::Put,
        Some(_) => return ParseOutcome::Error(HttpError::method_not_allowed()),
        None => return ParseOutcome::Error(HttpError::bad_request()),
    };

    let Some(raw_target) = req.path else {
        return ParseOutcome::Error(HttpError::bad_request());
    };
    let raw_path = raw_target.split('?').next().unwrap_or(raw_target);
    let Some(path) = percent_decode(raw_path) else {
        return ParseOutcome::Error(HttpError::bad_request());
    };
    if !path.starts_with('/') || !is_safe_path(&path) {
        return ParseOutcome::Error(HttpError::bad_request());
    }

    let mut host_count: usize = 0;
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut te_chunked = false;
    let mut te_invalid = false;
    let mut te_unsupported = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut expect_continue = false;
    let mut range: Option<String> = None;
    let mut if_none_match: Option<String> = None;

    for h in req.headers.iter() {
        let name = h.name;
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 {
                return ParseOutcome::Error(HttpError::bad_request());
            }
            let Ok(val) = core::str::from_utf8(h.value) else {
                return ParseOutcome::Error(HttpError::bad_request());
            };
            let trimmed = val.trim();
            if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
                return ParseOutcome::Error(HttpError::bad_request());
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                // RFC 9112 §6.3: reject duplicate / conflicting Content-Length headers.
                return ParseOutcome::Error(HttpError::bad_request());
            }
            let Ok(val) = core::str::from_utf8(h.value) else {
                return ParseOutcome::Error(HttpError::bad_request());
            };
            let trimmed = val.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return ParseOutcome::Error(HttpError::bad_request());
            }
            let Ok(parsed) = trimmed.parse::<usize>() else {
                return ParseOutcome::Error(HttpError::bad_request());
            };
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            let Ok(val) = core::str::from_utf8(h.value) else {
                return ParseOutcome::Error(HttpError::bad_request());
            };
            if has_transfer_encoding {
                // Reject stacked/duplicate Transfer-Encoding headers.
                te_invalid = true;
            }
            has_transfer_encoding = true;
            let mut codings_seen = 0usize;
            for tok in val.split(',') {
                let coding = tok.trim();
                if coding.is_empty() {
                    te_invalid = true;
                    continue;
                }
                codings_seen += 1;
                if coding.eq_ignore_ascii_case("chunked") {
                    if te_chunked {
                        te_invalid = true;
                    }
                    te_chunked = true;
                } else {
                    te_unsupported = true;
                }
            }
            if codings_seen != 1 {
                if !te_unsupported {
                    te_invalid = true;
                }
                te_chunked = false;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if let Ok(val) = core::str::from_utf8(h.value) {
                for tok in val.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        conn_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        conn_keep_alive = true;
                    }
                }
            }
        } else if name.eq_ignore_ascii_case("expect") {
            if let Ok(val) = core::str::from_utf8(h.value)
                && val.trim().eq_ignore_ascii_case("100-continue")
            {
                expect_continue = true;
            }
        } else if name.eq_ignore_ascii_case("range") {
            if range.is_none()
                && let Ok(val) = core::str::from_utf8(h.value)
            {
                range = Some(String::from(val.trim()));
            }
        } else if name.eq_ignore_ascii_case("if-none-match")
            && let Ok(val) = core::str::from_utf8(h.value)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                match if_none_match.as_mut() {
                    Some(existing) => {
                        existing.push_str(", ");
                        existing.push_str(trimmed);
                    }
                    None => if_none_match = Some(String::from(trimmed)),
                }
            }
        }
    }

    // RFC 9112 §3.2: HTTP/1.1 requests MUST include exactly one Host header field.
    if minor_version == 1 && host_count != 1 {
        return ParseOutcome::Error(HttpError::bad_request());
    }

    // RFC 9112 §6.1 / §6.3: reject Transfer-Encoding + Content-Length request smuggling.
    if has_transfer_encoding && content_length.is_some() {
        return ParseOutcome::Error(HttpError::bad_request());
    }

    if has_transfer_encoding {
        if te_invalid {
            return ParseOutcome::Error(HttpError::bad_request());
        }
        if te_unsupported || !te_chunked {
            return ParseOutcome::Error(HttpError::not_implemented());
        }
    }

    let framing = if te_chunked {
        BodyFraming::Chunked
    } else if let Some(len) = content_length {
        BodyFraming::ContentLength(len)
    } else {
        BodyFraming::None
    };

    let keep_alive = if conn_close {
        false
    } else if conn_keep_alive {
        true
    } else {
        minor_version == 1
    };

    ParseOutcome::Complete(ParsedRequest {
        method,
        minor_version,
        path,
        framing,
        keep_alive,
        expect_continue,
        range,
        if_none_match,
        header_len,
    })
}

// ---------------------------------------------------------------------------
// Incremental RFC-9112 Transfer-Encoding: chunked decoder
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkedError {
    Malformed,
    TooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkState {
    SizeLine,
    Data(usize),
    DataCr,
    DataLf,
    TrailerStart,
    TrailerLine,
    Done,
}

/// Incremental HTTP/1.1 `Transfer-Encoding: chunked` body decoder.
///
/// Consumes only the exact bytes belonging to the chunked body (up to and including the final
/// terminating CRLF after `0\r\n` and any optional trailer fields), preserving any pipelined
/// request bytes that follow in the caller's read buffer.
pub struct ChunkedDecoder {
    state: ChunkState,
    max_bytes: usize,
    line_buf: Vec<u8>,
    trailer_bytes: usize,
    pub output: Vec<u8>,
}

impl ChunkedDecoder {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            state: ChunkState::SizeLine,
            max_bytes,
            line_buf: Vec::with_capacity(64),
            trailer_bytes: 0,
            output: Vec::new(),
        }
    }

    /// Feed bytes from `input`. Returns `Ok((consumed, done))`.
    pub fn feed(&mut self, input: &[u8]) -> Result<(usize, bool), ChunkedError> {
        let mut pos = 0usize;

        while pos < input.len() {
            match self.state {
                ChunkState::Done => return Ok((pos, true)),
                ChunkState::SizeLine => {
                    let b = input[pos];
                    pos += 1;
                    self.line_buf.push(b);
                    if self.line_buf.len() > MAX_CHUNK_LINE_BYTES {
                        return Err(ChunkedError::Malformed);
                    }
                    if self.line_buf.ends_with(b"\r\n") {
                        let line_len = self.line_buf.len() - 2;
                        let size = parse_chunk_size_line(&self.line_buf[..line_len])?;
                        self.line_buf.clear();
                        if size == 0 {
                            self.state = ChunkState::TrailerStart;
                        } else {
                            let new_total = self
                                .output
                                .len()
                                .checked_add(size)
                                .ok_or(ChunkedError::TooLarge)?;
                            if new_total > self.max_bytes {
                                return Err(ChunkedError::TooLarge);
                            }
                            self.state = ChunkState::Data(size);
                        }
                    }
                }
                ChunkState::Data(rem) => {
                    let take = rem.min(input.len() - pos);
                    self.output.extend_from_slice(&input[pos..pos + take]);
                    pos += take;
                    if take == rem {
                        self.state = ChunkState::DataCr;
                    } else {
                        self.state = ChunkState::Data(rem - take);
                    }
                }
                ChunkState::DataCr => {
                    if input[pos] != b'\r' {
                        return Err(ChunkedError::Malformed);
                    }
                    pos += 1;
                    self.state = ChunkState::DataLf;
                }
                ChunkState::DataLf => {
                    if input[pos] != b'\n' {
                        return Err(ChunkedError::Malformed);
                    }
                    pos += 1;
                    self.state = ChunkState::SizeLine;
                }
                ChunkState::TrailerStart => {
                    let b = input[pos];
                    pos += 1;
                    self.line_buf.push(b);
                    if self.line_buf.len() == 2 {
                        if self.line_buf.as_slice() == b"\r\n" {
                            self.line_buf.clear();
                            self.state = ChunkState::Done;
                            return Ok((pos, true));
                        }
                        if self.line_buf[0] == b'\r' || self.line_buf[0] == b'\n' {
                            return Err(ChunkedError::Malformed);
                        }
                        self.trailer_bytes += 2;
                        if self.trailer_bytes > MAX_TRAILER_BYTES {
                            return Err(ChunkedError::Malformed);
                        }
                        self.state = ChunkState::TrailerLine;
                    } else if self.line_buf.len() == 1 && b == b'\n' {
                        return Err(ChunkedError::Malformed);
                    }
                }
                ChunkState::TrailerLine => {
                    let b = input[pos];
                    pos += 1;
                    self.line_buf.push(b);
                    self.trailer_bytes += 1;
                    if self.trailer_bytes > MAX_TRAILER_BYTES {
                        return Err(ChunkedError::Malformed);
                    }
                    if self.line_buf.ends_with(b"\r\n") {
                        self.line_buf.clear();
                        self.state = ChunkState::TrailerStart;
                    }
                }
            }
        }

        Ok((pos, self.state == ChunkState::Done))
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.output
    }
}

fn parse_chunk_size_line(line: &[u8]) -> Result<usize, ChunkedError> {
    let text = core::str::from_utf8(line).map_err(|_| ChunkedError::Malformed)?;
    // Strip optional chunk extensions (`;name=value`).
    let size_part = text.split(';').next().unwrap_or(text).trim_matches([' ', '\t']);
    if size_part.is_empty() || !size_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ChunkedError::Malformed);
    }
    usize::from_str_radix(size_part, 16).map_err(|_| ChunkedError::TooLarge)
}

// ---------------------------------------------------------------------------
// RFC-9110 Byte Range parsing (`Range: bytes=...`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeResult {
    Satisfiable(ByteRange),
    Unsatisfiable,
    Invalid,
}

/// Parse a single `Range: bytes=...` header value against a resource of `total_len` bytes.
pub fn parse_byte_range(header: &str, total_len: usize) -> RangeResult {
    let trimmed = header.trim();
    let Some(prefix) = trimmed.get(..6) else {
        return RangeResult::Invalid;
    };
    if !prefix.eq_ignore_ascii_case("bytes=") {
        return RangeResult::Invalid;
    }
    let spec = trimmed[6..].trim();
    if spec.is_empty() || spec.contains(',') {
        // Multi-range or empty spec: ignore per RFC 9110 §14.1.2 (serve 200 OK).
        return RangeResult::Invalid;
    }
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return RangeResult::Invalid;
    };
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        // Suffix byte range: `bytes=-suffix`
        if end_str.is_empty() || !end_str.bytes().all(|b| b.is_ascii_digit()) {
            return RangeResult::Invalid;
        }
        let Ok(suffix) = end_str.parse::<usize>() else {
            return RangeResult::Invalid;
        };
        if suffix == 0 || total_len == 0 {
            return RangeResult::Unsatisfiable;
        }
        let start = total_len.saturating_sub(suffix);
        return RangeResult::Satisfiable(ByteRange {
            start,
            end: total_len - 1,
        });
    }

    if !start_str.bytes().all(|b| b.is_ascii_digit()) {
        return RangeResult::Invalid;
    }
    let Ok(start) = start_str.parse::<usize>() else {
        return RangeResult::Invalid;
    };

    if end_str.is_empty() {
        // Open-ended byte range: `bytes=start-`
        if total_len == 0 || start >= total_len {
            return RangeResult::Unsatisfiable;
        }
        return RangeResult::Satisfiable(ByteRange {
            start,
            end: total_len - 1,
        });
    }

    // Closed byte range: `bytes=start-end`
    if !end_str.bytes().all(|b| b.is_ascii_digit()) {
        return RangeResult::Invalid;
    }
    let Ok(end_raw) = end_str.parse::<usize>() else {
        return RangeResult::Invalid;
    };
    if start > end_raw {
        return RangeResult::Invalid;
    }
    if total_len == 0 || start >= total_len {
        return RangeResult::Unsatisfiable;
    }
    let end = end_raw.min(total_len - 1);
    RangeResult::Satisfiable(ByteRange { start, end })
}

// ---------------------------------------------------------------------------
// Fast ETag computation (FNV-1a 64-bit + length) & If-None-Match matching
// ---------------------------------------------------------------------------

#[inline]
pub fn fnv1a_64(data: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

pub fn compute_etag(data: &[u8]) -> String {
    format!("\"{:016x}-{:x}\"", fnv1a_64(data), data.len())
}

fn strip_weak_prefix(tag: &str) -> &str {
    let t = tag.trim();
    t.strip_prefix("W/").unwrap_or(t)
}

/// Evaluate `If-None-Match` against `etag` using RFC 9110 §13.1.2 weak comparison.
pub fn etag_matches_if_none_match(etag: &str, if_none_match: &str) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed == "*" {
        return true;
    }
    let target = strip_weak_prefix(etag);
    for candidate in trimmed.split(',') {
        let c = strip_weak_prefix(candidate);
        if !c.is_empty() && c == target {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Coalesced zero-extra-copy HTTP/1.1 response writer
// ---------------------------------------------------------------------------

pub struct ResponseOptions<'a> {
    pub status: &'static str,
    pub content_type: Option<&'static str>,
    pub etag: Option<&'a str>,
    pub accept_ranges: bool,
    pub content_range: Option<(Option<(usize, usize)>, usize)>,
    pub extra_headers: &'static str,
    pub keep_alive: bool,
    pub omit_body: bool,
    pub omit_content_length: bool,
}

struct VecFmtWriter<'a>(&'a mut Vec<u8>);

impl core::fmt::Write for VecFmtWriter<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// Formats only the HTTP/1.1 response status line and headers directly into `out`
/// (zero intermediate `String` heap allocation).
pub fn write_response_headers_into(
    out: &mut Vec<u8>,
    opts: &ResponseOptions<'_>,
    body_len: usize,
) {
    out.clear();
    if out.capacity() < 256 {
        out.reserve(256 - out.capacity());
    }
    let mut w = VecFmtWriter(out);
    let _ = write!(w, "HTTP/1.1 {}\r\n", opts.status);
    if let Some(ct) = opts.content_type {
        let _ = write!(w, "Content-Type: {ct}\r\n");
    }
    if !opts.omit_content_length {
        let _ = write!(w, "Content-Length: {body_len}\r\n");
    }
    if opts.accept_ranges {
        let _ = w.write_str("Accept-Ranges: bytes\r\n");
    }
    if let Some((span, total)) = opts.content_range {
        match span {
            Some((start, end)) => {
                let _ = write!(w, "Content-Range: bytes {start}-{end}/{total}\r\n");
            }
            None => {
                let _ = write!(w, "Content-Range: bytes */{total}\r\n");
            }
        }
    }
    if let Some(etag) = opts.etag {
        let _ = write!(w, "ETag: {etag}\r\n");
    }
    if !opts.extra_headers.is_empty() {
        let _ = w.write_str(opts.extra_headers);
    }
    if opts.keep_alive {
        let _ = write!(
            w,
            "Connection: keep-alive\r\nKeep-Alive: timeout={}, max={}\r\n",
            KEEPALIVE_TIMEOUT_SECS, MAX_KEEPALIVE_REQUESTS
        );
    } else {
        let _ = w.write_str("Connection: close\r\n");
    }
    let _ = write!(w, "Server: {SERVER_HEADER}\r\n\r\n");
}

/// Write a complete HTTP/1.1 response (status line, headers, and optional body) into `out`
/// as a single contiguous byte buffer so callers transmit headers+body in one coalesced write.
pub fn write_response_into(out: &mut Vec<u8>, opts: &ResponseOptions<'_>, body: &[u8]) {
    let total_reserve = 256 + if opts.omit_body { 0 } else { body.len() };
    if out.capacity() < total_reserve {
        out.reserve(total_reserve - out.capacity());
    }
    write_response_headers_into(out, opts, body.len());
    if !opts.omit_body {
        out.extend_from_slice(body);
    }
}

pub fn write_simple_response_into(
    out: &mut Vec<u8>,
    status: &'static str,
    content_type: &'static str,
    body: &[u8],
    extra_headers: &'static str,
    keep_alive: bool,
    omit_body: bool,
) -> &'static str {
    write_response_into(
        out,
        &ResponseOptions {
            status,
            content_type: Some(content_type),
            etag: None,
            accept_ranges: false,
            content_range: None,
            extra_headers,
            keep_alive,
            omit_body,
            omit_content_length: false,
        },
        body,
    );
    status
}

/// Writes only the HTTP/1.1 headers for a borrowed entity into `out` and returns
/// `(status, optional_borrowed_body_slice)` so callers can perform zero-copy vectored
/// writes (`write_all_pair(&wbuf, body)`) straight into the network `BufferSlab`.
#[allow(dead_code)]
pub fn write_entity_response_split<'a>(
    out: &mut Vec<u8>,
    req: &ParsedRequest,
    content_type: &'static str,
    data: &'a [u8],
    precomputed_etag: Option<&str>,
    keep_alive: bool,
) -> (&'static str, Option<&'a [u8]>) {
    let omit_body = req.method == HttpMethod::Head;
    let computed;
    let etag: &str = match precomputed_etag {
        Some(tag) => tag,
        None => {
            computed = compute_etag(data);
            &computed
        }
    };

    if let Some(ref inm) = req.if_none_match
        && etag_matches_if_none_match(etag, inm)
    {
        write_response_headers_into(
            out,
            &ResponseOptions {
                status: "304 Not Modified",
                content_type: None,
                etag: Some(etag),
                accept_ranges: false,
                content_range: None,
                extra_headers: "",
                keep_alive,
                omit_body: true,
                omit_content_length: true,
            },
            0,
        );
        return ("304 Not Modified", None);
    }

    if let Some(ref range_hdr) = req.range {
        match parse_byte_range(range_hdr, data.len()) {
            RangeResult::Satisfiable(ByteRange { start, end }) => {
                let slice = &data[start..=end];
                write_response_headers_into(
                    out,
                    &ResponseOptions {
                        status: "206 Partial Content",
                        content_type: Some(content_type),
                        etag: Some(etag),
                        accept_ranges: true,
                        content_range: Some((Some((start, end)), data.len())),
                        extra_headers: "",
                        keep_alive,
                        omit_body,
                        omit_content_length: false,
                    },
                    slice.len(),
                );
                return ("206 Partial Content", if omit_body { None } else { Some(slice) });
            }
            RangeResult::Unsatisfiable => {
                let msg = b"416 Range Not Satisfiable\n";
                write_response_into(
                    out,
                    &ResponseOptions {
                        status: "416 Range Not Satisfiable",
                        content_type: Some("text/plain"),
                        etag: None,
                        accept_ranges: false,
                        content_range: Some((None, data.len())),
                        extra_headers: "",
                        keep_alive,
                        omit_body,
                        omit_content_length: false,
                    },
                    msg,
                );
                return ("416 Range Not Satisfiable", None);
            }
            RangeResult::Invalid => {}
        }
    }

    write_response_headers_into(
        out,
        &ResponseOptions {
            status: "200 OK",
            content_type: Some(content_type),
            etag: Some(etag),
            accept_ranges: true,
            content_range: None,
            extra_headers: "",
            keep_alive,
            omit_body,
            omit_content_length: false,
        },
        data.len(),
    );
    ("200 OK", if omit_body { None } else { Some(data) })
}

/// Write a `GET`/`HEAD` entity response with full `ETag`/`If-None-Match` (`304`) and `Range` (`206`/`416`)
/// handling directly into `out`.
pub fn write_entity_response_into(
    out: &mut Vec<u8>,
    req: &ParsedRequest,
    content_type: &'static str,
    data: &[u8],
    precomputed_etag: Option<&str>,
    keep_alive: bool,
) -> &'static str {
    let omit_body = req.method == HttpMethod::Head;
    let computed;
    let etag: &str = match precomputed_etag {
        Some(tag) => tag,
        None => {
            computed = compute_etag(data);
            &computed
        }
    };

    if let Some(ref inm) = req.if_none_match
        && etag_matches_if_none_match(etag, inm)
    {
        write_response_into(
            out,
            &ResponseOptions {
                status: "304 Not Modified",
                content_type: None,
                etag: Some(etag),
                accept_ranges: false,
                content_range: None,
                extra_headers: "",
                keep_alive,
                omit_body: true,
                omit_content_length: true,
            },
            &[],
        );
        return "304 Not Modified";
    }

    if let Some(ref range_hdr) = req.range {
        match parse_byte_range(range_hdr, data.len()) {
            RangeResult::Satisfiable(ByteRange { start, end }) => {
                write_response_into(
                    out,
                    &ResponseOptions {
                        status: "206 Partial Content",
                        content_type: Some(content_type),
                        etag: Some(etag),
                        accept_ranges: true,
                        content_range: Some((Some((start, end)), data.len())),
                        extra_headers: "",
                        keep_alive,
                        omit_body,
                        omit_content_length: false,
                    },
                    &data[start..=end],
                );
                return "206 Partial Content";
            }
            RangeResult::Unsatisfiable => {
                let msg = b"416 Range Not Satisfiable\n";
                write_response_into(
                    out,
                    &ResponseOptions {
                        status: "416 Range Not Satisfiable",
                        content_type: Some("text/plain"),
                        etag: None,
                        accept_ranges: false,
                        content_range: Some((None, data.len())),
                        extra_headers: "",
                        keep_alive,
                        omit_body,
                        omit_content_length: false,
                    },
                    msg,
                );
                return "416 Range Not Satisfiable";
            }
            RangeResult::Invalid => {}
        }
    }

    write_response_into(
        out,
        &ResponseOptions {
            status: "200 OK",
            content_type: Some(content_type),
            etag: Some(etag),
            accept_ranges: true,
            content_range: None,
            extra_headers: "",
            keep_alive,
            omit_body,
            omit_content_length: false,
        },
        data,
    );
    "200 OK"
}

// ---------------------------------------------------------------------------
// Deterministic 16 KiB benchmark payload & path/MIME/HTML helpers
// ---------------------------------------------------------------------------

pub fn build_bench_16k_payload() -> Vec<u8> {
    const LINE: &[u8] = b"0123456789abcdef-cairn-http-1.1-benchmark-payload-block-64bytes\n";
    let mut out = Vec::with_capacity(BENCH_16K_SIZE);
    while out.len() + LINE.len() <= BENCH_16K_SIZE {
        out.extend_from_slice(LINE);
    }
    while out.len() < BENCH_16K_SIZE {
        out.push(b'X');
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn percent_decode(raw: &str) -> Option<String> {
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

pub fn is_safe_path(path: &str) -> bool {
    if path.contains('\0') || path.contains('\r') || path.contains('\n') || path.contains('\\') {
        return false;
    }
    !path.split('/').any(|seg| seg == "..")
}

#[allow(dead_code)]
pub fn join_root_path(root: &str, url_path: &str) -> String {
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

pub fn mime_type_for_path(path: &str) -> &'static str {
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

pub fn html_escape(input: &str) -> String {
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

pub fn format_human_size(bytes: u64) -> String {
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
