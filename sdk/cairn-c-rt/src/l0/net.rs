//! Full `cairn::std::net` Layer-0 C ABI bridge (DNS, TCP, UDP, HTTP/HTTPS).

use core::ffi::{CStr, c_char};
use core::slice;

use cairn_abi::errno;

use crate::RUNTIME;

use super::{OutWriter, ptr_len_to_str};

#[inline]
fn parse_ipv4_literal(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let a = parts.next()?.parse::<u8>().ok()?;
    let b = parts.next()?.parse::<u8>().ok()?;
    let c = parts.next()?.parse::<u8>().ok()?;
    let d = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

/// Resolves `host` (or dotted-quad IPv4 literal) to a 4-byte IPv4 address written into `out_ip4`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_net_resolve(
    host_ptr: *const c_char,
    host_len: usize,
    out_ip4: *mut u8,
) -> i64 {
    if host_len == 0 || out_ip4.is_null() {
        return errno::ERR_INVAL;
    }
    let Ok(host) = (unsafe { ptr_len_to_str(host_ptr, host_len) }) else {
        return errno::ERR_INVAL;
    };
    if let Some(ip) = parse_ipv4_literal(host) {
        unsafe {
            core::ptr::copy_nonoverlapping(ip.as_ptr(), out_ip4, 4);
        }
        return errno::OK;
    }
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_dns_resolve(state.rt.sys(), host) {
            Ok(ip) => {
                unsafe {
                    core::ptr::copy_nonoverlapping(ip.as_ptr(), out_ip4, 4);
                }
                errno::OK
            }
            Err(e) => e,
        }
    })
}

/// Opens an outbound TCP connection to `(ip4[0..4], port)`.
///
/// Returns the non-negative `conn_id` on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_tcp_connect(ip4: *const u8, port: u16) -> i64 {
    if ip4.is_null() {
        return errno::ERR_INVAL;
    }
    let mut ip = [0u8; 4];
    unsafe {
        core::ptr::copy_nonoverlapping(ip4, ip.as_mut_ptr(), 4);
    }
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_connect(state.rt.sys(), ip, port) {
            Ok(conn_id) => conn_id as i64,
            Err(e) => e,
        }
    })
}

/// Binds a TCP listener on local `port`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_tcp_listen(port: u16) -> i64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_listen(state.rt.sys(), port) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Accepts one incoming TCP connection on `port` (polling up to `max_polls` ticks).
///
/// Writes peer IPv4 to `out_peer_ip4` (if non-null) and peer port to `out_peer_port`
/// (if non-null). Returns the non-negative `conn_id` on success, `CAIRN_ERR_AGAIN` if no
/// connection arrived, or another negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_tcp_accept(
    port: u16,
    max_polls: u32,
    out_peer_ip4: *mut u8,
    out_peer_port: *mut u16,
) -> i64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_accept(state.rt.sys(), port, max_polls) {
            Ok((conn_id, peer_ip, peer_port)) => {
                if !out_peer_ip4.is_null() {
                    unsafe {
                        core::ptr::copy_nonoverlapping(peer_ip.as_ptr(), out_peer_ip4, 4);
                    }
                }
                if !out_peer_port.is_null() {
                    unsafe {
                        out_peer_port.write(peer_port);
                    }
                }
                conn_id as i64
            }
            Err(e) => e,
        }
    })
}

/// Receives up to `out_cap` bytes from TCP connection `conn_id` into `out_buf`.
///
/// Returns bytes read (`>= 0`, `0` on EOF) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_tcp_read(conn_id: u32, out_buf: *mut u8, out_cap: usize) -> i64 {
    if out_cap == 0 {
        return 0;
    }
    if out_buf.is_null() {
        return errno::ERR_INVAL;
    }
    let out = unsafe { slice::from_raw_parts_mut(out_buf, out_cap) };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_recv(state.rt.sys(), conn_id, out) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    })
}

/// Sends up to `data_len` bytes from `data_ptr` on TCP connection `conn_id`.
///
/// Returns bytes sent (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_tcp_write(
    conn_id: u32,
    data_ptr: *const u8,
    data_len: usize,
) -> i64 {
    if data_len == 0 {
        return 0;
    }
    if data_ptr.is_null() {
        return errno::ERR_INVAL;
    }
    let data = unsafe { slice::from_raw_parts(data_ptr, data_len) };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_send(state.rt.sys(), conn_id, data) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    })
}

/// Closes TCP connection `conn_id`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_tcp_close(conn_id: u32) -> i64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_close(state.rt.sys(), conn_id) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Sends a UDP datagram of `data_len` bytes to `(dst_ip4[0..4], dst_port)` from `src_port`.
///
/// Returns bytes sent (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_udp_send(
    dst_ip4: *const u8,
    dst_port: u16,
    src_port: u16,
    data_ptr: *const u8,
    data_len: usize,
) -> i64 {
    if dst_ip4.is_null() || (data_len > 0 && data_ptr.is_null()) {
        return errno::ERR_INVAL;
    }
    let mut dst_ip = [0u8; 4];
    unsafe {
        core::ptr::copy_nonoverlapping(dst_ip4, dst_ip.as_mut_ptr(), 4);
    }
    let data = if data_len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(data_ptr, data_len) }
    };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_udp_send(state.rt.sys(), dst_ip, dst_port, src_port, data) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    })
}

/// Receives a UDP datagram on `local_port` into `out_buf[0..out_cap]`.
///
/// Writes source IPv4 to `out_src_ip4` (if non-null) and source port to `out_src_port`
/// (if non-null). Returns payload bytes received (`>= 0`), `CAIRN_ERR_AGAIN` if no
/// packet is pending, or another negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_udp_recv(
    local_port: u16,
    out_buf: *mut u8,
    out_cap: usize,
    out_src_ip4: *mut u8,
    out_src_port: *mut u16,
) -> i64 {
    if out_cap == 0 || out_buf.is_null() {
        return errno::ERR_INVAL;
    }
    let out = unsafe { slice::from_raw_parts_mut(out_buf, out_cap) };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_udp_recv(state.rt.sys(), local_port, out) {
            Ok((n, src_ip, src_port)) => {
                if !out_src_ip4.is_null() {
                    unsafe {
                        core::ptr::copy_nonoverlapping(src_ip.as_ptr(), out_src_ip4, 4);
                    }
                }
                if !out_src_port.is_null() {
                    unsafe {
                        out_src_port.write(src_port);
                    }
                }
                n as i64
            }
            Err(e) => e,
        }
    })
}

fn parse_u16_ascii(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (b - b'0') as u32;
        if acc > u16::MAX as u32 {
            return None;
        }
    }
    Some(acc as u16)
}

/// Parses an `http://host[:port][/path]` URL into `(host, port, path)` for fallback HTTP/1.0 GET.
pub(super) fn parse_http_url(url: &str) -> Option<(&str, u16, &str)> {
    let bytes = url.as_bytes();
    if bytes.len() <= 7 || &bytes[..7] != b"http://" {
        return None;
    }
    let rest_bytes = &bytes[7..];
    let (auth_bytes, path_bytes) = match rest_bytes.iter().position(|&b| b == b'/') {
        Some(idx) => (&rest_bytes[..idx], &rest_bytes[idx..]),
        None => (rest_bytes, &b"/"[..]),
    };
    if auth_bytes.is_empty() {
        return None;
    }
    let (host_bytes, port) = match auth_bytes.iter().rposition(|&b| b == b':') {
        Some(idx) if idx > 0 => {
            let port = parse_u16_ascii(&auth_bytes[idx + 1..])?;
            (&auth_bytes[..idx], port)
        }
        _ => (auth_bytes, 80u16),
    };
    if host_bytes.is_empty() {
        return None;
    }
    // SAFETY: `url` is valid UTF-8 and we split only on ASCII bytes (`"http://"`, `'/'`, `':'`).
    let host = unsafe { core::str::from_utf8_unchecked(host_bytes) };
    let path = unsafe { core::str::from_utf8_unchecked(path_bytes) };
    Some((host, port, path))
}

/// Performs an HTTP or HTTPS (TLS 1.3) GET request for `url` into `out_buf[0..out_cap]`.
///
/// Uses the attached direct `net-svc` ring (`HTTP_GET` + `HTTP_READ_CHUNK`, supporting both
/// `http://` and `https://` with optional `insecure != 0` TLS verification opt-out) when
/// available, and falls back to plain HTTP/1.0 over `cairn.proc.v1` TCP for `http://` URLs.
/// Returns total response bytes written (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_net_http_get(
    url: *const c_char,
    insecure: u32,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if url.is_null() || out_buf.is_null() || out_cap == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(url_str) = (unsafe { CStr::from_ptr(url).to_str() }) else {
        return errno::ERR_INVAL;
    };
    let url_bytes = url_str.as_bytes();
    let is_https = url_bytes.len() > 8 && &url_bytes[..8] == b"https://";
    let is_http = url_bytes.len() > 7 && &url_bytes[..7] == b"http://";
    if !is_https && !is_http {
        return errno::ERR_INVAL;
    }
    let out = unsafe { slice::from_raw_parts_mut(out_buf, out_cap) };

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        if let Some(net) = state.net_direct.as_mut() {
            return match net.http_get_opts_into(
                state.rt.sys(),
                url_str,
                None,
                is_https,
                insecure != 0,
                out,
            ) {
                Ok(n) => n as i64,
                Err(e) => e,
            };
        }
        if is_https {
            return errno::ERR_NOSYS;
        }
        let Some((host, port, path)) = parse_http_url(url_str) else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        let ip = match parse_ipv4_literal(host) {
            Some(ip) => ip,
            None => match pc.net_dns_resolve(state.rt.sys(), host) {
                Ok(ip) => ip,
                Err(e) => return e,
            },
        };
        let conn_id = match pc.net_tcp_connect(state.rt.sys(), ip, port) {
            Ok(id) => id,
            Err(e) => return e,
        };
        let mut req = [0u8; 1024];
        let mut w = OutWriter::new(Some(&mut req));
        w.push_str("GET ");
        w.push_str(path);
        w.push_str(" HTTP/1.0\r\nHost: ");
        w.push_str(host);
        w.push_str("\r\nUser-Agent: cairn-micropython/1.0\r\nConnection: close\r\n\r\n");
        if w.overflowed {
            let _ = pc.net_tcp_close(state.rt.sys(), conn_id);
            return errno::ERR_OVERFLOW;
        }
        let req_len = w.total;
        let mut sent = 0usize;
        while sent < req_len {
            match pc.net_tcp_send(state.rt.sys(), conn_id, &req[sent..req_len]) {
                Ok(0) => {
                    let _ = pc.net_tcp_close(state.rt.sys(), conn_id);
                    return errno::ERR_INVAL;
                }
                Ok(n) => sent += n,
                Err(e) => {
                    let _ = pc.net_tcp_close(state.rt.sys(), conn_id);
                    return e;
                }
            }
        }
        let mut total = 0usize;
        while total < out.len() {
            match pc.net_tcp_recv(state.rt.sys(), conn_id, &mut out[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e == errno::ERR_AGAIN => {
                    state.rt.sleep_ms(1);
                }
                Err(e) => {
                    let _ = pc.net_tcp_close(state.rt.sys(), conn_id);
                    return if total > 0 { total as i64 } else { e };
                }
            }
        }
        let _ = pc.net_tcp_close(state.rt.sys(), conn_id);
        total as i64
    })
}

/// Alias for [`cairn_tcp_connect`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_net_tcp_connect(ip4: *const u8, port: u16) -> i64 {
    unsafe { cairn_tcp_connect(ip4, port) }
}

/// Alias for [`cairn_tcp_listen`].
#[unsafe(no_mangle)]
pub extern "C" fn cairn_net_tcp_listen(port: u16) -> i64 {
    cairn_tcp_listen(port)
}

/// Alias for [`cairn_tcp_accept`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_net_tcp_accept(
    port: u16,
    max_polls: u32,
    out_peer_ip4: *mut u8,
    out_peer_port: *mut u16,
) -> i64 {
    unsafe { cairn_tcp_accept(port, max_polls, out_peer_ip4, out_peer_port) }
}

/// Alias for [`cairn_tcp_write`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_net_tcp_send(
    conn_id: u32,
    data_ptr: *const u8,
    data_len: usize,
) -> i64 {
    unsafe { cairn_tcp_write(conn_id, data_ptr, data_len) }
}

/// Alias for [`cairn_tcp_read`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_net_tcp_recv(
    conn_id: u32,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    unsafe { cairn_tcp_read(conn_id, out_buf, out_cap) }
}

/// Alias for [`cairn_tcp_close`].
#[unsafe(no_mangle)]
pub extern "C" fn cairn_net_tcp_close(conn_id: u32) -> i64 {
    cairn_tcp_close(conn_id)
}
