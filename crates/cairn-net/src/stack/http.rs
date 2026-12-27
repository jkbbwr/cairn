//! Dual-stack HTTP/HTTPS (TLS 1.3) client GET helpers and RFC 3986 URL parser
//! supporting bracketed IPv6 literals (`http://[::1]:8080/path`, `https://[2001:db8::1]/`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_abi::errno;

use crate::ipv6::Ipv6Addr;
use crate::proto::{IpAddr, Ipv4Addr};
use crate::virtio_net::NetDevice;

use super::NetStack;

/// Parsed HTTP or HTTPS URL supporting hostnames, IPv4 literals, and RFC 3986 bracketed
/// IPv6 literals (e.g. `http://[::1]:8080/path` or `https://[2001:db8::1]/`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedUrl<'a> {
    /// `true` for `https://`, `false` for `http://`.
    pub is_https: bool,
    /// Hostname or bare IP literal (without surrounding `[` `]` for IPv6).
    pub host: &'a str,
    /// Parsed IP literal if `host` was an IPv4 or bracketed IPv6 address.
    pub ip: Option<IpAddr>,
    /// TCP port (defaults to `80` for HTTP and `443` for HTTPS).
    pub port: u16,
    /// Request target path (defaults to `"/"` if absent).
    pub path: &'a str,
}

impl<'a> ParsedUrl<'a> {
    /// Formats the RFC 7230 `Host:` header value, adding `[...]` brackets around IPv6
    /// literals and including `:port` when non-default.
    pub fn host_header(&self) -> String {
        let default_port = if self.is_https { 443 } else { 80 };
        let is_v6 = matches!(self.ip, Some(IpAddr::V6(_))) || self.host.contains(':');
        match (is_v6, self.port == default_port) {
            (true, true) => format!("[{}]", self.host),
            (true, false) => format!("[{}]:{}", self.host, self.port),
            (false, true) => String::from(self.host),
            (false, false) => format!("{}:{}", self.host, self.port),
        }
    }
}

/// Parses an `http://` or `https://` URL, supporting hostnames, IPv4 literals, and
/// bracketed IPv6 literals (`http://[::1]:8080/path`, `https://[2001:db8::1]/`).
pub fn parse_url(url: &str) -> Result<ParsedUrl<'_>, i64> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(errno::ERR_INVAL);
    };

    if rest.is_empty() {
        return Err(errno::ERR_INVAL);
    }

    let default_port: u16 = if is_https { 443 } else { 80 };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() {
        return Err(errno::ERR_INVAL);
    }

    // Reject whitespace/control chars in authority or path (HTTP header injection guard).
    if authority.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || path.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(errno::ERR_INVAL);
    }

    let (host, ip, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open.find(']').ok_or(errno::ERR_INVAL)?;
        let v6_str = &after_open[..close_idx];
        let v6 = Ipv6Addr::parse(v6_str).ok_or(errno::ERR_INVAL)?;
        let tail = &after_open[close_idx + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(errno::ERR_INVAL);
        };
        (v6_str, Some(IpAddr::V6(v6.0)), port)
    } else {
        // Non-bracketed authority: at most one ':' separating host and port.
        let (host_str, port) = match authority.find(':') {
            Some(colon) => {
                let h = &authority[..colon];
                let p = &authority[colon + 1..];
                // Reject unbracketed IPv6 literals (multiple colons).
                if p.contains(':') {
                    return Err(errno::ERR_INVAL);
                }
                (h, parse_port(p)?)
            }
            None => (authority, default_port),
        };
        if host_str.is_empty() || host_str.contains('[') || host_str.contains(']') {
            return Err(errno::ERR_INVAL);
        }
        let ip = Ipv4Addr::parse(host_str).map(|v4| IpAddr::V4(v4.0));
        (host_str, ip, port)
    };

    Ok(ParsedUrl {
        is_https,
        host,
        ip,
        port,
        path,
    })
}

fn parse_port(s: &str) -> Result<u16, i64> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(errno::ERR_INVAL);
    }
    let val: u32 = s.parse().map_err(|_| errno::ERR_INVAL)?;
    if val == 0 || val > u16::MAX as u32 {
        return Err(errno::ERR_INVAL);
    }
    Ok(val as u16)
}

fn format_http_host_header(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') && Ipv6Addr::parse(host).is_some() {
        format!("[{host}]")
    } else {
        String::from(host)
    }
}

impl<D: NetDevice> NetStack<D> {
    /// Dual-stack HTTP/1.0 GET client helper over IPv4 or IPv6 TCP.
    pub fn http_get_ip(
        &mut self,
        dst_ip: IpAddr,
        port: u16,
        host: &str,
        path: &str,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let conn_id = self.tcp_connect_ip(dst_ip, port, max_polls, &mut yield_fn)?;
        let host_hdr = format_http_host_header(host);
        let req = format!(
            "GET {path} HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\nUser-Agent: CairnOS/0.1\r\n\r\n"
        );
        self.tcp_send(conn_id, req.as_bytes())?;

        let mut response = Vec::new();
        loop {
            match self.tcp_recv(conn_id, max_polls, &mut yield_fn) {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => response.extend_from_slice(&chunk),
                Err(errno::ERR_TIMEOUT) if !response.is_empty() => break,
                Err(err) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(err);
                }
            }
        }

        let _ = self.tcp_close(conn_id);
        Ok(response)
    }

    /// Convenience HTTP/1.0 GET client helper over IPv4 TCP.
    pub fn http_get(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        self.http_get_ip(IpAddr::V4(dst_ip.0), port, host, path, max_polls, yield_fn)
    }

    /// Convenience HTTP/1.0 GET client helper over IPv6 TCP.
    pub fn http_get_v6(
        &mut self,
        dst_ip: Ipv6Addr,
        port: u16,
        host: &str,
        path: &str,
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        self.http_get_ip(IpAddr::V6(dst_ip.0), port, host, path, max_polls, yield_fn)
    }

    /// Dual-stack authenticated HTTPS (TLS 1.3) GET client helper over IPv4 or IPv6 TCP.
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_verified_ip(
        &mut self,
        dst_ip: IpAddr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        verify: crate::tls::TlsVerifyMode<'_>,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let mut client_random = [0u8; 32];
        let mut ephemeral_secret = [0u8; 32];
        client_random.copy_from_slice(&entropy[0..32]);
        ephemeral_secret.copy_from_slice(&entropy[32..64]);
        self.mix_isn_entropy(&entropy);

        let conn_id = self.tcp_connect_ip(dst_ip, port, max_polls, &mut yield_fn)?;
        let mut tls =
            crate::tls::Tls13Client::new_with_mode(host, client_random, ephemeral_secret, verify);

        let ch = tls.build_client_hello();
        if let Err(e) = self.tcp_send(conn_id, &ch) {
            let _ = self.tcp_close(conn_id);
            return Err(e);
        }

        while !tls.is_established() {
            let chunk = match self.tcp_recv(conn_id, max_polls, &mut yield_fn) {
                Ok(c) if !c.is_empty() => c,
                Ok(_) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(errno::ERR_INVAL);
                }
                Err(e) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            };
            match tls.process_server_bytes(&chunk) {
                Ok(Some(client_fin)) => {
                    if let Err(e) = self.tcp_send(conn_id, &client_fin) {
                        let _ = self.tcp_close(conn_id);
                        return Err(e);
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            }
        }

        let host_hdr = format_http_host_header(host);
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\nUser-Agent: CairnOS/0.1\r\n\r\n"
        );
        let enc_req = match tls.encrypt_app_data(req.as_bytes()) {
            Ok(r) => r,
            Err(e) => {
                let _ = self.tcp_close(conn_id);
                return Err(e);
            }
        };
        if let Err(e) = self.tcp_send(conn_id, &enc_req) {
            let _ = self.tcp_close(conn_id);
            return Err(e);
        }

        let mut response = Vec::new();
        // Flush any app-data bytes that arrived coalesced with the final handshake flight.
        if let Ok((app, closed)) = tls.process_app_bytes(&[]) {
            let pending = tls.take_pending_tx();
            if !pending.is_empty() {
                if let Err(e) = self.tcp_send(conn_id, &pending) {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            }
            response.extend_from_slice(&app);
            if closed {
                if let Ok(cn) = tls.build_close_notify() {
                    let _ = self.tcp_send(conn_id, &cn);
                }
                let _ = self.tcp_close(conn_id);
                return Ok(response);
            }
        }

        loop {
            match self.tcp_recv(conn_id, max_polls, &mut yield_fn) {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => match tls.process_app_bytes(&chunk) {
                    Ok((app, closed)) => {
                        let pending = tls.take_pending_tx();
                        if !pending.is_empty() {
                            if let Err(e) = self.tcp_send(conn_id, &pending) {
                                let _ = self.tcp_close(conn_id);
                                return Err(e);
                            }
                        }
                        response.extend_from_slice(&app);
                        if closed {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = self.tcp_close(conn_id);
                        return Err(e);
                    }
                },
                Err(errno::ERR_TIMEOUT) if !response.is_empty() => break,
                Err(e) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            }
        }

        if tls.is_established() {
            if let Ok(cn) = tls.build_close_notify() {
                let _ = self.tcp_send(conn_id, &cn);
            }
        }
        let _ = self.tcp_close(conn_id);
        Ok(response)
    }

    /// Authenticated HTTPS (TLS 1.3 `TLS_CHACHA20_POLY1305_SHA256` / `TLS_AES_128_GCM_SHA256`
    /// + `x25519`) GET client helper over IPv4 TCP using explicit [`crate::tls::TlsVerifyMode`].
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_verified(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        verify: crate::tls::TlsVerifyMode<'_>,
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        self.https_get_verified_ip(
            IpAddr::V4(dst_ip.0),
            port,
            host,
            path,
            entropy,
            verify,
            max_polls,
            yield_fn,
        )
    }

    /// Authenticated HTTPS GET over IPv4 using Cairn's bundled WebPKI root CA store.
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_default_strict(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        now_unix_secs: u64,
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let root_cas = cairn_crypto::default_root_ca_ders();
        self.https_get_verified(
            dst_ip,
            port,
            host,
            path,
            entropy,
            crate::tls::TlsVerifyMode::Strict {
                root_cas_der: &root_cas,
                now_unix_secs,
            },
            max_polls,
            yield_fn,
        )
    }

    /// Explicit opt-out HTTPS GET over IPv4 using [`crate::tls::TlsVerifyMode::InsecureNoVerify`].
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_insecure(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        self.https_get_verified(
            dst_ip,
            port,
            host,
            path,
            entropy,
            crate::tls::TlsVerifyMode::InsecureNoVerify,
            max_polls,
            yield_fn,
        )
    }

    /// Explicit opt-out HTTPS GET over IPv6 using [`crate::tls::TlsVerifyMode::InsecureNoVerify`].
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_insecure_v6(
        &mut self,
        dst_ip: Ipv6Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        self.https_get_verified_ip(
            IpAddr::V6(dst_ip.0),
            port,
            host,
            path,
            entropy,
            crate::tls::TlsVerifyMode::InsecureNoVerify,
            max_polls,
            yield_fn,
        )
    }

    /// Strict-by-default HTTPS GET over IPv6 using Cairn's bundled WebPKI root CA store.
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_v6(
        &mut self,
        dst_ip: Ipv6Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let now_unix_secs = self.wall_clock_unix_secs;
        let root_cas = cairn_crypto::default_root_ca_ders();
        self.https_get_verified_ip(
            IpAddr::V6(dst_ip.0),
            port,
            host,
            path,
            entropy,
            crate::tls::TlsVerifyMode::Strict {
                root_cas_der: &root_cas,
                now_unix_secs,
            },
            max_polls,
            yield_fn,
        )
    }

    /// Strict-by-default HTTPS GET over IPv4 delegating to [`Self::https_get_default_strict`].
    #[allow(clippy::too_many_arguments)]
    pub fn https_get(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let now_unix_secs = self.wall_clock_unix_secs;
        self.https_get_default_strict(
            dst_ip,
            port,
            host,
            path,
            entropy,
            now_unix_secs,
            max_polls,
            yield_fn,
        )
    }
}
