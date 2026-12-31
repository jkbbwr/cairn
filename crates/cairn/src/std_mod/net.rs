use alloc::vec::Vec;
use core::fmt;

use cairn_net::tls::{Tls13Client, TlsState, TlsVerifyMode};

use crate::error::{Error, Result};
use crate::rt::{open_vcore_net_channel, try_with_runtime, with_net_direct};

/// Open a dedicated direct 32 KiB `net-svc` channel for the calling worker VCore so
/// multi-VCore networking runs lock-free in parallel without contending on VCore 0 or `GLOBAL_RT`.
#[inline]
pub fn open_worker_channel() -> Result<()> {
    open_vcore_net_channel()
}

pub(crate) fn tls_entropy(hostname: &str, port: u16) -> ([u8; 32], [u8; 32]) {
    let mut raw = [0u8; 64];
    crate::std::random::fill_bytes(&mut raw);

    let mut h1 = cairn_crypto::Sha256::new();
    h1.update(b"cairn-tls13-client-random");
    h1.update(&raw[..32]);
    h1.update(&port.to_le_bytes());
    h1.update(hostname.as_bytes());
    let client_random = h1.finalize();

    let mut h2 = cairn_crypto::Sha256::new();
    h2.update(b"cairn-tls13-x25519-ephemeral");
    h2.update(&raw[32..64]);
    h2.update(&port.to_le_bytes());
    h2.update(hostname.as_bytes());
    let ephemeral_secret = h2.finalize();

    (client_random, ephemeral_secret)
}

/// An IPv4 address (`a.b.c.d`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Ipv4Addr(pub [u8; 4]);

impl Ipv4Addr {
    pub const LOCALHOST: Self = Self([127, 0, 0, 1]);
    pub const UNSPECIFIED: Self = Self([0, 0, 0, 0]);

    #[inline]
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }

    #[inline]
    pub const fn octets(self) -> [u8; 4] {
        self.0
    }

    /// Parse a dotted-quad IPv4 literal (`"10.0.2.15"`).
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = s.split('.');
        let a = parts.next()?.parse::<u8>().ok()?;
        let b = parts.next()?.parse::<u8>().ok()?;
        let c = parts.next()?.parse::<u8>().ok()?;
        let d = parts.next()?.parse::<u8>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self([a, b, c, d]))
    }
}

impl fmt::Display for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

/// Resolve a hostname (or IPv4 literal) to an [`Ipv4Addr`] via DNS.
pub fn resolve(hostname: &str) -> Result<Ipv4Addr> {
    if let Some(ip) = Ipv4Addr::parse(hostname) {
        return Ok(ip);
    }
    if let Some(res) = with_net_direct(|net, sys| net.dns_resolve(sys, hostname, None)) {
        return Ok(Ipv4Addr(res?));
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        Ok(Ipv4Addr(proc.net_dns_resolve(&mut rt.sys, hostname)?))
    })
}

/// A connected TCP stream backed by Cairn's out-of-process network service.
#[derive(Debug)]
pub struct TcpStream {
    conn_id: u32,
    closed: bool,
}

impl TcpStream {
    /// Returns the underlying `net-svc` connection handle ID (used by the async readiness reactor).
    #[inline]
    pub const fn conn_id(&self) -> u32 {
        self.conn_id
    }

    /// Open an outbound TCP connection to `(addr, port)`.
    pub fn connect(addr: Ipv4Addr, port: u16) -> Result<Self> {
        let conn_id = if let Some(res) =
            with_net_direct(|net, sys| net.tcp_connect(sys, addr.0, port, 200_000))
        {
            res?
        } else {
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                Ok(proc.net_tcp_connect(&mut rt.sys, addr.0, port)?)
            })?
        };
        Ok(Self {
            conn_id,
            closed: false,
        })
    }

    /// Read up to `buf.len()` bytes from the stream (`Ok(0)` indicates EOF).
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.closed {
            return Ok(0);
        }
        if let Some(res) = with_net_direct(|net, sys| net.tcp_recv(sys, self.conn_id, 0, buf)) {
            return match res {
                Err(cairn_abi::errno::ERR_TIMEOUT) => Err(Error::Errno(cairn_abi::errno::ERR_AGAIN)),
                other => Ok(other?),
            };
        }
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            Ok(proc.net_tcp_recv(&mut rt.sys, self.conn_id, buf)?)
        })
    }

    /// Attempt a non-blocking / short-poll read from the stream (`ERR_AGAIN` when idle).
    #[inline]
    pub fn try_read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.read(buf)
    }

    /// Write bytes to the stream, returning the number of bytes sent.
    pub fn write(&mut self, buf: &[u8]) -> Result<usize> {
        if self.closed {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        if let Some(res) = with_net_direct(|net, sys| net.tcp_send(sys, self.conn_id, buf)) {
            return Ok(res?);
        }
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            Ok(proc.net_tcp_send(&mut rt.sys, self.conn_id, buf)?)
        })
    }

    /// Write two slices (`head` followed by `tail`) in a single direct `net-svc` slab RPC
    /// when `head.len() + tail.len() <= slab.slot_size()`, avoiding intermediate concatenation.
    pub fn write_pair(&mut self, head: &[u8], tail: &[u8]) -> Result<usize> {
        if self.closed {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        if let Some(res) =
            with_net_direct(|net, sys| net.tcp_send_pair(sys, self.conn_id, head, tail))
        {
            return Ok(res?);
        }
        let sent_head = self.write(head)?;
        if sent_head < head.len() || tail.is_empty() {
            return Ok(sent_head);
        }
        let sent_tail = self.write(tail)?;
        Ok(sent_head + sent_tail)
    }

    /// Write the entire buffer to the stream across as many chunks as needed.
    pub fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = self.write(buf)?;
            if n == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_AGAIN));
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    /// Close the TCP stream explicitly.
    pub fn close(mut self) -> Result<()> {
        self.close_inner()
    }

    fn close_inner(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if let Some(res) = with_net_direct(|net, sys| net.tcp_close(sys, self.conn_id)) {
            return Ok(res?);
        }
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            Ok(proc.net_tcp_close(&mut rt.sys, self.conn_id)?)
        })
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let _ = self.close_inner();
    }
}

/// A TCP socket server listening for incoming connections on a local port.
#[derive(Debug)]
pub struct TcpListener {
    port: u16,
}

impl TcpListener {
    /// Bind and start listening for incoming TCP connections on `port`.
    pub fn bind(port: u16) -> Result<Self> {
        if let Some(res) = with_net_direct(|net, sys| net.tcp_listen(sys, port)) {
            res?;
            return Ok(Self { port });
        }
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            proc.net_tcp_listen(&mut rt.sys, port)?;
            Ok(Self { port })
        })
    }

    /// Local port this listener is bound to.
    #[inline]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Accept one incoming TCP connection (polling up to `max_polls` ticks).
    /// Returns `(stream, peer_ip, peer_port)` or `Err(ERR_AGAIN)` if none arrived.
    pub fn accept_timeout(&self, max_polls: u32) -> Result<(TcpStream, Ipv4Addr, u16)> {
        let (conn_id, ip, peer_port) = if let Some(res) =
            with_net_direct(|net, sys| net.tcp_accept(sys, self.port, max_polls))
        {
            match res? {
                Some(acc) => (acc.conn_id, acc.peer_ip, acc.peer_port),
                None => return Err(Error::Errno(cairn_abi::errno::ERR_AGAIN)),
            }
        } else {
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                Ok(proc.net_tcp_accept(&mut rt.sys, self.port, max_polls)?)
            })?
        };
        Ok((
            TcpStream {
                conn_id,
                closed: false,
            },
            Ipv4Addr(ip),
            peer_port,
        ))
    }

    /// Accept one incoming TCP connection with a default poll budget.
    pub fn accept(&self) -> Result<(TcpStream, Ipv4Addr, u16)> {
        self.accept_timeout(4_000)
    }
}

/// A UDP datagram socket bound to a local port.
#[derive(Debug)]
pub struct UdpSocket {
    local_port: u16,
}

impl UdpSocket {
    /// Create a UDP socket bound to `local_port`.
    #[inline]
    pub const fn bind(local_port: u16) -> Self {
        Self { local_port }
    }

    /// Send a UDP datagram to `(addr, port)`.
    pub fn send_to(&self, buf: &[u8], addr: Ipv4Addr, port: u16) -> Result<usize> {
        if let Some(res) =
            with_net_direct(|net, sys| net.udp_send(sys, addr.0, port, self.local_port, buf))
        {
            return Ok(res?);
        }
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            Ok(proc.net_udp_send(&mut rt.sys, addr.0, port, self.local_port, buf)?)
        })
    }

    /// Receive a UDP datagram into `buf`, returning `(len, src_ip, src_port)`.
    pub fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Ipv4Addr, u16)> {
        if let Some(res) =
            with_net_direct(|net, sys| net.udp_recv(sys, self.local_port, 50_000, buf))
        {
            return match res? {
                Some((ip, src_port, n)) => Ok((n, Ipv4Addr(ip), src_port)),
                None => Err(Error::Errno(cairn_abi::errno::ERR_AGAIN)),
            };
        }
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let (n, ip, src_port) = proc.net_udp_recv(&mut rt.sys, self.local_port, buf)?;
            Ok((n, Ipv4Addr(ip), src_port))
        })
    }
}

/// Strict-by-default TLS 1.3 stream (`cairn-net` + `cairn-crypto`) over [`TcpStream`].
pub struct TlsStream {
    stream: TcpStream,
    tls: Tls13Client,
    rx_buf: Vec<u8>,
    rx_pos: usize,
}

impl TlsStream {
    /// Resolve `hostname`, connect TCP on `port`, and complete a strictly verified TLS 1.3
    /// handshake using Cairn's embedded WebPKI root CA bundle (`cairn_crypto::default_root_ca_ders()`)
    /// and hardware RTC wall-clock time (`cairn::std::time::wall_clock_unix_secs()`).
    pub fn connect(hostname: &str, port: u16) -> Result<Self> {
        let roots = cairn_crypto::default_root_ca_ders();
        let now_unix_secs = crate::std::time::wall_clock_unix_secs();
        Self::connect_with_mode(
            hostname,
            port,
            TlsVerifyMode::Strict {
                root_cas_der: &roots,
                now_unix_secs,
            },
        )
    }

    /// Explicit opt-out constructor that skips X.509 certificate chain and `CertificateVerify`
    /// validation. Intended only for local or self-signed development endpoints.
    pub fn connect_insecure(hostname: &str, port: u16) -> Result<Self> {
        Self::connect_with_mode(hostname, port, TlsVerifyMode::InsecureNoVerify)
    }

    fn connect_with_mode(
        hostname: &str,
        port: u16,
        mode: TlsVerifyMode<'_>,
    ) -> Result<Self> {
        let ip = resolve(hostname)?;
        let mut stream = TcpStream::connect(ip, port)?;
        let (client_random, ephemeral_secret) = tls_entropy(hostname, port);
        let mut tls = Tls13Client::new_with_mode(hostname, client_random, ephemeral_secret, mode);

        let client_hello = tls.build_client_hello();
        stream.write_all(&client_hello)?;

        const MAX_HANDSHAKE_RETRIES: usize = 16_384;
        let mut wire = [0u8; 4096];
        let mut empty_retries = 0usize;
        while !tls.is_established() {
            let n = match stream.read(&mut wire) {
                Ok(n) => {
                    empty_retries = 0;
                    n
                }
                Err(Error::Errno(e))
                    if e == cairn_abi::errno::ERR_AGAIN
                        || e == cairn_abi::errno::ERR_TIMEOUT =>
                {
                    empty_retries += 1;
                    if empty_retries >= MAX_HANDSHAKE_RETRIES {
                        return Err(Error::Errno(cairn_abi::errno::ERR_TIMEOUT));
                    }
                    crate::std::thread::yield_now();
                    continue;
                }
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            if let Some(client_fin) = tls.process_server_bytes(&wire[..n])? {
                stream.write_all(&client_fin)?;
            }
        }

        Ok(Self {
            stream,
            tls,
            rx_buf: Vec::new(),
            rx_pos: 0,
        })
    }

    /// Return the negotiated TLS 1.3 cipher suite ID (e.g. `0x1303`, `0x1301`, or `0x1302`).
    #[inline]
    pub fn cipher_suite(&self) -> Option<u16> {
        self.tls.cipher_suite()
    }

    /// Read decrypted application bytes into `buf` (`Ok(0)` indicates clean EOF / `close_notify`).
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.rx_pos < self.rx_buf.len() {
            let avail = self.rx_buf.len() - self.rx_pos;
            let n = buf.len().min(avail);
            buf[..n].copy_from_slice(&self.rx_buf[self.rx_pos..self.rx_pos + n]);
            self.rx_pos += n;
            if self.rx_pos == self.rx_buf.len() {
                self.rx_buf.clear();
                self.rx_pos = 0;
            }
            return Ok(n);
        }
        if self.tls.state() == TlsState::Closed {
            return Ok(0);
        }

        // First drain any application bytes already buffered inside the TLS state machine
        // (e.g. records coalesced in the same TCP segment as `Finished` or a previous read).
        let (buffered_app, buffered_closed) = self.tls.process_app_bytes(&[])?;
        if !buffered_app.is_empty() {
            let take = buf.len().min(buffered_app.len());
            buf[..take].copy_from_slice(&buffered_app[..take]);
            if take < buffered_app.len() {
                self.rx_buf.extend_from_slice(&buffered_app[take..]);
            }
            return Ok(take);
        }
        if buffered_closed {
            return Ok(0);
        }

        let mut wire = [0u8; 4096];
        for _ in 0..4096 {
            let n = match self.stream.read(&mut wire) {
                Ok(n) => n,
                Err(Error::Errno(e))
                    if e == cairn_abi::errno::ERR_AGAIN
                        || e == cairn_abi::errno::ERR_TIMEOUT =>
                {
                    crate::std::thread::yield_now();
                    continue;
                }
                Err(e) => return Err(e),
            };
            if n == 0 {
                let (app, _closed) = self.tls.process_app_bytes(&[])?;
                if app.is_empty() {
                    return Ok(0);
                }
                let take = buf.len().min(app.len());
                buf[..take].copy_from_slice(&app[..take]);
                if take < app.len() {
                    self.rx_buf.extend_from_slice(&app[take..]);
                }
                return Ok(take);
            }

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
                return Ok(0);
            }
        }
        Err(Error::Errno(cairn_abi::errno::ERR_AGAIN))
    }

    /// Encrypt and transmit `buf` as TLS 1.3 application data record(s).
    pub fn write(&mut self, buf: &[u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let record = self.tls.encrypt_app_data(buf)?;
        self.stream.write_all(&record)?;
        Ok(buf.len())
    }

    /// Encrypt and transmit the entire `buf`.
    pub fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = self.write(buf)?;
            if n == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_AGAIN));
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    /// Send a TLS 1.3 `close_notify` alert and close the underlying [`TcpStream`].
    pub fn close(mut self) -> Result<()> {
        if self.tls.is_established()
            && let Ok(alert) = self.tls.build_close_notify()
        {
            let _ = self.stream.write_all(&alert);
        }
        self.stream.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_entropy_is_unique_and_connect_fails_cleanly_without_runtime() {
        let (r1, e1) = tls_entropy("example.com", 443);
        let (r2, e2) = tls_entropy("example.com", 443);
        assert_ne!(r1, [0u8; 32]);
        assert_ne!(e1, [0u8; 32]);
        assert_ne!(r1, e1);
        assert_ne!(r1, r2);
        assert_ne!(e1, e2);

        assert!(matches!(
            TlsStream::connect("example.com", 443),
            Err(Error::NotAvailable(_))
        ));
        assert!(matches!(
            TlsStream::connect_insecure("127.0.0.1", 8443),
            Err(Error::NotAvailable(_))
        ));
    }
}
