//! Level-1 `#![no_std]` + `alloc` userspace POSIX IPv4 socket table (`AF_INET`).
//!
//! 100% userspace with `#![forbid(unsafe_code)]`: every socket `fd` lives in a
//! domain-local [`SocketTable`] backed by any [`PosixNetBackend`] implementation
//! (e.g., a Cairn userspace VirtIO-Net `NetStack` or [`LoopbackNetBackend`]).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::errno::{EAGAIN, EBADF, EINVAL, EMFILE, PosixResult};

/// Maximum number of simultaneously open sockets per [`SocketTable`].
pub const MAX_SOCKETS: usize = 64;

/// First file descriptor number allocated by [`SocketTable`] (reserves 0/1/2 for stdio).
const FIRST_SOCKET_FD: i32 = 3;

// Standard POSIX socket address families, types, and IP protocols.
pub const AF_INET: i32 = 2;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const IPPROTO_IP: i32 = 0;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;

// Standard POSIX socket error numbers.
pub const ENOTSOCK: i32 = 88;
pub const EDESTADDRREQ: i32 = 89;
pub const EPROTONOSUPPORT: i32 = 93;
pub const EOPNOTSUPP: i32 = 95;
pub const EAFNOSUPPORT: i32 = 97;
pub const EADDRINUSE: i32 = 98;
pub const EISCONN: i32 = 106;
pub const ENOTCONN: i32 = 107;
pub const ECONNREFUSED: i32 = 111;

/// IPv4 socket address (`sockaddr_in`: 4-byte IPv4 address + host-order UDP/TCP port).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SockAddrIn {
    pub ip: [u8; 4],
    pub port: u16,
}

impl SockAddrIn {
    #[inline]
    pub const fn new(ip: [u8; 4], port: u16) -> Self {
        Self { ip, port }
    }
}

/// Pluggable userspace transport backend for [`SocketTable`].
pub trait PosixNetBackend {
    /// Opens an outbound TCP stream connection to `dst`, returning a backend connection handle.
    fn tcp_connect(&mut self, dst: SockAddrIn) -> PosixResult<usize>;

    /// Transmits bytes on an established TCP connection handle.
    fn tcp_send(&mut self, handle: usize, data: &[u8]) -> PosixResult<usize>;

    /// Receives bytes from an established TCP connection handle (`Ok(0)` on peer EOF).
    fn tcp_recv(&mut self, handle: usize, out: &mut [u8]) -> PosixResult<usize>;

    /// Closes a TCP connection handle.
    fn tcp_close(&mut self, handle: usize) -> PosixResult<()>;

    /// Binds a local UDP port (if `local.port == 0`, allocates an ephemeral port) and
    /// returns the assigned local port number.
    fn udp_bind(&mut self, local: SockAddrIn) -> PosixResult<u16>;

    /// Sends a UDP datagram from `local_port` to `dst`.
    fn udp_sendto(&mut self, local_port: u16, dst: SockAddrIn, data: &[u8]) -> PosixResult<usize>;

    /// Receives a pending UDP datagram addressed to `local_port`, returning `(len, peer_addr)`.
    fn udp_recvfrom(&mut self, local_port: u16, out: &mut [u8])
    -> PosixResult<(usize, SockAddrIn)>;

    /// Releases a bound local UDP port.
    fn udp_unbind(&mut self, local_port: u16) -> PosixResult<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SocketKind {
    Stream,
    Dgram,
}

struct SocketEntry {
    kind: SocketKind,
    local_addr: Option<SockAddrIn>,
    peer_addr: Option<SockAddrIn>,
    tcp_handle: Option<usize>,
}

/// Per-domain Level-1 POSIX socket descriptor table.
pub struct SocketTable<B: PosixNetBackend> {
    backend: B,
    slots: [Option<SocketEntry>; MAX_SOCKETS],
}

impl<B: PosixNetBackend> SocketTable<B> {
    /// Creates an empty [`SocketTable`] backed by `backend`.
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            slots: [const { None }; MAX_SOCKETS],
        }
    }

    #[inline]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    #[inline]
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    fn slot_index(fd: i32) -> PosixResult<usize> {
        if fd < FIRST_SOCKET_FD {
            return Err(EBADF);
        }
        let idx = (fd - FIRST_SOCKET_FD) as usize;
        if idx >= MAX_SOCKETS {
            return Err(EBADF);
        }
        Ok(idx)
    }

    /// POSIX `socket(domain, type, protocol)`.
    pub fn socket(&mut self, domain: i32, ty: i32, proto: i32) -> PosixResult<i32> {
        if domain != AF_INET {
            return Err(EAFNOSUPPORT);
        }
        let kind = match (ty, proto) {
            (SOCK_STREAM, IPPROTO_IP | IPPROTO_TCP) => SocketKind::Stream,
            (SOCK_DGRAM, IPPROTO_IP | IPPROTO_UDP) => SocketKind::Dgram,
            (SOCK_STREAM | SOCK_DGRAM, _) => return Err(EPROTONOSUPPORT),
            _ => return Err(EINVAL),
        };

        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(SocketEntry {
                    kind,
                    local_addr: None,
                    peer_addr: None,
                    tcp_handle: None,
                });
                return Ok(FIRST_SOCKET_FD + idx as i32);
            }
        }
        Err(EMFILE)
    }

    /// POSIX `bind(fd, addr)`.
    pub fn bind(&mut self, fd: i32, addr: SockAddrIn) -> PosixResult<()> {
        let idx = Self::slot_index(fd)?;
        let entry = self.slots[idx].as_mut().ok_or(EBADF)?;
        if entry.local_addr.is_some() {
            return Err(EINVAL);
        }
        match entry.kind {
            SocketKind::Dgram => {
                let bound_port = self.backend.udp_bind(addr)?;
                entry.local_addr = Some(SockAddrIn::new(addr.ip, bound_port));
                Ok(())
            }
            SocketKind::Stream => {
                entry.local_addr = Some(addr);
                Ok(())
            }
        }
    }

    /// POSIX `connect(fd, addr)`.
    pub fn connect(&mut self, fd: i32, addr: SockAddrIn) -> PosixResult<()> {
        let idx = Self::slot_index(fd)?;
        let kind = self.slots[idx].as_ref().ok_or(EBADF)?.kind;

        match kind {
            SocketKind::Stream => {
                if self.slots[idx].as_ref().unwrap().tcp_handle.is_some() {
                    return Err(EISCONN);
                }
                let handle = self.backend.tcp_connect(addr)?;
                let entry = self.slots[idx].as_mut().unwrap();
                entry.tcp_handle = Some(handle);
                entry.peer_addr = Some(addr);
                Ok(())
            }
            SocketKind::Dgram => {
                // Auto-bind an ephemeral local port if unbound so recv() works immediately.
                if self.slots[idx].as_ref().unwrap().local_addr.is_none() {
                    let port = self.backend.udp_bind(SockAddrIn::new([0; 4], 0))?;
                    self.slots[idx].as_mut().unwrap().local_addr =
                        Some(SockAddrIn::new([0; 4], port));
                }
                self.slots[idx].as_mut().unwrap().peer_addr = Some(addr);
                Ok(())
            }
        }
    }

    /// POSIX `send(fd, data)`.
    pub fn send(&mut self, fd: i32, data: &[u8]) -> PosixResult<usize> {
        let idx = Self::slot_index(fd)?;
        let entry = self.slots[idx].as_ref().ok_or(EBADF)?;
        match entry.kind {
            SocketKind::Stream => {
                let handle = entry.tcp_handle.ok_or(ENOTCONN)?;
                self.backend.tcp_send(handle, data)
            }
            SocketKind::Dgram => {
                let peer = entry.peer_addr.ok_or(EDESTADDRREQ)?;
                self.sendto(fd, data, peer)
            }
        }
    }

    /// POSIX `recv(fd, out)`.
    pub fn recv(&mut self, fd: i32, out: &mut [u8]) -> PosixResult<usize> {
        let idx = Self::slot_index(fd)?;
        let entry = self.slots[idx].as_ref().ok_or(EBADF)?;
        match entry.kind {
            SocketKind::Stream => {
                let handle = entry.tcp_handle.ok_or(ENOTCONN)?;
                self.backend.tcp_recv(handle, out)
            }
            SocketKind::Dgram => {
                let local = entry.local_addr.ok_or(ENOTCONN)?;
                let (n, _) = self.backend.udp_recvfrom(local.port, out)?;
                Ok(n)
            }
        }
    }

    /// POSIX `sendto(fd, data, dst)`.
    pub fn sendto(&mut self, fd: i32, data: &[u8], dst: SockAddrIn) -> PosixResult<usize> {
        let idx = Self::slot_index(fd)?;
        let kind = self.slots[idx].as_ref().ok_or(EBADF)?.kind;
        match kind {
            SocketKind::Dgram => {
                let local_port = match self.slots[idx].as_ref().unwrap().local_addr {
                    Some(a) => a.port,
                    None => {
                        let port = self.backend.udp_bind(SockAddrIn::new([0; 4], 0))?;
                        self.slots[idx].as_mut().unwrap().local_addr =
                            Some(SockAddrIn::new([0; 4], port));
                        port
                    }
                };
                self.backend.udp_sendto(local_port, dst, data)
            }
            SocketKind::Stream => {
                let handle = self.slots[idx]
                    .as_ref()
                    .unwrap()
                    .tcp_handle
                    .ok_or(ENOTCONN)?;
                self.backend.tcp_send(handle, data)
            }
        }
    }

    /// POSIX `recvfrom(fd, out)`.
    pub fn recvfrom(&mut self, fd: i32, out: &mut [u8]) -> PosixResult<(usize, SockAddrIn)> {
        let idx = Self::slot_index(fd)?;
        let entry = self.slots[idx].as_ref().ok_or(EBADF)?;
        match entry.kind {
            SocketKind::Dgram => {
                let local = entry.local_addr.ok_or(EINVAL)?;
                self.backend.udp_recvfrom(local.port, out)
            }
            SocketKind::Stream => {
                let handle = entry.tcp_handle.ok_or(ENOTCONN)?;
                let peer = entry.peer_addr.ok_or(ENOTCONN)?;
                let n = self.backend.tcp_recv(handle, out)?;
                Ok((n, peer))
            }
        }
    }

    /// POSIX `close(fd)`.
    pub fn close(&mut self, fd: i32) -> PosixResult<()> {
        let idx = Self::slot_index(fd)?;
        let entry = self.slots[idx].take().ok_or(EBADF)?;
        match entry.kind {
            SocketKind::Stream => {
                if let Some(handle) = entry.tcp_handle {
                    self.backend.tcp_close(handle)?;
                }
            }
            SocketKind::Dgram => {
                if let Some(local) = entry.local_addr {
                    self.backend.udp_unbind(local.port)?;
                }
            }
        }
        Ok(())
    }

    /// Returns the local bound address of `fd`, if any.
    pub fn local_addr(&self, fd: i32) -> PosixResult<Option<SockAddrIn>> {
        let idx = Self::slot_index(fd)?;
        Ok(self.slots[idx].as_ref().ok_or(EBADF)?.local_addr)
    }

    /// Returns the connected peer address of `fd`, if any.
    pub fn peer_addr(&self, fd: i32) -> PosixResult<Option<SockAddrIn>> {
        let idx = Self::slot_index(fd)?;
        Ok(self.slots[idx].as_ref().ok_or(EBADF)?.peer_addr)
    }
}

struct LoopbackUdpPort {
    port: u16,
    ip: [u8; 4],
    inbox: VecDeque<(SockAddrIn, Vec<u8>)>,
}

struct LoopbackTcpConn {
    dst: SockAddrIn,
    echo: bool,
    c2s: VecDeque<u8>,
    s2c: VecDeque<u8>,
    client_closed: bool,
    server_closed: bool,
}

/// Pure-Rust in-memory loopback [`PosixNetBackend`] for deterministic host & domain testing.
pub struct LoopbackNetBackend {
    next_ephemeral: u16,
    udp_ports: Vec<LoopbackUdpPort>,
    tcp_listeners: Vec<(u16, bool)>, // (port, auto_echo)
    tcp_conns: Vec<Option<LoopbackTcpConn>>,
}

impl LoopbackNetBackend {
    pub fn new() -> Self {
        Self {
            next_ephemeral: 49152,
            udp_ports: Vec::new(),
            tcp_listeners: Vec::new(),
            tcp_conns: Vec::new(),
        }
    }

    /// Registers a loopback TCP listener on `port`.
    /// When `auto_echo` is `true`, bytes sent by the client are immediately echoed back.
    pub fn listen_tcp(&mut self, port: u16, auto_echo: bool) {
        if let Some(entry) = self.tcp_listeners.iter_mut().find(|(p, _)| *p == port) {
            entry.1 = auto_echo;
        } else {
            self.tcp_listeners.push((port, auto_echo));
        }
    }

    /// Server-side helper: reads bytes sent by the client on `handle`.
    pub fn server_recv(&mut self, handle: usize, out: &mut [u8]) -> PosixResult<usize> {
        let conn = self
            .tcp_conns
            .get_mut(handle)
            .and_then(|s| s.as_mut())
            .ok_or(EBADF)?;
        if conn.c2s.is_empty() {
            return if conn.client_closed {
                Ok(0)
            } else {
                Err(EAGAIN)
            };
        }
        let n = out.len().min(conn.c2s.len());
        for dst in &mut out[..n] {
            *dst = conn.c2s.pop_front().unwrap();
        }
        Ok(n)
    }

    /// Server-side helper: writes bytes back to the client on `handle`.
    pub fn server_send(&mut self, handle: usize, data: &[u8]) -> PosixResult<usize> {
        let conn = self
            .tcp_conns
            .get_mut(handle)
            .and_then(|s| s.as_mut())
            .ok_or(EBADF)?;
        conn.s2c.extend(data.iter().copied());
        Ok(data.len())
    }

    /// Server-side helper: closes the server half of `handle` (signals EOF to client).
    pub fn server_close(&mut self, handle: usize) -> PosixResult<()> {
        let conn = self
            .tcp_conns
            .get_mut(handle)
            .and_then(|s| s.as_mut())
            .ok_or(EBADF)?;
        conn.server_closed = true;
        Ok(())
    }

    /// Returns the most recently connected loopback TCP handle on `port`, if any.
    pub fn last_tcp_handle(&self, port: u16) -> Option<usize> {
        self.tcp_conns.iter().enumerate().rev().find_map(|(i, s)| {
            let c = s.as_ref()?;
            if c.dst.port == port { Some(i) } else { None }
        })
    }

    fn alloc_ephemeral_port(&mut self) -> PosixResult<u16> {
        for _ in 0..16384 {
            let p = self.next_ephemeral;
            self.next_ephemeral = if self.next_ephemeral == u16::MAX {
                49152
            } else {
                self.next_ephemeral + 1
            };
            if !self.udp_ports.iter().any(|u| u.port == p) {
                return Ok(p);
            }
        }
        Err(EADDRINUSE)
    }
}

impl Default for LoopbackNetBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PosixNetBackend for LoopbackNetBackend {
    fn tcp_connect(&mut self, dst: SockAddrIn) -> PosixResult<usize> {
        let Some(&(_, echo)) = self.tcp_listeners.iter().find(|(p, _)| *p == dst.port) else {
            return Err(ECONNREFUSED);
        };
        let conn = LoopbackTcpConn {
            dst,
            echo,
            c2s: VecDeque::new(),
            s2c: VecDeque::new(),
            client_closed: false,
            server_closed: false,
        };
        if let Some((idx, slot)) = self
            .tcp_conns
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.is_none())
        {
            *slot = Some(conn);
            Ok(idx)
        } else {
            let idx = self.tcp_conns.len();
            self.tcp_conns.push(Some(conn));
            Ok(idx)
        }
    }

    fn tcp_send(&mut self, handle: usize, data: &[u8]) -> PosixResult<usize> {
        let conn = self
            .tcp_conns
            .get_mut(handle)
            .and_then(|s| s.as_mut())
            .ok_or(EBADF)?;
        if conn.echo {
            conn.s2c.extend(data.iter().copied());
        } else {
            conn.c2s.extend(data.iter().copied());
        }
        Ok(data.len())
    }

    fn tcp_recv(&mut self, handle: usize, out: &mut [u8]) -> PosixResult<usize> {
        let conn = self
            .tcp_conns
            .get_mut(handle)
            .and_then(|s| s.as_mut())
            .ok_or(EBADF)?;
        if conn.s2c.is_empty() {
            return if conn.server_closed {
                Ok(0)
            } else {
                Err(EAGAIN)
            };
        }
        let n = out.len().min(conn.s2c.len());
        for dst in &mut out[..n] {
            *dst = conn.s2c.pop_front().unwrap();
        }
        Ok(n)
    }

    fn tcp_close(&mut self, handle: usize) -> PosixResult<()> {
        let conn = self
            .tcp_conns
            .get_mut(handle)
            .and_then(|s| s.as_mut())
            .ok_or(EBADF)?;
        conn.client_closed = true;
        if conn.server_closed || conn.echo {
            self.tcp_conns[handle] = None;
        }
        Ok(())
    }

    fn udp_bind(&mut self, local: SockAddrIn) -> PosixResult<u16> {
        let port = if local.port == 0 {
            self.alloc_ephemeral_port()?
        } else {
            if self.udp_ports.iter().any(|u| u.port == local.port) {
                return Err(EADDRINUSE);
            }
            local.port
        };
        self.udp_ports.push(LoopbackUdpPort {
            port,
            ip: if local.ip == [0; 4] {
                [127, 0, 0, 1]
            } else {
                local.ip
            },
            inbox: VecDeque::new(),
        });
        Ok(port)
    }

    fn udp_sendto(&mut self, local_port: u16, dst: SockAddrIn, data: &[u8]) -> PosixResult<usize> {
        let src_ip = self
            .udp_ports
            .iter()
            .find(|u| u.port == local_port)
            .map(|u| u.ip)
            .unwrap_or([127, 0, 0, 1]);
        if let Some(target) = self.udp_ports.iter_mut().find(|u| u.port == dst.port) {
            target
                .inbox
                .push_back((SockAddrIn::new(src_ip, local_port), data.to_vec()));
        }
        Ok(data.len())
    }

    fn udp_recvfrom(
        &mut self,
        local_port: u16,
        out: &mut [u8],
    ) -> PosixResult<(usize, SockAddrIn)> {
        let entry = self
            .udp_ports
            .iter_mut()
            .find(|u| u.port == local_port)
            .ok_or(EBADF)?;
        let (peer, payload) = entry.inbox.pop_front().ok_or(EAGAIN)?;
        let n = out.len().min(payload.len());
        out[..n].copy_from_slice(&payload[..n]);
        Ok((n, peer))
    }

    fn udp_unbind(&mut self, local_port: u16) -> PosixResult<()> {
        if let Some(pos) = self.udp_ports.iter().position(|u| u.port == local_port) {
            self.udp_ports.swap_remove(pos);
        }
        Ok(())
    }
}
