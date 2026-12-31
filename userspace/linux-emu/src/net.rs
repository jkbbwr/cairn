//! Linux BSD sockets (`AF_INET`, `AF_UNIX`), readiness multiplexing (`poll`/`ppoll`,
//! `select`/`pselect6`, `epoll_create1`/`epoll_ctl`/`epoll_pwait`), and virtual `/etc`
//! network resolver config for Layer-2 (`linux-emu`), backed by Cairn's native `net-svc`
//! (`cairn::std::net` + direct `NetServiceClient` / `NetReadinessPage`).

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;

use cairn::std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use cairn::std::sync::Mutex;
use cairn_abi::{errno as cairn_errno, trap_arch};

use crate::guest_mem::{EFAULT, EINVAL, GuestMem};
use crate::syscall_table::{
    EACCES, EAGAIN, EBADF, EEXIST, ENOENT, ENOSYS, EPIPE, ETIMEDOUT, GuestFd, LinuxEmuState,
    MAX_GUEST_FDS, MAX_IO_CHUNK, O_NONBLOCK, O_RDWR, OpenFile, OpenFileKind,
};

// ---------------------------------------------------------------------------
// Linux socket, poll, epoll, and ioctl constants
// ---------------------------------------------------------------------------

// Socket-specific Linux negative errnos.
pub(crate) const ENOTSOCK: i64 = -88;
pub(crate) const EDESTADDRREQ: i64 = -89;
pub(crate) const EMSGSIZE: i64 = -90;
pub(crate) const EPROTOTYPE: i64 = -91;
pub(crate) const EPROTONOSUPPORT: i64 = -93;
pub(crate) const EOPNOTSUPP: i64 = -95;
pub(crate) const EAFNOSUPPORT: i64 = -97;
pub(crate) const ENOTCONN: i64 = -107;
pub(crate) const ECONNREFUSED: i64 = -111;

// Address families.
pub(crate) const AF_UNIX: u16 = 1;
pub(crate) const AF_INET: u16 = 2;

// Socket types & creation flags.
pub(crate) const SOCK_STREAM: u32 = 1;
pub(crate) const SOCK_DGRAM: u32 = 2;
pub(crate) const SOCK_SEQPACKET: u32 = 5;
pub(crate) const SOCK_NONBLOCK: u64 = 0o4000;
pub(crate) const SOCK_CLOEXEC: u64 = 0o2000000;

// Protocols.
pub(crate) const IPPROTO_IP: u32 = 0;
pub(crate) const IPPROTO_TCP: u32 = 6;
pub(crate) const IPPROTO_UDP: u32 = 17;

// Socket option levels & names.
pub(crate) const SOL_SOCKET: i32 = 1;
pub(crate) const SO_REUSEADDR: i32 = 2;
pub(crate) const SO_TYPE: i32 = 3;
pub(crate) const SO_ERROR: i32 = 4;
pub(crate) const SO_DONTROUTE: i32 = 5;
pub(crate) const SO_BROADCAST: i32 = 6;
pub(crate) const SO_SNDBUF: i32 = 7;
pub(crate) const SO_RCVBUF: i32 = 8;
pub(crate) const SO_KEEPALIVE: i32 = 9;
pub(crate) const SO_LINGER: i32 = 13;
pub(crate) const SO_REUSEPORT: i32 = 15;
pub(crate) const SO_RCVTIMEO: i32 = 20;
pub(crate) const SO_SNDTIMEO: i32 = 21;
pub(crate) const SO_ACCEPTCONN: i32 = 30;
pub(crate) const SO_PROTOCOL: i32 = 38;
pub(crate) const SO_DOMAIN: i32 = 39;

pub(crate) const TCP_NODELAY: i32 = 1;
pub(crate) const TCP_MAXSEG: i32 = 2;
pub(crate) const TCP_CORK: i32 = 3;
pub(crate) const TCP_KEEPIDLE: i32 = 4;
pub(crate) const TCP_KEEPINTVL: i32 = 5;
pub(crate) const TCP_KEEPCNT: i32 = 6;

pub(crate) const IP_TOS: i32 = 1;
pub(crate) const IP_TTL: i32 = 2;

// Shutdown modes.
pub(crate) const SHUT_RD: i32 = 0;
pub(crate) const SHUT_WR: i32 = 1;
pub(crate) const SHUT_RDWR: i32 = 2;

// `send*` / `recv*` flags.
pub(crate) const MSG_PEEK: u64 = 0x02;
pub(crate) const MSG_TRUNC: u64 = 0x20;
pub(crate) const MSG_DONTWAIT: u64 = 0x40;
pub(crate) const MSG_WAITALL: u64 = 0x100;

// `poll` / `ppoll` event masks.
pub(crate) const POLLIN: i16 = 0x0001;
pub(crate) const POLLOUT: i16 = 0x0004;
pub(crate) const POLLERR: i16 = 0x0008;
pub(crate) const POLLHUP: i16 = 0x0010;
pub(crate) const POLLNVAL: i16 = 0x0020;
pub(crate) const POLLRDHUP: i16 = 0x2000;

// `epoll` flags, ops, and event bits.
pub(crate) const EPOLL_CLOEXEC: u64 = 0o2000000;
pub(crate) const EPOLL_CTL_ADD: i32 = 1;
pub(crate) const EPOLL_CTL_DEL: i32 = 2;
pub(crate) const EPOLL_CTL_MOD: i32 = 3;
pub(crate) const EPOLLIN: u32 = 0x0001;
pub(crate) const EPOLLOUT: u32 = 0x0004;
pub(crate) const EPOLLERR: u32 = 0x0008;
pub(crate) const EPOLLHUP: u32 = 0x0010;
pub(crate) const EPOLLRDHUP: u32 = 0x2000;
pub(crate) const EPOLLONESHOT: u32 = 1 << 30;
pub(crate) const EPOLLET: u32 = 1 << 31;

// Common non-TTY ioctls supported across sockets, pipes, TTYs, and regular files.
pub(crate) const FIONREAD: u64 = 0x541B;
pub(crate) const FIONBIO: u64 = 0x5421;
pub(crate) const FIONCLEX: u64 = 0x5450;
pub(crate) const FIOCLEX: u64 = 0x5451;

const UNIX_STREAM_CAP: usize = 64 * 1024;
const UNIX_DGRAM_MAX_QUEUE: usize = 64;

// ---------------------------------------------------------------------------
// Virtual `/etc` resolver files (fallback when absent from Cairn VFS / `/ext4`)
// ---------------------------------------------------------------------------

pub(crate) const VIRTUAL_RESOLV_CONF: &[u8] = b"nameserver 10.0.2.3\n";
pub(crate) const VIRTUAL_HOSTS: &[u8] = b"127.0.0.1 localhost\n";
pub(crate) const VIRTUAL_NSSWITCH_CONF: &[u8] = b"hosts: files dns\n";

/// Synthetic default `/etc/*` network configuration files synthesized when not present
/// on Cairn VFS or `/ext4` so unmodified glibc `getaddrinfo()` / DNS works out of the box.
#[inline]
pub(crate) fn virtual_etc_file(full_path: &str) -> Option<&'static [u8]> {
    match full_path {
        "/etc/resolv.conf" => Some(VIRTUAL_RESOLV_CONF),
        "/etc/hosts" => Some(VIRTUAL_HOSTS),
        "/etc/nsswitch.conf" => Some(VIRTUAL_NSSWITCH_CONF),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Bidirectional in-emulator `AF_UNIX` `socketpair` implementation
// ---------------------------------------------------------------------------

enum UnixQueue {
    Stream(VecDeque<u8>),
    Dgram(VecDeque<Vec<u8>>),
}

impl UnixQueue {
    fn is_empty(&self) -> bool {
        match self {
            Self::Stream(q) => q.is_empty(),
            Self::Dgram(q) => q.is_empty(),
        }
    }

    fn readable_bytes(&self) -> usize {
        match self {
            Self::Stream(q) => q.len(),
            Self::Dgram(q) => q.front().map_or(0, Vec::len),
        }
    }

    fn has_write_space(&self) -> bool {
        match self {
            Self::Stream(q) => q.len() < UNIX_STREAM_CAP,
            Self::Dgram(q) => q.len() < UNIX_DGRAM_MAX_QUEUE,
        }
    }
}

struct UnixPairState {
    a_to_b: UnixQueue,
    b_to_a: UnixQueue,
    a_refs: usize,
    b_refs: usize,
    a_shut_rd: bool,
    a_shut_wr: bool,
    b_shut_rd: bool,
    b_shut_wr: bool,
}

impl UnixPairState {
    fn new(is_dgram: bool) -> Self {
        let mk = || {
            if is_dgram {
                UnixQueue::Dgram(VecDeque::new())
            } else {
                UnixQueue::Stream(VecDeque::new())
            }
        };
        Self {
            a_to_b: mk(),
            b_to_a: mk(),
            a_refs: 1,
            b_refs: 1,
            a_shut_rd: false,
            a_shut_wr: false,
            b_shut_rd: false,
            b_shut_wr: false,
        }
    }
}

pub(crate) struct UnixPeerEnd {
    shared: Arc<Mutex<UnixPairState>>,
    is_a: bool,
}

impl Drop for UnixPeerEnd {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        if self.is_a {
            st.a_refs = st.a_refs.saturating_sub(1);
        } else {
            st.b_refs = st.b_refs.saturating_sub(1);
        }
    }
}

impl UnixPeerEnd {
    fn read(&self, out: &mut [u8], peek: bool) -> Result<(usize, usize, bool), i64> {
        let mut st = self.shared.lock();
        let (my_shut_rd, peer_closed) = if self.is_a {
            (st.a_shut_rd, st.b_refs == 0 || st.b_shut_wr)
        } else {
            (st.b_shut_rd, st.a_refs == 0 || st.a_shut_wr)
        };
        if my_shut_rd {
            return Ok((0, 0, false));
        }
        let rx = if self.is_a {
            &mut st.b_to_a
        } else {
            &mut st.a_to_b
        };
        match rx {
            UnixQueue::Stream(q) => {
                if q.is_empty() {
                    return if peer_closed { Ok((0, 0, false)) } else { Err(EAGAIN) };
                }
                let take = q.len().min(out.len());
                if peek {
                    for (dst, &src) in out.iter_mut().take(take).zip(q.iter()) {
                        *dst = src;
                    }
                } else {
                    for dst in out.iter_mut().take(take) {
                        *dst = q.pop_front().unwrap();
                    }
                }
                Ok((take, take, false))
            }
            UnixQueue::Dgram(q) => {
                if q.is_empty() {
                    return if peer_closed { Ok((0, 0, false)) } else { Err(EAGAIN) };
                }
                let pkt = if peek {
                    q.front().unwrap().as_slice()
                } else {
                    // Pop after copying below.
                    q.front().unwrap().as_slice()
                };
                let full_len = pkt.len();
                let take = full_len.min(out.len());
                let truncated = full_len > take;
                out[..take].copy_from_slice(&pkt[..take]);
                if !peek {
                    q.pop_front();
                }
                Ok((take, full_len, truncated))
            }
        }
    }

    fn write(&self, data: &[u8]) -> Result<usize, i64> {
        let mut st = self.shared.lock();
        let (my_shut_wr, peer_closed_rx) = if self.is_a {
            (st.a_shut_wr, st.b_refs == 0 || st.b_shut_rd)
        } else {
            (st.b_shut_wr, st.a_refs == 0 || st.a_shut_rd)
        };
        if my_shut_wr || peer_closed_rx {
            return Err(EPIPE);
        }
        let tx = if self.is_a {
            &mut st.a_to_b
        } else {
            &mut st.b_to_a
        };
        match tx {
            UnixQueue::Stream(q) => {
                if data.is_empty() {
                    return Ok(0);
                }
                let space = UNIX_STREAM_CAP.saturating_sub(q.len());
                if space == 0 {
                    return Err(EAGAIN);
                }
                let take = data.len().min(space);
                q.extend(&data[..take]);
                Ok(take)
            }
            UnixQueue::Dgram(q) => {
                if data.len() > UNIX_STREAM_CAP {
                    return Err(EMSGSIZE);
                }
                if q.len() >= UNIX_DGRAM_MAX_QUEUE {
                    return Err(EAGAIN);
                }
                q.push_back(data.to_vec());
                Ok(data.len())
            }
        }
    }

    fn shutdown(&self, how: i32) {
        let mut st = self.shared.lock();
        if self.is_a {
            if how == SHUT_RD || how == SHUT_RDWR {
                st.a_shut_rd = true;
            }
            if how == SHUT_WR || how == SHUT_RDWR {
                st.a_shut_wr = true;
            }
        } else {
            if how == SHUT_RD || how == SHUT_RDWR {
                st.b_shut_rd = true;
            }
            if how == SHUT_WR || how == SHUT_RDWR {
                st.b_shut_wr = true;
            }
        }
    }

    fn probe_events(&self, requested: i16) -> i16 {
        let st = self.shared.lock();
        let (rx, tx, my_shut_rd, my_shut_wr, peer_refs, peer_shut_rd, peer_shut_wr) = if self.is_a {
            (
                &st.b_to_a,
                &st.a_to_b,
                st.a_shut_rd,
                st.a_shut_wr,
                st.b_refs,
                st.b_shut_rd,
                st.b_shut_wr,
            )
        } else {
            (
                &st.a_to_b,
                &st.b_to_a,
                st.b_shut_rd,
                st.b_shut_wr,
                st.a_refs,
                st.a_shut_rd,
                st.a_shut_wr,
            )
        };

        let mut rev: i16 = 0;
        let peer_eof = peer_refs == 0 || peer_shut_wr;
        if (!rx.is_empty() || peer_eof || my_shut_rd) && (requested & POLLIN) != 0 {
            rev |= POLLIN;
        }
        if peer_refs == 0 {
            rev |= POLLHUP;
            if (requested & POLLRDHUP) != 0 {
                rev |= POLLRDHUP;
            }
            if (requested & POLLOUT) != 0 {
                rev |= POLLERR;
            }
        } else if peer_shut_wr && (requested & POLLRDHUP) != 0 {
            rev |= POLLRDHUP;
        }
        if peer_refs > 0 && !my_shut_wr {
            if peer_shut_rd {
                rev |= POLLERR;
            } else if tx.has_write_space() && (requested & POLLOUT) != 0 {
                rev |= POLLOUT;
            }
        }
        rev
    }

    fn readable_bytes(&self) -> u32 {
        let st = self.shared.lock();
        let rx = if self.is_a { &st.b_to_a } else { &st.a_to_b };
        rx.readable_bytes().min(i32::MAX as usize) as u32
    }

    fn is_blocking_read_empty(&self) -> bool {
        let st = self.shared.lock();
        let (rx, my_shut_rd, peer_eof) = if self.is_a {
            (&st.b_to_a, st.a_shut_rd, st.b_refs == 0 || st.b_shut_wr)
        } else {
            (&st.a_to_b, st.b_shut_rd, st.a_refs == 0 || st.a_shut_wr)
        };
        !my_shut_rd && !peer_eof && rx.is_empty()
    }

    fn is_blocking_write_full(&self) -> bool {
        let st = self.shared.lock();
        let (tx, my_shut_wr, peer_closed_rx) = if self.is_a {
            (&st.a_to_b, st.a_shut_wr, st.b_refs == 0 || st.b_shut_rd)
        } else {
            (&st.b_to_a, st.b_shut_wr, st.a_refs == 0 || st.a_shut_rd)
        };
        !my_shut_wr && !peer_closed_rx && !tx.has_write_space()
    }
}

// ---------------------------------------------------------------------------
// Direct `net-svc` non-blocking UDP helper
// ---------------------------------------------------------------------------

fn udp_recv_nonblock(
    local_port: u16,
    buf: &mut [u8],
) -> Result<Option<(usize, Ipv4Addr, u16)>, cairn::Error> {
    if let Some(res) = cairn::__rt::with_net_direct(|net, sys| net.udp_recv(sys, local_port, 0, buf))
    {
        return match res {
            Ok(Some((ip, src_port, n))) => Ok(Some((n, Ipv4Addr(ip), src_port))),
            Ok(None) => Ok(None),
            Err(code) => Err(cairn::Error::Errno(code)),
        };
    }
    Ok(None)
}

fn udp_recv_blocking(
    udp: &UdpSocket,
    local_port: u16,
    buf: &mut [u8],
    timeout_ns: Option<u64>,
) -> Result<(usize, Ipv4Addr, u16), cairn::Error> {
    // When a direct `net-svc` channel is attached, poll in short bursts so `SO_RCVTIMEO`
    // and responsive delivery work without stalling `net-svc` for 50,000 spins at once.
    let start = cairn::std::time::now_ns();
    let mut slept_ns = 0u64;
    if cairn::__rt::with_net_direct(|_, _| ()).is_some() {
        loop {
            if let Some(res) =
                cairn::__rt::with_net_direct(|net, sys| net.udp_recv(sys, local_port, 8, buf))
            {
                match res {
                    Ok(Some((ip, src_port, n))) => return Ok((n, Ipv4Addr(ip), src_port)),
                    Ok(None) => {}
                    Err(code) => return Err(cairn::Error::Errno(code)),
                }
            }
            if let Some(limit) = timeout_ns {
                let elapsed = cairn::std::time::now_ns().saturating_sub(start).max(slept_ns);
                if elapsed >= limit {
                    return Err(cairn::Error::Errno(cairn_errno::ERR_AGAIN));
                }
                let slice = (limit - elapsed).min(1_000_000);
                cairn::std::time::sleep_ns(slice);
                slept_ns = slept_ns.saturating_add(slice);
            } else {
                cairn::std::time::sleep_ns(1_000_000);
                slept_ns = slept_ns.saturating_add(1_000_000);
            }
        }
    }
    udp.recv_from(buf)
}

// ---------------------------------------------------------------------------
// TCP stream wrapper (direct `net-svc` fast path + supervisor `proc` fallback)
// ---------------------------------------------------------------------------

/// Outbound/accepted TCP stream backing a Linux `AF_INET`/`SOCK_STREAM` socket.
///
/// Direct `net-svc` connections use `ClientKey::Direct` (whose single-RPC poll cap
/// is `MAX_DIRECT_CLIENT_POLLS = 4096`, which can elapse in < 1 ms on fast Apple Silicon
/// HVF before a remote internet `SYN-ACK` arrives). When a direct `TcpStream::connect`
/// returns `ERR_TIMEOUT`, `LinuxTcpStream::connect` transparently retries over `init`'s
/// supervisor `proc` channel (`200_000` polls) so both HVF and TCG handle real-world
/// internet RTTs reliably.
pub(crate) enum LinuxTcpStream {
    Direct(TcpStream),
    Proc { conn_id: u32, closed: bool },
}

impl LinuxTcpStream {
    fn connect(ip: [u8; 4], port: u16) -> Result<Self, cairn::Error> {
        match TcpStream::connect(Ipv4Addr(ip), port) {
            Ok(stream) => Ok(Self::Direct(stream)),
            Err(cairn::Error::Errno(cairn_errno::ERR_TIMEOUT)) => {
                match Self::connect_via_proc(ip, port) {
                    Ok(stream) => Ok(stream),
                    Err(cairn::Error::NotAvailable(_)) => {
                        Err(cairn::Error::Errno(cairn_errno::ERR_TIMEOUT))
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    fn connect_via_proc(ip: [u8; 4], port: u16) -> Result<Self, cairn::Error> {
        let conn_id = cairn::__rt::try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(cairn::Error::NotAvailable("proc channel"))?;
            Ok(proc.net_tcp_connect(&mut rt.sys, ip, port)?)
        })?;
        Ok(Self::Proc {
            conn_id,
            closed: false,
        })
    }

    fn try_read(&mut self, buf: &mut [u8]) -> Result<usize, cairn::Error> {
        match self {
            Self::Direct(s) => s.try_read(buf),
            Self::Proc { conn_id, closed } => {
                if *closed {
                    return Ok(0);
                }
                let cid = *conn_id;
                cairn::__rt::try_with_runtime(|rt| {
                    let proc = rt
                        .proc
                        .as_mut()
                        .ok_or(cairn::Error::NotAvailable("proc channel"))?;
                    match proc.net_tcp_recv(&mut rt.sys, cid, buf) {
                        Err(cairn_errno::ERR_TIMEOUT) => {
                            Err(cairn::Error::Errno(cairn_errno::ERR_AGAIN))
                        }
                        other => Ok(other?),
                    }
                })
            }
        }
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, cairn::Error> {
        match self {
            Self::Direct(s) => s.write(buf),
            Self::Proc { conn_id, closed } => {
                if *closed {
                    return Err(cairn::Error::Errno(cairn_errno::ERR_INVAL));
                }
                let cid = *conn_id;
                cairn::__rt::try_with_runtime(|rt| {
                    let proc = rt
                        .proc
                        .as_mut()
                        .ok_or(cairn::Error::NotAvailable("proc channel"))?;
                    Ok(proc.net_tcp_send(&mut rt.sys, cid, buf)?)
                })
            }
        }
    }

    fn may_have_rx(&self) -> bool {
        match self {
            Self::Direct(s) => {
                cairn::__rt::net_readiness().map_or(true, |r| r.is_rx_ready(s.conn_id()))
            }
            Self::Proc { .. } => true,
        }
    }
}

impl Drop for LinuxTcpStream {
    fn drop(&mut self) {
        if let Self::Proc { conn_id, closed } = self
            && !*closed
        {
            *closed = true;
            let cid = *conn_id;
            let _ = cairn::__rt::try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(cairn::Error::NotAvailable("proc channel"))?;
                proc.net_tcp_close(&mut rt.sys, cid)?;
                Ok(())
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Socket descriptor (`AF_INET` TCP/UDP + `AF_UNIX` stream/dgram)
// ---------------------------------------------------------------------------

pub(crate) struct SocketDesc {
    pub(crate) domain: u16,
    pub(crate) sock_type: u32,
    pub(crate) protocol: u32,
    pub(crate) tcp_stream: Option<LinuxTcpStream>,
    pub(crate) tcp_listener: Option<TcpListener>,
    pub(crate) udp_socket: Option<UdpSocket>,
    pub(crate) unix_peer: Option<UnixPeerEnd>,
    pub(crate) rx_buf: VecDeque<u8>,
    pub(crate) pending_accept: Option<(TcpStream, Ipv4Addr, u16)>,
    pub(crate) pending_dgram: Option<(Vec<u8>, Ipv4Addr, u16)>,
    pub(crate) local_ip: [u8; 4],
    pub(crate) local_port: u16,
    pub(crate) peer_ip: [u8; 4],
    pub(crate) peer_port: u16,
    pub(crate) bound: bool,
    pub(crate) connected: bool,
    pub(crate) shut_rd: bool,
    pub(crate) shut_wr: bool,
    pub(crate) eof: bool,
    pub(crate) last_error: i32,
    pub(crate) reuse_addr: i32,
    pub(crate) reuse_port: i32,
    pub(crate) keepalive: i32,
    pub(crate) broadcast: i32,
    pub(crate) dontroute: i32,
    pub(crate) tcp_nodelay: i32,
    pub(crate) tcp_cork: i32,
    pub(crate) tcp_maxseg: i32,
    pub(crate) tcp_keepidle: i32,
    pub(crate) tcp_keepintvl: i32,
    pub(crate) tcp_keepcnt: i32,
    pub(crate) sndbuf: i32,
    pub(crate) rcvbuf: i32,
    pub(crate) linger: [i32; 2],
    pub(crate) rcvtimeo_ns: Option<u64>,
    pub(crate) sndtimeo_ns: Option<u64>,
    pub(crate) ip_ttl: i32,
    pub(crate) ip_tos: i32,
}

impl SocketDesc {
    pub(crate) fn new(domain: u16, sock_type: u32, protocol: u32) -> Self {
        let effective_proto = if protocol != 0 || domain != AF_INET {
            protocol
        } else if sock_type == SOCK_STREAM {
            IPPROTO_TCP
        } else {
            IPPROTO_UDP
        };
        Self {
            domain,
            sock_type,
            protocol: effective_proto,
            tcp_stream: None,
            tcp_listener: None,
            udp_socket: None,
            unix_peer: None,
            rx_buf: VecDeque::new(),
            pending_accept: None,
            pending_dgram: None,
            local_ip: [0; 4],
            local_port: 0,
            peer_ip: [0; 4],
            peer_port: 0,
            bound: false,
            connected: false,
            shut_rd: false,
            shut_wr: false,
            eof: false,
            last_error: 0,
            reuse_addr: 0,
            reuse_port: 0,
            keepalive: 0,
            broadcast: 0,
            dontroute: 0,
            tcp_nodelay: 0,
            tcp_cork: 0,
            tcp_maxseg: 1460,
            tcp_keepidle: 7200,
            tcp_keepintvl: 75,
            tcp_keepcnt: 9,
            sndbuf: 65536,
            rcvbuf: 65536,
            linger: [0, 0],
            rcvtimeo_ns: None,
            sndtimeo_ns: None,
            ip_ttl: 64,
            ip_tos: 0,
        }
    }

    pub(crate) fn new_unix_pair(sock_type: u32) -> (Self, Self) {
        let is_dgram = sock_type != SOCK_STREAM;
        let shared = Arc::new(Mutex::new(UnixPairState::new(is_dgram)));
        let mut a = Self::new(AF_UNIX, sock_type, 0);
        let mut b = Self::new(AF_UNIX, sock_type, 0);
        a.unix_peer = Some(UnixPeerEnd {
            shared: Arc::clone(&shared),
            is_a: true,
        });
        b.unix_peer = Some(UnixPeerEnd {
            shared,
            is_a: false,
        });
        a.connected = true;
        b.connected = true;
        (a, b)
    }

    fn ensure_udp_bound(&mut self, alloc_port: impl FnOnce() -> u16) {
        if self.udp_socket.is_none() {
            let port = if self.bound && self.local_port != 0 {
                self.local_port
            } else {
                let ep = alloc_port();
                self.local_port = ep;
                self.bound = true;
                ep
            };
            self.udp_socket = Some(UdpSocket::bind(port));
        }
    }

    /// Write bytes to this socket. For `AF_INET` UDP, `dest` overrides the connected peer.
    pub(crate) fn write_bytes(
        &mut self,
        data: &[u8],
        dest: Option<([u8; 4], u16)>,
        alloc_port: impl FnOnce() -> u16,
    ) -> Result<usize, i64> {
        if self.shut_wr {
            return Err(EPIPE);
        }
        if self.domain == AF_UNIX {
            let Some(peer) = self.unix_peer.as_ref() else {
                return Err(ENOTCONN);
            };
            return peer.write(data);
        }
        if self.sock_type == SOCK_STREAM {
            let Some(stream) = self.tcp_stream.as_mut() else {
                return Err(ENOTCONN);
            };
            if data.is_empty() {
                return Ok(0);
            }
            match stream.write(data) {
                Ok(n) => Ok(n),
                Err(e) => {
                    let linux_err = map_cairn_err(e);
                    if linux_err != EAGAIN {
                        self.last_error = (-linux_err) as i32;
                    }
                    Err(linux_err)
                }
            }
        } else {
            let (dst_ip, dst_port) = if let Some(d) = dest {
                d
            } else if self.connected {
                (self.peer_ip, self.peer_port)
            } else {
                return Err(EDESTADDRREQ);
            };
            self.ensure_udp_bound(alloc_port);
            let udp = self.udp_socket.as_ref().unwrap();
            match udp.send_to(data, Ipv4Addr(dst_ip), dst_port) {
                Ok(n) => Ok(n),
                Err(e) => {
                    let linux_err = map_cairn_err(e);
                    if linux_err != EAGAIN {
                        self.last_error = (-linux_err) as i32;
                    }
                    Err(linux_err)
                }
            }
        }
    }

    /// Read bytes from this socket.
    ///
    /// Returns `(copied_len, full_msg_len, optional_src_ipv4, truncated)`.
    pub(crate) fn read_bytes(
        &mut self,
        out: &mut [u8],
        nonblock: bool,
        flags: u64,
        alloc_port: impl FnOnce() -> u16,
    ) -> Result<(usize, usize, Option<([u8; 4], u16)>, bool), i64> {
        let peek = (flags & MSG_PEEK) != 0;
        let dontwait = nonblock || (flags & MSG_DONTWAIT) != 0;
        let waitall = !dontwait && !peek && (flags & MSG_WAITALL) != 0;

        if self.shut_rd {
            return Ok((0, 0, None, false));
        }

        if self.domain == AF_UNIX {
            let Some(peer) = self.unix_peer.as_ref() else {
                return Err(ENOTCONN);
            };
            let (copied, full, trunc) = peer.read(out, peek)?;
            return Ok((copied, full, None, trunc));
        }

        if self.sock_type == SOCK_STREAM {
            if !self.rx_buf.is_empty() {
                let take = self.rx_buf.len().min(out.len());
                if peek {
                    for (dst, &src) in out.iter_mut().take(take).zip(self.rx_buf.iter()) {
                        *dst = src;
                    }
                } else {
                    for dst in out.iter_mut().take(take) {
                        *dst = self.rx_buf.pop_front().unwrap();
                    }
                }
                return Ok((take, take, Some((self.peer_ip, self.peer_port)), false));
            }
            if self.eof {
                return Ok((0, 0, Some((self.peer_ip, self.peer_port)), false));
            }
            let Some(stream) = self.tcp_stream.as_mut() else {
                return Err(ENOTCONN);
            };
            if out.is_empty() {
                return Ok((0, 0, Some((self.peer_ip, self.peer_port)), false));
            }

            let start = cairn::std::time::now_ns();
            let mut slept_ns = 0u64;
            let mut total = 0usize;
            loop {
                match stream.try_read(&mut out[total..]) {
                    Ok(0) => {
                        self.eof = true;
                        break;
                    }
                    Ok(n) => {
                        if peek {
                            self.rx_buf.extend(&out[total..total + n]);
                            total += n;
                            break;
                        }
                        total += n;
                        if !waitall || total >= out.len() {
                            break;
                        }
                    }
                    Err(cairn::Error::Errno(cairn_errno::ERR_AGAIN)) => {
                        if total > 0 && !waitall {
                            break;
                        }
                        if dontwait {
                            return if total > 0 {
                                Ok((total, total, Some((self.peer_ip, self.peer_port)), false))
                            } else {
                                Err(EAGAIN)
                            };
                        }
                        if let Some(limit) = self.rcvtimeo_ns {
                            let elapsed =
                                cairn::std::time::now_ns().saturating_sub(start).max(slept_ns);
                            if elapsed >= limit {
                                return if total > 0 {
                                    Ok((total, total, Some((self.peer_ip, self.peer_port)), false))
                                } else {
                                    Err(EAGAIN)
                                };
                            }
                            let slice = (limit - elapsed).min(500_000);
                            cairn::std::time::sleep_ns(slice);
                            slept_ns = slept_ns.saturating_add(slice);
                        } else {
                            cairn::std::time::sleep_ns(500_000);
                            slept_ns = slept_ns.saturating_add(500_000);
                        }
                    }
                    Err(e) => {
                        let linux_err = map_cairn_err(e);
                        self.last_error = (-linux_err) as i32;
                        return if total > 0 {
                            Ok((total, total, Some((self.peer_ip, self.peer_port)), false))
                        } else {
                            Err(linux_err)
                        };
                    }
                }
            }
            return Ok((total, total, Some((self.peer_ip, self.peer_port)), false));
        }

        // `AF_INET` `SOCK_DGRAM` (UDP)
        if let Some((payload, ip, port)) = if peek {
            self.pending_dgram.as_ref().cloned()
        } else {
            self.pending_dgram.take()
        } {
            let full = payload.len();
            let take = full.min(out.len());
            out[..take].copy_from_slice(&payload[..take]);
            return Ok((take, full, Some((ip.octets(), port)), full > take));
        }

        self.ensure_udp_bound(alloc_port);
        let local_port = self.local_port;
        let mut dgram_buf = vec![0u8; out.len().max(2048).min(MAX_IO_CHUNK)];
        let recv_res = if dontwait {
            match udp_recv_nonblock(local_port, &mut dgram_buf) {
                Ok(Some(v)) => Ok(v),
                Ok(None) => Err(cairn::Error::Errno(cairn_errno::ERR_AGAIN)),
                Err(e) => Err(e),
            }
        } else {
            let udp = self.udp_socket.as_ref().unwrap();
            udp_recv_blocking(udp, local_port, &mut dgram_buf, self.rcvtimeo_ns)
        };
        match recv_res {
            Ok((n, ip, port)) => {
                if peek {
                    self.pending_dgram = Some((dgram_buf[..n].to_vec(), ip, port));
                }
                let take = n.min(out.len());
                out[..take].copy_from_slice(&dgram_buf[..take]);
                Ok((take, n, Some((ip.octets(), port)), n > take))
            }
            Err(e) => {
                let linux_err = map_cairn_err(e);
                if linux_err != EAGAIN {
                    self.last_error = (-linux_err) as i32;
                }
                Err(linux_err)
            }
        }
    }

    pub(crate) fn probe_events(&mut self, requested: i16) -> i16 {
        if self.domain == AF_UNIX {
            return match self.unix_peer.as_ref() {
                Some(peer) => peer.probe_events(requested),
                None => POLLHUP | if self.last_error != 0 { POLLERR } else { 0 },
            };
        }

        let mut revents: i16 = 0;
        if self.sock_type == SOCK_STREAM {
            if let Some(listener) = self.tcp_listener.as_ref() {
                if (requested & POLLIN) != 0 {
                    if self.pending_accept.is_some() {
                        revents |= POLLIN;
                    } else {
                        let may_have_accept = cairn::__rt::net_readiness()
                            .map_or(true, |r| r.is_accept_ready());
                        if may_have_accept
                            && let Ok(conn) = listener.accept_timeout(0)
                        {
                            self.pending_accept = Some(conn);
                            revents |= POLLIN;
                        }
                    }
                }
            } else if let Some(stream) = self.tcp_stream.as_mut() {
                if (requested & POLLOUT) != 0 && !self.shut_wr {
                    revents |= POLLOUT;
                }
                if (requested & (POLLIN | POLLRDHUP)) != 0 {
                    if !self.rx_buf.is_empty() {
                        if (requested & POLLIN) != 0 {
                            revents |= POLLIN;
                        }
                    } else if self.eof || self.shut_rd {
                        revents |= POLLHUP | (requested & (POLLIN | POLLRDHUP));
                    } else {
                        let may_have_rx = stream.may_have_rx();
                        if may_have_rx {
                            let mut probe = [0u8; 1024];
                            match stream.try_read(&mut probe) {
                                Ok(0) => {
                                    self.eof = true;
                                    revents |= POLLHUP | (requested & (POLLIN | POLLRDHUP));
                                }
                                Ok(n) => {
                                    self.rx_buf.extend(&probe[..n]);
                                    if (requested & POLLIN) != 0 {
                                        revents |= POLLIN;
                                    }
                                }
                                Err(cairn::Error::Errno(cairn_errno::ERR_AGAIN)) => {}
                                Err(e) => {
                                    let linux_err = map_cairn_err(e);
                                    self.last_error = (-linux_err) as i32;
                                    revents |= POLLERR | POLLHUP;
                                }
                            }
                        }
                    }
                }
            } else if self.last_error != 0 {
                revents |= POLLERR | POLLHUP;
            }
        } else {
            // UDP (`AF_INET`, `SOCK_DGRAM`)
            if (requested & POLLOUT) != 0 && !self.shut_wr {
                revents |= POLLOUT;
            }
            if (requested & POLLIN) != 0 {
                if self.pending_dgram.is_some() {
                    revents |= POLLIN;
                } else if self.udp_socket.is_some() {
                    let mut probe = [0u8; 2048];
                    if let Ok(Some((n, ip, port))) =
                        udp_recv_nonblock(self.local_port, &mut probe)
                    {
                        self.pending_dgram = Some((probe[..n].to_vec(), ip, port));
                        revents |= POLLIN;
                    }
                }
            }
        }
        revents
    }

    pub(crate) fn fionread(&mut self) -> u32 {
        if self.domain == AF_UNIX {
            return self.unix_peer.as_ref().map_or(0, UnixPeerEnd::readable_bytes);
        }
        if self.sock_type == SOCK_STREAM {
            if self.rx_buf.is_empty() && !self.eof && !self.shut_rd {
                if let Some(stream) = self.tcp_stream.as_mut() {
                    let mut probe = [0u8; 1024];
                    if let Ok(n) = stream.try_read(&mut probe) {
                        if n == 0 {
                            self.eof = true;
                        } else {
                            self.rx_buf.extend(&probe[..n]);
                        }
                    }
                }
            }
            self.rx_buf.len().min(i32::MAX as usize) as u32
        } else {
            if self.pending_dgram.is_none() && self.udp_socket.is_some() {
                let mut probe = [0u8; 2048];
                if let Ok(Some((n, ip, port))) = udp_recv_nonblock(self.local_port, &mut probe) {
                    self.pending_dgram = Some((probe[..n].to_vec(), ip, port));
                }
            }
            self.pending_dgram
                .as_ref()
                .map_or(0, |(p, _, _)| p.len().min(i32::MAX as usize) as u32)
        }
    }

    pub(crate) fn is_blocking_unix_read(&self) -> bool {
        self.domain == AF_UNIX
            && self
                .unix_peer
                .as_ref()
                .is_some_and(UnixPeerEnd::is_blocking_read_empty)
    }

    pub(crate) fn is_blocking_unix_write(&self) -> bool {
        self.domain == AF_UNIX
            && self
                .unix_peer
                .as_ref()
                .is_some_and(UnixPeerEnd::is_blocking_write_full)
    }

    pub(crate) fn shutdown(&mut self, how: i32) -> i64 {
        if how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR {
            return EINVAL;
        }
        if how == SHUT_RD || how == SHUT_RDWR {
            self.shut_rd = true;
        }
        if how == SHUT_WR || how == SHUT_RDWR {
            self.shut_wr = true;
        }
        if let Some(peer) = self.unix_peer.as_ref() {
            peer.shutdown(how);
        } else if how == SHUT_RDWR {
            self.tcp_stream = None;
            self.connected = false;
        }
        0
    }
}

// ---------------------------------------------------------------------------
// `epoll` interest table (`Weak<Mutex<OpenFile>>` so closing FDs auto-prunes)
// ---------------------------------------------------------------------------

pub(crate) struct EpollEntry {
    pub(crate) fd: i32,
    pub(crate) file: Weak<Mutex<OpenFile>>,
    pub(crate) events: u32,
    pub(crate) data: u64,
    pub(crate) armed: bool,
    pub(crate) last_ready: u32,
}

pub(crate) struct EpollDesc {
    pub(crate) entries: Vec<EpollEntry>,
}

impl EpollDesc {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn prune_closed(&mut self) {
        self.entries.retain(|e| e.file.strong_count() > 0);
    }
}

// ---------------------------------------------------------------------------
// Guest memory ABI helpers (`sockaddr_in`, `sockaddr_un`, `msghdr`, `epoll_event`)
// ---------------------------------------------------------------------------

pub(crate) fn read_guest_sockaddr_in(
    mem: &mut GuestMem,
    addr_va: u64,
    addrlen: u32,
) -> Result<([u8; 4], u16), i64> {
    if addr_va == 0 || addrlen < 16 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 16];
    mem.read_guest(addr_va, &mut raw)?;
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    if family != AF_INET {
        return Err(EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let ip = [raw[4], raw[5], raw[6], raw[7]];
    Ok((ip, port))
}

pub(crate) fn write_guest_sockaddr_in(
    mem: &mut GuestMem,
    addr_va: u64,
    addrlen_va: u64,
    ip: [u8; 4],
    port: u16,
) -> Result<(), i64> {
    let max_len = mem.read_guest_u32(addrlen_va)? as usize;
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&AF_INET.to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[4..8].copy_from_slice(&ip);
    let copy_n = max_len.min(16);
    if copy_n > 0 {
        mem.write_guest(addr_va, &raw[..copy_n])?;
    }
    mem.write_guest_u32(addrlen_va, 16)?;
    Ok(())
}

pub(crate) fn write_guest_sockaddr_un(
    mem: &mut GuestMem,
    addr_va: u64,
    addrlen_va: u64,
) -> Result<(), i64> {
    let max_len = mem.read_guest_u32(addrlen_va)? as usize;
    let raw = AF_UNIX.to_le_bytes();
    let copy_n = max_len.min(2);
    if copy_n > 0 {
        mem.write_guest(addr_va, &raw[..copy_n])?;
    }
    mem.write_guest_u32(addrlen_va, 2)?;
    Ok(())
}

pub(crate) struct GuestMsgHdr {
    pub(crate) msg_name: u64,
    pub(crate) msg_namelen: u32,
    pub(crate) msg_iov: u64,
    pub(crate) msg_iovlen: usize,
}

pub(crate) fn read_guest_msghdr(mem: &mut GuestMem, msg_va: u64) -> Result<GuestMsgHdr, i64> {
    if msg_va == 0 {
        return Err(EFAULT);
    }
    let mut raw = [0u8; 56];
    mem.read_guest(msg_va, &mut raw)?;
    Ok(GuestMsgHdr {
        msg_name: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
        msg_namelen: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
        msg_iov: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
        msg_iovlen: u64::from_le_bytes(raw[24..32].try_into().unwrap()) as usize,
    })
}

/// Architecture-accurate `sizeof(struct epoll_event)`:
/// - `x86_64`: 12 bytes (`__attribute__((packed))`, `data` at offset 4)
/// - `aarch64` / `riscv64`: 16 bytes (naturally aligned, `data` at offset 8)
#[inline]
pub(crate) const fn epoll_event_stride(arch_id: u32) -> usize {
    if arch_id == trap_arch::X86_64 { 12 } else { 16 }
}

pub(crate) fn read_guest_epoll_event(
    mem: &mut GuestMem,
    arch_id: u32,
    va: u64,
) -> Result<(u32, u64), i64> {
    if va == 0 {
        return Err(EFAULT);
    }
    if arch_id == trap_arch::X86_64 {
        let mut raw = [0u8; 12];
        mem.read_guest(va, &mut raw)?;
        let events = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let data = u64::from_le_bytes(raw[4..12].try_into().unwrap());
        Ok((events, data))
    } else {
        let mut raw = [0u8; 16];
        mem.read_guest(va, &mut raw)?;
        let events = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let data = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        Ok((events, data))
    }
}

pub(crate) fn write_guest_epoll_event(
    mem: &mut GuestMem,
    arch_id: u32,
    va: u64,
    events: u32,
    data: u64,
) -> Result<(), i64> {
    if va == 0 {
        return Err(EFAULT);
    }
    if arch_id == trap_arch::X86_64 {
        let mut raw = [0u8; 12];
        raw[0..4].copy_from_slice(&events.to_le_bytes());
        raw[4..12].copy_from_slice(&data.to_le_bytes());
        mem.write_guest(va, &raw)
    } else {
        let mut raw = [0u8; 16];
        raw[0..4].copy_from_slice(&events.to_le_bytes());
        raw[8..16].copy_from_slice(&data.to_le_bytes());
        mem.write_guest(va, &raw)
    }
}

pub(crate) fn map_cairn_err(err: cairn::Error) -> i64 {
    match err {
        cairn::Error::Errno(code) => match code {
            cairn_errno::ERR_AGAIN => EAGAIN,
            cairn_errno::ERR_TIMEOUT => ETIMEDOUT,
            cairn_errno::ERR_PERM => EACCES,
            cairn_errno::ERR_INVAL => EINVAL,
            cairn_errno::ERR_NOSYS => ENOSYS,
            _ => EACCES,
        },
        _ => EACCES,
    }
}

// ---------------------------------------------------------------------------
// `LinuxEmuState` socket, poll/select, epoll, and common ioctl handlers
// ---------------------------------------------------------------------------

impl LinuxEmuState {
    /// Handle file-type-agnostic ioctls (`FIONREAD`, `FIONBIO`, `FIOCLEX`, `FIONCLEX`).
    /// Returns `Some(ret)` if handled, or `None` to fall through to TTY ioctls.
    pub(crate) fn try_common_ioctl(
        &mut self,
        mem: &mut GuestMem,
        fd_num: i32,
        req: u64,
        arg: u64,
    ) -> Option<i64> {
        match req {
            FIOCLEX => {
                if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
                    return Some(EBADF);
                }
                match self.fds[fd_num as usize].as_mut() {
                    Some(entry) => {
                        entry.fd_flags |= 1;
                        Some(0)
                    }
                    None => Some(EBADF),
                }
            }
            FIONCLEX => {
                if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
                    return Some(EBADF);
                }
                match self.fds[fd_num as usize].as_mut() {
                    Some(entry) => {
                        entry.fd_flags &= !1;
                        Some(0)
                    }
                    None => Some(EBADF),
                }
            }
            FIONBIO => {
                let file_rc = match self.get_file(fd_num) {
                    Ok(f) => f,
                    Err(e) => return Some(e),
                };
                let Ok(val) = mem.read_guest_u32(arg) else {
                    return Some(EFAULT);
                };
                let mut f = file_rc.lock();
                if val != 0 {
                    f.open_flags |= O_NONBLOCK as u32;
                } else {
                    f.open_flags &= !(O_NONBLOCK as u32);
                }
                Some(0)
            }
            FIONREAD => {
                let file_rc = match self.get_file(fd_num) {
                    Ok(f) => f,
                    Err(e) => return Some(e),
                };
                let avail: u32 = {
                    let mut f = file_rc.lock();
                    match &mut f.kind {
                        OpenFileKind::Socket(sock) => sock.fionread(),
                        OpenFileKind::PipeRead(pr) => {
                            pr.pipe.lock().buf.len().min(i32::MAX as usize) as u32
                        }
                        OpenFileKind::Stdin { buf } => {
                            let tty_len = self.tty.lock().ready.len();
                            buf.len().saturating_add(tty_len).min(i32::MAX as usize) as u32
                        }
                        OpenFileKind::File { data, pos, .. } => {
                            data.len().saturating_sub(*pos).min(i32::MAX as usize) as u32
                        }
                        _ => 0,
                    }
                };
                if mem.write_guest_u32(arg, avail).is_err() {
                    return Some(EFAULT);
                }
                Some(0)
            }
            _ => None,
        }
    }

    // -----------------------------------------------------------------------
    // Unified readiness probing (`poll` / `ppoll` / `select` / `pselect6` / `epoll`)
    // -----------------------------------------------------------------------

    pub(crate) fn probe_open_file_events(&self, file_rc: &Arc<Mutex<OpenFile>>, requested: i16) -> i16 {
        let mut f = file_rc.lock();
        let mut revents: i16 = 0;
        match &mut f.kind {
            OpenFileKind::Stdin { buf } => {
                if (requested & POLLIN) != 0 {
                    let tty_ready = !self.tty.lock().ready.is_empty();
                    if tty_ready || !buf.is_empty() {
                        revents |= POLLIN;
                    } else {
                        let mut tmp = [0u8; 64];
                        if let Ok(n) = cairn::std::io::read_stdin(&mut tmp) {
                            buf.extend(&tmp[..n]);
                        }
                        if !buf.is_empty() {
                            revents |= POLLIN;
                        }
                    }
                }
            }
            OpenFileKind::Stdout | OpenFileKind::Stderr => {
                if (requested & POLLOUT) != 0 {
                    revents |= POLLOUT;
                }
            }
            OpenFileKind::DevNull | OpenFileKind::DevRandom | OpenFileKind::Dir { .. } => {
                revents |= requested & (POLLIN | POLLOUT);
            }
            OpenFileKind::File {
                readable, writable, ..
            } => {
                if *readable && (requested & POLLIN) != 0 {
                    revents |= POLLIN;
                }
                if *writable && (requested & POLLOUT) != 0 {
                    revents |= POLLOUT;
                }
            }
            OpenFileKind::PipeRead(pr) => {
                let p = pr.pipe.lock();
                if !p.buf.is_empty() && (requested & POLLIN) != 0 {
                    revents |= POLLIN;
                }
                if p.writers == 0 {
                    revents |= POLLHUP;
                    if (requested & POLLIN) != 0 {
                        revents |= POLLIN;
                    }
                    if (requested & POLLRDHUP) != 0 {
                        revents |= POLLRDHUP;
                    }
                }
            }
            OpenFileKind::PipeWrite(pw) => {
                let p = pw.pipe.lock();
                if p.readers == 0 {
                    revents |= POLLERR;
                } else if p.buf.len() < p.cap && (requested & POLLOUT) != 0 {
                    revents |= POLLOUT;
                }
            }
            OpenFileKind::Socket(sock) => {
                revents |= sock.probe_events(requested);
            }
            OpenFileKind::Epoll(_) => {}
        }
        revents
    }

    pub(crate) fn probe_fd_events(&self, fd_num: i32, requested: i16) -> i16 {
        if fd_num < 0 {
            return 0;
        }
        let Ok(file_rc) = self.get_file(fd_num) else {
            return POLLNVAL;
        };
        self.probe_open_file_events(&file_rc, requested)
    }

    fn poll_loop(&mut self, fds_in: &mut [(i32, i16, i16)], timeout_ns: Option<u64>) -> usize {
        let start = cairn::std::time::now_ns();
        let mut slept_ns = 0u64;
        loop {
            let mut ready = 0usize;
            for entry in fds_in.iter_mut() {
                let rev = self.probe_fd_events(entry.0, entry.1);
                entry.2 = rev;
                if rev != 0 {
                    ready += 1;
                }
            }
            if ready > 0 {
                return ready;
            }
            match timeout_ns {
                Some(0) => return 0,
                Some(limit) => {
                    let elapsed = cairn::std::time::now_ns().saturating_sub(start).max(slept_ns);
                    if elapsed >= limit {
                        return 0;
                    }
                    let slice = (limit - elapsed).min(1_000_000);
                    cairn::std::time::sleep_ns(slice);
                    slept_ns = slept_ns.saturating_add(slice);
                }
                None => {
                    let has_external = fds_in.iter().any(|(fd, _, _)| {
                        self.get_file(*fd)
                            .map(|rc| match &rc.lock().kind {
                                OpenFileKind::Stdin { .. } => true,
                                OpenFileKind::Socket(s) => s.domain == AF_INET,
                                _ => false,
                            })
                            .unwrap_or(false)
                    });
                    if !has_external {
                        return 0;
                    }
                    cairn::std::time::sleep_ns(1_000_000);
                    slept_ns = slept_ns.saturating_add(1_000_000);
                }
            }
        }
    }

    pub(crate) fn sys_poll(
        &mut self,
        mem: &mut GuestMem,
        fds_va: u64,
        nfds: usize,
        timeout_ms: i32,
    ) -> i64 {
        if nfds > MAX_GUEST_FDS {
            return EINVAL;
        }
        let timeout_ns = if timeout_ms < 0 {
            None
        } else {
            Some((timeout_ms as u64).saturating_mul(1_000_000))
        };
        self.run_poll_table(mem, fds_va, nfds, timeout_ns)
    }

    pub(crate) fn sys_ppoll(
        &mut self,
        mem: &mut GuestMem,
        fds_va: u64,
        nfds: usize,
        ts_va: u64,
    ) -> i64 {
        if nfds > MAX_GUEST_FDS {
            return EINVAL;
        }
        let timeout_ns = if ts_va == 0 {
            None
        } else {
            let mut ts = [0u8; 16];
            if mem.read_guest(ts_va, &mut ts).is_err() {
                return EFAULT;
            }
            let secs = i64::from_le_bytes(ts[0..8].try_into().unwrap());
            let nsecs = i64::from_le_bytes(ts[8..16].try_into().unwrap());
            if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
                return EINVAL;
            }
            Some(
                (secs as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(nsecs as u64),
            )
        };
        self.run_poll_table(mem, fds_va, nfds, timeout_ns)
    }

    fn run_poll_table(
        &mut self,
        mem: &mut GuestMem,
        fds_va: u64,
        nfds: usize,
        timeout_ns: Option<u64>,
    ) -> i64 {
        let mut entries: Vec<(i32, i16, i16)> = Vec::with_capacity(nfds);
        for i in 0..nfds {
            let mut raw = [0u8; 8];
            if mem
                .read_guest(fds_va.wrapping_add((i * 8) as u64), &mut raw)
                .is_err()
            {
                return EFAULT;
            }
            let fd = i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let events = i16::from_le_bytes(raw[4..6].try_into().unwrap());
            entries.push((fd, events, 0));
        }

        let ready = self.poll_loop(&mut entries, timeout_ns);

        for (i, &(_, _, revents)) in entries.iter().enumerate() {
            if mem
                .write_guest(
                    fds_va.wrapping_add((i * 8 + 6) as u64),
                    &revents.to_le_bytes(),
                )
                .is_err()
            {
                return EFAULT;
            }
        }
        ready as i64
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_select(
        &mut self,
        mem: &mut GuestMem,
        nfds: i32,
        readfds_va: u64,
        writefds_va: u64,
        exceptfds_va: u64,
        timeout_va: u64,
        is_timespec: bool,
    ) -> i64 {
        if nfds < 0 || nfds > 1024 {
            return EINVAL;
        }
        let n_bits = (nfds as usize).min(MAX_GUEST_FDS);
        let fdset_bytes = n_bits.div_ceil(8).max(8);

        let mut r_in = vec![0u8; fdset_bytes];
        let mut w_in = vec![0u8; fdset_bytes];
        let mut e_in = vec![0u8; fdset_bytes];
        if readfds_va != 0 && mem.read_guest(readfds_va, &mut r_in).is_err() {
            return EFAULT;
        }
        if writefds_va != 0 && mem.read_guest(writefds_va, &mut w_in).is_err() {
            return EFAULT;
        }
        if exceptfds_va != 0 && mem.read_guest(exceptfds_va, &mut e_in).is_err() {
            return EFAULT;
        }

        let timeout_ns = if timeout_va == 0 {
            None
        } else {
            let mut raw = [0u8; 16];
            if mem.read_guest(timeout_va, &mut raw).is_err() {
                return EFAULT;
            }
            let secs = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            let sub = i64::from_le_bytes(raw[8..16].try_into().unwrap());
            if secs < 0 || sub < 0 {
                return EINVAL;
            }
            let sub_ns = if is_timespec {
                if sub >= 1_000_000_000 {
                    return EINVAL;
                }
                sub as u64
            } else {
                (sub as u64).saturating_mul(1_000)
            };
            Some(
                (secs as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(sub_ns),
            )
        };

        let mut poll_list: Vec<(i32, i16, i16)> = Vec::new();
        for fd in 0..n_bits {
            let byte = fd / 8;
            let mask = 1u8 << (fd % 8);
            let mut ev = 0i16;
            if readfds_va != 0 && (r_in[byte] & mask) != 0 {
                ev |= POLLIN;
            }
            if writefds_va != 0 && (w_in[byte] & mask) != 0 {
                ev |= POLLOUT;
            }
            let want_exc = exceptfds_va != 0 && (e_in[byte] & mask) != 0;
            if ev != 0 || want_exc {
                if self.get_file(fd as i32).is_err() {
                    return EBADF;
                }
                poll_list.push((fd as i32, ev, 0));
            }
        }

        let _ = self.poll_loop(&mut poll_list, timeout_ns);

        let mut r_out = vec![0u8; fdset_bytes];
        let mut w_out = vec![0u8; fdset_bytes];
        let mut e_out = vec![0u8; fdset_bytes];
        let mut total_bits = 0i64;
        for &(fd, req, rev) in &poll_list {
            let byte = (fd as usize) / 8;
            let mask = 1u8 << ((fd as usize) % 8);
            if (req & POLLIN) != 0 && (rev & (POLLIN | POLLHUP | POLLERR)) != 0 {
                r_out[byte] |= mask;
                total_bits += 1;
            }
            if (req & POLLOUT) != 0 && (rev & (POLLOUT | POLLERR)) != 0 {
                w_out[byte] |= mask;
                total_bits += 1;
            }
            if exceptfds_va != 0 && (e_in[byte] & mask) != 0 && (rev & POLLERR) != 0 {
                e_out[byte] |= mask;
                total_bits += 1;
            }
        }

        if readfds_va != 0 && mem.write_guest(readfds_va, &r_out).is_err() {
            return EFAULT;
        }
        if writefds_va != 0 && mem.write_guest(writefds_va, &w_out).is_err() {
            return EFAULT;
        }
        if exceptfds_va != 0 && mem.write_guest(exceptfds_va, &e_out).is_err() {
            return EFAULT;
        }
        total_bits
    }

    // -----------------------------------------------------------------------
    // `epoll` (`epoll_create1` / `epoll_ctl` / `epoll_pwait` / `epoll_pwait2`)
    // -----------------------------------------------------------------------

    pub(crate) fn sys_epoll_create1(&mut self, flags: u64) -> i64 {
        if (flags & !EPOLL_CLOEXEC) != 0 {
            return EINVAL;
        }
        let fd_flags = if (flags & EPOLL_CLOEXEC) != 0 { 1 } else { 0 };
        let entry = GuestFd {
            file: Arc::new(Mutex::new(OpenFile {
                kind: OpenFileKind::Epoll(EpollDesc::new()),
                open_flags: O_RDWR as u32,
            })),
            fd_flags,
        };
        match self.alloc_fd(3, entry) {
            Ok(fd) => fd,
            Err(e) => e,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_epoll_ctl(
        &mut self,
        mem: &mut GuestMem,
        arch_id: u32,
        epfd: i32,
        op: i32,
        target_fd: i32,
        event_va: u64,
    ) -> i64 {
        if epfd == target_fd {
            return EINVAL;
        }
        let ep_rc = match self.get_file(epfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let target_rc = match self.get_file(target_fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        if Arc::ptr_eq(&ep_rc, &target_rc) {
            return EINVAL;
        }

        let parsed_event = if op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD {
            match read_guest_epoll_event(mem, arch_id, event_va) {
                Ok(pair) => Some(pair),
                Err(e) => return e,
            }
        } else {
            None
        };

        let mut ep_file = ep_rc.lock();
        let OpenFileKind::Epoll(ep) = &mut ep_file.kind else {
            return EINVAL;
        };
        ep.prune_closed();

        let target_weak = Arc::downgrade(&target_rc);
        let existing_pos = ep
            .entries
            .iter()
            .position(|e| e.fd == target_fd && e.file.ptr_eq(&target_weak));

        match op {
            EPOLL_CTL_ADD => {
                if existing_pos.is_some() {
                    return EEXIST;
                }
                let (events, data) = parsed_event.unwrap();
                ep.entries.push(EpollEntry {
                    fd: target_fd,
                    file: target_weak,
                    events,
                    data,
                    armed: true,
                    last_ready: 0,
                });
                0
            }
            EPOLL_CTL_MOD => {
                let Some(idx) = existing_pos else {
                    return ENOENT;
                };
                let (events, data) = parsed_event.unwrap();
                let ent = &mut ep.entries[idx];
                ent.events = events;
                ent.data = data;
                ent.armed = true;
                ent.last_ready = 0;
                0
            }
            EPOLL_CTL_DEL => {
                let Some(idx) = existing_pos else {
                    return ENOENT;
                };
                ep.entries.remove(idx);
                0
            }
            _ => EINVAL,
        }
    }

    pub(crate) fn sys_epoll_wait(
        &mut self,
        mem: &mut GuestMem,
        arch_id: u32,
        epfd: i32,
        events_va: u64,
        maxevents: i32,
        timeout_ms: i32,
    ) -> i64 {
        let timeout_ns = if timeout_ms < 0 {
            None
        } else {
            Some((timeout_ms as u64).saturating_mul(1_000_000))
        };
        self.run_epoll_wait(mem, arch_id, epfd, events_va, maxevents, timeout_ns)
    }

    pub(crate) fn sys_epoll_pwait2(
        &mut self,
        mem: &mut GuestMem,
        arch_id: u32,
        epfd: i32,
        events_va: u64,
        maxevents: i32,
        ts_va: u64,
    ) -> i64 {
        let timeout_ns = if ts_va == 0 {
            None
        } else {
            let mut ts = [0u8; 16];
            if mem.read_guest(ts_va, &mut ts).is_err() {
                return EFAULT;
            }
            let secs = i64::from_le_bytes(ts[0..8].try_into().unwrap());
            let nsecs = i64::from_le_bytes(ts[8..16].try_into().unwrap());
            if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
                return EINVAL;
            }
            Some(
                (secs as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(nsecs as u64),
            )
        };
        self.run_epoll_wait(mem, arch_id, epfd, events_va, maxevents, timeout_ns)
    }

    fn run_epoll_wait(
        &mut self,
        mem: &mut GuestMem,
        arch_id: u32,
        epfd: i32,
        events_va: u64,
        maxevents: i32,
        timeout_ns: Option<u64>,
    ) -> i64 {
        if maxevents <= 0 || maxevents > 4096 {
            return EINVAL;
        }
        if events_va == 0 {
            return EFAULT;
        }
        let ep_rc = match self.get_file(epfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        {
            let ep_file = ep_rc.lock();
            if !matches!(ep_file.kind, OpenFileKind::Epoll(_)) {
                return EINVAL;
            }
        }

        let start = cairn::std::time::now_ns();
        let mut slept_ns = 0u64;
        let max_n = maxevents as usize;

        loop {
            // Snapshot live armed entries outside the epoll lock so probing never deadlocks.
            let snapshot: Vec<(usize, Arc<Mutex<OpenFile>>, u32, u64, u32)> = {
                let mut ep_file = ep_rc.lock();
                let OpenFileKind::Epoll(ep) = &mut ep_file.kind else {
                    return EINVAL;
                };
                ep.prune_closed();
                let mut snap = Vec::with_capacity(ep.entries.len());
                for (idx, ent) in ep.entries.iter().enumerate() {
                    if !ent.armed {
                        continue;
                    }
                    if let Some(arc) = ent.file.upgrade() {
                        snap.push((idx, arc, ent.events, ent.data, ent.last_ready));
                    }
                }
                snap
            };

            let mut ready_out: Vec<(u32, u64)> = Vec::new();
            let mut updates: Vec<(usize, u32, bool)> = Vec::new();
            let mut has_external = false;

            for (idx, file_rc, ev_mask, data, last_ready) in snapshot {
                if matches!(&file_rc.lock().kind, OpenFileKind::Stdin { .. })
                    || matches!(&file_rc.lock().kind, OpenFileKind::Socket(s) if s.domain == AF_INET)
                {
                    has_external = true;
                }
                let mut req_poll: i16 = 0;
                if (ev_mask & EPOLLIN) != 0 {
                    req_poll |= POLLIN;
                }
                if (ev_mask & EPOLLOUT) != 0 {
                    req_poll |= POLLOUT;
                }
                if (ev_mask & EPOLLRDHUP) != 0 {
                    req_poll |= POLLRDHUP;
                }
                let rev = self.probe_open_file_events(&file_rc, req_poll);
                let mut ep_rev: u32 = 0;
                if (rev & POLLIN) != 0 && (ev_mask & EPOLLIN) != 0 {
                    ep_rev |= EPOLLIN;
                }
                if (rev & POLLOUT) != 0 && (ev_mask & EPOLLOUT) != 0 {
                    ep_rev |= EPOLLOUT;
                }
                if (rev & POLLRDHUP) != 0 && (ev_mask & EPOLLRDHUP) != 0 {
                    ep_rev |= EPOLLRDHUP;
                }
                // `EPOLLERR` and `EPOLLHUP` are always reported regardless of mask.
                if (rev & POLLERR) != 0 {
                    ep_rev |= EPOLLERR;
                }
                if (rev & POLLHUP) != 0 {
                    ep_rev |= EPOLLHUP;
                }

                let is_et = (ev_mask & EPOLLET) != 0;
                let report_bits = if is_et {
                    ep_rev & !last_ready
                } else {
                    ep_rev
                };

                if report_bits != 0 && ready_out.len() < max_n {
                    ready_out.push((report_bits, data));
                    let disarm = (ev_mask & EPOLLONESHOT) != 0;
                    updates.push((idx, ep_rev, disarm));
                } else if is_et && ep_rev != last_ready {
                    updates.push((idx, ep_rev, false));
                }
            }

            if !updates.is_empty() {
                let mut ep_file = ep_rc.lock();
                if let OpenFileKind::Epoll(ep) = &mut ep_file.kind {
                    for (idx, new_ready, disarm) in updates {
                        if let Some(ent) = ep.entries.get_mut(idx) {
                            ent.last_ready = new_ready;
                            if disarm {
                                ent.armed = false;
                            }
                        }
                    }
                }
            }

            if !ready_out.is_empty() {
                let stride = epoll_event_stride(arch_id) as u64;
                for (i, &(events, data)) in ready_out.iter().enumerate() {
                    if let Err(e) = write_guest_epoll_event(
                        mem,
                        arch_id,
                        events_va.wrapping_add((i as u64) * stride),
                        events,
                        data,
                    ) {
                        return e;
                    }
                }
                return ready_out.len() as i64;
            }

            match timeout_ns {
                Some(0) => return 0,
                Some(limit) => {
                    let elapsed = cairn::std::time::now_ns().saturating_sub(start).max(slept_ns);
                    if elapsed >= limit {
                        return 0;
                    }
                    let slice = (limit - elapsed).min(1_000_000);
                    cairn::std::time::sleep_ns(slice);
                    slept_ns = slept_ns.saturating_add(slice);
                }
                None => {
                    if !has_external {
                        return 0;
                    }
                    cairn::std::time::sleep_ns(1_000_000);
                    slept_ns = slept_ns.saturating_add(1_000_000);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // BSD Sockets (`socket`/`socketpair`/`bind`/`listen`/`accept4`/`connect`/...)
    // -----------------------------------------------------------------------

    pub(crate) fn sys_socket(&mut self, domain: u64, sock_type: u64, protocol: u64) -> i64 {
        let dom = domain as u16;
        if dom != AF_INET && dom != AF_UNIX {
            return EAFNOSUPPORT;
        }
        let known_flags = SOCK_NONBLOCK | SOCK_CLOEXEC;
        if (sock_type & !(0xF | known_flags)) != 0 {
            return EINVAL;
        }
        let base_type = (sock_type & 0xF) as u32;
        let proto = protocol as u32;
        match (dom, base_type) {
            (AF_INET, SOCK_STREAM) => {
                if proto != 0 && proto != IPPROTO_TCP {
                    return EPROTONOSUPPORT;
                }
            }
            (AF_INET, SOCK_DGRAM) => {
                if proto != 0 && proto != IPPROTO_UDP {
                    return EPROTONOSUPPORT;
                }
            }
            (AF_UNIX, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) => {
                if proto != 0 {
                    return EPROTONOSUPPORT;
                }
            }
            _ => return EPROTOTYPE,
        }
        let fd_flags = if (sock_type & SOCK_CLOEXEC) != 0 { 1 } else { 0 };
        let open_flags = (O_RDWR as u32)
            | if (sock_type & SOCK_NONBLOCK) != 0 {
                O_NONBLOCK as u32
            } else {
                0
            };
        let entry = GuestFd {
            file: Arc::new(Mutex::new(OpenFile {
                kind: OpenFileKind::Socket(SocketDesc::new(dom, base_type, proto)),
                open_flags,
            })),
            fd_flags,
        };
        match self.alloc_fd(3, entry) {
            Ok(fd) => fd,
            Err(e) => e,
        }
    }

    pub(crate) fn sys_socketpair(
        &mut self,
        mem: &mut GuestMem,
        domain: u64,
        sock_type: u64,
        protocol: u64,
        sv_va: u64,
    ) -> i64 {
        let dom = domain as u16;
        if dom != AF_UNIX {
            return if dom == AF_INET {
                EOPNOTSUPP
            } else {
                EAFNOSUPPORT
            };
        }
        let known_flags = SOCK_NONBLOCK | SOCK_CLOEXEC;
        if (sock_type & !(0xF | known_flags)) != 0 {
            return EINVAL;
        }
        let base_type = (sock_type & 0xF) as u32;
        if !matches!(base_type, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) {
            return EPROTOTYPE;
        }
        if protocol != 0 {
            return EPROTONOSUPPORT;
        }
        let fd_flags = if (sock_type & SOCK_CLOEXEC) != 0 { 1 } else { 0 };
        let open_flags = (O_RDWR as u32)
            | if (sock_type & SOCK_NONBLOCK) != 0 {
                O_NONBLOCK as u32
            } else {
                0
            };
        let (sock_a, sock_b) = SocketDesc::new_unix_pair(base_type);

        let fd0 = match self.alloc_fd(
            3,
            GuestFd {
                file: Arc::new(Mutex::new(OpenFile {
                    kind: OpenFileKind::Socket(sock_a),
                    open_flags,
                })),
                fd_flags,
            },
        ) {
            Ok(fd) => fd as i32,
            Err(e) => return e,
        };

        let fd1 = match self.alloc_fd(
            3,
            GuestFd {
                file: Arc::new(Mutex::new(OpenFile {
                    kind: OpenFileKind::Socket(sock_b),
                    open_flags,
                })),
                fd_flags,
            },
        ) {
            Ok(fd) => fd as i32,
            Err(e) => {
                self.fds[fd0 as usize] = None;
                return e;
            }
        };

        let mut pair = [0u8; 8];
        pair[0..4].copy_from_slice(&fd0.to_le_bytes());
        pair[4..8].copy_from_slice(&fd1.to_le_bytes());
        if let Err(e) = mem.write_guest(sv_va, &pair) {
            self.fds[fd0 as usize] = None;
            self.fds[fd1 as usize] = None;
            return e;
        }
        0
    }

    pub(crate) fn sys_bind(
        &mut self,
        mem: &mut GuestMem,
        sockfd: i32,
        addr_va: u64,
        addrlen: u32,
    ) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let domain = {
            let f = file_rc.lock();
            match &f.kind {
                OpenFileKind::Socket(sock) => sock.domain,
                _ => return ENOTSOCK,
            }
        };
        if domain == AF_UNIX {
            return EOPNOTSUPP;
        }
        let (ip, mut port) = match read_guest_sockaddr_in(mem, addr_va, addrlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if port == 0 {
            port = self.alloc_ephemeral_port();
        }
        let mut f = file_rc.lock();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        sock.local_ip = ip;
        sock.local_port = port;
        sock.bound = true;
        if sock.sock_type == SOCK_DGRAM {
            sock.udp_socket = Some(UdpSocket::bind(port));
        }
        0
    }

    pub(crate) fn sys_listen(&mut self, sockfd: i32, _backlog: i32) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.lock();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        if sock.domain != AF_INET || sock.sock_type != SOCK_STREAM {
            return EOPNOTSUPP;
        }
        let port = if sock.bound && sock.local_port != 0 {
            sock.local_port
        } else {
            let ep = self.alloc_ephemeral_port();
            sock.local_port = ep;
            sock.bound = true;
            ep
        };
        match TcpListener::bind(port) {
            Ok(listener) => {
                sock.tcp_listener = Some(listener);
                0
            }
            Err(e) => map_cairn_err(e),
        }
    }

    pub(crate) fn sys_accept4(
        &mut self,
        mem: &mut GuestMem,
        sockfd: i32,
        addr_va: u64,
        addrlen_va: u64,
        flags: u64,
    ) -> i64 {
        let allowed = SOCK_NONBLOCK | SOCK_CLOEXEC;
        if (flags & !allowed) != 0 {
            return EINVAL;
        }
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let (stream, peer_ip, peer_port, local_ip, local_port) = {
            let mut f = file_rc.lock();
            let nonblock = (f.open_flags & (O_NONBLOCK as u32)) != 0;
            let OpenFileKind::Socket(sock) = &mut f.kind else {
                return ENOTSOCK;
            };
            if sock.domain != AF_INET || sock.sock_type != SOCK_STREAM {
                return EOPNOTSUPP;
            }
            let local_ip = sock.local_ip;
            let local_port = sock.local_port;
            let accepted = if let Some(pending) = sock.pending_accept.take() {
                Ok(pending)
            } else if let Some(listener) = sock.tcp_listener.as_ref() {
                if nonblock {
                    listener.accept_timeout(0)
                } else {
                    let start = cairn::std::time::now_ns();
                    let mut slept_ns = 0u64;
                    loop {
                        match listener.accept_timeout(64) {
                            Ok(v) => break Ok(v),
                            Err(cairn::Error::Errno(cairn_errno::ERR_AGAIN)) => {
                                if let Some(limit) = sock.rcvtimeo_ns {
                                    let elapsed = cairn::std::time::now_ns()
                                        .saturating_sub(start)
                                        .max(slept_ns);
                                    if elapsed >= limit {
                                        break Err(cairn::Error::Errno(cairn_errno::ERR_AGAIN));
                                    }
                                    let slice = (limit - elapsed).min(1_000_000);
                                    cairn::std::time::sleep_ns(slice);
                                    slept_ns = slept_ns.saturating_add(slice);
                                } else {
                                    cairn::std::time::sleep_ns(1_000_000);
                                    slept_ns = slept_ns.saturating_add(1_000_000);
                                }
                            }
                            Err(e) => break Err(e),
                        }
                    }
                }
            } else {
                return EINVAL;
            };
            match accepted {
                Ok((s, ip, p)) => (s, ip.octets(), p, local_ip, local_port),
                Err(e) => return map_cairn_err(e),
            }
        };

        let mut client = SocketDesc::new(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        client.tcp_stream = Some(LinuxTcpStream::Direct(stream));
        client.connected = true;
        client.bound = true;
        client.local_ip = local_ip;
        client.local_port = local_port;
        client.peer_ip = peer_ip;
        client.peer_port = peer_port;

        let fd_flags = if (flags & SOCK_CLOEXEC) != 0 { 1 } else { 0 };
        let open_flags = (O_RDWR as u32)
            | if (flags & SOCK_NONBLOCK) != 0 {
                O_NONBLOCK as u32
            } else {
                0
            };
        let client_fd = match self.alloc_fd(
            3,
            GuestFd {
                file: Arc::new(Mutex::new(OpenFile {
                    kind: OpenFileKind::Socket(client),
                    open_flags,
                })),
                fd_flags,
            },
        ) {
            Ok(fd) => fd,
            Err(e) => return e,
        };

        if addr_va != 0 && addrlen_va != 0 {
            if let Err(e) = write_guest_sockaddr_in(mem, addr_va, addrlen_va, peer_ip, peer_port) {
                self.fds[client_fd as usize] = None;
                return e;
            }
        }
        client_fd
    }

    pub(crate) fn sys_connect(
        &mut self,
        mem: &mut GuestMem,
        sockfd: i32,
        addr_va: u64,
        addrlen: u32,
    ) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let domain = {
            let f = file_rc.lock();
            match &f.kind {
                OpenFileKind::Socket(sock) => sock.domain,
                _ => return ENOTSOCK,
            }
        };
        if domain == AF_UNIX {
            // Unconnected AF_UNIX named sockets (e.g. glibc probing `/var/run/nscd/socket`)
            // cleanly report ENOENT so libc falls back to `/etc/hosts` + `/etc/resolv.conf`.
            return ENOENT;
        }
        let (ip, port) = match read_guest_sockaddr_in(mem, addr_va, addrlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let ep_candidate = self.alloc_ephemeral_port();
        let mut f = file_rc.lock();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        if sock.sock_type == SOCK_STREAM {
            match LinuxTcpStream::connect(ip, port) {
                Ok(stream) => {
                    sock.tcp_stream = Some(stream);
                    sock.connected = true;
                    sock.peer_ip = ip;
                    sock.peer_port = port;
                    sock.last_error = 0;
                    if !sock.bound {
                        sock.local_port = ep_candidate;
                        sock.bound = true;
                    }
                    0
                }
                Err(cairn::Error::Errno(cairn_errno::ERR_TIMEOUT)) => {
                    sock.last_error = (-ETIMEDOUT) as i32;
                    ETIMEDOUT
                }
                Err(_) => {
                    sock.last_error = (-ECONNREFUSED) as i32;
                    ECONNREFUSED
                }
            }
        } else {
            sock.peer_ip = ip;
            sock.peer_port = port;
            sock.connected = true;
            sock.last_error = 0;
            if !sock.bound {
                sock.local_port = ep_candidate;
                sock.bound = true;
                sock.udp_socket = Some(UdpSocket::bind(ep_candidate));
            }
            0
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_sendto(
        &mut self,
        mem: &mut GuestMem,
        sockfd: i32,
        buf_va: u64,
        len: usize,
        _flags: u64,
        dest_addr_va: u64,
        addrlen: u32,
    ) -> i64 {
        let capped = len.min(MAX_IO_CHUNK);
        let mut tmp = vec![0u8; capped];
        if capped > 0 {
            if let Err(e) = mem.read_guest(buf_va, &mut tmp) {
                return e;
            }
        }
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let dest = if dest_addr_va != 0 && addrlen > 0 {
            match read_guest_sockaddr_in(mem, dest_addr_va, addrlen) {
                Ok(v) => Some(v),
                Err(e) => return e,
            }
        } else {
            None
        };
        let ep_candidate = self.alloc_ephemeral_port();
        let mut f = file_rc.lock();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        match sock.write_bytes(&tmp, dest, || ep_candidate) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_recvfrom(
        &mut self,
        mem: &mut GuestMem,
        sockfd: i32,
        buf_va: u64,
        len: usize,
        flags: u64,
        src_addr_va: u64,
        addrlen_va: u64,
    ) -> i64 {
        let capped = len.min(MAX_IO_CHUNK);
        let mut tmp = vec![0u8; capped];
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let ep_candidate = self.alloc_ephemeral_port();
        let (copied, full_len, src_addr, domain) = {
            let mut f = file_rc.lock();
            let nonblock = (f.open_flags & (O_NONBLOCK as u32)) != 0;
            let OpenFileKind::Socket(sock) = &mut f.kind else {
                return ENOTSOCK;
            };
            let dom = sock.domain;
            match sock.read_bytes(&mut tmp, nonblock, flags, || ep_candidate) {
                Ok((c, full, addr, _trunc)) => (c, full, addr, dom),
                Err(e) => return e,
            }
        };

        if copied > 0 {
            if let Err(e) = mem.write_guest(buf_va, &tmp[..copied]) {
                return e;
            }
        }
        if src_addr_va != 0 && addrlen_va != 0 {
            let addr_res = if let Some((ip, port)) = src_addr {
                write_guest_sockaddr_in(mem, src_addr_va, addrlen_va, ip, port)
            } else if domain == AF_UNIX {
                write_guest_sockaddr_un(mem, src_addr_va, addrlen_va)
            } else {
                Ok(())
            };
            if let Err(e) = addr_res {
                return e;
            }
        }
        if (flags & MSG_TRUNC) != 0 {
            full_len as i64
        } else {
            copied as i64
        }
    }

    pub(crate) fn sys_sendmsg(
        &mut self,
        mem: &mut GuestMem,
        sockfd: i32,
        msg_va: u64,
        _flags: u64,
    ) -> i64 {
        let hdr = match read_guest_msghdr(mem, msg_va) {
            Ok(h) => h,
            Err(e) => return e,
        };
        if hdr.msg_iovlen > 1024 {
            return EMSGSIZE;
        }
        let mut payload = Vec::new();
        for i in 0..hdr.msg_iovlen {
            let entry_va = hdr.msg_iov.wrapping_add((i * 16) as u64);
            let Ok(base) = mem.read_guest_u64(entry_va) else {
                return EFAULT;
            };
            let Ok(len) = mem.read_guest_u64(entry_va + 8) else {
                return EFAULT;
            };
            if len == 0 {
                continue;
            }
            let room = MAX_IO_CHUNK.saturating_sub(payload.len());
            if room == 0 {
                break;
            }
            let take = (len as usize).min(room);
            let start = payload.len();
            payload.resize(start + take, 0);
            if let Err(e) = mem.read_guest(base, &mut payload[start..]) {
                return e;
            }
        }

        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let dest = if hdr.msg_name != 0 && hdr.msg_namelen > 0 {
            match read_guest_sockaddr_in(mem, hdr.msg_name, hdr.msg_namelen) {
                Ok(v) => Some(v),
                Err(e) => return e,
            }
        } else {
            None
        };
        let ep_candidate = self.alloc_ephemeral_port();
        let mut f = file_rc.lock();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        match sock.write_bytes(&payload, dest, || ep_candidate) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    }

    pub(crate) fn sys_recvmsg(
        &mut self,
        mem: &mut GuestMem,
        sockfd: i32,
        msg_va: u64,
        flags: u64,
    ) -> i64 {
        let hdr = match read_guest_msghdr(mem, msg_va) {
            Ok(h) => h,
            Err(e) => return e,
        };
        if hdr.msg_iovlen > 1024 {
            return EINVAL;
        }
        let mut iovs: Vec<(u64, usize)> = Vec::with_capacity(hdr.msg_iovlen);
        let mut total_cap = 0usize;
        for i in 0..hdr.msg_iovlen {
            let entry_va = hdr.msg_iov.wrapping_add((i * 16) as u64);
            let Ok(base) = mem.read_guest_u64(entry_va) else {
                return EFAULT;
            };
            let Ok(len) = mem.read_guest_u64(entry_va + 8) else {
                return EFAULT;
            };
            let l = (len as usize).min(MAX_IO_CHUNK.saturating_sub(total_cap));
            iovs.push((base, l));
            total_cap = total_cap.saturating_add(l);
        }

        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut tmp = vec![0u8; total_cap];
        let ep_candidate = self.alloc_ephemeral_port();
        let (copied, full_len, src_addr, truncated, domain) = {
            let mut f = file_rc.lock();
            let nonblock = (f.open_flags & (O_NONBLOCK as u32)) != 0;
            let OpenFileKind::Socket(sock) = &mut f.kind else {
                return ENOTSOCK;
            };
            let dom = sock.domain;
            match sock.read_bytes(&mut tmp, nonblock, flags, || ep_candidate) {
                Ok((c, full, addr, trunc)) => (c, full, addr, trunc, dom),
                Err(e) => return e,
            }
        };

        // Scatter received bytes across the caller's iovec array.
        let mut offset = 0usize;
        for (base, len) in iovs {
            if offset >= copied {
                break;
            }
            if len == 0 {
                continue;
            }
            let take = len.min(copied - offset);
            if let Err(e) = mem.write_guest(base, &tmp[offset..offset + take]) {
                return e;
            }
            offset += take;
        }

        // Write optional peer address back to `msg_name` / `msg_namelen`.
        if hdr.msg_name != 0 && hdr.msg_namelen > 0 {
            if let Some((ip, port)) = src_addr {
                let mut raw = [0u8; 16];
                raw[0..2].copy_from_slice(&AF_INET.to_le_bytes());
                raw[2..4].copy_from_slice(&port.to_be_bytes());
                raw[4..8].copy_from_slice(&ip);
                let copy_n = (hdr.msg_namelen as usize).min(16);
                if mem.write_guest(hdr.msg_name, &raw[..copy_n]).is_err()
                    || mem.write_guest_u32(msg_va + 8, 16).is_err()
                {
                    return EFAULT;
                }
            } else if domain == AF_UNIX {
                let raw = AF_UNIX.to_le_bytes();
                let copy_n = (hdr.msg_namelen as usize).min(2);
                if mem.write_guest(hdr.msg_name, &raw[..copy_n]).is_err()
                    || mem.write_guest_u32(msg_va + 8, 2).is_err()
                {
                    return EFAULT;
                }
            }
        }

        // Clear `msg_controllen` (no ancillary cmsgs) and update `msg_flags`.
        let out_flags: i32 = if truncated { MSG_TRUNC as i32 } else { 0 };
        if mem.write_guest_u64(msg_va + 40, 0).is_err()
            || mem.write_guest_u32(msg_va + 48, out_flags as u32).is_err()
        {
            return EFAULT;
        }

        if (flags & MSG_TRUNC) != 0 {
            full_len as i64
        } else {
            copied as i64
        }
    }

    pub(crate) fn sys_setsockopt(
        &self,
        mem: &mut GuestMem,
        sockfd: i32,
        level: i32,
        optname: i32,
        optval_va: u64,
        optlen: u32,
    ) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.lock();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        if optval_va == 0 {
            return if optlen == 0 { 0 } else { EFAULT };
        }
        match level {
            SOL_SOCKET => match optname {
                SO_REUSEADDR | SO_REUSEPORT | SO_KEEPALIVE | SO_BROADCAST | SO_DONTROUTE
                | SO_SNDBUF | SO_RCVBUF => {
                    if optlen < 4 {
                        return EINVAL;
                    }
                    let Ok(v) = mem.read_guest_u32(optval_va) else {
                        return EFAULT;
                    };
                    let iv = v as i32;
                    match optname {
                        SO_REUSEADDR => sock.reuse_addr = iv,
                        SO_REUSEPORT => sock.reuse_port = iv,
                        SO_KEEPALIVE => sock.keepalive = iv,
                        SO_BROADCAST => sock.broadcast = iv,
                        SO_DONTROUTE => sock.dontroute = iv,
                        SO_SNDBUF => sock.sndbuf = iv.max(4096),
                        SO_RCVBUF => sock.rcvbuf = iv.max(4096),
                        _ => {}
                    }
                }
                SO_LINGER => {
                    if optlen < 8 {
                        return EINVAL;
                    }
                    let mut raw = [0u8; 8];
                    if mem.read_guest(optval_va, &mut raw).is_err() {
                        return EFAULT;
                    }
                    sock.linger[0] = i32::from_le_bytes(raw[0..4].try_into().unwrap());
                    sock.linger[1] = i32::from_le_bytes(raw[4..8].try_into().unwrap());
                }
                SO_RCVTIMEO | SO_SNDTIMEO => {
                    if optlen < 16 {
                        return EINVAL;
                    }
                    let mut raw = [0u8; 16];
                    if mem.read_guest(optval_va, &mut raw).is_err() {
                        return EFAULT;
                    }
                    let secs = i64::from_le_bytes(raw[0..8].try_into().unwrap());
                    let usecs = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                    if secs < 0 || !(0..1_000_000).contains(&usecs) {
                        return EINVAL;
                    }
                    let total_ns = (secs as u64)
                        .saturating_mul(1_000_000_000)
                        .saturating_add((usecs as u64).saturating_mul(1_000));
                    let opt_ns = if total_ns == 0 { None } else { Some(total_ns) };
                    if optname == SO_RCVTIMEO {
                        sock.rcvtimeo_ns = opt_ns;
                    } else {
                        sock.sndtimeo_ns = opt_ns;
                    }
                }
                _ => {}
            },
            level_tcp if level_tcp == IPPROTO_TCP as i32 => {
                if optlen < 4 {
                    return EINVAL;
                }
                let Ok(v) = mem.read_guest_u32(optval_va) else {
                    return EFAULT;
                };
                let iv = v as i32;
                match optname {
                    TCP_NODELAY => sock.tcp_nodelay = iv,
                    TCP_CORK => sock.tcp_cork = iv,
                    TCP_MAXSEG => sock.tcp_maxseg = iv,
                    TCP_KEEPIDLE => sock.tcp_keepidle = iv,
                    TCP_KEEPINTVL => sock.tcp_keepintvl = iv,
                    TCP_KEEPCNT => sock.tcp_keepcnt = iv,
                    _ => {}
                }
            }
            level_ip if level_ip == IPPROTO_IP as i32 => {
                if optlen >= 4
                    && let Ok(v) = mem.read_guest_u32(optval_va)
                {
                    match optname {
                        IP_TTL => sock.ip_ttl = v as i32,
                        IP_TOS => sock.ip_tos = v as i32,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        0
    }

    pub(crate) fn sys_getsockopt(
        &self,
        mem: &mut GuestMem,
        sockfd: i32,
        level: i32,
        optname: i32,
        optval_va: u64,
        optlen_va: u64,
    ) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.lock();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        let Ok(cur_len) = mem.read_guest_u32(optlen_va) else {
            return EFAULT;
        };

        if level == SOL_SOCKET && optname == SO_LINGER {
            if cur_len < 8 {
                return EINVAL;
            }
            let mut raw = [0u8; 8];
            raw[0..4].copy_from_slice(&sock.linger[0].to_le_bytes());
            raw[4..8].copy_from_slice(&sock.linger[1].to_le_bytes());
            if mem.write_guest(optval_va, &raw).is_err() || mem.write_guest_u32(optlen_va, 8).is_err()
            {
                return EFAULT;
            }
            return 0;
        }
        if level == SOL_SOCKET && (optname == SO_RCVTIMEO || optname == SO_SNDTIMEO) {
            if cur_len < 16 {
                return EINVAL;
            }
            let ns = if optname == SO_RCVTIMEO {
                sock.rcvtimeo_ns.unwrap_or(0)
            } else {
                sock.sndtimeo_ns.unwrap_or(0)
            };
            let secs = (ns / 1_000_000_000) as i64;
            let usecs = ((ns % 1_000_000_000) / 1_000) as i64;
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&secs.to_le_bytes());
            raw[8..16].copy_from_slice(&usecs.to_le_bytes());
            if mem.write_guest(optval_va, &raw).is_err()
                || mem.write_guest_u32(optlen_va, 16).is_err()
            {
                return EFAULT;
            }
            return 0;
        }

        if cur_len < 4 {
            return EINVAL;
        }
        let val: i32 = match level {
            SOL_SOCKET => match optname {
                SO_ERROR => core::mem::take(&mut sock.last_error),
                SO_TYPE => sock.sock_type as i32,
                SO_REUSEADDR => sock.reuse_addr,
                SO_REUSEPORT => sock.reuse_port,
                SO_KEEPALIVE => sock.keepalive,
                SO_BROADCAST => sock.broadcast,
                SO_DONTROUTE => sock.dontroute,
                SO_SNDBUF => sock.sndbuf,
                SO_RCVBUF => sock.rcvbuf,
                SO_ACCEPTCONN => i32::from(sock.tcp_listener.is_some()),
                SO_DOMAIN => sock.domain as i32,
                SO_PROTOCOL => sock.protocol as i32,
                _ => 0,
            },
            level_tcp if level_tcp == IPPROTO_TCP as i32 => match optname {
                TCP_NODELAY => sock.tcp_nodelay,
                TCP_CORK => sock.tcp_cork,
                TCP_MAXSEG => sock.tcp_maxseg,
                TCP_KEEPIDLE => sock.tcp_keepidle,
                TCP_KEEPINTVL => sock.tcp_keepintvl,
                TCP_KEEPCNT => sock.tcp_keepcnt,
                _ => 0,
            },
            level_ip if level_ip == IPPROTO_IP as i32 => match optname {
                IP_TTL => sock.ip_ttl,
                IP_TOS => sock.ip_tos,
                _ => 0,
            },
            _ => 0,
        };
        if mem.write_guest_u32(optval_va, val as u32).is_err()
            || mem.write_guest_u32(optlen_va, 4).is_err()
        {
            return EFAULT;
        }
        0
    }

    pub(crate) fn sys_getsockname(
        &self,
        mem: &mut GuestMem,
        sockfd: i32,
        addr_va: u64,
        addrlen_va: u64,
        peer: bool,
    ) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let f = file_rc.lock();
        let OpenFileKind::Socket(sock) = &f.kind else {
            return ENOTSOCK;
        };
        if sock.domain == AF_UNIX {
            if peer && !sock.connected {
                return ENOTCONN;
            }
            return match write_guest_sockaddr_un(mem, addr_va, addrlen_va) {
                Ok(()) => 0,
                Err(e) => e,
            };
        }
        let (ip, port) = if peer {
            if !sock.connected {
                return ENOTCONN;
            }
            (sock.peer_ip, sock.peer_port)
        } else {
            (sock.local_ip, sock.local_port)
        };
        match write_guest_sockaddr_in(mem, addr_va, addrlen_va, ip, port) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    pub(crate) fn sys_shutdown(&self, sockfd: i32, how: i32) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.lock();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        sock.shutdown(how)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::test_mock_kernel::with_mock_guest_kernel;
    use crate::guest_mem::{MapFixedMode, PROT_READ, PROT_WRITE};
    use crate::syscall_table::{LinuxSyscall, SyscallAction, decode_syscall};
    use cairn_abi::{CapId, SyscallTrapFrame};

    fn trap(arch_id: u32, nr: u64, args: [u64; 6]) -> SyscallTrapFrame {
        SyscallTrapFrame {
            nr,
            args,
            pc: 0x4000_2000,
            sp: 0x7EFF_F000,
            tls_base: 0,
            ret: 0,
            child_domain_id: 2,
            child_vcore_id: 0,
            arch_id,
            _pad: 0,
        }
    }

    #[test]
    fn decode_network_and_epoll_syscalls_across_all_arches() {
        for &arch in &[trap_arch::AARCH64, trap_arch::RISCV64] {
            assert_eq!(decode_syscall(arch, 20), LinuxSyscall::EpollCreate1);
            assert_eq!(decode_syscall(arch, 21), LinuxSyscall::EpollCtl);
            assert_eq!(decode_syscall(arch, 22), LinuxSyscall::EpollPwait);
            assert_eq!(decode_syscall(arch, 72), LinuxSyscall::Pselect6);
            assert_eq!(decode_syscall(arch, 73), LinuxSyscall::Ppoll);
            assert_eq!(decode_syscall(arch, 198), LinuxSyscall::Socket);
            assert_eq!(decode_syscall(arch, 199), LinuxSyscall::Socketpair);
            assert_eq!(decode_syscall(arch, 200), LinuxSyscall::Bind);
            assert_eq!(decode_syscall(arch, 201), LinuxSyscall::Listen);
            assert_eq!(decode_syscall(arch, 202), LinuxSyscall::Accept);
            assert_eq!(decode_syscall(arch, 203), LinuxSyscall::Connect);
            assert_eq!(decode_syscall(arch, 204), LinuxSyscall::Getsockname);
            assert_eq!(decode_syscall(arch, 205), LinuxSyscall::Getpeername);
            assert_eq!(decode_syscall(arch, 206), LinuxSyscall::Sendto);
            assert_eq!(decode_syscall(arch, 207), LinuxSyscall::Recvfrom);
            assert_eq!(decode_syscall(arch, 208), LinuxSyscall::Setsockopt);
            assert_eq!(decode_syscall(arch, 209), LinuxSyscall::Getsockopt);
            assert_eq!(decode_syscall(arch, 210), LinuxSyscall::Shutdown);
            assert_eq!(decode_syscall(arch, 211), LinuxSyscall::Sendmsg);
            assert_eq!(decode_syscall(arch, 212), LinuxSyscall::Recvmsg);
            assert_eq!(decode_syscall(arch, 242), LinuxSyscall::Accept4);
            assert_eq!(decode_syscall(arch, 441), LinuxSyscall::EpollPwait2);
        }

        assert_eq!(decode_syscall(trap_arch::X86_64, 41), LinuxSyscall::Socket);
        assert_eq!(decode_syscall(trap_arch::X86_64, 46), LinuxSyscall::Sendmsg);
        assert_eq!(decode_syscall(trap_arch::X86_64, 47), LinuxSyscall::Recvmsg);
        assert_eq!(decode_syscall(trap_arch::X86_64, 53), LinuxSyscall::Socketpair);
        assert_eq!(decode_syscall(trap_arch::X86_64, 213), LinuxSyscall::EpollCreate);
        assert_eq!(decode_syscall(trap_arch::X86_64, 232), LinuxSyscall::EpollWait);
        assert_eq!(decode_syscall(trap_arch::X86_64, 233), LinuxSyscall::EpollCtl);
        assert_eq!(decode_syscall(trap_arch::X86_64, 281), LinuxSyscall::EpollPwait);
        assert_eq!(decode_syscall(trap_arch::X86_64, 291), LinuxSyscall::EpollCreate1);
        assert_eq!(decode_syscall(trap_arch::X86_64, 441), LinuxSyscall::EpollPwait2);
    }

    #[test]
    fn sockaddr_in_parsing_and_serialization_roundtrip() {
        with_mock_guest_kernel(|| {
            let mut gm = GuestMem::new(CapId(1), CapId(2));
            let mut pending = VecDeque::new();
            let buf = gm
                .mmap_anon(0, 4096, PROT_READ | PROT_WRITE, MapFixedMode::None, &mut pending)
                .unwrap();
            let addr_va = buf;
            let len_va = buf + 64;

            gm.write_guest_u32(len_va, 16).unwrap();
            write_guest_sockaddr_in(&mut gm, addr_va, len_va, [10, 0, 2, 3], 53).unwrap();
            assert_eq!(gm.read_guest_u32(len_va).unwrap(), 16);

            let (ip, port) = read_guest_sockaddr_in(&mut gm, addr_va, 16).unwrap();
            assert_eq!(ip, [10, 0, 2, 3]);
            assert_eq!(port, 53);

            // Network byte order verification: port 53 = 0x0035 -> [0x00, 0x35] at bytes 2..4.
            let mut raw = [0u8; 16];
            gm.read_guest(addr_va, &mut raw).unwrap();
            assert_eq!(&raw[0..2], &AF_INET.to_le_bytes());
            assert_eq!(&raw[2..4], &[0x00, 0x35]);
            assert_eq!(&raw[4..8], &[10, 0, 2, 3]);

            // Short addrlen -> EINVAL; wrong family -> EAFNOSUPPORT.
            assert_eq!(read_guest_sockaddr_in(&mut gm, addr_va, 8), Err(EINVAL));
            raw[0..2].copy_from_slice(&10u16.to_le_bytes()); // AF_INET6
            gm.write_guest(addr_va, &raw).unwrap();
            assert_eq!(
                read_guest_sockaddr_in(&mut gm, addr_va, 16),
                Err(EAFNOSUPPORT)
            );

            // Truncated output buffer writes prefix and still reports full 16-byte length.
            gm.write_guest_u32(len_va, 4).unwrap();
            write_guest_sockaddr_in(&mut gm, addr_va, len_va, [127, 0, 0, 1], 8080).unwrap();
            assert_eq!(gm.read_guest_u32(len_va).unwrap(), 16);

            gm.cleanup(&mut pending);
        });
    }

    #[test]
    fn af_unix_socketpair_stream_dgram_send_recv_sendmsg_poll_epoll_and_nonblock_eagain() {
        with_mock_guest_kernel(|| {
            let mut gm = GuestMem::new(CapId(1), CapId(2));
            let mut pending = VecDeque::new();
            let page = gm
                .mmap_anon(0, 8192, PROT_READ | PROT_WRITE, MapFixedMode::None, &mut pending)
                .unwrap();
            let mut emu = LinuxEmuState::new(50, "/bin/net-test");

            // 1. `socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv)`
            let sv_va = page;
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        199,
                        [AF_UNIX as u64, SOCK_STREAM as u64 | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv_va, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            let sv0 = gm.read_guest_u32(sv_va).unwrap() as i32;
            let sv1 = gm.read_guest_u32(sv_va + 4).unwrap() as i32;
            assert!(sv0 >= 3 && sv1 > sv0);

            // Verify `FD_CLOEXEC` and `O_NONBLOCK` via `fcntl`.
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 25, [sv0 as u64, 1, 0, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(1)
            );
            let SyscallAction::Resume(fl) = emu.dispatch(
                &mut gm,
                &trap(trap_arch::AARCH64, 25, [sv0 as u64, 3, 0, 0, 0, 0]),
                &mut pending,
            ) else {
                panic!();
            };
            assert_ne!(fl & (O_NONBLOCK as i64), 0);

            // Non-blocking read on empty socketpair -> `-EAGAIN`.
            let io_va = page + 128;
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 63, [sv0 as u64, io_va, 32, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(EAGAIN)
            );

            // 2. Register `sv0` in `epoll_create1(EPOLL_CLOEXEC)` for `EPOLLIN`.
            let SyscallAction::Resume(epfd) = emu.dispatch(
                &mut gm,
                &trap(trap_arch::AARCH64, 20, [EPOLL_CLOEXEC, 0, 0, 0, 0, 0]),
                &mut pending,
            ) else {
                panic!();
            };
            assert!(epfd > sv1 as i64);

            let ev_in_va = page + 256;
            let ev_out_va = page + 320;
            write_guest_epoll_event(&mut gm, trap_arch::AARCH64, ev_in_va, EPOLLIN, 0xCAFE_BABE)
                .unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        21,
                        [epfd as u64, EPOLL_CTL_ADD as u64, sv0 as u64, ev_in_va, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );

            // `epoll_pwait` with timeout=0 reports 0 events before any write.
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        22,
                        [epfd as u64, ev_out_va, 4, 0, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );

            // 3. Write "hello-unix" to `sv1`; check `FIONREAD`, `ppoll`, and `epoll_pwait` on `sv0`.
            gm.write_guest(io_va, b"hello-unix").unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 64, [sv1 as u64, io_va, 10, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(10)
            );

            // `ioctl(sv0, FIONREAD, &avail)` -> 10 bytes readable.
            let avail_va = page + 400;
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 29, [sv0 as u64, FIONREAD, avail_va, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(gm.read_guest_u32(avail_va).unwrap(), 10);

            // `ppoll` on `sv0` (POLLIN) and `sv1` (POLLOUT) -> both ready!
            let pfd_va = page + 448;
            let mut pfds = [0u8; 16];
            pfds[0..4].copy_from_slice(&sv0.to_le_bytes());
            pfds[4..6].copy_from_slice(&POLLIN.to_le_bytes());
            pfds[8..12].copy_from_slice(&sv1.to_le_bytes());
            pfds[12..14].copy_from_slice(&POLLOUT.to_le_bytes());
            gm.write_guest(pfd_va, &pfds).unwrap();
            let ts_va = page + 480;
            gm.write_guest(ts_va, &[0u8; 16]).unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 73, [pfd_va, 2, ts_va, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(2)
            );
            gm.read_guest(pfd_va, &mut pfds).unwrap();
            assert_eq!(i16::from_le_bytes([pfds[6], pfds[7]]), POLLIN);
            assert_eq!(i16::from_le_bytes([pfds[14], pfds[15]]), POLLOUT);

            // `epoll_pwait` reports `EPOLLIN` with `data = 0xCAFE_BABE` (16-byte aarch64 layout).
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        22,
                        [epfd as u64, ev_out_va, 4, 0, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(1)
            );
            let (rev, rdata) =
                read_guest_epoll_event(&mut gm, trap_arch::AARCH64, ev_out_va).unwrap();
            assert_eq!(rev, EPOLLIN);
            assert_eq!(rdata, 0xCAFE_BABE);

            // `recvfrom` with `MSG_PEEK` leaves bytes intact; subsequent `read` consumes them.
            let rx_va = page + 512;
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        207,
                        [sv0 as u64, rx_va, 16, MSG_PEEK, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(10)
            );
            let mut got = [0u8; 10];
            gm.read_guest(rx_va, &mut got).unwrap();
            assert_eq!(&got, b"hello-unix");

            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 63, [sv0 as u64, rx_va, 16, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(10)
            );
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 63, [sv0 as u64, rx_va, 16, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(EAGAIN)
            );

            // 4. `sendmsg` + `recvmsg` scatter-gather over `sv0 -> sv1`.
            let iov_s_va = page + 600;
            let s1_va = page + 640;
            let s2_va = page + 660;
            gm.write_guest(s1_va, b"foo-").unwrap();
            gm.write_guest(s2_va, b"bar!").unwrap();
            gm.write_guest_u64(iov_s_va, s1_va).unwrap();
            gm.write_guest_u64(iov_s_va + 8, 4).unwrap();
            gm.write_guest_u64(iov_s_va + 16, s2_va).unwrap();
            gm.write_guest_u64(iov_s_va + 24, 4).unwrap();

            let msg_va = page + 700;
            gm.write_guest(msg_va, &[0u8; 56]).unwrap();
            gm.write_guest_u64(msg_va + 16, iov_s_va).unwrap();
            gm.write_guest_u64(msg_va + 24, 2).unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 211, [sv0 as u64, msg_va, 0, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(8)
            );

            let r1_va = page + 800;
            let r2_va = page + 820;
            let iov_r_va = page + 840;
            gm.write_guest_u64(iov_r_va, r1_va).unwrap();
            gm.write_guest_u64(iov_r_va + 8, 3).unwrap();
            gm.write_guest_u64(iov_r_va + 16, r2_va).unwrap();
            gm.write_guest_u64(iov_r_va + 24, 8).unwrap();
            gm.write_guest(msg_va, &[0u8; 56]).unwrap();
            gm.write_guest_u64(msg_va + 16, iov_r_va).unwrap();
            gm.write_guest_u64(msg_va + 24, 2).unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 212, [sv1 as u64, msg_va, 0, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(8)
            );
            let mut b1 = [0u8; 3];
            let mut b2 = [0u8; 5];
            gm.read_guest(r1_va, &mut b1).unwrap();
            gm.read_guest(r2_va, &mut b2).unwrap();
            assert_eq!(&b1, b"foo");
            assert_eq!(&b2, b"-bar!");

            // 5. Close `sv1` -> `epoll_pwait` on `sv0` sees `EPOLLIN | EPOLLHUP`, `read` returns 0 (EOF).
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 57, [sv1 as u64, 0, 0, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        22,
                        [epfd as u64, ev_out_va, 4, 0, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(1)
            );
            let (rev_hup, _) =
                read_guest_epoll_event(&mut gm, trap_arch::AARCH64, ev_out_va).unwrap();
            assert_eq!(rev_hup, EPOLLIN | EPOLLHUP);
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 63, [sv0 as u64, rx_va, 16, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );

            // 6. Test `SOCK_DGRAM` socketpair preserves packet boundaries + x86_64 12-byte epoll layout.
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::X86_64,
                        53,
                        [AF_UNIX as u64, SOCK_DGRAM as u64 | SOCK_NONBLOCK, 0, sv_va, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            let dg0 = gm.read_guest_u32(sv_va).unwrap() as i32;
            let dg1 = gm.read_guest_u32(sv_va + 4).unwrap() as i32;
            gm.write_guest(io_va, b"pkt1").unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::X86_64, 1, [dg0 as u64, io_va, 4, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(4)
            );
            gm.write_guest(io_va, b"pkt22").unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::X86_64, 1, [dg0 as u64, io_va, 5, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(5)
            );
            // Reading with large buffer receives ONLY the first datagram ("pkt1").
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::X86_64, 0, [dg1 as u64, rx_va, 64, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(4)
            );
            let mut p1 = [0u8; 4];
            gm.read_guest(rx_va, &mut p1).unwrap();
            assert_eq!(&p1, b"pkt1");

            // Check x86_64 12-byte packed `epoll_event` serialization on `dg1`.
            let SyscallAction::Resume(ep_x86) = emu.dispatch(
                &mut gm,
                &trap(trap_arch::X86_64, 291, [0, 0, 0, 0, 0, 0]),
                &mut pending,
            ) else {
                panic!();
            };
            write_guest_epoll_event(&mut gm, trap_arch::X86_64, ev_in_va, EPOLLIN, 0x1122_3344_5566_7788)
                .unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::X86_64,
                        233,
                        [ep_x86 as u64, EPOLL_CTL_ADD as u64, dg1 as u64, ev_in_va, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::X86_64, 281, [ep_x86 as u64, ev_out_va, 2, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(1)
            );
            let (ev_x, data_x) =
                read_guest_epoll_event(&mut gm, trap_arch::X86_64, ev_out_va).unwrap();
            assert_eq!(ev_x, EPOLLIN);
            assert_eq!(data_x, 0x1122_3344_5566_7788);

            // `reset_for_exec` closes `SOCK_CLOEXEC`/`EPOLL_CLOEXEC` FDs (`sv0`, `epfd`) while
            // preserving non-CLOEXEC sockets (`dg0`, `dg1`, `ep_x86`).
            emu.reset_for_exec("/bin/next");
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 25, [sv0 as u64, 1, 0, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(EBADF)
            );
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 25, [epfd as u64, 1, 0, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(EBADF)
            );
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 63, [dg1 as u64, rx_va, 64, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(5)
            );

            gm.cleanup(&mut pending);
        });
    }

    #[test]
    fn setsockopt_getsockopt_and_fionbio_on_tcp_socket() {
        with_mock_guest_kernel(|| {
            let mut gm = GuestMem::new(CapId(1), CapId(2));
            let mut pending = VecDeque::new();
            let page = gm
                .mmap_anon(0, 4096, PROT_READ | PROT_WRITE, MapFixedMode::None, &mut pending)
                .unwrap();
            let mut emu = LinuxEmuState::new(60, "/bin/sockopt-test");

            let SyscallAction::Resume(fd) = emu.dispatch(
                &mut gm,
                &trap(
                    trap_arch::AARCH64,
                    198,
                    [AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0],
                ),
                &mut pending,
            ) else {
                panic!();
            };
            assert!(fd >= 3);

            let val_va = page;
            let len_va = page + 16;

            // `setsockopt(SO_REUSEADDR = 1)` & `getsockopt(SO_REUSEADDR)`
            gm.write_guest_u32(val_va, 1).unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        208,
                        [fd as u64, SOL_SOCKET as u64, SO_REUSEADDR as u64, val_va, 4, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            gm.write_guest_u32(val_va, 0).unwrap();
            gm.write_guest_u32(len_va, 4).unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        209,
                        [fd as u64, SOL_SOCKET as u64, SO_REUSEADDR as u64, val_va, len_va, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(gm.read_guest_u32(val_va).unwrap(), 1);

            // `setsockopt(IPPROTO_TCP, TCP_NODELAY = 1)` & `getsockopt`
            gm.write_guest_u32(val_va, 1).unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        208,
                        [fd as u64, IPPROTO_TCP as u64, TCP_NODELAY as u64, val_va, 4, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            gm.write_guest_u32(val_va, 0).unwrap();
            gm.write_guest_u32(len_va, 4).unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        209,
                        [fd as u64, IPPROTO_TCP as u64, TCP_NODELAY as u64, val_va, len_va, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(gm.read_guest_u32(val_va).unwrap(), 1);

            // `getsockopt(SO_ERROR)` -> 0, `SO_TYPE` -> SOCK_STREAM, `SO_DOMAIN` -> AF_INET.
            for &(opt, expected) in &[
                (SO_ERROR, 0u32),
                (SO_TYPE, SOCK_STREAM),
                (SO_DOMAIN, AF_INET as u32),
            ] {
                gm.write_guest_u32(val_va, 999).unwrap();
                gm.write_guest_u32(len_va, 4).unwrap();
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap(
                            trap_arch::AARCH64,
                            209,
                            [fd as u64, SOL_SOCKET as u64, opt as u64, val_va, len_va, 0],
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                assert_eq!(gm.read_guest_u32(val_va).unwrap(), expected);
            }

            // `ioctl(FIONBIO, 1)` toggles `O_NONBLOCK` on the socket FD.
            gm.write_guest_u32(val_va, 1).unwrap();
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 29, [fd as u64, FIONBIO, val_va, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            let SyscallAction::Resume(fl) = emu.dispatch(
                &mut gm,
                &trap(trap_arch::AARCH64, 25, [fd as u64, 3, 0, 0, 0, 0]),
                &mut pending,
            ) else {
                panic!();
            };
            assert_ne!(fl & (O_NONBLOCK as i64), 0);

            gm.cleanup(&mut pending);
        });
    }

    #[test]
    fn virtual_etc_resolv_conf_and_hosts_open_and_stat_fallback() {
        use cairn::mock::{MockHost, with_mock_runtime};

        let host = MockHost::new();
        let _ = with_mock_runtime(host, || {
            with_mock_guest_kernel(|| {
                let mut gm = GuestMem::new(CapId(1), CapId(2));
                let mut pending = VecDeque::new();
                let page = gm
                    .mmap_anon(0, 4096, PROT_READ | PROT_WRITE, MapFixedMode::None, &mut pending)
                    .unwrap();
                let mut emu = LinuxEmuState::new(70, "/bin/dns-test");

                let path_va = page;
                let buf_va = page + 128;
                let stat_va = page + 256;

                for &(path, expected) in &[
                    ("/etc/resolv.conf", VIRTUAL_RESOLV_CONF),
                    ("/etc/hosts", VIRTUAL_HOSTS),
                    ("/etc/nsswitch.conf", VIRTUAL_NSSWITCH_CONF),
                ] {
                    let mut pbytes = path.as_bytes().to_vec();
                    pbytes.push(0);
                    gm.write_guest(path_va, &pbytes).unwrap();

                    // `newfstatat` succeeds and reports exact length.
                    assert_eq!(
                        emu.dispatch(
                            &mut gm,
                            &trap(
                                trap_arch::AARCH64,
                                79,
                                [(-100i32) as u64, path_va, stat_va, 0, 0, 0],
                            ),
                            &mut pending,
                        ),
                        SyscallAction::Resume(0)
                    );
                    let mut st = [0u8; 128];
                    gm.read_guest(stat_va, &mut st).unwrap();
                    assert_eq!(
                        i64::from_le_bytes(st[48..56].try_into().unwrap()),
                        expected.len() as i64
                    );

                    // `openat` + `read` returns the exact virtual file content.
                    let SyscallAction::Resume(fd) = emu.dispatch(
                        &mut gm,
                        &trap(
                            trap_arch::AARCH64,
                            56,
                            [(-100i32) as u64, path_va, 0, 0, 0, 0],
                        ),
                        &mut pending,
                    ) else {
                        panic!("openat failed for {path}");
                    };
                    assert!(fd >= 3);
                    assert_eq!(
                        emu.dispatch(
                            &mut gm,
                            &trap(trap_arch::AARCH64, 63, [fd as u64, buf_va, 128, 0, 0, 0]),
                            &mut pending,
                        ),
                        SyscallAction::Resume(expected.len() as i64)
                    );
                    let mut got = vec![0u8; expected.len()];
                    gm.read_guest(buf_va, &mut got).unwrap();
                    assert_eq!(got.as_slice(), expected);
                    assert_eq!(
                        emu.dispatch(
                            &mut gm,
                            &trap(trap_arch::AARCH64, 57, [fd as u64, 0, 0, 0, 0, 0]),
                            &mut pending,
                        ),
                        SyscallAction::Resume(0)
                    );
                }

                gm.cleanup(&mut pending);
            });
        });
    }

    #[test]
    fn ext4_resolv_conf_overrides_virtual_fallback() {
        use cairn::mock::{MockHost, with_mock_runtime};

        let custom = b"nameserver 1.1.1.1\n";
        let host = MockHost::new().with_file("/ext4/etc/resolv.conf", custom.to_vec());
        let _ = with_mock_runtime(host, || {
            with_mock_guest_kernel(|| {
                let mut gm = GuestMem::new(CapId(1), CapId(2));
                let mut pending = VecDeque::new();
                let page = gm
                    .mmap_anon(0, 4096, PROT_READ | PROT_WRITE, MapFixedMode::None, &mut pending)
                    .unwrap();
                let mut emu = LinuxEmuState::new(71, "/bin/dns-custom");
                gm.write_guest(page, b"/etc/resolv.conf\0").unwrap();
                let SyscallAction::Resume(fd) = emu.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 56, [(-100i32) as u64, page, 0, 0, 0, 0]),
                    &mut pending,
                ) else {
                    panic!();
                };
                let buf_va = page + 128;
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap(trap_arch::AARCH64, 63, [fd as u64, buf_va, 64, 0, 0, 0]),
                        &mut pending,
                    ),
                    SyscallAction::Resume(custom.len() as i64)
                );
                let mut got = vec![0u8; custom.len()];
                gm.read_guest(buf_va, &mut got).unwrap();
                assert_eq!(got.as_slice(), custom);
                gm.cleanup(&mut pending);
            });
        });
    }

    #[test]
    fn epoll_edge_triggered_oneshot_pselect6_shutdown_and_fork_sharing() {
        with_mock_guest_kernel(|| {
            let mut gm = GuestMem::new(CapId(1), CapId(2));
            let mut pending = VecDeque::new();
            let page = gm
                .mmap_anon(0, 8192, PROT_READ | PROT_WRITE, MapFixedMode::None, &mut pending)
                .unwrap();
            let mut parent = LinuxEmuState::new(80, "/bin/epoll-test");

            let sv_va = page;
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        199,
                        [AF_UNIX as u64, SOCK_STREAM as u64 | SOCK_NONBLOCK, 0, sv_va, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            let sv0 = gm.read_guest_u32(sv_va).unwrap() as i32;
            let sv1 = gm.read_guest_u32(sv_va + 4).unwrap() as i32;

            // `fork_for_child` shares the AF_UNIX socketpair open file descriptions.
            let mut child = parent.fork_for_child(81);
            let io_va = page + 64;
            gm.write_guest(io_va, b"from-child").unwrap();
            assert_eq!(
                child.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 64, [sv1 as u64, io_va, 10, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(10)
            );

            // `pselect6` on parent sees `sv0` readable.
            let rfds_va = page + 128;
            let ts_va = page + 160;
            gm.write_guest_u64(rfds_va, 1u64 << (sv0 as u32)).unwrap();
            gm.write_guest(ts_va, &[0u8; 16]).unwrap();
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        72,
                        [(sv0 + 1) as u64, rfds_va, 0, 0, ts_va, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(1)
            );
            assert_eq!(gm.read_guest_u64(rfds_va).unwrap(), 1u64 << (sv0 as u32));

            // `epoll` with `EPOLLET | EPOLLONESHOT`: fires once, then stays silent until re-armed.
            let SyscallAction::Resume(epfd) = parent.dispatch(
                &mut gm,
                &trap(trap_arch::AARCH64, 20, [0, 0, 0, 0, 0, 0]),
                &mut pending,
            ) else {
                panic!();
            };
            let ev_in = page + 200;
            let ev_out = page + 240;
            write_guest_epoll_event(
                &mut gm,
                trap_arch::AARCH64,
                ev_in,
                EPOLLIN | EPOLLET | EPOLLONESHOT,
                42,
            )
            .unwrap();
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        21,
                        [epfd as u64, EPOLL_CTL_ADD as u64, sv0 as u64, ev_in, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            // First wait delivers event once.
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 22, [epfd as u64, ev_out, 2, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(1)
            );
            // Second wait returns 0 because `EPOLLONESHOT` disarmed it.
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 22, [epfd as u64, ev_out, 2, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            // Re-arm via `EPOLL_CTL_MOD` with `EPOLLIN | EPOLLRDHUP` + `shutdown(sv1, SHUT_WR)` -> `EPOLLIN | EPOLLRDHUP`.
            assert_eq!(
                child.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 210, [sv1 as u64, SHUT_WR as u64, 0, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            // Writing to `sv1` after `SHUT_WR` returns `-EPIPE`.
            assert_eq!(
                child.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 64, [sv1 as u64, io_va, 4, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(EPIPE)
            );
            write_guest_epoll_event(&mut gm, trap_arch::AARCH64, ev_in, EPOLLIN | EPOLLRDHUP, 99)
                .unwrap();
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        21,
                        [epfd as u64, EPOLL_CTL_MOD as u64, sv0 as u64, ev_in, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 22, [epfd as u64, ev_out, 2, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(1)
            );
            let (rev, rdata) = read_guest_epoll_event(&mut gm, trap_arch::AARCH64, ev_out).unwrap();
            assert_eq!(rev, EPOLLIN | EPOLLRDHUP);
            assert_eq!(rdata, 99);

            // `EPOLL_CTL_DEL` removes `sv0`.
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        21,
                        [epfd as u64, EPOLL_CTL_DEL as u64, sv0 as u64, 0, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 22, [epfd as u64, ev_out, 2, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );

            // `bind` + `getsockname` on AF_INET UDP socket.
            let SyscallAction::Resume(ufd) = parent.dispatch(
                &mut gm,
                &trap(
                    trap_arch::AARCH64,
                    198,
                    [AF_INET as u64, SOCK_DGRAM as u64 | SOCK_NONBLOCK, 0, 0, 0, 0],
                ),
                &mut pending,
            ) else {
                panic!();
            };
            let sa_va = page + 300;
            let salen_va = page + 332;
            gm.write_guest_u32(salen_va, 16).unwrap();
            write_guest_sockaddr_in(&mut gm, sa_va, salen_va, [127, 0, 0, 1], 5353).unwrap();
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 200, [ufd as u64, sa_va, 16, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            let out_sa_va = page + 360;
            gm.write_guest_u32(salen_va, 16).unwrap();
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(
                        trap_arch::AARCH64,
                        204,
                        [ufd as u64, out_sa_va, salen_va, 0, 0, 0],
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(
                read_guest_sockaddr_in(&mut gm, out_sa_va, 16).unwrap(),
                ([127, 0, 0, 1], 5353)
            );
            // Non-blocking UDP `recvfrom` with no pending datagram -> `-EAGAIN`.
            assert_eq!(
                parent.dispatch(
                    &mut gm,
                    &trap(trap_arch::AARCH64, 207, [ufd as u64, io_va, 64, 0, 0, 0]),
                    &mut pending,
                ),
                SyscallAction::Resume(EAGAIN)
            );

            gm.cleanup(&mut pending);
        });
    }
}
