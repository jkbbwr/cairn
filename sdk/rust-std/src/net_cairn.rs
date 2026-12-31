//! Cairn OS `std::net` backend over `cairn_net_resolve` / `cairn_tcp_*` / `cairn_udp_*`.

#![allow(unsafe_op_in_unsafe_fn)]

use crate::ffi::c_char;
use crate::fmt;
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut};
use crate::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, ToSocketAddrs};
use crate::sync::atomic::{AtomicBool, Ordering};
use crate::sync::{Arc, Mutex};
use crate::sys::pal::{ffi, map_cairn_error};
use crate::sys::unsupported;
use crate::time::{Duration, Instant};

fn ipv4_and_port(addr: &SocketAddr) -> io::Result<([u8; 4], u16)> {
    match addr {
        SocketAddr::V4(v4) => Ok((v4.ip().octets(), v4.port())),
        SocketAddr::V6(_) => unsupported(),
    }
}

struct ConnHandle {
    conn_id: u32,
}

impl Drop for ConnHandle {
    fn drop(&mut self) {
        let _ = unsafe { ffi::cairn_tcp_close(self.conn_id) };
    }
}

pub struct TcpStream {
    conn: Arc<ConnHandle>,
    peer: SocketAddr,
    nonblocking: AtomicBool,
    read_timeout: Mutex<Option<Duration>>,
    write_timeout: Mutex<Option<Duration>>,
}

impl TcpStream {
    pub fn connect<A: ToSocketAddrs>(addr: A) -> io::Result<TcpStream> {
        super::each_addr(addr, |a| {
            let (ip, port) = ipv4_and_port(a)?;
            let rc = unsafe { ffi::cairn_tcp_connect(ip.as_ptr(), port) };
            if rc < 0 {
                return Err(map_cairn_error(rc));
            }
            Ok(TcpStream {
                conn: Arc::new(ConnHandle { conn_id: rc as u32 }),
                peer: *a,
                nonblocking: AtomicBool::new(false),
                read_timeout: Mutex::new(None),
                write_timeout: Mutex::new(None),
            })
        })
    }

    pub fn connect_timeout(addr: &SocketAddr, _timeout: Duration) -> io::Result<TcpStream> {
        Self::connect(addr)
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        if let Some(d) = dur
            && d.is_zero()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot set a 0 duration timeout",
            ));
        }
        *self.read_timeout.lock().unwrap_or_else(|e| e.into_inner()) = dur;
        Ok(())
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        if let Some(d) = dur
            && d.is_zero()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot set a 0 duration timeout",
            ));
        }
        *self.write_timeout.lock().unwrap_or_else(|e| e.into_inner()) = dur;
        Ok(())
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(*self.read_timeout.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(*self.write_timeout.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn peek(&self, _buf: &mut [u8]) -> io::Result<usize> {
        unsupported()
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = self
            .read_timeout
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map(|d| Instant::now() + d);
        loop {
            let rc = unsafe { ffi::cairn_tcp_read(self.conn.conn_id, buf.as_mut_ptr(), buf.len()) };
            if rc == -7 && !self.nonblocking.load(Ordering::Relaxed) {
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "tcp read timed out"));
                }
                unsafe { ffi::cairn_sleep_ns(1_000_000) };
                continue;
            }
            if rc < 0 {
                return Err(map_cairn_error(rc));
            }
            return Ok(rc as usize);
        }
    }

    pub fn read_buf(&self, cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        crate::io::default_read_buf(|b| self.read(b), cursor)
    }

    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        crate::io::default_read_vectored(|b| self.read(b), bufs)
    }

    pub fn is_read_vectored(&self) -> bool {
        false
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let rc = unsafe { ffi::cairn_tcp_write(self.conn.conn_id, buf.as_ptr(), buf.len()) };
        if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(rc as usize) }
    }

    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        crate::io::default_write_vectored(|b| self.write(b), bufs)
    }

    pub fn is_write_vectored(&self) -> bool {
        false
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
    }

    pub fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
        let rc = unsafe { ffi::cairn_tcp_close(self.conn.conn_id) };
        if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(()) }
    }

    pub fn duplicate(&self) -> io::Result<TcpStream> {
        Ok(TcpStream {
            conn: Arc::clone(&self.conn),
            peer: self.peer,
            nonblocking: AtomicBool::new(self.nonblocking.load(Ordering::Relaxed)),
            read_timeout: Mutex::new(*self.read_timeout.lock().unwrap_or_else(|e| e.into_inner())),
            write_timeout: Mutex::new(*self.write_timeout.lock().unwrap_or_else(|e| e.into_inner())),
        })
    }

    pub fn set_linger(&self, _: Option<Duration>) -> io::Result<()> {
        unsupported()
    }

    pub fn linger(&self) -> io::Result<Option<Duration>> {
        unsupported()
    }

    pub fn set_keepalive(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn keepalive(&self) -> io::Result<bool> {
        unsupported()
    }

    pub fn set_keepalive_idle_time(&self, _: Duration) -> io::Result<()> {
        unsupported()
    }

    pub fn keepalive_idle_time(&self) -> io::Result<Duration> {
        unsupported()
    }

    pub fn set_keepalive_interval(&self, _: Duration) -> io::Result<()> {
        unsupported()
    }

    pub fn keepalive_interval(&self) -> io::Result<Duration> {
        unsupported()
    }

    pub fn set_keepalive_retries(&self, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn keepalive_retries(&self) -> io::Result<u32> {
        unsupported()
    }

    pub fn set_nodelay(&self, _: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn nodelay(&self) -> io::Result<bool> {
        Ok(true)
    }

    pub fn set_ttl(&self, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn ttl(&self) -> io::Result<u32> {
        unsupported()
    }

    pub fn set_hop_limit_v6(&self, _: u8) -> io::Result<()> {
        unsupported()
    }

    pub fn hop_limit_v6(&self) -> io::Result<u8> {
        unsupported()
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        Ok(None)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.nonblocking.store(nonblocking, Ordering::Relaxed);
        Ok(())
    }
}

impl fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpStream")
            .field("conn_id", &self.conn.conn_id)
            .field("peer", &self.peer)
            .finish()
    }
}

pub struct TcpListener {
    local: SocketAddr,
    port: u16,
    nonblocking: AtomicBool,
}

impl TcpListener {
    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<TcpListener> {
        super::each_addr(addr, |a| {
            let (_ip, port) = ipv4_and_port(a)?;
            let rc = unsafe { ffi::cairn_tcp_listen(port) };
            if rc < 0 {
                return Err(map_cairn_error(rc));
            }
            Ok(TcpListener {
                local: *a,
                port,
                nonblocking: AtomicBool::new(false),
            })
        })
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    pub fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let mut peer_ip = [0u8; 4];
        let mut peer_port: u16 = 0;
        loop {
            let polls = if self.nonblocking.load(Ordering::Relaxed) { 1 } else { 100 };
            let rc = unsafe {
                ffi::cairn_tcp_accept(self.port, polls, peer_ip.as_mut_ptr(), &mut peer_port)
            };
            if rc == -7 && !self.nonblocking.load(Ordering::Relaxed) {
                unsafe { ffi::cairn_sleep_ns(2_000_000) };
                continue;
            }
            if rc < 0 {
                return Err(map_cairn_error(rc));
            }
            let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(peer_ip), peer_port));
            return Ok((
                TcpStream {
                    conn: Arc::new(ConnHandle { conn_id: rc as u32 }),
                    peer,
                    nonblocking: AtomicBool::new(false),
                    read_timeout: Mutex::new(None),
                    write_timeout: Mutex::new(None),
                },
                peer,
            ));
        }
    }

    pub fn duplicate(&self) -> io::Result<TcpListener> {
        unsupported()
    }

    pub fn set_ttl(&self, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn ttl(&self) -> io::Result<u32> {
        unsupported()
    }

    pub fn set_hop_limit_v6(&self, _: u8) -> io::Result<()> {
        unsupported()
    }

    pub fn hop_limit_v6(&self) -> io::Result<u8> {
        unsupported()
    }

    pub fn set_only_v6(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn only_v6(&self) -> io::Result<bool> {
        unsupported()
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        Ok(None)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.nonblocking.store(nonblocking, Ordering::Relaxed);
        Ok(())
    }
}

impl fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpListener").field("local", &self.local).finish()
    }
}

pub struct UdpSocket {
    local: SocketAddr,
    port: u16,
    nonblocking: AtomicBool,
    peer: Mutex<Option<SocketAddr>>,
    read_timeout: Mutex<Option<Duration>>,
    write_timeout: Mutex<Option<Duration>>,
}

impl UdpSocket {
    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<UdpSocket> {
        super::each_addr(addr, |a| {
            let (_ip, port) = ipv4_and_port(a)?;
            Ok(UdpSocket {
                local: *a,
                port,
                nonblocking: AtomicBool::new(false),
                peer: Mutex::new(None),
                read_timeout: Mutex::new(None),
                write_timeout: Mutex::new(None),
            })
        })
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.peer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "udp socket not connected"))
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let deadline = self
            .read_timeout
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map(|d| Instant::now() + d);
        let mut src_ip = [0u8; 4];
        let mut src_port: u16 = 0;
        loop {
            let rc = unsafe {
                ffi::cairn_udp_recv(
                    self.port,
                    buf.as_mut_ptr(),
                    buf.len(),
                    src_ip.as_mut_ptr(),
                    &mut src_port,
                )
            };
            if rc == -7 && !self.nonblocking.load(Ordering::Relaxed) {
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "udp recv timed out"));
                }
                unsafe { ffi::cairn_sleep_ns(1_000_000) };
                continue;
            }
            if rc < 0 {
                return Err(map_cairn_error(rc));
            }
            let src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(src_ip), src_port));
            return Ok((rc as usize, src));
        }
    }

    pub fn peek_from(&self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        unsupported()
    }

    pub fn send_to(&self, buf: &[u8], dst: &SocketAddr) -> io::Result<usize> {
        let (ip, port) = ipv4_and_port(dst)?;
        let rc = unsafe {
            ffi::cairn_udp_send(ip.as_ptr(), port, self.port, buf.as_ptr(), buf.len())
        };
        if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(rc as usize) }
    }

    pub fn duplicate(&self) -> io::Result<UdpSocket> {
        Ok(UdpSocket {
            local: self.local,
            port: self.port,
            nonblocking: AtomicBool::new(self.nonblocking.load(Ordering::Relaxed)),
            peer: Mutex::new(*self.peer.lock().unwrap_or_else(|e| e.into_inner())),
            read_timeout: Mutex::new(*self.read_timeout.lock().unwrap_or_else(|e| e.into_inner())),
            write_timeout: Mutex::new(*self.write_timeout.lock().unwrap_or_else(|e| e.into_inner())),
        })
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        if let Some(d) = dur
            && d.is_zero()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot set a 0 duration timeout",
            ));
        }
        *self.read_timeout.lock().unwrap_or_else(|e| e.into_inner()) = dur;
        Ok(())
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        if let Some(d) = dur
            && d.is_zero()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot set a 0 duration timeout",
            ));
        }
        *self.write_timeout.lock().unwrap_or_else(|e| e.into_inner()) = dur;
        Ok(())
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(*self.read_timeout.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(*self.write_timeout.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn set_broadcast(&self, _: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn broadcast(&self) -> io::Result<bool> {
        Ok(false)
    }

    pub fn set_multicast_loop_v4(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_loop_v4(&self) -> io::Result<bool> {
        unsupported()
    }

    pub fn set_multicast_ttl_v4(&self, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_ttl_v4(&self) -> io::Result<u32> {
        unsupported()
    }

    pub fn set_multicast_loop_v6(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_loop_v6(&self) -> io::Result<bool> {
        unsupported()
    }

    pub fn join_multicast_v4(&self, _: &Ipv4Addr, _: &Ipv4Addr) -> io::Result<()> {
        unsupported()
    }

    pub fn join_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn leave_multicast_v4(&self, _: &Ipv4Addr, _: &Ipv4Addr) -> io::Result<()> {
        unsupported()
    }

    pub fn leave_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn set_ttl(&self, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn ttl(&self) -> io::Result<u32> {
        unsupported()
    }

    pub fn set_hop_limit_v6(&self, _: u8) -> io::Result<()> {
        unsupported()
    }

    pub fn hop_limit_v6(&self) -> io::Result<u8> {
        unsupported()
    }

    pub fn set_multicast_hop_limit_v6(&self, _: u8) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_hop_limit_v6(&self) -> io::Result<u8> {
        unsupported()
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        Ok(None)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.nonblocking.store(nonblocking, Ordering::Relaxed);
        Ok(())
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv_from(buf).map(|(n, _)| n)
    }

    pub fn peek(&self, _: &mut [u8]) -> io::Result<usize> {
        unsupported()
    }

    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        let peer = self.peer_addr()?;
        self.send_to(buf, &peer)
    }

    pub fn connect<A: ToSocketAddrs>(&self, addr: A) -> io::Result<()> {
        super::each_addr(addr, |a| {
            let _ = ipv4_and_port(a)?;
            *self.peer.lock().unwrap_or_else(|e| e.into_inner()) = Some(*a);
            Ok(())
        })
    }
}

impl fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpSocket").field("local", &self.local).finish()
    }
}

pub struct LookupHost {
    addr: Option<SocketAddr>,
}

impl Iterator for LookupHost {
    type Item = SocketAddr;

    fn next(&mut self) -> Option<SocketAddr> {
        self.addr.take()
    }
}

pub fn lookup_host(host: &str, port: u16) -> io::Result<LookupHost> {
    let mut ip = [0u8; 4];
    let rc = unsafe { ffi::cairn_net_resolve(host.as_ptr() as *const c_char, host.len(), ip.as_mut_ptr()) };
    if rc < 0 {
        return Err(map_cairn_error(rc));
    }
    Ok(LookupHost {
        addr: Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))),
    })
}
