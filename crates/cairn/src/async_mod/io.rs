use alloc::vec::Vec;

use cairn_abi::errno;

use crate::error::{Error, Result};
use crate::rt::net_readiness;
use crate::std_mod::net::{Ipv4Addr, TcpListener, TcpStream};

use super::executor::{current_time_ns, wait_net_accept, wait_net_rx};

/// Maximum bytes written per chunk to match direct `net-svc` 32 KiB slab slots.
const ASYNC_WRITE_CHUNK: usize = 32 * 1024;

/// Default read chunk size for [`AsyncBufReader::read_more`].
const DEFAULT_READ_CHUNK: usize = 4096;

/// Asynchronous TCP listener backed by Cairn's shared `NetReadinessPage` reactor.
///
/// Sleeps at 0% CPU via `OP_WAIT_ANY` when no incoming connections are pending and wakes
/// immediately via doorbell when `net-svc` completes a handshake.
#[derive(Debug)]
pub struct AsyncTcpListener {
    inner: TcpListener,
}

impl AsyncTcpListener {
    /// Bind and listen for incoming TCP connections on `port`.
    pub fn bind(port: u16) -> Result<Self> {
        Ok(Self {
            inner: TcpListener::bind(port)?,
        })
    }

    /// Wrap an existing synchronous [`TcpListener`].
    #[inline]
    pub const fn from_std(inner: TcpListener) -> Self {
        Self { inner }
    }

    /// Local port this listener is bound to.
    #[inline]
    pub const fn port(&self) -> u16 {
        self.inner.port()
    }

    /// Borrow the underlying synchronous [`TcpListener`].
    #[inline]
    pub const fn as_std(&self) -> &TcpListener {
        &self.inner
    }

    /// Unwrap the underlying synchronous [`TcpListener`].
    #[inline]
    pub fn into_std(self) -> TcpListener {
        self.inner
    }

    /// Non-blocking accept check (`Err(ERR_AGAIN)` when idle).
    #[inline]
    pub fn try_accept(&self) -> Result<(AsyncTcpStream, Ipv4Addr, u16)> {
        let (stream, ip, port) = self.inner.accept_timeout(0)?;
        Ok((AsyncTcpStream::from_std(stream), ip, port))
    }

    /// Accept the next incoming TCP connection asynchronously with zero polling overhead.
    pub async fn accept(&self) -> Result<(AsyncTcpStream, Ipv4Addr, u16)> {
        let (stream, ip, port) = accept_nonblocking(&self.inner).await?;
        Ok((AsyncTcpStream::from_std(stream), ip, port))
    }
}

/// Asynchronous TCP stream backed by Cairn's shared `NetReadinessPage` reactor.
#[derive(Debug)]
pub struct AsyncTcpStream {
    inner: TcpStream,
}

impl AsyncTcpStream {
    /// Connect asynchronously to `(addr, port)`.
    pub fn connect(addr: Ipv4Addr, port: u16) -> Result<Self> {
        Ok(Self {
            inner: TcpStream::connect(addr, port)?,
        })
    }

    /// Wrap an existing synchronous [`TcpStream`].
    #[inline]
    pub const fn from_std(inner: TcpStream) -> Self {
        Self { inner }
    }

    /// Underlying `net-svc` connection handle ID.
    #[inline]
    pub const fn conn_id(&self) -> u32 {
        self.inner.conn_id()
    }

    /// Borrow the underlying synchronous [`TcpStream`].
    #[inline]
    pub const fn as_std(&self) -> &TcpStream {
        &self.inner
    }

    /// Mutably borrow the underlying synchronous [`TcpStream`].
    #[inline]
    pub fn as_std_mut(&mut self) -> &mut TcpStream {
        &mut self.inner
    }

    /// Unwrap the underlying synchronous [`TcpStream`].
    #[inline]
    pub fn into_std(self) -> TcpStream {
        self.inner
    }

    /// Read available bytes asynchronously (`Ok(0)` indicates clean peer EOF).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        read_async_deadline(&mut self.inner, buf, None).await
    }

    /// Read available bytes asynchronously up to monotonic `deadline_ns`
    /// (`Err(ERR_TIMEOUT)` if the deadline expires before data arrives).
    pub async fn read_until(&mut self, buf: &mut [u8], deadline_ns: Option<u64>) -> Result<usize> {
        read_async_deadline(&mut self.inner, buf, deadline_ns).await
    }

    /// Write the entire buffer asynchronously in 32 KiB slab-aligned chunks.
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<()> {
        write_all_async(&mut self.inner, buf).await
    }

    /// Vectored 2-slice async write: packs `head` + `tail` directly into `BufferSlab` slot 0
    /// without concatenating into an intermediate `Vec<u8>`.
    pub async fn write_all_pair(&mut self, head: &[u8], tail: &[u8]) -> Result<()> {
        write_all_pair_async(&mut self.inner, head, tail).await
    }

    /// Close the TCP stream explicitly.
    pub fn close(self) -> Result<()> {
        self.inner.close()
    }
}

/// Reusable zero-copy asynchronous read buffer for line/header/streaming protocols.
///
/// Reads directly into its internal `Vec<u8>` (zero intermediate stack buffer copy) and
/// automatically compacts consumed prefixes.
#[derive(Debug)]
pub struct AsyncBufReader {
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    chunk_size: usize,
}

impl Default for AsyncBufReader {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncBufReader {
    /// Create a new buffered reader with a 4 KiB default capacity and read chunk size.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_READ_CHUNK)
    }

    /// Create a new buffered reader with explicit initial capacity.
    pub fn with_capacity(cap: usize) -> Self {
        let initial = cap.max(256);
        Self {
            buf: alloc::vec![0u8; initial],
            pos: 0,
            filled: 0,
            chunk_size: DEFAULT_READ_CHUNK,
        }
    }

    /// Returns the unread buffered slice.
    #[inline]
    pub fn available(&self) -> &[u8] {
        &self.buf[self.pos..self.filled]
    }

    /// Clears all buffered bytes while retaining capacity.
    #[inline]
    pub fn clear(&mut self) {
        self.pos = 0;
        self.filled = 0;
    }

    /// Advances the read cursor by `n` bytes, compacting when empty or half-consumed.
    #[inline]
    pub fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.filled);
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        } else if self.pos >= DEFAULT_READ_CHUNK && self.pos * 2 >= self.filled {
            let rem = self.filled - self.pos;
            self.buf.copy_within(self.pos..self.filled, 0);
            self.filled = rem;
            self.pos = 0;
        }
    }

    /// Reads additional bytes directly from `stream` into the buffer (`Ok(0)` on EOF).
    pub async fn read_more(
        &mut self,
        stream: &mut AsyncTcpStream,
        deadline_ns: Option<u64>,
    ) -> Result<usize> {
        let need = self.filled + self.chunk_size;
        if self.buf.len() < need {
            self.buf.resize(need, 0);
        }
        let end = self.filled + self.chunk_size;
        let n = stream
            .read_until(&mut self.buf[self.filled..end], deadline_ns)
            .await?;
        self.filled += n;
        Ok(n)
    }
}

/// Accept an incoming TCP connection asynchronously without blocking sibling tasks.
///
/// Uses Cairn's lock-free shared `NetReadinessPage` reactor (0 IPCs while idle, instant
/// doorbell wakeup) when connected directly to `net-svc`, falling back to cooperative
/// backoff over proxy/mock channels.
pub async fn accept_nonblocking(listener: &TcpListener) -> Result<(TcpStream, Ipv4Addr, u16)> {
    if let Some(page) = net_readiness() {
        loop {
            if page.is_accept_ready() {
                match listener.accept_timeout(0) {
                    Ok(conn) => return Ok(conn),
                    Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {}
                    Err(err) => return Err(err),
                }
            }
            wait_net_accept().await;
            match listener.accept_timeout(0) {
                Ok(conn) => return Ok(conn),
                Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                    // Another listener/worker may have claimed the connection; yield once before re-waiting.
                    super::yield_now().await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    let mut quick_yields = 0u32;
    let mut backoff_ns = 100_000u64;
    loop {
        match listener.accept_timeout(0) {
            Ok(conn) => return Ok(conn),
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                if quick_yields < 4 {
                    quick_yields += 1;
                    super::yield_now().await;
                } else {
                    super::sleep_ns(backoff_ns).await;
                    backoff_ns = (backoff_ns * 2).min(1_000_000);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

/// Read bytes asynchronously from a [`TcpStream`] up to an optional monotonic `deadline_ns`.
///
/// Uses Cairn's shared `NetReadinessPage` reactor (zero `ERR_AGAIN` IPCs while idle, instant
/// doorbell wakeup) when directly attached to `net-svc`. Returns `Ok(0)` on clean EOF or
/// `Err(ERR_TIMEOUT)` when `deadline_ns` expires.
pub async fn read_async_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline_ns: Option<u64>,
) -> Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }

    if let Some(page) = net_readiness()
        && (stream.conn_id() as usize) < cairn_svc::net::NET_READINESS_WORDS * 64
    {
        let conn_id = stream.conn_id();
        loop {
            if !page.is_rx_ready(conn_id) {
                if !wait_net_rx(conn_id, deadline_ns).await {
                    return Err(Error::Errno(errno::ERR_TIMEOUT));
                }
            }
            match stream.try_read(buf) {
                Ok(n) => return Ok(n),
                Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                    if let Some(dl) = deadline_ns
                        && current_time_ns() >= dl
                    {
                        return Err(Error::Errno(errno::ERR_TIMEOUT));
                    }
                    if !wait_net_rx(conn_id, deadline_ns).await {
                        return Err(Error::Errno(errno::ERR_TIMEOUT));
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    let mut quick_yields = 0u32;
    let mut backoff_ns = 80_000u64;
    loop {
        match stream.try_read(buf) {
            Ok(n) => return Ok(n),
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                if let Some(dl) = deadline_ns
                    && current_time_ns() >= dl
                {
                    return Err(Error::Errno(errno::ERR_TIMEOUT));
                }
                if quick_yields < 8 {
                    quick_yields += 1;
                    super::yield_now().await;
                } else {
                    super::sleep_ns(backoff_ns).await;
                    backoff_ns = (backoff_ns * 2).min(1_000_000);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

/// Read bytes asynchronously from a [`TcpStream`] (`Ok(0)` on clean peer EOF).
pub async fn read_async(stream: &mut TcpStream, buf: &mut [u8]) -> Result<usize> {
    read_async_deadline(stream, buf, None).await
}

/// Write an entire buffer asynchronously to a [`TcpStream`], streaming 32 KiB slab-aligned
/// chunks and yielding cooperatively only when the peer TCP window temporarily fills.
pub async fn write_all_async(stream: &mut TcpStream, mut buf: &[u8]) -> Result<()> {
    let mut quick_yields = 0u32;
    let mut backoff_ns = 80_000u64;
    while !buf.is_empty() {
        let chunk = &buf[..buf.len().min(ASYNC_WRITE_CHUNK)];
        match stream.write(chunk) {
            Ok(0) => {
                if quick_yields < 16 {
                    quick_yields += 1;
                    super::yield_now().await;
                } else {
                    super::sleep_ns(backoff_ns).await;
                    backoff_ns = (backoff_ns * 2).min(500_000);
                }
            }
            Ok(n) => {
                quick_yields = 0;
                backoff_ns = 80_000;
                buf = &buf[n..];
            }
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                if quick_yields < 16 {
                    quick_yields += 1;
                    super::yield_now().await;
                } else {
                    super::sleep_ns(backoff_ns).await;
                    backoff_ns = (backoff_ns * 2).min(500_000);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Write two slices (`head` followed by `tail`) asynchronously, packing them directly into
/// one `BufferSlab` slot when `head.len() + tail.len() <= ASYNC_WRITE_CHUNK`.
pub async fn write_all_pair_async(
    stream: &mut TcpStream,
    head: &[u8],
    tail: &[u8],
) -> Result<()> {
    if head.is_empty() {
        return write_all_async(stream, tail).await;
    }
    if tail.is_empty() {
        return write_all_async(stream, head).await;
    }
    let total = head.len().saturating_add(tail.len());
    if total > ASYNC_WRITE_CHUNK {
        write_all_async(stream, head).await?;
        return write_all_async(stream, tail).await;
    }
    let mut off = 0usize;
    let mut quick_yields = 0u32;
    let mut backoff_ns = 80_000u64;
    while off < total {
        let res = if off == 0 {
            stream.write_pair(head, tail)
        } else if off < head.len() {
            stream.write_pair(&head[off..], tail)
        } else {
            stream.write(&tail[off - head.len()..])
        };
        match res {
            Ok(0) => {
                if quick_yields < 16 {
                    quick_yields += 1;
                    super::yield_now().await;
                } else {
                    super::sleep_ns(backoff_ns).await;
                    backoff_ns = (backoff_ns * 2).min(500_000);
                }
            }
            Ok(n) => {
                quick_yields = 0;
                backoff_ns = 80_000;
                off += n;
            }
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                if quick_yields < 16 {
                    quick_yields += 1;
                    super::yield_now().await;
                } else {
                    super::sleep_ns(backoff_ns).await;
                    backoff_ns = (backoff_ns * 2).min(500_000);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Read a single byte asynchronously from console stdin, yielding and parking cooperatively
/// until input arrives.
pub async fn stdin_read_byte() -> u8 {
    loop {
        if let Some(b) = crate::std_mod::io::read_byte() {
            return b;
        }
        super::sleep_ms(10).await;
    }
}
