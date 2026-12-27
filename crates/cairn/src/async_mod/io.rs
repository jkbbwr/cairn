use cairn_abi::errno;

use crate::error::{Error, Result};
use crate::std_mod::net::{Ipv4Addr, TcpListener, TcpStream};

/// Maximum bytes written per chunk before yielding to sibling async tasks.
const ASYNC_WRITE_CHUNK: usize = 32 * 1024;

/// Accept an incoming TCP connection asynchronously without blocking sibling tasks.
///
/// Polls [`TcpListener::accept_timeout`] with a non-blocking check (`0`), yielding
/// cooperatively for a short burst before backing off to sub-millisecond timer sleeps.
pub async fn accept_nonblocking(listener: &TcpListener) -> Result<(TcpStream, Ipv4Addr, u16)> {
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

/// Read bytes asynchronously from a [`TcpStream`], yielding cooperatively before and between
/// non-blocking reads (`ERR_AGAIN`/`ERR_TIMEOUT`) so sibling async tasks never stall.
/// Returns `Ok(0)` on EOF.
pub async fn read_async(stream: &mut TcpStream, buf: &mut [u8]) -> Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let mut quick_yields = 0u32;
    let mut backoff_ns = 80_000u64;
    loop {
        match stream.try_read(buf) {
            Ok(n) => return Ok(n),
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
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

/// Write an entire buffer asynchronously to a [`TcpStream`], streaming 4 KiB chunks without
/// unnecessary sleeps and yielding cooperatively only when the peer TCP window is full.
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
