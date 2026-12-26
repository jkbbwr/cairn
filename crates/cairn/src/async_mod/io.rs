use cairn_abi::errno;

use crate::error::{Error, Result};
use crate::std_mod::net::{Ipv4Addr, TcpListener, TcpStream};

/// Maximum bytes written per chunk before yielding to sibling async tasks.
const ASYNC_WRITE_CHUNK: usize = 4096;

/// Accept an incoming TCP connection asynchronously without blocking sibling tasks.
///
/// Polls [`TcpListener::accept_timeout`] with a minimal budget (`1`) and yields/sleeps
/// cooperatively between polls so concurrent connections and timers stay responsive.
pub async fn accept_nonblocking(listener: &TcpListener) -> Result<(TcpStream, Ipv4Addr, u16)> {
    loop {
        match listener.accept_timeout(1) {
            Ok(conn) => return Ok(conn),
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                super::yield_now().await;
                super::sleep_ms(2).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Read bytes asynchronously from a [`TcpStream`], yielding cooperatively before and between
/// non-blocking / short-poll reads (`ERR_AGAIN`/`ERR_TIMEOUT`) so sibling async tasks never stall.
/// Returns `Ok(0)` on EOF.
pub async fn read_async(stream: &mut TcpStream, buf: &mut [u8]) -> Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let mut backoff_ms = 1u64;
    loop {
        // Yield once before polling the stream so ready sibling tasks and timers run first.
        super::yield_now().await;
        match stream.try_read(buf) {
            Ok(n) => return Ok(n),
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                super::sleep_ms(backoff_ms).await;
                backoff_ms = (backoff_ms + 1).min(4);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Write an entire buffer asynchronously to a [`TcpStream`], yielding between 4 KiB chunks
/// so large transfers never starve sibling async tasks.
pub async fn write_all_async(stream: &mut TcpStream, mut buf: &[u8]) -> Result<()> {
    while !buf.is_empty() {
        let chunk = &buf[..buf.len().min(ASYNC_WRITE_CHUNK)];
        match stream.write(chunk) {
            Ok(0) => {
                super::yield_now().await;
                super::sleep_ms(1).await;
            }
            Ok(n) => {
                buf = &buf[n..];
                if !buf.is_empty() {
                    super::yield_now().await;
                }
            }
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                super::yield_now().await;
                super::sleep_ms(1).await;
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
        super::yield_now().await;
        super::sleep_ms(2).await;
    }
}
