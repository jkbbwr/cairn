//! Capability-scoped virtual terminal (PTY) protocol (`cairn.pty.v1`) and `#![no_std]` engine.
//!
//! Provides a reusable `#![no_std]` pseudo-terminal engine and SPSC service protocol:
//! - [`PtyPair`]: bounded bidirectional ring buffers (`4 KiB` per direction), cooked/raw line
//!   discipline (`\r` -> `\n`, `ONLCR` `\n` -> `\r\n`, `ECHO`, `ISIG` `Ctrl+C` -> `interrupt_epoch`),
//!   window resize epoch tracking, EOF propagation, and separate master/slave capability tokens.
//! - [`PtyTable`]: multi-PTY registry with unforgeable 64-bit capability tokens (seeded from
//!   Ring-0 `OP_RANDOM` in `pty-svc`), strict token enforcement (`ERR_PERM` on role mismatch),
//!   automatic pair reclamation when both sides close, and SPSC `RpcServer` dispatch.
//! - [`PtyClient`]: zero-copy SPSC RPC client over [`RpcClient`].

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, cap_rights, errno, opcode};
use cairn_rt::{InflightSlotSet, SlabView, SystemRing, extract_grant_id};

use crate::rpc::{
    DEFAULT_DESCRIBE_MAX_LEN, RpcClient, RpcServer, ServerAction, SysRingOps,
};
use crate::wire::{TextWriter, WireReader, WireWriter};

/// Canonical protocol string advertised by `pty-svc` via `SVC_OP_DESCRIBE` and `broker-svc`.
pub const PTY_SVC_PROTOCOL: &str = "cairn.pty.v1";

/// Completion marker emitted via `OP_NOP` by `pty-svc` after cleanly shutting down.
pub const PTY_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0050;

/// Bounded per-direction ring buffer capacity in bytes (32 KiB — absorbs large `help`/`ls`/`dmesg` bursts).
pub const PTY_RING_CAP: usize = 32_768;

/// Default terminal width in columns.
pub const PTY_DEFAULT_COLS: u16 = 80;

/// Default terminal height in rows.
pub const PTY_DEFAULT_ROWS: u16 = 24;

/// Maximum simultaneously active PTY pairs in [`PtyTable`] when `alloc` is enabled.
#[cfg(feature = "alloc")]
pub const PTY_MAX_PAIRS: usize = 64;

/// Maximum simultaneously active PTY pairs in [`PtyTable`] when built without `alloc`.
#[cfg(not(feature = "alloc"))]
pub const PTY_MAX_PAIRS: usize = 4;

/// Default shared `BufferSlab` slot index used by synchronous [`PtyClient`] I/O.
pub const DEFAULT_PTY_SLOT_IDX: u32 = 0;

/// Encoded byte length of [`PtyOpenResult`] (`u32 + u64 + u64`).
pub const PTY_OPEN_RESULT_SIZE: usize = 20;

/// Encoded byte length of [`PtyState`] (`u16 + u16 + u32 + u64 + u64 + bool + bool`).
pub const PTY_STATE_SIZE: usize = 26;

/// `SQE.flags` bit on [`pty_op::OPEN`] indicating `args[2]` contains explicit initial mode flags.
pub const PTY_OPEN_FLAG_MODE: u16 = 1 << 0;

/// Raw mode: disables cooked input processing (`\r`->`\n`, `ISIG` `Ctrl+C` extraction, `ECHO`).
pub const PTY_MODE_RAW: u32 = 1 << 0;

/// Echo mode: in cooked mode, echoes master input bytes into the slave->master output ring.
pub const PTY_MODE_ECHO: u32 = 1 << 1;

/// Output newline translation: translates bare `\n` into `\r\n` on master reads.
pub const PTY_MODE_ONLCR: u32 = 1 << 2;

/// Interrupt signal extraction: in cooked mode, converts `0x03` (`Ctrl+C`) into an out-of-band
/// `interrupt_epoch` increment instead of enqueueing a raw `0x03` byte to the slave.
pub const PTY_MODE_ISIG: u32 = 1 << 3;

/// Default mode for newly created PTY pairs: cooked input with `ONLCR` + `ISIG` enabled.
pub const PTY_MODE_DEFAULT: u32 = PTY_MODE_ONLCR | PTY_MODE_ISIG;

/// Bitmask of all valid [`PTY_MODE_*`](PTY_MODE_RAW) flags.
pub const PTY_MODE_VALID_MASK: u32 = PTY_MODE_RAW | PTY_MODE_ECHO | PTY_MODE_ONLCR | PTY_MODE_ISIG;

/// Maximum number of concurrent direct SPSC PTY clients attached via [`pty_op::ATTACH_CLIENT`].
pub const MAX_PTY_CLIENTS: usize = 64;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted by [`PtyClient`].
const SYS_DOORBELL_UD_TAG: u64 = 0x7510_0000_0000_0000;

/// High-bit tag applied to `OP_CAP_SEND` / `OP_CAP_CANCEL_GRANT` `user_data` values submitted by
/// [`PtyClient::attach_client`].
const SYS_CAP_SEND_UD_TAG: u64 = 0x7511_0000_0000_0000;

/// Wire opcodes for the Cairn capability-scoped PTY service (`pty-svc`, `cairn.pty.v1`).
pub mod pty_op {
    /// Allocate a new PTY pair with initial `(cols, rows)` in `(args[0], args[1])`.
    /// Optional explicit mode flags in `args[2]` when `sqe.flags & PTY_OPEN_FLAG_MODE != 0`.
    ///
    /// Writes [`PtyOpenResult`](super::PtyOpenResult) (`20` bytes) to the shared slab slot.
    /// Completion: `Cqe::slab(ud, pty_id, 0, slab_slot, slab_gen, slot_idx, 20)`.
    pub const OPEN: u16 = 1;

    /// Master writes input bytes (`args[0] = pty_id`, `args[1] = master_token`, slab = input).
    ///
    /// Completion: `Cqe::slab(ud, written_bytes_or_err, ...)`.
    pub const MASTER_WRITE: u16 = 2;

    /// Master reads slave output bytes (`args[0] = pty_id`, `args[1] = master_token`, slab = dst).
    /// Applies `ONLCR` translation when `PTY_MODE_ONLCR` is set.
    ///
    /// Completion: `Cqe::slab(ud, read_bytes_or_eof_or_err, ...)`.
    pub const MASTER_READ: u16 = 3;

    /// Slave writes stdout bytes (`args[0] = pty_id`, `args[1] = slave_token`, slab = output).
    ///
    /// Completion: `Cqe::slab(ud, written_bytes_or_err, ...)`.
    pub const SLAVE_WRITE: u16 = 4;

    /// Slave reads stdin bytes (`args[0] = pty_id`, `args[1] = slave_token`, slab = dst).
    ///
    /// Completion: `Cqe::slab(ud, read_bytes_or_eof_or_err, ...)`.
    pub const SLAVE_READ: u16 = 5;

    /// Master updates terminal geometry `(args[2] = cols, args[3] = rows)` and increments
    /// `resize_epoch` (`args[0] = pty_id`, `args[1] = master_token`).
    ///
    /// Completion: `Cqe::simple(ud, new_resize_epoch, 0)`.
    pub const RESIZE: u16 = 6;

    /// Query current [`PtyState`](super::PtyState) using either valid `master_token` or
    /// `slave_token` (`args[0] = pty_id`, `args[1] = token`, slab = `26`-byte output).
    ///
    /// Completion: `Cqe::slab(ud, 26, 0, slab_slot, slab_gen, slot_idx, 26)`.
    pub const GET_STATE: u16 = 7;

    /// Update mode flags (`args[0] = pty_id`, `args[1] = token`, `args[2] = mode_flags`).
    /// Accepts either valid `master_token` or `slave_token`.
    ///
    /// Completion: `Cqe::simple(ud, new_mode_flags, 0)`.
    pub const SET_MODE: u16 = 8;

    /// Master triggers an explicit out-of-band `interrupt_epoch` bump (bridges to
    /// `LifecycleEvent::Interrupt`; `args[0] = pty_id`, `args[1] = master_token`).
    ///
    /// Completion: `Cqe::simple(ud, new_interrupt_epoch, 0)`.
    pub const POST_INTERRUPT: u16 = 9;

    /// Close the side matching `args[1] = token` (`args[0] = pty_id`). Propagates EOF to peer
    /// and reclaims the PTY pair once both sides are closed.
    ///
    /// Completion: `Cqe::simple(ud, OK_or_err, 0)`.
    pub const CLOSE: u16 = 10;

    /// Reply `OK`, emit [`PTY_SVC_SHUTDOWN_MARKER`](super::PTY_SVC_SHUTDOWN_MARKER), and park.
    pub const SHUTDOWN: u16 = 11;

    /// Supervisor-only: attach a direct SPSC PTY client `CapEndpoint` via escrow grant.
    /// - `cap_or_grant`: escrow `grant_id`
    /// - `args[0]`: `client_slot` (`0..MAX_PTY_CLIENTS`)
    /// - `args[1]`: `escrow_seq_token`
    ///
    /// Completion: `Cqe::simple(ud, OK_or_err, 0)`.
    pub const ATTACH_CLIENT: u16 = 12;

    /// Supervisor-only: detach direct SPSC PTY client slot `args[0]` (`0..MAX_PTY_CLIENTS`).
    ///
    /// Completion: `Cqe::simple(ud, OK_or_err, 0)`.
    pub const DETACH_CLIENT: u16 = 13;
}

/// Endpoint role authenticated by a PTY capability token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtySide {
    Master,
    Slave,
}

/// Wire payload returned by [`pty_op::OPEN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtyOpenResult {
    pub pty_id: u32,
    pub master_token: u64,
    pub slave_token: u64,
}

impl PtyOpenResult {
    /// Encodes this open result into `dst` (requires at least [`PTY_OPEN_RESULT_SIZE`] bytes).
    pub fn encode(&self, dst: &mut [u8]) -> Option<usize> {
        let mut w = WireWriter::new(dst);
        if !w.write_u32(self.pty_id)
            || !w.write_u64(self.master_token)
            || !w.write_u64(self.slave_token)
        {
            return None;
        }
        Some(w.finish())
    }

    /// Decodes a [`PtyOpenResult`] from `src`.
    pub fn decode(src: &[u8]) -> Option<Self> {
        let mut r = WireReader::new(src);
        let pty_id = r.read_u32()?;
        let master_token = r.read_u64()?;
        let slave_token = r.read_u64()?;
        Some(Self {
            pty_id,
            master_token,
            slave_token,
        })
    }
}

/// Wire snapshot returned by [`pty_op::GET_STATE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtyState {
    pub cols: u16,
    pub rows: u16,
    pub mode_flags: u32,
    pub resize_epoch: u64,
    pub interrupt_epoch: u64,
    pub master_closed: bool,
    pub slave_closed: bool,
}

impl PtyState {
    /// Encodes this state snapshot into `dst` (requires at least [`PTY_STATE_SIZE`] bytes).
    pub fn encode(&self, dst: &mut [u8]) -> Option<usize> {
        let mut w = WireWriter::new(dst);
        if !w.write_u16(self.cols)
            || !w.write_u16(self.rows)
            || !w.write_u32(self.mode_flags)
            || !w.write_u64(self.resize_epoch)
            || !w.write_u64(self.interrupt_epoch)
            || !w.write_bool(self.master_closed)
            || !w.write_bool(self.slave_closed)
        {
            return None;
        }
        Some(w.finish())
    }

    /// Decodes a [`PtyState`] snapshot from `src`.
    pub fn decode(src: &[u8]) -> Option<Self> {
        let mut r = WireReader::new(src);
        let cols = r.read_u16()?;
        let rows = r.read_u16()?;
        let mode_flags = r.read_u32()?;
        let resize_epoch = r.read_u64()?;
        let interrupt_epoch = r.read_u64()?;
        let master_closed = r.read_bool()?;
        let slave_closed = r.read_bool()?;
        Some(Self {
            cols,
            rows,
            mode_flags,
            resize_epoch,
            interrupt_epoch,
            master_closed,
            slave_closed,
        })
    }
}

/// Fixed-capacity `#![no_std]` FIFO byte ring buffer.
struct ByteRing<const CAP: usize> {
    buf: [u8; CAP],
    head: usize,
    len: usize,
}

impl<const CAP: usize> ByteRing<CAP> {
    const fn new() -> Self {
        Self {
            buf: [0u8; CAP],
            head: 0,
            len: 0,
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    const fn is_full(&self) -> bool {
        self.len >= CAP
    }

    #[inline]
    const fn free_space(&self) -> usize {
        CAP - self.len
    }

    #[inline]
    fn push(&mut self, b: u8) -> bool {
        if self.len >= CAP {
            return false;
        }
        let tail = (self.head + self.len) % CAP;
        self.buf[tail] = b;
        self.len += 1;
        true
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        if self.len == 0 {
            None
        } else {
            Some(self.buf[self.head])
        }
    }

    #[inline]
    fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let b = self.buf[self.head];
        self.head = (self.head + 1) % CAP;
        self.len -= 1;
        Some(b)
    }

    fn write_slice(&mut self, src: &[u8]) -> usize {
        let count = src.len().min(self.free_space());
        if count == 0 {
            return 0;
        }
        let tail = (self.head + self.len) % CAP;
        let first = count.min(CAP - tail);
        self.buf[tail..tail + first].copy_from_slice(&src[..first]);
        let second = count - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&src[first..count]);
        }
        self.len += count;
        count
    }

    fn read_slice(&mut self, dst: &mut [u8]) -> usize {
        let count = dst.len().min(self.len);
        if count == 0 {
            return 0;
        }
        let first = count.min(CAP - self.head);
        dst[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        let second = count - first;
        if second > 0 {
            dst[first..count].copy_from_slice(&self.buf[..second]);
        }
        self.head = (self.head + count) % CAP;
        self.len -= count;
        count
    }
}

#[inline]
const fn token_matches(expected: u64, provided: u64) -> bool {
    expected != 0 && (expected ^ provided) == 0
}

/// Reusable `#![no_std]` capability-scoped pseudo-terminal pair.
///
/// Owns two bounded `4 KiB` ring buffers (`master -> slave` stdin and `slave -> master` stdout),
/// line discipline flags (`RAW`, `ECHO`, `ONLCR`, `ISIG`), geometry + `resize_epoch`, out-of-band
/// `interrupt_epoch`, independent close/EOF state, and distinct `master_token`/`slave_token`
/// capability keys.
pub struct PtyPair {
    pty_id: u32,
    master_token: u64,
    slave_token: u64,
    cols: u16,
    rows: u16,
    mode_flags: u32,
    resize_epoch: u64,
    interrupt_epoch: u64,
    master_closed: bool,
    slave_closed: bool,
    master_to_slave: ByteRing<PTY_RING_CAP>,
    slave_to_master: ByteRing<PTY_RING_CAP>,
    in_last_was_cr: bool,
    out_last_was_cr: bool,
    out_pending_lf: bool,
}

impl PtyPair {
    /// Creates a new [`PtyPair`] with explicit capability tokens, dimensions, and mode flags.
    pub const fn new(
        pty_id: u32,
        master_token: u64,
        slave_token: u64,
        cols: u16,
        rows: u16,
        mode_flags: u32,
    ) -> Self {
        let safe_cols = if cols == 0 { PTY_DEFAULT_COLS } else { cols };
        let safe_rows = if rows == 0 { PTY_DEFAULT_ROWS } else { rows };
        Self {
            pty_id,
            master_token,
            slave_token,
            cols: safe_cols,
            rows: safe_rows,
            mode_flags: mode_flags & PTY_MODE_VALID_MASK,
            resize_epoch: 0,
            interrupt_epoch: 0,
            master_closed: false,
            slave_closed: false,
            master_to_slave: ByteRing::new(),
            slave_to_master: ByteRing::new(),
            in_last_was_cr: false,
            out_last_was_cr: false,
            out_pending_lf: false,
        }
    }

    /// Creates an in-process [`PtyPair`] with [`PTY_MODE_DEFAULT`] (used directly by `sshd`
    /// and local interactive sessions).
    pub const fn new_local(cols: u16, rows: u16) -> Self {
        Self::new(1, 1, 2, cols, rows, PTY_MODE_DEFAULT)
    }

    /// Returns this PTY's numeric identifier.
    #[inline]
    pub const fn pty_id(&self) -> u32 {
        self.pty_id
    }

    /// Returns the master capability token.
    #[inline]
    pub const fn master_token(&self) -> u64 {
        self.master_token
    }

    /// Returns the slave capability token.
    #[inline]
    pub const fn slave_token(&self) -> u64 {
        self.slave_token
    }

    /// Current terminal width in columns.
    #[inline]
    pub const fn cols(&self) -> u16 {
        self.cols
    }

    /// Current terminal height in rows.
    #[inline]
    pub const fn rows(&self) -> u16 {
        self.rows
    }

    /// Current [`PTY_MODE_*`](PTY_MODE_RAW) bitmask.
    #[inline]
    pub const fn mode_flags(&self) -> u32 {
        self.mode_flags
    }

    /// Monotonic counter incremented on every [`Self::resize`].
    #[inline]
    pub const fn resize_epoch(&self) -> u64 {
        self.resize_epoch
    }

    /// Monotonic counter incremented on every `Ctrl+C` (`ISIG`) or [`Self::post_interrupt`].
    #[inline]
    pub const fn interrupt_epoch(&self) -> u64 {
        self.interrupt_epoch
    }

    /// Returns `true` if the master side has been closed.
    #[inline]
    pub const fn master_closed(&self) -> bool {
        self.master_closed
    }

    /// Returns `true` if the slave side has been closed.
    #[inline]
    pub const fn slave_closed(&self) -> bool {
        self.slave_closed
    }

    /// Returns `true` when both master and slave sides have closed.
    #[inline]
    pub const fn is_fully_closed(&self) -> bool {
        self.master_closed && self.slave_closed
    }

    /// Buffered bytes waiting in the master->slave (stdin) ring.
    #[inline]
    pub const fn slave_rx_len(&self) -> usize {
        self.master_to_slave.len()
    }

    /// Buffered bytes waiting in the slave->master (stdout) ring.
    #[inline]
    pub const fn master_rx_len(&self) -> usize {
        self.slave_to_master.len()
    }

    /// Returns a snapshot of this PTY's metadata, epochs, and close flags.
    #[inline]
    pub const fn state(&self) -> PtyState {
        PtyState {
            cols: self.cols,
            rows: self.rows,
            mode_flags: self.mode_flags,
            resize_epoch: self.resize_epoch,
            interrupt_epoch: self.interrupt_epoch,
            master_closed: self.master_closed,
            slave_closed: self.slave_closed,
        }
    }

    /// Verifies that `token` matches this PTY's master capability token.
    #[inline]
    pub const fn verify_master(&self, token: u64) -> Result<(), i64> {
        if token_matches(self.master_token, token) {
            Ok(())
        } else {
            Err(errno::ERR_PERM)
        }
    }

    /// Verifies that `token` matches this PTY's slave capability token.
    #[inline]
    pub const fn verify_slave(&self, token: u64) -> Result<(), i64> {
        if token_matches(self.slave_token, token) {
            Ok(())
        } else {
            Err(errno::ERR_PERM)
        }
    }

    /// Verifies `token` against either master or slave capability token, returning its role.
    #[inline]
    pub const fn verify_either(&self, token: u64) -> Result<PtySide, i64> {
        if token_matches(self.master_token, token) {
            Ok(PtySide::Master)
        } else if token_matches(self.slave_token, token) {
            Ok(PtySide::Slave)
        } else {
            Err(errno::ERR_PERM)
        }
    }

    /// Master writes input bytes toward the slave.
    ///
    /// - In raw mode (`PTY_MODE_RAW`), bytes are queued verbatim.
    /// - In cooked mode, `\r` (and `\r\n`) is normalized to `\n`, `0x03` (`Ctrl+C`) bumps
    ///   `interrupt_epoch` without queueing `0x03` when `PTY_MODE_ISIG` is set, and input is
    ///   echoed to the master output ring when `PTY_MODE_ECHO` is set.
    /// - Returns `Err(errno::ERR_AGAIN)` under backpressure when 0 bytes can be accepted.
    /// - Returns `Err(errno::ERR_REVOKED)` if either side is closed.
    pub fn master_write(&mut self, data: &[u8]) -> Result<usize, i64> {
        if self.master_closed || self.slave_closed {
            return Err(errno::ERR_REVOKED);
        }
        if data.is_empty() {
            return Ok(0);
        }

        if (self.mode_flags & PTY_MODE_RAW) != 0 {
            self.in_last_was_cr = false;
            let n = self.master_to_slave.write_slice(data);
            return if n == 0 { Err(errno::ERR_AGAIN) } else { Ok(n) };
        }

        let isig = (self.mode_flags & PTY_MODE_ISIG) != 0;
        let echo = (self.mode_flags & PTY_MODE_ECHO) != 0;
        let mut consumed = 0usize;

        for &b in data {
            if isig && b == 0x03 {
                self.in_last_was_cr = false;
                self.interrupt_epoch = self.interrupt_epoch.wrapping_add(1);
                if echo && self.slave_to_master.free_space() >= 3 {
                    let _ = self.slave_to_master.push(b'^');
                    let _ = self.slave_to_master.push(b'C');
                    let _ = self.slave_to_master.push(b'\n');
                }
                consumed += 1;
                continue;
            }

            if self.in_last_was_cr && b == b'\n' {
                self.in_last_was_cr = false;
                consumed += 1;
                continue;
            }

            if self.master_to_slave.is_full() {
                break;
            }

            let mapped = if b == b'\r' {
                self.in_last_was_cr = true;
                b'\n'
            } else {
                self.in_last_was_cr = false;
                b
            };
            let _ = self.master_to_slave.push(mapped);
            if echo {
                let _ = self.slave_to_master.push(mapped);
            }
            consumed += 1;
        }

        if consumed == 0 {
            Err(errno::ERR_AGAIN)
        } else {
            Ok(consumed)
        }
    }

    /// Master reads output bytes produced by the slave, applying `ONLCR` (`\n` -> `\r\n`)
    /// translation when [`PTY_MODE_ONLCR`] is set.
    ///
    /// - Returns `Ok(n)` (`n > 0`) when data was read.
    /// - Returns `Ok(0)` on EOF (slave closed and output ring drained).
    /// - Returns `Err(errno::ERR_AGAIN)` when empty and slave is still open.
    /// - Returns `Err(errno::ERR_REVOKED)` if the master side is closed.
    pub fn master_read(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        if self.master_closed {
            return Err(errno::ERR_REVOKED);
        }
        if out.is_empty() {
            return Ok(0);
        }

        let onlcr = (self.mode_flags & PTY_MODE_ONLCR) != 0;
        if !onlcr && !self.out_pending_lf {
            let n = self.slave_to_master.read_slice(out);
            if n > 0 {
                self.out_last_was_cr = out[n - 1] == b'\r';
                return Ok(n);
            }
            return if self.slave_closed {
                Ok(0)
            } else {
                Err(errno::ERR_AGAIN)
            };
        }

        let mut written = 0usize;
        if self.out_pending_lf {
            out[0] = b'\n';
            written = 1;
            self.out_pending_lf = false;
            self.out_last_was_cr = false;
        }

        while written < out.len() {
            let Some(b) = self.slave_to_master.peek() else {
                break;
            };
            if onlcr && b == b'\n' && !self.out_last_was_cr {
                if written + 2 <= out.len() {
                    let _ = self.slave_to_master.pop();
                    out[written] = b'\r';
                    out[written + 1] = b'\n';
                    written += 2;
                    self.out_last_was_cr = false;
                } else if written == 0 {
                    // Caller supplied a 1-byte buffer: emit `\r` now and stage `\n` for next read.
                    let _ = self.slave_to_master.pop();
                    out[0] = b'\r';
                    written = 1;
                    self.out_pending_lf = true;
                    self.out_last_was_cr = true;
                    break;
                } else {
                    break;
                }
            } else {
                let _ = self.slave_to_master.pop();
                out[written] = b;
                written += 1;
                self.out_last_was_cr = b == b'\r';
            }
        }

        if written > 0 {
            Ok(written)
        } else if self.slave_closed {
            Ok(0)
        } else {
            Err(errno::ERR_AGAIN)
        }
    }

    /// Slave writes stdout bytes into the master receive ring.
    ///
    /// - Returns `Ok(n)` on full or partial write.
    /// - Returns `Err(errno::ERR_AGAIN)` when the ring is full.
    /// - Returns `Err(errno::ERR_REVOKED)` if either side is closed.
    pub fn slave_write(&mut self, data: &[u8]) -> Result<usize, i64> {
        if self.slave_closed || self.master_closed {
            return Err(errno::ERR_REVOKED);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let n = self.slave_to_master.write_slice(data);
        if n == 0 {
            Err(errno::ERR_AGAIN)
        } else {
            Ok(n)
        }
    }

    /// Slave reads stdin bytes queued by the master.
    ///
    /// - Returns `Ok(n)` (`n > 0`) when input is available.
    /// - Returns `Ok(0)` on EOF (master closed and input ring drained).
    /// - Returns `Err(errno::ERR_AGAIN)` when empty and master is still open.
    /// - Returns `Err(errno::ERR_REVOKED)` if the slave side is closed.
    pub fn slave_read(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        if self.slave_closed {
            return Err(errno::ERR_REVOKED);
        }
        if out.is_empty() {
            return Ok(0);
        }
        let n = self.master_to_slave.read_slice(out);
        if n > 0 {
            Ok(n)
        } else if self.master_closed {
            Ok(0)
        } else {
            Err(errno::ERR_AGAIN)
        }
    }

    /// Updates `(cols, rows)` and increments `resize_epoch`.
    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<u64, i64> {
        if self.master_closed {
            return Err(errno::ERR_REVOKED);
        }
        if cols == 0 || rows == 0 {
            return Err(errno::ERR_INVAL);
        }
        self.cols = cols;
        self.rows = rows;
        self.resize_epoch = self.resize_epoch.wrapping_add(1);
        Ok(self.resize_epoch)
    }

    /// Updates line-discipline [`PTY_MODE_*`](PTY_MODE_RAW) flags.
    pub fn set_mode(&mut self, mode_flags: u32) -> Result<u32, i64> {
        if (mode_flags & !PTY_MODE_VALID_MASK) != 0 {
            return Err(errno::ERR_INVAL);
        }
        self.mode_flags = mode_flags;
        if (mode_flags & PTY_MODE_RAW) != 0 {
            self.in_last_was_cr = false;
        }
        Ok(self.mode_flags)
    }

    /// Posts an out-of-band interrupt, incrementing `interrupt_epoch` (bridges to
    /// `LifecycleEvent::Interrupt`).
    pub fn post_interrupt(&mut self) -> Result<u64, i64> {
        if self.master_closed {
            return Err(errno::ERR_REVOKED);
        }
        self.interrupt_epoch = self.interrupt_epoch.wrapping_add(1);
        Ok(self.interrupt_epoch)
    }

    /// Closes the master or slave side of this PTY pair.
    pub fn close_side(&mut self, side: PtySide) -> Result<(), i64> {
        match side {
            PtySide::Master => {
                if self.master_closed {
                    Err(errno::ERR_REVOKED)
                } else {
                    self.master_closed = true;
                    Ok(())
                }
            }
            PtySide::Slave => {
                if self.slave_closed {
                    Err(errno::ERR_REVOKED)
                } else {
                    self.slave_closed = true;
                    Ok(())
                }
            }
        }
    }

    /// Streams `raw` through `slave_write` + `master_read` into `out`, applying this PTY's
    /// active output discipline (`ONLCR` when enabled) in bounded chunks.
    #[cfg(feature = "alloc")]
    pub fn format_output(&mut self, raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(raw.len() + 32);
        let mut read_buf = [0u8; 512];
        // Drain any stale pending bytes first.
        while let Ok(n) = self.master_read(&mut read_buf) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&read_buf[..n]);
        }
        for chunk in raw.chunks(PTY_RING_CAP / 2) {
            let mut off = 0usize;
            while off < chunk.len() {
                match self.slave_write(&chunk[off..]) {
                    Ok(n) => off += n,
                    Err(errno::ERR_AGAIN) => {}
                    Err(_) => return out,
                }
                while let Ok(n) = self.master_read(&mut read_buf) {
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(&read_buf[..n]);
                }
            }
        }
        out
    }
}

/// Lightweight `#![no_std]` xoshiro256** generator seeded from Ring-0 `OP_RANDOM` for
/// minting unforgeable 64-bit PTY master/slave capability tokens.
struct TokenRng {
    s: [u64; 4],
}

impl TokenRng {
    const fn from_seed(seed: [u64; 4]) -> Self {
        let s0 = if seed[0] == 0 && seed[1] == 0 && seed[2] == 0 && seed[3] == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed[0]
        };
        let s1 = if seed[1] == 0 {
            0xBF58_476D_1CE4_E5B9
        } else {
            seed[1]
        };
        let s2 = if seed[2] == 0 {
            0x94D0_49BB_1331_11EB
        } else {
            seed[2]
        };
        let s3 = if seed[3] == 0 {
            0xD6E8_FEB8_6659_FD93
        } else {
            seed[3]
        };
        Self {
            s: [s0, s1, s2, s3],
        }
    }

    fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    fn next_nonzero(&mut self) -> u64 {
        loop {
            let v = self.next_u64();
            if v != 0 {
                return v;
            }
        }
    }
}

/// Capability-enforced table of active [`PtyPair`] instances serving `cairn.pty.v1`.
pub struct PtyTable {
    #[cfg(feature = "alloc")]
    pairs: Vec<Box<PtyPair>>,
    #[cfg(not(feature = "alloc"))]
    pairs: [Option<PtyPair>; PTY_MAX_PAIRS],
    next_pty_id: u32,
    rng: TokenRng,
    total_opened: u64,
    total_closed: u64,
    bytes_m2s: u64,
    bytes_s2m: u64,
    total_resizes: u64,
    total_interrupts: u64,
}

impl Default for PtyTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PtyTable {
    /// Creates an empty [`PtyTable`] with a deterministic non-zero default seed (intended for
    /// tests; production `pty-svc` MUST call [`Self::with_seed`] with `OP_RANDOM` entropy).
    pub fn new() -> Self {
        Self::with_seed([
            0x243F_6A88_85A3_08D3,
            0x1319_8A2E_0370_7344,
            0xA409_3822_299F_31D0,
            0x082E_FA98_EC4E_6C89,
        ])
    }

    /// Creates an empty [`PtyTable`] seeded from 256 bits of CSPRNG entropy (`OP_RANDOM`).
    pub fn with_seed(seed: [u64; 4]) -> Self {
        Self {
            #[cfg(feature = "alloc")]
            pairs: Vec::new(),
            #[cfg(not(feature = "alloc"))]
            pairs: [None, None, None, None],
            next_pty_id: 1,
            rng: TokenRng::from_seed(seed),
            total_opened: 0,
            total_closed: 0,
            bytes_m2s: 0,
            bytes_s2m: 0,
            total_resizes: 0,
            total_interrupts: 0,
        }
    }

    /// Number of currently live (not fully reclaimed) PTY pairs.
    pub fn active_count(&self) -> usize {
        #[cfg(feature = "alloc")]
        {
            self.pairs.len()
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.pairs.iter().filter(|p| p.is_some()).count()
        }
    }

    fn find(&self, pty_id: u32) -> Option<&PtyPair> {
        #[cfg(feature = "alloc")]
        {
            self.pairs
                .iter()
                .find(|p| p.pty_id() == pty_id)
                .map(|p| p.as_ref())
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.pairs
                .iter()
                .flatten()
                .find(|p| p.pty_id() == pty_id)
        }
    }

    fn find_mut(&mut self, pty_id: u32) -> Option<&mut PtyPair> {
        #[cfg(feature = "alloc")]
        {
            self.pairs
                .iter_mut()
                .find(|p| p.pty_id() == pty_id)
                .map(|p| p.as_mut())
        }
        #[cfg(not(feature = "alloc"))]
        {
            self.pairs
                .iter_mut()
                .flatten()
                .find(|p| p.pty_id() == pty_id)
        }
    }

    fn remove_pair(&mut self, pty_id: u32) {
        #[cfg(feature = "alloc")]
        {
            if let Some(pos) = self.pairs.iter().position(|p| p.pty_id() == pty_id) {
                self.pairs.remove(pos);
            }
        }
        #[cfg(not(feature = "alloc"))]
        {
            for slot in &mut self.pairs {
                if slot.as_ref().is_some_and(|p| p.pty_id() == pty_id) {
                    *slot = None;
                    return;
                }
            }
        }
    }

    /// Opens a new PTY pair with `(cols, rows)` and optional explicit `mode_flags`
    /// (defaulting to [`PTY_MODE_DEFAULT`]), minting distinct master and slave capability tokens.
    pub fn open(
        &mut self,
        cols: u16,
        rows: u16,
        mode_flags: Option<u32>,
    ) -> Result<PtyOpenResult, i64> {
        if cols == 0 || rows == 0 {
            return Err(errno::ERR_INVAL);
        }
        let mode = match mode_flags {
            Some(m) => {
                if (m & !PTY_MODE_VALID_MASK) != 0 {
                    return Err(errno::ERR_INVAL);
                }
                m
            }
            None => PTY_MODE_DEFAULT,
        };
        if self.active_count() >= PTY_MAX_PAIRS {
            return Err(errno::ERR_NOMEM);
        }

        let pty_id = self.next_pty_id;
        self.next_pty_id = self.next_pty_id.wrapping_add(1).max(1);

        let master_token = self.rng.next_nonzero();
        let mut slave_token = self.rng.next_nonzero();
        while slave_token == master_token {
            slave_token = self.rng.next_nonzero();
        }

        let pair = PtyPair::new(pty_id, master_token, slave_token, cols, rows, mode);

        #[cfg(feature = "alloc")]
        {
            self.pairs.push(Box::new(pair));
        }
        #[cfg(not(feature = "alloc"))]
        {
            let Some(slot) = self.pairs.iter_mut().find(|s| s.is_none()) else {
                return Err(errno::ERR_NOMEM);
            };
            *slot = Some(pair);
        }

        self.total_opened = self.total_opened.saturating_add(1);
        Ok(PtyOpenResult {
            pty_id,
            master_token,
            slave_token,
        })
    }

    /// Master writes bytes to slave RX (requires valid `master_token`).
    pub fn master_write(&mut self, pty_id: u32, master_token: u64, data: &[u8]) -> Result<usize, i64> {
        let pair = self.find_mut(pty_id).ok_or(errno::ERR_BADCAP)?;
        pair.verify_master(master_token)?;
        let before_intr = pair.interrupt_epoch();
        let n = pair.master_write(data)?;
        let intr_delta = pair.interrupt_epoch().wrapping_sub(before_intr);
        self.total_interrupts = self.total_interrupts.saturating_add(intr_delta);
        self.bytes_m2s = self.bytes_m2s.saturating_add(n as u64);
        Ok(n)
    }

    /// Master reads bytes from slave TX (requires valid `master_token`).
    pub fn master_read(
        &mut self,
        pty_id: u32,
        master_token: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let pair = self.find_mut(pty_id).ok_or(errno::ERR_BADCAP)?;
        pair.verify_master(master_token)?;
        pair.master_read(out)
    }

    /// Slave writes stdout bytes toward master (requires valid `slave_token`).
    pub fn slave_write(&mut self, pty_id: u32, slave_token: u64, data: &[u8]) -> Result<usize, i64> {
        let pair = self.find_mut(pty_id).ok_or(errno::ERR_BADCAP)?;
        pair.verify_slave(slave_token)?;
        let n = pair.slave_write(data)?;
        self.bytes_s2m = self.bytes_s2m.saturating_add(n as u64);
        Ok(n)
    }

    /// Slave reads stdin bytes queued by master (requires valid `slave_token`).
    pub fn slave_read(
        &mut self,
        pty_id: u32,
        slave_token: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let pair = self.find_mut(pty_id).ok_or(errno::ERR_BADCAP)?;
        pair.verify_slave(slave_token)?;
        pair.slave_read(out)
    }

    /// Master resizes terminal dimensions (requires valid `master_token`).
    pub fn resize(
        &mut self,
        pty_id: u32,
        master_token: u64,
        cols: u16,
        rows: u16,
    ) -> Result<u64, i64> {
        let pair = self.find_mut(pty_id).ok_or(errno::ERR_BADCAP)?;
        pair.verify_master(master_token)?;
        let epoch = pair.resize(cols, rows)?;
        self.total_resizes = self.total_resizes.saturating_add(1);
        Ok(epoch)
    }

    /// Queries [`PtyState`] using either valid `master_token` or `slave_token`.
    pub fn get_state(&self, pty_id: u32, token: u64) -> Result<PtyState, i64> {
        let pair = self.find(pty_id).ok_or(errno::ERR_BADCAP)?;
        let _ = pair.verify_either(token)?;
        Ok(pair.state())
    }

    /// Updates [`PTY_MODE_*`](PTY_MODE_RAW) flags using either valid `master_token` or `slave_token`.
    pub fn set_mode(&mut self, pty_id: u32, token: u64, mode_flags: u32) -> Result<u32, i64> {
        let pair = self.find_mut(pty_id).ok_or(errno::ERR_BADCAP)?;
        let _ = pair.verify_either(token)?;
        pair.set_mode(mode_flags)
    }

    /// Master posts an explicit interrupt epoch bump (requires valid `master_token`).
    pub fn post_interrupt(&mut self, pty_id: u32, master_token: u64) -> Result<u64, i64> {
        let pair = self.find_mut(pty_id).ok_or(errno::ERR_BADCAP)?;
        pair.verify_master(master_token)?;
        let epoch = pair.post_interrupt()?;
        self.total_interrupts = self.total_interrupts.saturating_add(1);
        Ok(epoch)
    }

    /// Closes the master or slave side identified by `token`. Automatically reclaims the pair
    /// when both sides have closed.
    pub fn close(&mut self, pty_id: u32, token: u64) -> Result<(), i64> {
        let fully_closed = {
            let pair = self.find_mut(pty_id).ok_or(errno::ERR_BADCAP)?;
            let side = pair.verify_either(token)?;
            pair.close_side(side)?;
            pair.is_fully_closed()
        };
        if fully_closed {
            self.remove_pair(pty_id);
            self.total_closed = self.total_closed.saturating_add(1);
        }
        Ok(())
    }

    /// Formats the universal `SVC_OP_DESCRIBE` introspection text into `dst`.
    pub fn write_describe(&self, dst: &mut [u8]) -> usize {
        let mut w = TextWriter::new(dst);
        w.write_str("service: pty-svc\nprotocol: ");
        w.write_str(PTY_SVC_PROTOCOL);
        w.write_str(
            "\nops: OPEN(1) MASTER_WRITE(2) MASTER_READ(3) SLAVE_WRITE(4) SLAVE_READ(5) RESIZE(6) GET_STATE(7) SET_MODE(8) POST_INTERRUPT(9) CLOSE(10) SHUTDOWN(11) ATTACH_CLIENT(12) DETACH_CLIENT(13) DESCRIBE(65535)\n",
        );
        w.write_str("active_ptys: ");
        w.write_u64(self.active_count() as u64);
        w.write_str("\ncapacity: ");
        w.write_u64(PTY_MAX_PAIRS as u64);
        w.write_str("\nring_cap: ");
        w.write_u64(PTY_RING_CAP as u64);
        w.write_str("\nopened: ");
        w.write_u64(self.total_opened);
        w.write_str("\nclosed: ");
        w.write_u64(self.total_closed);
        w.write_str("\nbytes_m2s: ");
        w.write_u64(self.bytes_m2s);
        w.write_str("\nbytes_s2m: ");
        w.write_u64(self.bytes_s2m);
        w.write_str("\nresizes: ");
        w.write_u64(self.total_resizes);
        w.write_str("\ninterrupts: ");
        w.write_u64(self.total_interrupts);
        w.write_str("\n");
        w.written()
    }

    /// Anti-TOCTOU slab validation helper for [`RpcServer::run_loop`].
    pub fn prepare_sqe(sqe: &Sqe, slab: &SlabView, inflight: &mut InflightSlotSet) -> i64 {
        match sqe.opcode {
            pty_op::OPEN => {
                if (sqe.len as usize) < PTY_OPEN_RESULT_SIZE {
                    errno::ERR_INVAL
                } else {
                    RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                }
            }
            pty_op::GET_STATE => {
                if (sqe.len as usize) < PTY_STATE_SIZE {
                    errno::ERR_INVAL
                } else {
                    RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                }
            }
            pty_op::MASTER_WRITE
            | pty_op::MASTER_READ
            | pty_op::SLAVE_WRITE
            | pty_op::SLAVE_READ => RpcServer::acquire_slab_range(slab, inflight, sqe, false),
            _ => errno::OK,
        }
    }

    /// Dispatches one prepared SQE against this [`PtyTable`] inside an [`RpcServer::run_loop`].
    pub fn handle_sqe(
        &mut self,
        srv: &mut RpcServer,
        sqe: &Sqe,
        acquire_err: i64,
    ) -> ServerAction {
        match sqe.opcode {
            pty_op::OPEN => {
                if acquire_err != errno::OK {
                    return ServerAction::Reply(Cqe::slab(
                        sqe.user_data,
                        acquire_err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    ));
                }
                let cols = sqe.args[0].min(u16::MAX as u64) as u16;
                let rows = sqe.args[1].min(u16::MAX as u64) as u16;
                let mode_opt = if (sqe.flags & PTY_OPEN_FLAG_MODE) != 0 {
                    Some(sqe.args[2] as u32)
                } else {
                    None
                };
                let (result, byte_len) = match self.open(cols, rows, mode_opt) {
                    Ok(opened) => match srv
                        .slab_mut()
                        .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(|dst| opened.encode(dst))
                    {
                        Some(n) => (opened.pty_id as i64, n as u32),
                        None => {
                            let _ = self.close(opened.pty_id, opened.master_token);
                            let _ = self.close(opened.pty_id, opened.slave_token);
                            (errno::ERR_INVAL, 0)
                        }
                    },
                    Err(e) => (e, 0),
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(Cqe::slab(
                    sqe.user_data,
                    result,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    byte_len,
                ))
            }

            pty_op::MASTER_WRITE => {
                if acquire_err != errno::OK {
                    return ServerAction::Reply(Cqe::slab(
                        sqe.user_data,
                        acquire_err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    ));
                }
                let pty_id = sqe.args[0] as u32;
                let token = sqe.args[1];
                let result = match srv
                    .slab()
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                {
                    Some(src) => match self.master_write(pty_id, token, src) {
                        Ok(n) => n as i64,
                        Err(e) => e,
                    },
                    None => errno::ERR_INVAL,
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(Cqe::slab(
                    sqe.user_data,
                    result,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                ))
            }

            pty_op::MASTER_READ => {
                if acquire_err != errno::OK {
                    return ServerAction::Reply(Cqe::slab(
                        sqe.user_data,
                        acquire_err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    ));
                }
                let pty_id = sqe.args[0] as u32;
                let token = sqe.args[1];
                let result = match srv
                    .slab_mut()
                    .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len)
                {
                    Some(dst) => match self.master_read(pty_id, token, dst) {
                        Ok(n) => n as i64,
                        Err(e) => e,
                    },
                    None => errno::ERR_INVAL,
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(Cqe::slab(
                    sqe.user_data,
                    result,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                ))
            }

            pty_op::SLAVE_WRITE => {
                if acquire_err != errno::OK {
                    return ServerAction::Reply(Cqe::slab(
                        sqe.user_data,
                        acquire_err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    ));
                }
                let pty_id = sqe.args[0] as u32;
                let token = sqe.args[1];
                let result = match srv
                    .slab()
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                {
                    Some(src) => match self.slave_write(pty_id, token, src) {
                        Ok(n) => n as i64,
                        Err(e) => e,
                    },
                    None => errno::ERR_INVAL,
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(Cqe::slab(
                    sqe.user_data,
                    result,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                ))
            }

            pty_op::SLAVE_READ => {
                if acquire_err != errno::OK {
                    return ServerAction::Reply(Cqe::slab(
                        sqe.user_data,
                        acquire_err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    ));
                }
                let pty_id = sqe.args[0] as u32;
                let token = sqe.args[1];
                let result = match srv
                    .slab_mut()
                    .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len)
                {
                    Some(dst) => match self.slave_read(pty_id, token, dst) {
                        Ok(n) => n as i64,
                        Err(e) => e,
                    },
                    None => errno::ERR_INVAL,
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(Cqe::slab(
                    sqe.user_data,
                    result,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                ))
            }

            pty_op::RESIZE => {
                let pty_id = sqe.args[0] as u32;
                let token = sqe.args[1];
                let cols = sqe.args[2].min(u16::MAX as u64) as u16;
                let rows = sqe.args[3].min(u16::MAX as u64) as u16;
                let res = match self.resize(pty_id, token, cols, rows) {
                    Ok(epoch) => epoch as i64,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
            }

            pty_op::GET_STATE => {
                if acquire_err != errno::OK {
                    return ServerAction::Reply(Cqe::slab(
                        sqe.user_data,
                        acquire_err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    ));
                }
                let pty_id = sqe.args[0] as u32;
                let token = sqe.args[1];
                let (result, byte_len) = match self.get_state(pty_id, token) {
                    Ok(st) => match srv
                        .slab_mut()
                        .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(|dst| st.encode(dst))
                    {
                        Some(n) => (n as i64, n as u32),
                        None => (errno::ERR_INVAL, 0),
                    },
                    Err(e) => (e, 0),
                };
                let _ = srv.release_slot(sqe.slot_idx);
                ServerAction::Reply(Cqe::slab(
                    sqe.user_data,
                    result,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    byte_len,
                ))
            }

            pty_op::SET_MODE => {
                let pty_id = sqe.args[0] as u32;
                let token = sqe.args[1];
                let mode = sqe.args[2] as u32;
                let res = match self.set_mode(pty_id, token, mode) {
                    Ok(m) => m as i64,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
            }

            pty_op::POST_INTERRUPT => {
                let pty_id = sqe.args[0] as u32;
                let token = sqe.args[1];
                let res = match self.post_interrupt(pty_id, token) {
                    Ok(epoch) => epoch as i64,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
            }

            pty_op::CLOSE => {
                let pty_id = sqe.args[0] as u32;
                let token = sqe.args[1];
                let res = match self.close(pty_id, token) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
            }

            crate::SVC_OP_DESCRIBE => ServerAction::Reply(srv.handle_describe(
                sqe,
                acquire_err,
                DEFAULT_DESCRIBE_MAX_LEN,
                |dst| self.write_describe(dst),
            )),

            pty_op::SHUTDOWN => ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0)),

            _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
        }
    }
}

/// Zero-copy SPSC RPC client for Cairn's out-of-process `pty-svc` (`cairn.pty.v1`).
pub struct PtyClient {
    rpc: RpcClient,
    slot_idx: u32,
    endpoint: CapId,
}

impl PtyClient {
    /// Creates a new [`PtyClient`] over an established peer SPSC ring, shared `BufferSlab`,
    /// and peer wakeup `Doorbell`.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
            slot_idx: DEFAULT_PTY_SLOT_IDX,
            endpoint: CapId::INVALID,
        }
    }

    /// Creates a new [`PtyClient`] bound to the supervisor's `CapEndpoint` so it can attach
    /// additional direct PTY clients via [`Self::attach_client`].
    pub fn new_with_endpoint(
        ring: RingProducer,
        slab: SlabView,
        doorbell: CapId,
        endpoint: CapId,
    ) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
            slot_idx: DEFAULT_PTY_SLOT_IDX,
            endpoint,
        }
    }

    /// Selects a custom shared `BufferSlab` slot index for this client's RPC transfers.
    #[inline]
    pub const fn with_slot_idx(mut self, slot_idx: u32) -> Self {
        self.slot_idx = slot_idx;
        self
    }

    /// Associates a supervisor `CapEndpoint` capability for [`Self::attach_client`] escrow.
    #[inline]
    pub const fn with_endpoint(mut self, endpoint: CapId) -> Self {
        self.endpoint = endpoint;
        self
    }

    /// Shared reference to the underlying [`RpcClient`].
    #[inline]
    pub const fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    /// Mutable reference to the underlying [`RpcClient`].
    #[inline]
    pub fn rpc_mut(&mut self) -> &mut RpcClient {
        &mut self.rpc
    }

    /// Opens a new PTY pair with `(cols, rows)` and [`PTY_MODE_DEFAULT`].
    pub fn open<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        cols: u16,
        rows: u16,
    ) -> Result<PtyOpenResult, i64> {
        self.open_inner(sys, cols, rows, None)
    }

    /// Opens a new PTY pair with `(cols, rows)` and explicit initial `mode_flags`.
    pub fn open_with_mode<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        cols: u16,
        rows: u16,
        mode_flags: u32,
    ) -> Result<PtyOpenResult, i64> {
        self.open_inner(sys, cols, rows, Some(mode_flags))
    }

    fn open_inner<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        cols: u16,
        rows: u16,
        mode_flags: Option<u32>,
    ) -> Result<PtyOpenResult, i64> {
        if self
            .rpc
            .slab()
            .validate_range(self.slot_idx, 0, PTY_OPEN_RESULT_SIZE as u32)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let (flags, mode_arg) = match mode_flags {
            Some(m) => (PTY_OPEN_FLAG_MODE, m as u64),
            None => (0, 0),
        };
        let mut sqe = self.rpc.slab_sqe(
            pty_op::OPEN,
            ud,
            self.slot_idx,
            0,
            PTY_OPEN_RESULT_SIZE as u32,
            [cols as u64, rows as u64, mode_arg, 0],
        );
        sqe.flags = flags;
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, self.slot_idx)?;
        let mut raw = [0u8; PTY_OPEN_RESULT_SIZE];
        if !self.rpc.slab().read_into(self.slot_idx, 0, &mut raw) {
            return Err(errno::ERR_INVAL);
        }
        PtyOpenResult::decode(&raw).ok_or(errno::ERR_INVAL)
    }

    fn write_op<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        opcode: u16,
        pty_id: u32,
        token: u64,
        data: &[u8],
    ) -> Result<usize, i64> {
        if data.is_empty() {
            return Ok(0);
        }
        let max_chunk = self.rpc.slab().slot_size() as usize;
        if max_chunk == 0 {
            return Err(errno::ERR_INVAL);
        }
        let chunk = &data[..data.len().min(max_chunk)];
        if !self.rpc.slab_mut().write_from(self.slot_idx, 0, chunk) {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            opcode,
            ud,
            self.slot_idx,
            0,
            chunk.len() as u32,
            [pty_id as u64, token, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, self.slot_idx)?;
        Ok((cqe.result as usize).min(chunk.len()))
    }

    fn read_op<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        opcode: u16,
        pty_id: u32,
        token: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let req_len = out.len().min(self.rpc.slab().slot_size() as usize) as u32;
        if req_len == 0
            || self
                .rpc
                .slab()
                .validate_range(self.slot_idx, 0, req_len)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            opcode,
            ud,
            self.slot_idx,
            0,
            req_len,
            [pty_id as u64, token, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, self.slot_idx)?;
        let n = (cqe.result as usize).min(req_len as usize);
        if n > 0 && !self.rpc.slab().read_into(self.slot_idx, 0, &mut out[..n]) {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Writes master input bytes to slave RX (requires `master_token`).
    pub fn master_write<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        pty_id: u32,
        master_token: u64,
        data: &[u8],
    ) -> Result<usize, i64> {
        self.write_op(sys, pty_op::MASTER_WRITE, pty_id, master_token, data)
    }

    /// Reads slave output bytes on master side (requires `master_token`).
    pub fn master_read<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        pty_id: u32,
        master_token: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.read_op(sys, pty_op::MASTER_READ, pty_id, master_token, out)
    }

    /// Writes slave stdout bytes to master RX (requires `slave_token`).
    pub fn slave_write<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        pty_id: u32,
        slave_token: u64,
        data: &[u8],
    ) -> Result<usize, i64> {
        self.write_op(sys, pty_op::SLAVE_WRITE, pty_id, slave_token, data)
    }

    /// Reads master stdin bytes on slave side (requires `slave_token`).
    pub fn slave_read<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        pty_id: u32,
        slave_token: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.read_op(sys, pty_op::SLAVE_READ, pty_id, slave_token, out)
    }

    /// Updates `(cols, rows)` and returns the new `resize_epoch` (requires `master_token`).
    pub fn resize<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        pty_id: u32,
        master_token: u64,
        cols: u16,
        rows: u16,
    ) -> Result<u64, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: pty_op::RESIZE,
                user_data: ud,
                args: [pty_id as u64, master_token, cols as u64, rows as u64],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u64)
        }
    }

    /// Fetches the current [`PtyState`] (accepts either `master_token` or `slave_token`).
    pub fn get_state<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        pty_id: u32,
        token: u64,
    ) -> Result<PtyState, i64> {
        if self
            .rpc
            .slab()
            .validate_range(self.slot_idx, 0, PTY_STATE_SIZE as u32)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            pty_op::GET_STATE,
            ud,
            self.slot_idx,
            0,
            PTY_STATE_SIZE as u32,
            [pty_id as u64, token, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, self.slot_idx)?;
        let mut raw = [0u8; PTY_STATE_SIZE];
        if !self.rpc.slab().read_into(self.slot_idx, 0, &mut raw) {
            return Err(errno::ERR_INVAL);
        }
        PtyState::decode(&raw).ok_or(errno::ERR_INVAL)
    }

    /// Updates [`PTY_MODE_*`](PTY_MODE_RAW) flags (accepts either `master_token` or `slave_token`).
    pub fn set_mode<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        pty_id: u32,
        token: u64,
        mode_flags: u32,
    ) -> Result<u32, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: pty_op::SET_MODE,
                user_data: ud,
                args: [pty_id as u64, token, mode_flags as u64, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Triggers an out-of-band `interrupt_epoch` increment (requires `master_token`).
    pub fn post_interrupt<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        pty_id: u32,
        master_token: u64,
    ) -> Result<u64, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: pty_op::POST_INTERRUPT,
                user_data: ud,
                args: [pty_id as u64, master_token, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u64)
        }
    }

    /// Closes the master or slave endpoint identified by `token`.
    pub fn close<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        pty_id: u32,
        token: u64,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: pty_op::CLOSE,
                user_data: ud,
                args: [pty_id as u64, token, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Queries the universal `SVC_OP_DESCRIBE` introspection text into `out`.
    pub fn describe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, self.slot_idx, out)
    }

    /// Supervisor-only: attaches a direct PTY client `CapEndpoint` already escrowed via
    /// `OP_CAP_SEND` (`grant_id`, `escrow_seq_token`) into `pty-svc` client slot `client_slot`
    /// (`0..MAX_PTY_CLIENTS`).
    pub fn attach_client_grant<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        client_slot: usize,
        grant_id: u32,
        escrow_seq_token: u64,
    ) -> Result<(), i64> {
        if client_slot >= MAX_PTY_CLIENTS || grant_id == 0 {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: pty_op::ATTACH_CLIENT,
                cap_or_grant: grant_id,
                user_data: ud,
                args: [client_slot as u64, escrow_seq_token, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Supervisor-only: transfers `client_endpoint_cap` via `OP_CAP_SEND` on `self.endpoint`
    /// and attaches it to `pty-svc` client slot `client_slot` (`0..MAX_PTY_CLIENTS`).
    pub fn attach_client(
        &mut self,
        sys: &mut SystemRing,
        client_slot: usize,
        client_endpoint_cap: CapId,
    ) -> Result<(), i64> {
        if client_slot >= MAX_PTY_CLIENTS {
            return Err(errno::ERR_INVAL);
        }
        if self.endpoint == CapId::INVALID || client_endpoint_cap == CapId::INVALID {
            return Err(errno::ERR_BADCAP);
        }
        let seq_token = self.rpc.next_user_data();
        let send_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_SEND,
            cap_or_grant: self.endpoint.raw(),
            user_data: SYS_CAP_SEND_UD_TAG | seq_token,
            args: [
                client_endpoint_cap.raw() as u64,
                (cap_rights::READ | cap_rights::WRITE | cap_rights::MAP | cap_rights::GRANT) as u64,
                seq_token,
                0,
            ],
            ..Sqe::default()
        })?;
        let grant_id = extract_grant_id(&send_cqe)?;
        let res = self.attach_client_grant(sys, client_slot, grant_id, seq_token);
        if res.is_err() {
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CANCEL_GRANT,
                cap_or_grant: grant_id,
                user_data: SYS_CAP_SEND_UD_TAG | self.rpc.next_user_data(),
                ..Sqe::default()
            });
        }
        res
    }

    /// Supervisor-only: detaches direct PTY client slot `client_slot` (`0..MAX_PTY_CLIENTS`).
    pub fn detach_client<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        client_slot: usize,
    ) -> Result<(), i64> {
        if client_slot >= MAX_PTY_CLIENTS {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: pty_op::DETACH_CLIENT,
                user_data: ud,
                args: [client_slot as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Instructs `pty-svc` to shut down and park cleanly.
    pub fn shutdown_service<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: pty_op::SHUTDOWN,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::DEFAULT_MAX_BATCH;
    use cairn_abi::{ActiveBitmap, ConsumerControl, ProducerControl, RingConsumer};
    use cairn_rt::SystemRing;
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::thread;
    use std::vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 5;
    const SLAB_GEN: u16 = 13;
    const SLAB_SLOT_SIZE: u32 = 2048;
    const SLAB_SLOT_COUNT: u32 = 4;

    struct RingBacking {
        prod: *mut ProducerControl,
        cons: *mut ConsumerControl,
        sq: Box<[Sqe]>,
        cq: Box<[Cqe]>,
    }

    impl RingBacking {
        fn new() -> Self {
            Self {
                prod: Box::into_raw(Box::new(ProducerControl::new())),
                cons: Box::into_raw(Box::new(ConsumerControl::new())),
                sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
                cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            let prod_nn = NonNull::new(self.prod).unwrap();
            let cons_nn = NonNull::new(self.cons).unwrap();
            let sq_nn = NonNull::new(self.sq.as_mut_ptr()).unwrap();
            let cq_nn = NonNull::new(self.cq.as_mut_ptr()).unwrap();
            unsafe {
                (
                    RingProducer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                    RingConsumer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                )
            }
        }
    }

    impl Drop for RingBacking {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.prod));
                drop(Box::from_raw(self.cons));
            }
        }
    }

    #[test]
    fn pty_bidirectional_transfer_and_onlcr() {
        let mut pair = PtyPair::new_local(100, 30);
        assert_eq!(pair.cols(), 100);
        assert_eq!(pair.rows(), 30);

        // Master -> Slave cooked mode translates `\r` and `\r\n` to `\n`.
        assert_eq!(pair.master_write(b"ls -la\r\npwd\r"), Ok(12));
        let mut buf = [0u8; 64];
        let n = pair.slave_read(&mut buf).expect("slave_read");
        assert_eq!(&buf[..n], b"ls -la\npwd\n");
        assert_eq!(pair.slave_read(&mut buf), Err(errno::ERR_AGAIN));

        // Slave -> Master with ONLCR translates bare `\n` -> `\r\n` without doubling `\r\n`.
        assert_eq!(pair.slave_write(b"line1\nline2\r\nline3\n"), Ok(19));
        let m = pair.master_read(&mut buf).expect("master_read");
        assert_eq!(&buf[..m], b"line1\r\nline2\r\nline3\r\n");

        // 1-byte reads across ONLCR boundary never stall or drop bytes.
        assert_eq!(pair.slave_write(b"a\nb"), Ok(3));
        let mut collected = std::vec::Vec::new();
        let mut one = [0u8; 1];
        while let Ok(k) = pair.master_read(&mut one) {
            assert_eq!(k, 1);
            collected.push(one[0]);
        }
        assert_eq!(collected, b"a\r\nb");
    }

    #[test]
    fn pty_backpressure_and_partial_reads() {
        let mut pair = PtyPair::new(1, 10, 20, 80, 24, PTY_MODE_RAW);

        // Fill the master->slave ring completely.
        let chunk = [b'X'; 1024];
        for _ in 0..(PTY_RING_CAP / 1024) {
            assert_eq!(pair.master_write(&chunk), Ok(1024));
        }
        assert_eq!(pair.slave_rx_len(), PTY_RING_CAP);
        // Full ring returns ERR_AGAIN.
        assert_eq!(pair.master_write(b"overflow"), Err(errno::ERR_AGAIN));

        // Partial read frees 100 bytes; next write accepts exactly 100 bytes.
        let mut partial = [0u8; 100];
        assert_eq!(pair.slave_read(&mut partial), Ok(100));
        assert!(partial.iter().all(|&b| b == b'X'));
        assert_eq!(pair.master_write(&[b'Y'; 256]), Ok(100));
        assert_eq!(pair.master_write(b"Z"), Err(errno::ERR_AGAIN));

        // Same backpressure on slave->master direction.
        for _ in 0..(PTY_RING_CAP / 1024) {
            assert_eq!(pair.slave_write(&chunk), Ok(1024));
        }
        assert_eq!(pair.slave_write(b"!"), Err(errno::ERR_AGAIN));
        assert_eq!(pair.master_read(&mut partial), Ok(100));
        assert_eq!(pair.slave_write(&[b'W'; 300]), Ok(100));
    }

    #[test]
    fn pty_raw_vs_cooked_ctrl_c_and_echo() {
        let mut pair = PtyPair::new(1, 10, 20, 80, 24, PTY_MODE_DEFAULT | PTY_MODE_ECHO);
        assert_eq!(pair.interrupt_epoch(), 0);

        // Cooked + ISIG + ECHO: 0x03 increments interrupt_epoch, is NOT sent to slave, echoes ^C\r\n.
        assert_eq!(pair.master_write(b"ab\x03cd"), Ok(5));
        assert_eq!(pair.interrupt_epoch(), 1);

        let mut slave_buf = [0u8; 32];
        let sn = pair.slave_read(&mut slave_buf).expect("slave_read");
        assert_eq!(&slave_buf[..sn], b"abcd");

        let mut echo_buf = [0u8; 32];
        let en = pair.master_read(&mut echo_buf).expect("master echo read");
        assert_eq!(&echo_buf[..en], b"ab^C\r\ncd");

        // Switch to RAW mode: 0x03 and `\r` pass verbatim, interrupt_epoch unchanged.
        assert_eq!(pair.set_mode(PTY_MODE_RAW), Ok(PTY_MODE_RAW));
        assert_eq!(pair.master_write(b"\x03\r\n"), Ok(3));
        assert_eq!(pair.interrupt_epoch(), 1);
        let sn2 = pair.slave_read(&mut slave_buf).expect("raw slave_read");
        assert_eq!(&slave_buf[..sn2], b"\x03\r\n");
    }

    #[test]
    fn pty_table_capability_enforcement_resize_and_eof() {
        let mut tbl = PtyTable::new();
        let opened = tbl.open(80, 24, None).expect("open");
        assert_ne!(opened.master_token, 0);
        assert_ne!(opened.slave_token, 0);
        assert_ne!(opened.master_token, opened.slave_token);
        assert_eq!(tbl.active_count(), 1);

        // Slave token CANNOT call RESIZE, MASTER_WRITE, MASTER_READ, or POST_INTERRUPT!
        assert_eq!(
            tbl.resize(opened.pty_id, opened.slave_token, 120, 40),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            tbl.master_write(opened.pty_id, opened.slave_token, b"hi"),
            Err(errno::ERR_PERM)
        );
        let mut scratch = [0u8; 16];
        assert_eq!(
            tbl.master_read(opened.pty_id, opened.slave_token, &mut scratch),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            tbl.post_interrupt(opened.pty_id, opened.slave_token),
            Err(errno::ERR_PERM)
        );

        // Master token CANNOT call SLAVE_WRITE or SLAVE_READ!
        assert_eq!(
            tbl.slave_write(opened.pty_id, opened.master_token, b"out"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            tbl.slave_read(opened.pty_id, opened.master_token, &mut scratch),
            Err(errno::ERR_PERM)
        );

        // Forged token rejected everywhere including GET_STATE / SET_MODE / CLOSE.
        let forged = opened.master_token ^ 0x1;
        assert_eq!(tbl.get_state(opened.pty_id, forged), Err(errno::ERR_PERM));
        assert_eq!(
            tbl.set_mode(opened.pty_id, forged, PTY_MODE_RAW),
            Err(errno::ERR_PERM)
        );
        assert_eq!(tbl.close(opened.pty_id, forged), Err(errno::ERR_PERM));

        // Master RESIZE increments resize_epoch cleanly; slave observes via GET_STATE.
        assert_eq!(
            tbl.resize(opened.pty_id, opened.master_token, 132, 43),
            Ok(1)
        );
        assert_eq!(
            tbl.resize(opened.pty_id, opened.master_token, 160, 50),
            Ok(2)
        );
        let st = tbl
            .get_state(opened.pty_id, opened.slave_token)
            .expect("slave get_state");
        assert_eq!(st.cols, 160);
        assert_eq!(st.rows, 50);
        assert_eq!(st.resize_epoch, 2);
        assert!(!st.master_closed);
        assert!(!st.slave_closed);

        // Master writes residual bytes then closes: slave drains data then receives EOF (Ok(0)).
        assert_eq!(
            tbl.master_write(opened.pty_id, opened.master_token, b"bye"),
            Ok(3)
        );
        assert_eq!(tbl.close(opened.pty_id, opened.master_token), Ok(()));
        assert_eq!(tbl.active_count(), 1); // Still alive until slave closes!

        let n = tbl
            .slave_read(opened.pty_id, opened.slave_token, &mut scratch)
            .expect("drain before eof");
        assert_eq!(&scratch[..n], b"bye");
        assert_eq!(
            tbl.slave_read(opened.pty_id, opened.slave_token, &mut scratch),
            Ok(0)
        );
        // Writing to closed master fails with ERR_REVOKED.
        assert_eq!(
            tbl.slave_write(opened.pty_id, opened.slave_token, b"x"),
            Err(errno::ERR_REVOKED)
        );

        // Slave closes -> pair reclaimed immediately!
        assert_eq!(tbl.close(opened.pty_id, opened.slave_token), Ok(()));
        assert_eq!(tbl.active_count(), 0);
        assert_eq!(
            tbl.get_state(opened.pty_id, opened.master_token),
            Err(errno::ERR_BADCAP)
        );
    }

    #[test]
    fn pty_client_server_spsc_loopback() {
        let mut client_sys_backing = RingBacking::new();
        let (client_sys_prod, mut client_sys_cons) = client_sys_backing.split();
        let mut client_sys = SystemRing::new(client_sys_prod);

        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, mut srv_sys_cons) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        let server_thread = thread::spawn(move || {
            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let bitmap = ActiveBitmap::new();
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId(88), 1);
            let mut table = PtyTable::with_seed([0x11, 0x22, 0x33, 0x44]);

            server.run_loop::<DEFAULT_MAX_BATCH, PtyTable>(
                &mut srv_sys,
                &bitmap,
                &mut table,
                |_st, _idx| {},
                |_st, _sys| {},
                PtyTable::prepare_sqe,
                |op| op == pty_op::SHUTDOWN,
                |st, srv, _sys, sqe, err| st.handle_sqe(srv, &sqe, err),
            );
            assert_eq!(table.active_count(), 0);
        });

        let mut client = PtyClient::new(peer_prod, client_slab, CapId(77));

        let opened = client.open(&mut client_sys, 80, 24).expect("open");
        assert_eq!(opened.pty_id, 1);

        // Capability token enforcement over SPSC wire.
        assert_eq!(
            client.resize(&mut client_sys, opened.pty_id, opened.slave_token, 100, 40),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.master_write(&mut client_sys, opened.pty_id, opened.slave_token, b"no"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.slave_write(&mut client_sys, opened.pty_id, opened.master_token, b"no"),
            Err(errno::ERR_PERM)
        );

        // Bidirectional transfer + cooked Ctrl+C + ONLCR + resize + post_interrupt.
        assert_eq!(
            client.master_write(
                &mut client_sys,
                opened.pty_id,
                opened.master_token,
                b"echo hi\r\x03"
            ),
            Ok(9)
        );
        let mut buf = [0u8; 64];
        let sn = client
            .slave_read(&mut client_sys, opened.pty_id, opened.slave_token, &mut buf)
            .expect("slave_read");
        assert_eq!(&buf[..sn], b"echo hi\n");

        assert_eq!(
            client.slave_write(&mut client_sys, opened.pty_id, opened.slave_token, b"hi\n"),
            Ok(3)
        );
        let mn = client
            .master_read(&mut client_sys, opened.pty_id, opened.master_token, &mut buf)
            .expect("master_read");
        assert_eq!(&buf[..mn], b"hi\r\n");

        assert_eq!(
            client.resize(&mut client_sys, opened.pty_id, opened.master_token, 120, 35),
            Ok(1)
        );
        assert_eq!(
            client.post_interrupt(&mut client_sys, opened.pty_id, opened.master_token),
            Ok(2)
        );
        assert_eq!(
            client.set_mode(&mut client_sys, opened.pty_id, opened.slave_token, PTY_MODE_RAW),
            Ok(PTY_MODE_RAW)
        );

        let st = client
            .get_state(&mut client_sys, opened.pty_id, opened.slave_token)
            .expect("get_state");
        assert_eq!(st.cols, 120);
        assert_eq!(st.rows, 35);
        assert_eq!(st.mode_flags, PTY_MODE_RAW);
        assert_eq!(st.resize_epoch, 1);
        assert_eq!(st.interrupt_epoch, 2);
        assert!(!st.master_closed);
        assert!(!st.slave_closed);

        // SVC_OP_DESCRIBE introspection.
        let mut desc = [0u8; 512];
        let dlen = client
            .describe(&mut client_sys, &mut desc)
            .expect("describe");
        let dstr = core::str::from_utf8(&desc[..dlen]).expect("utf8 describe");
        assert!(dstr.contains("service: pty-svc\n"));
        assert!(dstr.contains("protocol: cairn.pty.v1\n"));
        assert!(dstr.contains("active_ptys: 1\n"));
        assert!(dstr.contains("resizes: 1\n"));
        assert!(dstr.contains("interrupts: 2\n"));

        // Master close -> EOF observed by slave -> slave close reclaims pair.
        client
            .close(&mut client_sys, opened.pty_id, opened.master_token)
            .expect("close master");
        assert_eq!(
            client.slave_read(&mut client_sys, opened.pty_id, opened.slave_token, &mut buf),
            Ok(0)
        );
        client
            .close(&mut client_sys, opened.pty_id, opened.slave_token)
            .expect("close slave");
        assert_eq!(
            client.get_state(&mut client_sys, opened.pty_id, opened.master_token),
            Err(errno::ERR_BADCAP)
        );

        client
            .shutdown_service(&mut client_sys)
            .expect("shutdown_service");
        server_thread.join().expect("pty-svc thread panicked");

        while let Some(sqe) = client_sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 77);
        }
        client_sys_cons.commit_sq();
        while let Some(sqe) = srv_sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 88);
        }
        srv_sys_cons.commit_sq();
    }

    #[test]
    fn pty_table_multi_client_token_isolation_and_handoff() {
        let mut tbl = PtyTable::with_seed([0xA1, 0xB2, 0xC3, 0xD4]);
        let client_a = tbl.open(80, 24, None).expect("open client A PTY");
        let client_b = tbl.open(120, 40, None).expect("open client B PTY");
        assert_ne!(client_a.pty_id, client_b.pty_id);
        assert_ne!(client_a.master_token, client_b.master_token);
        assert_ne!(client_a.slave_token, client_b.slave_token);
        assert_eq!(tbl.active_count(), 2);

        // Client B's tokens cannot touch Client A's PTY in any direction.
        let mut scratch = [0u8; 32];
        assert_eq!(
            tbl.master_write(client_a.pty_id, client_b.master_token, b"hijack"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            tbl.slave_read(client_a.pty_id, client_b.slave_token, &mut scratch),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            tbl.resize(client_a.pty_id, client_b.master_token, 200, 50),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            tbl.post_interrupt(client_a.pty_id, client_b.master_token),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            tbl.get_state(client_a.pty_id, client_b.master_token),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            tbl.close(client_a.pty_id, client_b.master_token),
            Err(errno::ERR_PERM)
        );

        // Master (e.g. `term`) writes on client_a, slave (e.g. `sh`) holding only slave_token
        // reads input and writes output, while remaining blocked from master-only ops.
        assert_eq!(
            tbl.master_write(client_a.pty_id, client_a.master_token, b"uname\r"),
            Ok(6)
        );
        let n = tbl
            .slave_read(client_a.pty_id, client_a.slave_token, &mut scratch)
            .expect("slave reads master input");
        assert_eq!(&scratch[..n], b"uname\n");
        assert_eq!(
            tbl.slave_write(client_a.pty_id, client_a.slave_token, b"Cairn\n"),
            Ok(6)
        );
        let m = tbl
            .master_read(client_a.pty_id, client_a.master_token, &mut scratch)
            .expect("master reads slave output");
        assert_eq!(&scratch[..m], b"Cairn\r\n");

        // Closing client A leaves client B completely untouched.
        tbl.close(client_a.pty_id, client_a.master_token).unwrap();
        tbl.close(client_a.pty_id, client_a.slave_token).unwrap();
        assert_eq!(tbl.active_count(), 1);
        let st_b = tbl
            .get_state(client_b.pty_id, client_b.master_token)
            .expect("client B still alive");
        assert_eq!((st_b.cols, st_b.rows), (120, 40));
    }

    #[test]
    fn pty_client_attach_and_detach_wire_codecs() {
        let mut client_sys_backing = RingBacking::new();
        let (client_sys_prod, _) = client_sys_backing.split();
        let mut client_sys = SystemRing::new(client_sys_prod);

        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, _) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        let server_thread = thread::spawn(move || {
            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let bitmap = ActiveBitmap::new();
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId(88), 1);
            let mut attached = [false; MAX_PTY_CLIENTS];
            let mut seen_seq = [0u64; MAX_PTY_CLIENTS];

            server.run_loop::<DEFAULT_MAX_BATCH, ()>(
                &mut srv_sys,
                &bitmap,
                &mut (),
                |_st, _idx| {},
                |_st, _sys| {},
                PtyTable::prepare_sqe,
                |op| op == pty_op::SHUTDOWN,
                |_st, _srv, _sys, sqe, _err| match sqe.opcode {
                    pty_op::ATTACH_CLIENT => {
                        let slot = sqe.args[0] as usize;
                        let seq = sqe.args[1];
                        let res = if slot >= MAX_PTY_CLIENTS || sqe.cap_or_grant == 0 {
                            errno::ERR_INVAL
                        } else if attached[slot] {
                            errno::ERR_BUSY
                        } else {
                            attached[slot] = true;
                            seen_seq[slot] = seq;
                            errno::OK
                        };
                        ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
                    }
                    pty_op::DETACH_CLIENT => {
                        let slot = sqe.args[0] as usize;
                        let res = if slot >= MAX_PTY_CLIENTS {
                            errno::ERR_INVAL
                        } else {
                            attached[slot] = false;
                            errno::OK
                        };
                        ServerAction::Reply(Cqe::simple(sqe.user_data, res, 0))
                    }
                    pty_op::SHUTDOWN => {
                        ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
                },
            );
            assert_eq!(seen_seq[0], 0xDEAD_BEEF_1234);
            assert_eq!(seen_seq[3], 0xCAFE_F00D_5678);
            assert!(!attached[0]);
            assert!(attached[3]);
        });

        let mut client = PtyClient::new(peer_prod, client_slab, CapId(77));

        // Client-side validation rejects out-of-range slots, zero grants, and missing endpoint.
        assert_eq!(
            client.attach_client_grant(&mut client_sys, MAX_PTY_CLIENTS, 10, 0x1),
            Err(errno::ERR_INVAL)
        );
        assert_eq!(
            client.attach_client_grant(&mut client_sys, 0, 0, 0x1),
            Err(errno::ERR_INVAL)
        );
        assert_eq!(
            client.attach_client(&mut client_sys, 0, CapId(10)),
            Err(errno::ERR_BADCAP)
        );
        assert_eq!(
            client.detach_client(&mut client_sys, MAX_PTY_CLIENTS),
            Err(errno::ERR_INVAL)
        );

        // Wire round-trip for ATTACH_CLIENT (occupied slot -> ERR_BUSY) and DETACH_CLIENT.
        client
            .attach_client_grant(&mut client_sys, 0, 41, 0xDEAD_BEEF_1234)
            .expect("attach slot 0");
        assert_eq!(
            client.attach_client_grant(&mut client_sys, 0, 42, 0x9999),
            Err(errno::ERR_BUSY)
        );
        client
            .attach_client_grant(&mut client_sys, 3, 43, 0xCAFE_F00D_5678)
            .expect("attach slot 3");
        client
            .detach_client(&mut client_sys, 0)
            .expect("detach slot 0");

        client
            .shutdown_service(&mut client_sys)
            .expect("shutdown_service");
        server_thread.join().expect("server thread panicked");
    }
}
