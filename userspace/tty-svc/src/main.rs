#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process TTY / serial console service (`tty-svc`).
//!
//! Runs in its own isolated `VSpace` serving zero-copy SPSC TTY requests
//! (`ATTACH_IRQ`, `WRITE`, `READ`, `SHUTDOWN`, `SVC_OP_DESCRIBE`) over protocol
//! `cairn.tty.v1` using a shared `BufferSlab` and Dekker doorbell/`ActiveBitmap`
//! wakeup channel.

use core::panic::PanicInfo;

use cairn_abi::platform_mmio;
use cairn_rt::{CapId, Cqe, Sqe, SystemRing, UserBootstrap, errno, opcode, sqe_flags};
use cairn_std::DemandZeroHeap;
use cairn_svc::{
    DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE, ServerAction,
    TTY_SVC_SHUTDOWN_MARKER, TextWriter, tty_op,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const CONSOLE_FLAG_INLINE: u16 = 1;
const CONSOLE_INLINE_WRITE_MAX: usize = 24;
const IRQ_WATCH_IDX: u32 = 1;
const RX_FIFO_CAP: usize = 256;
const SYS_UD_DOORBELL_BASE: u64 = 0x7000_0000_0000_0000;
const UART_MMIO_VA: u64 = 0x0000_0000_0430_0000;

/// Active serial transport backend for `tty-svc`.
///
/// On MMIO UART platforms (`aarch64` PL011 and `riscv64` NS16550A), `tty-svc` maps the
/// hardware UART page directly into EL0/U-mode via `OP_PLATFORM_MMIO_MAP` and drives TX/RX
/// with zero `OP_CONSOLE_*` kernel traps. On x86_64 (port-I/O COM1), it falls back to
/// `OP_CONSOLE_WRITE`/`OP_CONSOLE_READ`.
#[derive(Clone, Copy)]
enum UartBackend {
    KernelConsole,
    Pl011(usize),
    Ns16550a(usize),
}

impl UartBackend {
    fn probe(sys: &mut SystemRing, next_ud: &mut u64) -> Self {
        match sys.submit_sync(Sqe {
            opcode: opcode::OP_PLATFORM_MMIO_MAP,
            user_data: bump_ud(next_ud),
            args: [platform_mmio::CONSOLE_UART, UART_MMIO_VA, 0, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => match cqe.aux32 {
                platform_mmio::UART_KIND_PL011 => Self::Pl011(UART_MMIO_VA as usize),
                platform_mmio::UART_KIND_NS16550A => Self::Ns16550a(UART_MMIO_VA as usize),
                _ => Self::KernelConsole,
            },
            _ => Self::KernelConsole,
        }
    }

    const fn describe_label(self) -> &'static str {
        match self {
            Self::Pl011(_) => "userspace-mmio (PL011)",
            Self::Ns16550a(_) => "userspace-mmio (16550A)",
            Self::KernelConsole => "kernel-console (COM1)",
        }
    }

    #[inline]
    fn write_all(self, sys: &mut SystemRing, next_ud: &mut u64, bytes: &[u8]) -> Result<usize, i64> {
        match self {
            Self::Pl011(base) => {
                // PL011: DR = +0x00, FR = +0x18 (bit 5 = TXFF).
                let dr = base as *mut u32;
                let fr = (base + 0x18) as *const u32;
                for &b in bytes {
                    unsafe {
                        while (fr.read_volatile() & (1 << 5)) != 0 {
                            core::hint::spin_loop();
                        }
                        dr.write_volatile(b as u32);
                    }
                }
                Ok(bytes.len())
            }
            Self::Ns16550a(base) => {
                // NS16550A: THR = +0x00, LSR = +0x05 (bit 5 = THRE).
                let thr = base as *mut u8;
                let lsr = (base + 0x05) as *const u8;
                for &b in bytes {
                    unsafe {
                        while (lsr.read_volatile() & (1 << 5)) == 0 {
                            core::hint::spin_loop();
                        }
                        thr.write_volatile(b);
                    }
                }
                Ok(bytes.len())
            }
            Self::KernelConsole => console_write_all(sys, next_ud, bytes),
        }
    }

    #[inline]
    fn read_byte_mmio(self) -> Option<u8> {
        match self {
            Self::Pl011(base) => {
                // PL011: DR = +0x00, FR = +0x18 (bit 4 = RXFE), ICR = +0x44 (RXIC|RTIC).
                let dr = base as *const u32;
                let fr = (base + 0x18) as *const u32;
                let icr = (base + 0x44) as *mut u32;
                unsafe {
                    if (fr.read_volatile() & (1 << 4)) != 0 {
                        icr.write_volatile((1 << 4) | (1 << 6));
                        None
                    } else {
                        Some((dr.read_volatile() & 0xFF) as u8)
                    }
                }
            }
            Self::Ns16550a(base) => {
                // NS16550A: RBR = +0x00, LSR = +0x05 (bit 0 = DR).
                let rbr = base as *const u8;
                let lsr = (base + 0x05) as *const u8;
                unsafe {
                    if (lsr.read_volatile() & 1) != 0 {
                        Some(rbr.read_volatile())
                    } else {
                        None
                    }
                }
            }
            Self::KernelConsole => None,
        }
    }

    /// Drains available RX bytes from the UART into `rx_fifo`.
    ///
    /// Returns `true` if the underlying UART RX FIFO was completely drained (and on PL011,
    /// `ICR` cleared), or `false` if `rx_fifo` filled up before the hardware FIFO emptied so
    /// callers must keep the level-triggered UART IRQ masked until `tty_op::READ` frees space.
    fn drain_into_fifo(self, sys: &mut SystemRing, next_ud: &mut u64, rx_fifo: &mut RxFifo) -> bool {
        match self {
            Self::Pl011(_) | Self::Ns16550a(_) => {
                while rx_fifo.free_space() > 0 {
                    let Some(b) = self.read_byte_mmio() else {
                        return true;
                    };
                    let _ = rx_fifo.push(b);
                }
                false
            }
            Self::KernelConsole => drain_console_into_fifo(sys, next_ud, rx_fifo),
        }
    }
}

/// Fixed-capacity byte FIFO buffering excess bytes returned by 8-byte inline
/// `OP_CONSOLE_READ` calls so small client reads never drop characters.
struct RxFifo {
    buf: [u8; RX_FIFO_CAP],
    head: usize,
    len: usize,
}

impl RxFifo {
    const fn new() -> Self {
        Self {
            buf: [0u8; RX_FIFO_CAP],
            head: 0,
            len: 0,
        }
    }

    #[inline]
    fn free_space(&self) -> usize {
        RX_FIFO_CAP - self.len
    }

    #[inline]
    fn push(&mut self, b: u8) -> bool {
        if self.len >= RX_FIFO_CAP {
            return false;
        }
        let tail = (self.head + self.len) % RX_FIFO_CAP;
        self.buf[tail] = b;
        self.len += 1;
        true
    }

    #[inline]
    fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let b = self.buf[self.head];
        self.head = (self.head + 1) % RX_FIFO_CAP;
        self.len -= 1;
        Some(b)
    }
}

fn write_describe(
    dst: &mut [u8],
    backend: UartBackend,
    hw_irq: u32,
    bytes_tx: u64,
    bytes_rx: u64,
) -> usize {
    let mut w = TextWriter::new(dst);
    w.write_str("service: tty-svc\n");
    w.write_str("protocol: cairn.tty.v1\n");
    w.write_str("backend: ");
    w.write_str(backend.describe_label());
    w.write_str("\nops: ATTACH_IRQ(1) WRITE(2) READ(3) SHUTDOWN(4) DESCRIBE(65535)\n");
    w.write_str("irq: ");
    w.write_u64(hw_irq as u64);
    w.write_str("\nbytes_tx: ");
    w.write_u64(bytes_tx);
    w.write_str("\nbytes_rx: ");
    w.write_u64(bytes_rx);
    w.write_str("\n");
    w.written()
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

/// Forwards `bytes` to the kernel console using 24-byte inline `OP_CONSOLE_WRITE` SQEs.
fn console_write_all(sys: &mut SystemRing, next_ud: &mut u64, bytes: &[u8]) -> Result<usize, i64> {
    let mut total = 0usize;
    for chunk in bytes.chunks(CONSOLE_INLINE_WRITE_MAX) {
        let mut raw = [0u8; CONSOLE_INLINE_WRITE_MAX];
        raw[..chunk.len()].copy_from_slice(chunk);
        let a0 = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let a1 = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let a2 = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CONSOLE_WRITE,
            flags: CONSOLE_FLAG_INLINE,
            user_data: bump_ud(next_ud),
            len: chunk.len() as u32,
            args: [a0, a1, a2, 0],
            ..Sqe::default()
        })?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        total += (cqe.result as usize).min(chunk.len());
    }
    Ok(total)
}

/// Drains available bytes from the kernel console via inline `OP_CONSOLE_READ`
/// into `rx_fifo` while at least 8 bytes of FIFO headroom remain.
/// Returns `true` if the kernel console RX buffer was drained, `false` if `rx_fifo` ran low.
fn drain_console_into_fifo(sys: &mut SystemRing, next_ud: &mut u64, rx_fifo: &mut RxFifo) -> bool {
    while rx_fifo.free_space() >= 8 {
        let Ok(cqe) = sys.submit_sync(Sqe {
            opcode: opcode::OP_CONSOLE_READ,
            flags: CONSOLE_FLAG_INLINE,
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        }) else {
            return true;
        };
        if cqe.result <= 0 {
            return true;
        }
        let n = (cqe.result as usize).min(8);
        let raw = cqe.aux64.to_le_bytes();
        for &b in &raw[..n] {
            let _ = rx_fifo.push(b);
        }
        if n < 8 {
            return true;
        }
    }
    false
}

/// Acknowledges the claimed platform console IRQ via `OP_IRQ_ACK`.
fn ack_console_irq(sys: &mut SystemRing, next_ud: &mut u64, irq_cap: Option<CapId>) {
    if let Some(cap) = irq_cap {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_IRQ_ACK,
            cap_or_grant: cap.raw(),
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        });
    }
}

struct TtyState {
    uart: UartBackend,
    next_ud: u64,
    irq_cap: Option<CapId>,
    hw_irq: u32,
    bytes_tx: u64,
    bytes_rx: u64,
    rx_fifo: RxFifo,
    irq_fired: bool,
    irq_ack_deferred: bool,
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, IRQ_WATCH_IDX) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    let mut next_ud: u64 = 1;
    let uart = UartBackend::probe(&mut sys, &mut next_ud);

    let mut state = TtyState {
        uart,
        next_ud,
        irq_cap: None,
        hw_irq: 0,
        bytes_tx: 0,
        bytes_rx: 0,
        rx_fifo: RxFifo::new(),
        irq_fired: false,
        irq_ack_deferred: false,
    };

    server.run_loop::<DEFAULT_MAX_BATCH, TtyState>(
        &mut sys,
        active_bitmap,
        &mut state,
        |st, idx| {
            if idx as u32 == IRQ_WATCH_IDX {
                st.irq_fired = true;
            }
        },
        |st, sys| {
            if st.irq_fired || st.irq_ack_deferred {
                st.irq_fired = false;
                if st.irq_cap.is_some() {
                    if st.uart.drain_into_fifo(sys, &mut st.next_ud, &mut st.rx_fifo) {
                        st.irq_ack_deferred = false;
                        ack_console_irq(sys, &mut st.next_ud, st.irq_cap);
                    } else {
                        st.irq_ack_deferred = true;
                    }
                }
            }
        },
        |sqe, slab, inflight| {
            if sqe.opcode == tty_op::WRITE || sqe.opcode == tty_op::READ {
                RpcServer::acquire_slab_range(slab, inflight, sqe, false)
            } else {
                errno::OK
            }
        },
        |op| op == tty_op::SHUTDOWN,
        |st, srv, sys, sqe, err| match sqe.opcode {
            tty_op::ATTACH_IRQ => {
                let cqe = if st.irq_cap.is_some() {
                    Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0)
                } else {
                    match sys.submit_sync(Sqe {
                        opcode: opcode::OP_IRQ_CLAIM,
                        user_data: bump_ud(&mut st.next_ud),
                        args: [0, 0, 0, 0],
                        ..Sqe::default()
                    }) {
                        Ok(claim_cqe) if claim_cqe.result >= 0 => {
                            let claimed_cap = CapId(claim_cqe.result as u32);
                            let claimed_hw_irq = if claim_cqe.aux32 != 0 {
                                claim_cqe.aux32
                            } else {
                                claim_cqe.aux64 as u32
                            };
                            match sys.submit_sync(Sqe {
                                opcode: opcode::OP_WATCH_ADD,
                                flags: sqe_flags::MULTISHOT,
                                cap_or_grant: claimed_cap.raw(),
                                user_data: bump_ud(&mut st.next_ud),
                                args: [IRQ_WATCH_IDX as u64, 0, 0, 0],
                                ..Sqe::default()
                            }) {
                                Ok(watch_cqe) if watch_cqe.result >= 0 => {
                                    st.irq_cap = Some(claimed_cap);
                                    st.hw_irq = claimed_hw_irq;
                                    Cqe::simple(sqe.user_data, st.hw_irq as i64, 0)
                                }
                                Ok(watch_cqe) => {
                                    let _ = sys.submit_sync(Sqe {
                                        opcode: opcode::OP_CAP_CLOSE,
                                        cap_or_grant: claimed_cap.raw(),
                                        user_data: bump_ud(&mut st.next_ud),
                                        ..Sqe::default()
                                    });
                                    Cqe::simple(sqe.user_data, watch_cqe.result, 0)
                                }
                                Err(e) => {
                                    let _ = sys.submit_sync(Sqe {
                                        opcode: opcode::OP_CAP_CLOSE,
                                        cap_or_grant: claimed_cap.raw(),
                                        user_data: bump_ud(&mut st.next_ud),
                                        ..Sqe::default()
                                    });
                                    Cqe::simple(sqe.user_data, e, 0)
                                }
                            }
                        }
                        Ok(claim_cqe) => Cqe::simple(sqe.user_data, claim_cqe.result, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                };
                ServerAction::Reply(cqe)
            }

            tty_op::WRITE => {
                if err != errno::OK {
                    return ServerAction::Reply(Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    ));
                }
                let result = match srv.slab().slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                    Some(src) => match st.uart.write_all(sys, &mut st.next_ud, src) {
                        Ok(written) => {
                            st.bytes_tx = st.bytes_tx.saturating_add(written as u64);
                            written as i64
                        }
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

            tty_op::READ => {
                if err != errno::OK {
                    return ServerAction::Reply(Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    ));
                }
                let result = match srv
                    .slab_mut()
                    .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len)
                {
                    Some(dst) => {
                        let mut copied = 0usize;
                        while copied < dst.len() {
                            let Some(b) = st.rx_fifo.pop() else {
                                break;
                            };
                            dst[copied] = b;
                            copied += 1;
                        }
                        let mut read_err: Option<i64> = None;
                        match st.uart {
                            UartBackend::Pl011(_) | UartBackend::Ns16550a(_) => {
                                while copied < dst.len() {
                                    let Some(b) = st.uart.read_byte_mmio() else {
                                        break;
                                    };
                                    dst[copied] = b;
                                    copied += 1;
                                }
                            }
                            UartBackend::KernelConsole => {
                                while copied < dst.len() {
                                    match sys.submit_sync(Sqe {
                                        opcode: opcode::OP_CONSOLE_READ,
                                        flags: CONSOLE_FLAG_INLINE,
                                        user_data: bump_ud(&mut st.next_ud),
                                        ..Sqe::default()
                                    }) {
                                        Ok(cqe) if cqe.result > 0 => {
                                            let n = (cqe.result as usize).min(8);
                                            let raw = cqe.aux64.to_le_bytes();
                                            for &b in &raw[..n] {
                                                if copied < dst.len() {
                                                    dst[copied] = b;
                                                    copied += 1;
                                                } else {
                                                    let _ = st.rx_fifo.push(b);
                                                }
                                            }
                                            if n < 8 {
                                                break;
                                            }
                                        }
                                        Ok(cqe) if cqe.result == 0 => break,
                                        Ok(cqe) => {
                                            read_err = Some(cqe.result);
                                            break;
                                        }
                                        Err(e) => {
                                            read_err = Some(e);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        if st.irq_cap.is_some() {
                            let drained = if read_err.is_some() {
                                false
                            } else if copied < dst.len() {
                                true
                            } else {
                                st.uart.drain_into_fifo(sys, &mut st.next_ud, &mut st.rx_fifo)
                            };
                            if drained {
                                st.irq_ack_deferred = false;
                                ack_console_irq(sys, &mut st.next_ud, st.irq_cap);
                            } else {
                                st.irq_ack_deferred = true;
                            }
                        }
                        if let Some(e) = read_err {
                            if copied == 0 {
                                e
                            } else {
                                st.bytes_rx = st.bytes_rx.saturating_add(copied as u64);
                                copied as i64
                            }
                        } else {
                            st.bytes_rx = st.bytes_rx.saturating_add(copied as u64);
                            copied as i64
                        }
                    }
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

            SVC_OP_DESCRIBE => {
                let (uart, hw_irq, bytes_tx, bytes_rx) =
                    (st.uart, st.hw_irq, st.bytes_tx, st.bytes_rx);
                ServerAction::Reply(srv.handle_describe(
                    &sqe,
                    err,
                    DEFAULT_DESCRIBE_MAX_LEN,
                    |dst| write_describe(dst, uart, hw_irq, bytes_tx, bytes_rx),
                ))
            }

            tty_op::SHUTDOWN => {
                if let Some(cap) = st.irq_cap.take() {
                    let _ = sys.submit_sync(Sqe {
                        opcode: opcode::OP_WATCH_DEL,
                        cap_or_grant: cap.raw(),
                        user_data: bump_ud(&mut st.next_ud),
                        args: [IRQ_WATCH_IDX as u64, 0, 0, 0],
                        ..Sqe::default()
                    });
                    let _ = sys.submit_sync(Sqe {
                        opcode: opcode::OP_CAP_CLOSE,
                        cap_or_grant: cap.raw(),
                        user_data: bump_ud(&mut st.next_ud),
                        ..Sqe::default()
                    });
                }
                st.hw_irq = 0;
                st.irq_fired = false;
                st.irq_ack_deferred = false;
                ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
            }

            _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
        },
    );

    RpcServer::shutdown_and_park(&mut sys, TTY_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
