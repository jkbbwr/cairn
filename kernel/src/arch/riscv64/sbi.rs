//! RISC-V Supervisor Binary Interface (OpenSBI) wrappers.
//!
//! Uses modern SBI v0.2+/v2.0 extensions (`DBCN`, `TIME`, `SRST`) with automatic
//! fallback to SBI v0.1 legacy calls so console output, timers, and shutdown work
//! on every QEMU `virt` + OpenSBI firmware revision without requiring MMIO maps.

#![allow(dead_code)]

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Standard SBI return value pair (`a0 = error`, `a1 = value`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbiRet {
    pub error: i64,
    pub value: i64,
}

pub const SBI_SUCCESS: i64 = 0;
pub const SBI_ERR_NOT_SUPPORTED: i64 = -2;

// Legacy SBI v0.1 extension IDs.
const EID_LEGACY_SET_TIMER: u64 = 0x00;
const EID_LEGACY_CONSOLE_PUTCHAR: u64 = 0x01;
const EID_LEGACY_SHUTDOWN: u64 = 0x08;

// SBI Timer Extension ("TIME").
const EID_TIME: u64 = 0x5449_4D45;
const FID_TIME_SET_TIMER: u64 = 0;

// SBI Debug Console Extension ("DBCN").
const EID_DBCN: u64 = 0x4442_434E;
const FID_DBCN_WRITE_BYTE: u64 = 2;

// SBI System Reset Extension ("SRST").
const EID_SRST: u64 = 0x5352_5354;
const FID_SRST_SYSTEM_RESET: u64 = 0;
const SRST_TYPE_SHUTDOWN: u64 = 0;
const SRST_TYPE_COLD_REBOOT: u64 = 1;
const SRST_REASON_NONE: u64 = 0;

// SBI IPI Extension ("sPI").
const EID_IPI: u64 = 0x73_5049;
const FID_IPI_SEND_IPI: u64 = 0;

// SBI RFENCE Extension ("RFNC").
const EID_RFNC: u64 = 0x5246_4E43;
const FID_RFNC_REMOTE_SFENCE_VMA: u64 = 1;
const FID_RFNC_REMOTE_SFENCE_VMA_ASID: u64 = 2;

/// Cached flags to avoid repeated fallback ecalls if an older OpenSBI lacks DBCN/TIME.
static DBCN_UNSUPPORTED: AtomicBool = AtomicBool::new(false);
static TIME_EXT_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

/// QEMU `virt` 16550A UART physical base address (for non-blocking RX).
const UART16550_PHYS_BASE: u64 = 0x1000_0000;
const UART_RBR_OFFSET: usize = 0;
const UART_IER_OFFSET: usize = 1;
const UART_LSR_OFFSET: usize = 5;
const UART_IER_RDA: u8 = 1 << 0;
const UART_LSR_DR: u8 = 1 << 0;

static UART_RX_BASE: AtomicUsize = AtomicUsize::new(0);

/// Executes an SBI v0.2+ `ecall` with up to 3 arguments (`a0..a2`), `fid` in `a6`, `eid` in `a7`.
#[inline]
pub fn sbi_call(eid: u64, fid: u64, arg0: u64, arg1: u64, arg2: u64) -> SbiRet {
    let error: i64;
    let value: i64;
    unsafe {
        asm!(
            "ecall",
            inout("a0") arg0 => error,
            inout("a1") arg1 => value,
            in("a2") arg2,
            in("a6") fid,
            in("a7") eid,
            options(nomem, nostack),
        );
    }
    SbiRet { error, value }
}

/// Executes an SBI v0.2+ `ecall` with 4 arguments (`a0..a3`), `fid` in `a6`, `eid` in `a7`.
#[inline]
pub fn sbi_call4(eid: u64, fid: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> SbiRet {
    let error: i64;
    let value: i64;
    unsafe {
        asm!(
            "ecall",
            inout("a0") arg0 => error,
            inout("a1") arg1 => value,
            in("a2") arg2,
            in("a3") arg3,
            in("a6") fid,
            in("a7") eid,
            options(nomem, nostack),
        );
    }
    SbiRet { error, value }
}

/// Executes an SBI v0.2+ `ecall` with 5 arguments (`a0..a4`), `fid` in `a6`, `eid` in `a7`.
#[inline]
pub fn sbi_call5(
    eid: u64,
    fid: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> SbiRet {
    let error: i64;
    let value: i64;
    unsafe {
        asm!(
            "ecall",
            inout("a0") arg0 => error,
            inout("a1") arg1 => value,
            in("a2") arg2,
            in("a3") arg3,
            in("a4") arg4,
            in("a6") fid,
            in("a7") eid,
            options(nomem, nostack),
        );
    }
    SbiRet { error, value }
}

/// Executes a legacy SBI v0.1 `ecall` with 1 argument in `a0` and extension ID in `a7`.
#[inline]
fn sbi_legacy_call(eid: u64, arg0: u64) -> i64 {
    let error: i64;
    unsafe {
        asm!(
            "ecall",
            inout("a0") arg0 => error,
            in("a7") eid,
            options(nomem, nostack),
        );
    }
    error
}

/// Writes a single byte to the OpenSBI debug console (`DBCN` `FID=2`),
/// falling back to legacy `sbi_console_putchar` (`EID=1`) if unsupported.
#[inline]
pub fn console_write_byte(b: u8) {
    if !DBCN_UNSUPPORTED.load(Ordering::Relaxed) {
        let ret = sbi_call(EID_DBCN, FID_DBCN_WRITE_BYTE, b as u64, 0, 0);
        if ret.error == SBI_SUCCESS {
            return;
        }
        if ret.error == SBI_ERR_NOT_SUPPORTED {
            DBCN_UNSUPPORTED.store(true, Ordering::Relaxed);
        }
    }
    let _ = sbi_legacy_call(EID_LEGACY_CONSOLE_PUTCHAR, b as u64);
}

/// Maps the QEMU `virt` 16550A UART (`0x1000_0000`) into kernel MMIO space for non-blocking RX.
pub fn init_uart_rx() {
    if UART_RX_BASE.load(Ordering::Acquire) != 0 {
        return;
    }
    if crate::mm::frame::stats().0 == 0 {
        return;
    }
    if let Ok(ptr) = super::vspace::map_kernel_mmio_region(UART16550_PHYS_BASE, 4096) {
        let _ = UART_RX_BASE.compare_exchange(
            0,
            ptr as usize,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

/// Non-blocking single-byte read from the QEMU `virt` 16550A UART (`0x1000_0000`).
#[inline]
pub fn console_read_byte() -> Option<u8> {
    let mut base = UART_RX_BASE.load(Ordering::Acquire);
    if base == 0 {
        init_uart_rx();
        base = UART_RX_BASE.load(Ordering::Acquire);
        if base == 0 {
            return None;
        }
    }
    unsafe {
        let lsr = ((base + UART_LSR_OFFSET) as *const u8).read_volatile();
        if (lsr & UART_LSR_DR) != 0 {
            Some(((base + UART_RBR_OFFSET) as *const u8).read_volatile())
        } else {
            None
        }
    }
}

/// Enables or disables the 16550A UART Receive Data Available interrupt (IER bit 0).
pub fn set_rx_irq_enabled(enable: bool) {
    let mut base = UART_RX_BASE.load(Ordering::Acquire);
    if base == 0 {
        init_uart_rx();
        base = UART_RX_BASE.load(Ordering::Acquire);
        if base == 0 {
            return;
        }
    }
    unsafe {
        let ier = (base + UART_IER_OFFSET) as *mut u8;
        let cur = ier.read_volatile();
        let next = if enable {
            cur | UART_IER_RDA
        } else {
            cur & !UART_IER_RDA
        };
        ier.write_volatile(next);
    }
}

/// Programs the next supervisor timer interrupt deadline via SBI `TIME` (`EID=0x54494D45, FID=0`),
/// falling back to legacy `sbi_set_timer` (`EID=0`) if unsupported.
#[inline]
pub fn set_timer(stime_value: u64) {
    if !TIME_EXT_UNSUPPORTED.load(Ordering::Relaxed) {
        let ret = sbi_call(EID_TIME, FID_TIME_SET_TIMER, stime_value, 0, 0);
        if ret.error == SBI_SUCCESS {
            return;
        }
        if ret.error == SBI_ERR_NOT_SUPPORTED {
            TIME_EXT_UNSUPPORTED.store(true, Ordering::Relaxed);
        }
    }
    let _ = sbi_legacy_call(EID_LEGACY_SET_TIMER, stime_value);
}

/// Sends a supervisor software interrupt (IPI) to all harts in `hart_mask` starting at
/// `hart_mask_base` via the OpenSBI IPI extension (`EID=0x735049, FID=0`).
#[inline]
pub fn send_ipi(hart_mask: u64, hart_mask_base: u64) -> Result<(), i64> {
    let ret = sbi_call(EID_IPI, FID_IPI_SEND_IPI, hart_mask, hart_mask_base, 0);
    if ret.error == SBI_SUCCESS {
        Ok(())
    } else {
        Err(ret.error)
    }
}

/// Instructs remote harts in `hart_mask` starting at `hart_mask_base` to execute `SFENCE.VMA`
/// for `[start_addr, start_addr + size)` via the OpenSBI RFENCE extension (`EID=0x52464E43, FID=1`).
#[inline]
pub fn remote_sfence_vma(
    hart_mask: u64,
    hart_mask_base: u64,
    start_addr: u64,
    size: u64,
) -> Result<(), i64> {
    let ret = sbi_call4(
        EID_RFNC,
        FID_RFNC_REMOTE_SFENCE_VMA,
        hart_mask,
        hart_mask_base,
        start_addr,
        size,
    );
    if ret.error == SBI_SUCCESS {
        Ok(())
    } else {
        Err(ret.error)
    }
}

/// Instructs remote harts in `hart_mask` starting at `hart_mask_base` to execute ASID-targeted
/// `SFENCE.VMA` for `[start_addr, start_addr + size)` via OpenSBI RFENCE (`FID=2`).
#[inline]
pub fn remote_sfence_vma_asid(
    hart_mask: u64,
    hart_mask_base: u64,
    start_addr: u64,
    size: u64,
    asid: u64,
) -> Result<(), i64> {
    let ret = sbi_call5(
        EID_RFNC,
        FID_RFNC_REMOTE_SFENCE_VMA_ASID,
        hart_mask,
        hart_mask_base,
        start_addr,
        size,
        asid,
    );
    if ret.error == SBI_SUCCESS {
        Ok(())
    } else {
        Err(ret.error)
    }
}

/// Powers off the system cleanly via SBI `SRST` (`EID=0x53525354, FID=0, SHUTDOWN`),
/// falling back to legacy `sbi_shutdown` (`EID=8`) and finally halting in `wfi`.
pub fn shutdown() -> ! {
    let _ = sbi_call(
        EID_SRST,
        FID_SRST_SYSTEM_RESET,
        SRST_TYPE_SHUTDOWN,
        SRST_REASON_NONE,
        0,
    );
    let _ = sbi_legacy_call(EID_LEGACY_SHUTDOWN, 0);
    loop {
        unsafe {
            asm!("wfi", options(nomem, nostack));
        }
    }
}

/// Cold-reboots the system cleanly via SBI `SRST` (`EID=0x53525354, FID=0, COLD_REBOOT=1`),
/// falling back to legacy `sbi_shutdown` (`EID=8`) and finally halting in `wfi`.
pub fn reboot() -> ! {
    let _ = sbi_call(
        EID_SRST,
        FID_SRST_SYSTEM_RESET,
        SRST_TYPE_COLD_REBOOT,
        SRST_REASON_NONE,
        0,
    );
    let _ = sbi_legacy_call(EID_LEGACY_SHUTDOWN, 0);
    loop {
        unsafe {
            asm!("wfi", options(nomem, nostack));
        }
    }
}
