//! RISC-V Supervisor Binary Interface (OpenSBI) wrappers.
//!
//! Uses modern SBI v0.2+/v2.0 extensions (`DBCN`, `TIME`, `SRST`) with automatic
//! fallback to SBI v0.1 legacy calls so console output, timers, and shutdown work
//! on every QEMU `virt` + OpenSBI firmware revision without requiring MMIO maps.

#![allow(dead_code)]

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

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
const SRST_REASON_NONE: u64 = 0;

/// Cached flags to avoid repeated fallback ecalls if an older OpenSBI lacks DBCN/TIME.
static DBCN_UNSUPPORTED: AtomicBool = AtomicBool::new(false);
static TIME_EXT_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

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
