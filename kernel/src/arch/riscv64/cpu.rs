//! RISC-V 64-bit per-CPU locals (`tp`), interrupt masking (`sstatus.SIE`), `rdtime`, and shutdown.

use core::arch::asm;
use core::sync::atomic::Ordering;

use crate::arch::PerCpu;

/// Standard QEMU `virt` RISC-V timebase frequency (10 MHz).
pub const TIMER_FREQ_HZ: u64 = 10_000_000;

static BSP_CPU: PerCpu = PerCpu::new(0);

/// Binds the BSP [`PerCpu`] record into the `tp` (`x4`) register.
pub fn init_bsp() {
    BSP_CPU.online.store(1, Ordering::Release);
    let ptr = (&raw const BSP_CPU) as u64;
    unsafe {
        asm!("mv tp, {0}", in(reg) ptr, options(nomem, nostack));
    }
}

/// Returns the current physical hart's [`PerCpu`] record via `tp` (falling back to `BSP_CPU`).
#[inline]
pub fn current_cpu() -> &'static PerCpu {
    let ptr: u64;
    unsafe {
        asm!("mv {0}, tp", out(reg) ptr, options(nomem, nostack));
    }
    if ptr == 0 {
        &BSP_CPU
    } else {
        unsafe { &*(ptr as *const PerCpu) }
    }
}

/// Reads the RISC-V architectural monotonic `time` counter CSR.
#[inline]
pub fn rdtime() -> u64 {
    let t: u64;
    unsafe {
        asm!("csrr {0}, time", out(reg) t, options(nomem, nostack));
    }
    t
}

/// Returns the RISC-V timebase frequency in Hz (`10_000_000` Hz on QEMU `virt`).
#[inline]
pub fn timer_freq_hz() -> u64 {
    TIMER_FREQ_HZ
}

/// Enables supervisor interrupts (`sstatus.SIE = 1`, bit 1).
#[inline]
pub fn enable_interrupts() {
    unsafe {
        asm!("csrsi sstatus, 2", options(nomem, nostack));
    }
}

/// Disables supervisor interrupts (`sstatus.SIE = 0`, bit 1).
#[inline]
pub fn disable_interrupts() {
    unsafe {
        asm!("csrci sstatus, 2", options(nomem, nostack));
    }
}

/// Halts the hart until the next enabled interrupt arrives.
#[inline]
pub fn wait_for_interrupt() {
    unsafe {
        asm!("wfi", options(nomem, nostack));
    }
}

/// Powers off QEMU `virt` cleanly via OpenSBI SRST / legacy shutdown.
pub fn shutdown() -> ! {
    super::sbi::shutdown()
}
