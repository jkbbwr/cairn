//! ARMv8 Generic Timer (EL1 Virtual Timer, PPI 27 — supported on QEMU TCG, Apple HVF, KVM, and bare metal).

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

/// ARMv8 Virtual Timer PPI INTID on QEMU `virt` (works under TCG, HVF, and KVM).
pub const TIMER_PPI_INTID: u32 = 27;

static TICK_INTERVAL: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn timer_freq_hz() -> u64 {
    let freq: u64;
    unsafe {
        asm!("mrs {0}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
    }
    freq
}

pub fn init(period_ms: u64) {
    let freq = timer_freq_hz();
    let ticks = (freq * period_ms / 1000).max(1);
    TICK_INTERVAL.store(ticks, Ordering::Release);

    unsafe {
        asm!(
            "msr cntv_tval_el0, {tval}",
            "msr cntv_ctl_el0, {ctl}",
            "isb",
            tval = in(reg) ticks,
            ctl = in(reg) 1u64, // ENABLE=1, IMASK=0
            options(nomem, nostack)
        );
    }
}

pub fn handle_irq() {
    let ticks = TICK_INTERVAL.load(Ordering::Relaxed);
    unsafe {
        asm!("msr cntv_tval_el0, {0}", in(reg) ticks, options(nomem, nostack));
    }
    let cpu = super::cpu::current_cpu();
    cpu.tick_count.fetch_add(1, Ordering::Relaxed);
    cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
}
