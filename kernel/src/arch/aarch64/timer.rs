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

/// Enables EL0 read access to `CNTVCT_EL0` (`CNTKCTL_EL1.EL0VCTEN = 1`, bit 1)
/// so vDSO-mapped userspace domains can read the monotonic counter directly.
#[inline]
pub fn enable_el0_vct() {
    unsafe {
        let mut kctl: u64;
        asm!("mrs {0}, cntkctl_el1", out(reg) kctl, options(nomem, nostack));
        if (kctl & (1 << 1)) == 0 {
            kctl |= 1 << 1;
            asm!(
                "msr cntkctl_el1, {0}",
                "isb",
                in(reg) kctl,
                options(nomem, nostack)
            );
        }
    }
}

pub fn init(period_ms: u64) {
    enable_el0_vct();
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
    crate::vdso::update_fallback_mono(super::smp::monotonic_ns());
}
