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

/// Shortens the current CPU's ARMv8 virtual timer countdown before `wfi` when an active
/// `OP_WAIT_ANY` / timer deadline is closer than the periodic 10 ms tick.
///
/// Clamped to `[50 µs, 10 ms]` so sub-millisecond async wakeups fire accurately without
/// increasing idle IRQ rate when no short deadline is pending.
#[inline]
pub fn arm_timer_deadline(now_ns: u64, deadline_ns: u64) {
    let tick_interval = TICK_INTERVAL.load(Ordering::Relaxed);
    if tick_interval == 0 {
        return;
    }
    let delta_ns = deadline_ns.saturating_sub(now_ns).clamp(50_000, 10_000_000);
    let freq = timer_freq_hz();
    if freq == 0 {
        return;
    }
    let want_ticks = ((delta_ns as u128 * freq as u128) / 1_000_000_000)
        .clamp(1, tick_interval as u128) as u64;
    let cur_tval: i64;
    unsafe {
        asm!("mrs {0}, cntv_tval_el0", out(reg) cur_tval, options(nomem, nostack));
    }
    if cur_tval > 0 && (want_ticks as i64) < cur_tval {
        unsafe {
            asm!(
                "msr cntv_tval_el0, {0}",
                "isb",
                in(reg) want_ticks,
                options(nomem, nostack)
            );
        }
    }
}
