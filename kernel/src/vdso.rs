//! Kernel-maintained read-only `ClockVdsoPage` (`OP_CLOCK_VDSO_MAP`).
//!
//! Allocates a single 4 KiB physical frame at boot and calibrates monotonic hardware
//! counter conversion (`freq_hz`, `base_ticks`, `base_ns`, `mult`, `shift`), CPU
//! hardware feature flags (`hwcap`), wall-clock RTC anchor, and a timer-refreshed
//! `fallback_mono_ns` for architectures without a calibrated userspace TSC.

#![allow(dead_code)]

use core::sync::atomic::{AtomicU64, Ordering, fence};

use cairn_abi::{CLOCK_VDSO_FLAG_DIRECT_COUNTER, CLOCK_VDSO_MAGIC, ClockVdsoPage, trap_arch};

use crate::mm::frame::{PhysAddr, alloc_frame, phys_to_virt};

static VDSO_PAGE_PA: AtomicU64 = AtomicU64::new(0);

/// Computes a `(mult, shift)` fixed-point pair such that
/// `((delta_ticks as u128 * mult as u128) >> shift)` approximates
/// `(delta_ticks * 1_000_000_000) / freq_hz` with sub-ppb accuracy without overflowing `u64`.
#[inline]
fn compute_mult_shift(freq_hz: u64) -> (u64, u32) {
    if freq_hz == 0 {
        return (0, 0);
    }
    let f = freq_hz as u128;
    for shift in (0..=32u32).rev() {
        let num = (1_000_000_000u128 << shift) + (f / 2);
        let mult = num / f;
        if mult > 0 && mult <= (u64::MAX as u128) {
            return (mult as u64, shift);
        }
    }
    (0, 0)
}

#[cfg(target_arch = "aarch64")]
fn arch_calibration() -> (u32, u64, u64, u64, u32, u64) {
    let freq_hz = crate::arch::timer_freq_hz();
    let ticks: u64;
    let isar0: u64;
    unsafe {
        core::arch::asm!(
            "isb",
            "mrs {ticks}, cntvct_el0",
            "mrs {isar}, id_aa64isar0_el1",
            ticks = out(reg) ticks,
            isar = out(reg) isar0,
            options(nomem, nostack)
        );
    }
    let base_ns = crate::arch::monotonic_ns();
    let flags = if freq_hz > 0 {
        CLOCK_VDSO_FLAG_DIRECT_COUNTER
    } else {
        0
    };

    // Pack common AArch64 crypto/atomic feature bits into hwcap.
    let mut hwcap = 0u64;
    if ((isar0 >> 4) & 0xF) != 0 {
        hwcap |= 1 << 0; // AES
    }
    if ((isar0 >> 12) & 0xF) != 0 {
        hwcap |= 1 << 1; // SHA2
    }
    if ((isar0 >> 16) & 0xF) != 0 {
        hwcap |= 1 << 2; // CRC32
    }
    if ((isar0 >> 20) & 0xF) != 0 {
        hwcap |= 1 << 3; // LSE Atomics
    }
    if ((isar0 >> 60) & 0xF) != 0 {
        hwcap |= 1 << 4; // FEAT_RNG
    }

    (trap_arch::AARCH64, freq_hz, ticks, base_ns, flags, hwcap)
}

#[cfg(target_arch = "x86_64")]
fn arch_calibration() -> (u32, u64, u64, u64, u32, u64) {
    let base_ns = crate::arch::monotonic_ns();
    let ticks = crate::arch::x86_64::smp::read_tsc();
    let (freq_hz, flags) = match crate::arch::x86_64::smp::tsc_calibrated_freq_hz() {
        Some(hz) => (hz, CLOCK_VDSO_FLAG_DIRECT_COUNTER),
        None => (0, 0),
    };

    let (max_leaf, _, _, _) = crate::arch::x86_64::smp::cpuid(0, 0);
    let (_, _, ecx1, edx1) = crate::arch::x86_64::smp::cpuid(1, 0);
    let mut hwcap = 0u64;
    if (edx1 & (1 << 26)) != 0 {
        hwcap |= 1 << 0; // SSE2
    }
    if (ecx1 & (1 << 25)) != 0 {
        hwcap |= 1 << 1; // AES-NI
    }
    if (ecx1 & (1 << 28)) != 0 {
        hwcap |= 1 << 2; // AVX
    }
    if (ecx1 & (1 << 30)) != 0 {
        hwcap |= 1 << 3; // RDRAND
    }
    if max_leaf >= 7 {
        let (_, ebx7, _, _) = crate::arch::x86_64::smp::cpuid(7, 0);
        if (ebx7 & (1 << 5)) != 0 {
            hwcap |= 1 << 4; // AVX2
        }
        if (ebx7 & (1 << 18)) != 0 {
            hwcap |= 1 << 5; // RDSEED
        }
    }

    (trap_arch::X86_64, freq_hz, ticks, base_ns, flags, hwcap)
}

#[cfg(target_arch = "riscv64")]
fn arch_calibration() -> (u32, u64, u64, u64, u32, u64) {
    let freq_hz = crate::arch::timer_freq_hz();
    let ticks = crate::arch::riscv64::cpu::rdtime();
    let base_ns = crate::arch::monotonic_ns();
    let flags = if freq_hz > 0 {
        CLOCK_VDSO_FLAG_DIRECT_COUNTER
    } else {
        0
    };
    (trap_arch::RISCV64, freq_hz, ticks, base_ns, flags, 0)
}

/// Allocates and initializes the global read-only 4 KiB [`ClockVdsoPage`] frame.
///
/// Must be called once after [`crate::mm::frame::init`], [`crate::arch::init_irq_and_timer`],
/// and [`crate::hw::init`]. Idempotent if called more than once.
pub fn init() {
    if VDSO_PAGE_PA.load(Ordering::Acquire) != 0 {
        return;
    }
    let Some(pa) = alloc_frame() else {
        return;
    };

    let (arch_id, freq_hz, base_ticks, base_ns, flags, hwcap) = arch_calibration();
    let (mult, shift) = compute_mult_shift(freq_hz);
    let wall_unix = crate::hw::rtc::read_wall_clock_unix_secs();
    let now_ns = crate::arch::monotonic_ns().max(base_ns);

    let page_ptr = phys_to_virt(pa) as *mut ClockVdsoPage;
    unsafe {
        let page = &mut *page_ptr;
        page.seq.store(1, Ordering::Relaxed);
        fence(Ordering::Release);
        page.arch_id = arch_id;
        page.freq_hz = freq_hz;
        page.base_ticks = base_ticks;
        page.base_ns = base_ns;
        page.mult = mult;
        page.shift = shift;
        page.flags = flags;
        page.hwcap = hwcap;
        page.wall_unix_secs.store(wall_unix, Ordering::Relaxed);
        page.wall_mono_ns.store(now_ns, Ordering::Relaxed);
        page.fallback_mono_ns.store(now_ns, Ordering::Relaxed);
        page.magic = CLOCK_VDSO_MAGIC;
        fence(Ordering::Release);
        page.seq.store(2, Ordering::Release);
    }

    VDSO_PAGE_PA.store(pa.as_u64(), Ordering::Release);
}

/// Returns the physical address of the initialized 4 KiB [`ClockVdsoPage`] frame.
#[inline]
pub fn page_pa() -> Option<PhysAddr> {
    let pa = VDSO_PAGE_PA.load(Ordering::Acquire);
    (pa != 0).then_some(PhysAddr::new(pa))
}

#[inline]
fn vdso_page() -> Option<&'static ClockVdsoPage> {
    let pa = page_pa()?;
    Some(unsafe { &*(phys_to_virt(pa) as *const ClockVdsoPage) })
}

/// Monotonically advances the vDSO `fallback_mono_ns` snapshot (called on timer ticks,
/// telemetry refreshes, and `OP_SYS_INFO`).
#[inline]
pub fn update_fallback_mono(now_ns: u64) {
    if let Some(page) = vdso_page() {
        page.fallback_mono_ns.fetch_max(now_ns, Ordering::Release);
    }
}

/// Refreshes the vDSO wall-clock Unix seconds + monotonic timestamp anchor.
#[inline]
pub fn update_wall_clock(unix_secs: u64, mono_ns: u64) {
    if let Some(page) = vdso_page() {
        if unix_secs > 0 {
            page.wall_mono_ns.store(mono_ns, Ordering::Release);
            page.wall_unix_secs.store(unix_secs, Ordering::Release);
        }
        page.fallback_mono_ns.fetch_max(mono_ns, Ordering::Release);
    }
}
