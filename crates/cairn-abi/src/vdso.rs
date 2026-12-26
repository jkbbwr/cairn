//! Read-only kernel-mapped clock & CPU feature vDSO page (`OP_CLOCK_VDSO_MAP`).
//!
//! Mapped read-only into `TrustTier::Kernel`, `System`, and `User` domains so
//! monotonic and wall-clock timestamps can be computed directly from hardware
//! counters (`cntvct_el0`, `rdtsc`, `rdtime`) in ~10-20 ns with zero syscalls.
//! `TrustTier::Untrusted` domains are denied `OP_CLOCK_VDSO_MAP` to preserve
//! 1 ms timing side-channel coarsening.

use core::mem::size_of;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::PAGE_SIZE;

/// Magic identifying a valid initialized [`ClockVdsoPage`] (`"CVDSO001"`).
pub const CLOCK_VDSO_MAGIC: u64 = 0x3130_304F_5344_5643;

/// Read-only 4 KiB page shared between the kernel and userspace domains.
#[repr(C, align(4096))]
pub struct ClockVdsoPage {
    /// Magic value ([`CLOCK_VDSO_MAGIC`]).
    pub magic: u64,
    /// Seqlock counter: odd while kernel updates calibration fields, even when stable.
    pub seq: AtomicU32,
    /// Architecture identifier (`trap_arch::AARCH64`, `X86_64`, `RISCV64`).
    pub arch_id: u32,
    /// Hardware counter frequency in Hz (0 if userspace direct counter reads are disabled).
    pub freq_hz: u64,
    /// Hardware counter tick reading captured at `base_ns`.
    pub base_ticks: u64,
    /// Kernel monotonic nanoseconds corresponding to `base_ticks`.
    pub base_ns: u64,
    /// Fixed-point multiplier for `((delta_ticks as u128 * mult) >> shift)` -> ns.
    pub mult: u64,
    /// Fixed-point right-shift paired with `mult`.
    pub shift: u32,
    /// Reserved flags (bit 0 = direct userspace counter read permitted).
    pub flags: u32,
    /// Detected CPU hardware capability bitmask (for runtime SIMD/crypto dispatch).
    pub hwcap: u64,
    /// Latest wall-clock Unix seconds snapshot (from RTC / SNTP).
    pub wall_unix_secs: AtomicU64,
    /// Monotonic nanoseconds when `wall_unix_secs` was last synchronized.
    pub wall_mono_ns: AtomicU64,
    /// Latest kernel monotonic nanoseconds fallback (updated on timer ticks).
    pub fallback_mono_ns: AtomicU64,
    /// Zero-filled tail padding out to one 4 KiB hardware page.
    pub _reserved: [u8; PAGE_SIZE - 88],
}

/// [`ClockVdsoPage::flags`] bit 0: hardware counter instruction is enabled for EL0/Ring3/U-mode.
pub const CLOCK_VDSO_FLAG_DIRECT_COUNTER: u32 = 1 << 0;

/// Detected CPU ISA capability bitmask stored in [`ClockVdsoPage::hwcap`].
pub mod hwcap {
    pub const X86_SSE42: u64 = 1 << 0;
    pub const X86_AES: u64 = 1 << 1;
    pub const X86_PCLMUL: u64 = 1 << 2;
    pub const X86_SHA: u64 = 1 << 3;
    pub const X86_AVX: u64 = 1 << 4;
    pub const X86_AVX2: u64 = 1 << 5;
    pub const X86_FMA: u64 = 1 << 6;
    pub const X86_AVX512F: u64 = 1 << 7;
    pub const X86_RDRAND: u64 = 1 << 8;

    pub const AARCH64_NEON: u64 = 1 << 16;
    pub const AARCH64_AES: u64 = 1 << 17;
    pub const AARCH64_PMULL: u64 = 1 << 18;
    pub const AARCH64_SHA2: u64 = 1 << 19;
    pub const AARCH64_SHA3: u64 = 1 << 20;
    pub const AARCH64_SVE: u64 = 1 << 21;
    pub const AARCH64_RNDR: u64 = 1 << 22;

    pub const RISCV_RVV: u64 = 1 << 32;
    pub const RISCV_ZKN: u64 = 1 << 33;
}

const _: () = {
    assert!(size_of::<ClockVdsoPage>() == PAGE_SIZE);
};

impl ClockVdsoPage {
    pub const fn new_zeroed() -> Self {
        Self {
            magic: 0,
            seq: AtomicU32::new(0),
            arch_id: 0,
            freq_hz: 0,
            base_ticks: 0,
            base_ns: 0,
            mult: 0,
            shift: 0,
            flags: 0,
            hwcap: 0,
            wall_unix_secs: AtomicU64::new(0),
            wall_mono_ns: AtomicU64::new(0),
            fallback_mono_ns: AtomicU64::new(0),
            _reserved: [0u8; PAGE_SIZE - 88],
        }
    }

    /// Compute monotonic nanoseconds from a raw hardware tick sample using the
    /// calibrated `(base_ticks, base_ns, freq_hz, mult, shift)` parameters.
    #[inline]
    pub fn ticks_to_ns(ticks: u64, base_ticks: u64, base_ns: u64, freq_hz: u64, mult: u64, shift: u32) -> u64 {
        let delta = ticks.saturating_sub(base_ticks);
        if mult != 0 {
            let scaled = ((delta as u128).saturating_mul(mult as u128)) >> shift;
            base_ns.saturating_add(scaled as u64)
        } else if freq_hz > 0 {
            let scaled = ((delta as u128).saturating_mul(1_000_000_000u128)) / (freq_hz as u128);
            base_ns.saturating_add(scaled as u64)
        } else {
            base_ns
        }
    }

    /// Read monotonic nanoseconds directly from the mapped vDSO page without a syscall.
    ///
    /// Returns `None` if the page is uninitialized or direct counter reads are unavailable.
    #[inline]
    pub fn read_mono_ns(&self) -> Option<u64> {
        if self.magic != CLOCK_VDSO_MAGIC {
            return None;
        }
        if (self.flags & CLOCK_VDSO_FLAG_DIRECT_COUNTER) == 0 {
            let fb = self.fallback_mono_ns.load(Ordering::Acquire);
            return if fb > 0 { Some(fb) } else { None };
        }
        for _ in 0..8 {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let freq_hz = self.freq_hz;
            let base_ticks = self.base_ticks;
            let base_ns = self.base_ns;
            let mult = self.mult;
            let shift = self.shift;
            let ticks = read_hw_counter()?;
            let s2 = self.seq.load(Ordering::Acquire);
            if s1 == s2 {
                return Some(Self::ticks_to_ns(
                    ticks, base_ticks, base_ns, freq_hz, mult, shift,
                ));
            }
        }
        None
    }
}

/// Read the architecture's unprivileged monotonic hardware counter.
#[inline]
pub fn read_hw_counter() -> Option<u64> {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let v: u64;
        unsafe {
            core::arch::asm!("mrs {0}, cntvct_el0", out(reg) v, options(nomem, nostack));
        }
        return Some(v);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let lo: u32;
        let hi: u32;
        unsafe {
            core::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack)
            );
        }
        return Some(((hi as u64) << 32) | (lo as u64));
    }
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        let v: u64;
        unsafe {
            core::arch::asm!("rdtime {0}", out(reg) v, options(nomem, nostack));
        }
        return Some(v);
    }
    #[allow(unreachable_code)]
    None
}
