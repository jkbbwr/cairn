//! Zero-syscall monotonic & wall-clock wrapper around Ring-0's read-only [`ClockVdsoPage`].

use core::sync::atomic::Ordering;

use cairn_abi::{CLOCK_VDSO_MAGIC, ClockVdsoPage, Sqe, opcode};

use crate::{SyncSqeRunner, bump_ud, sqe_clock_vdso_map};

/// Wrapper around Ring-0's mapped read-only [`ClockVdsoPage`] providing zero-syscall
/// monotonic/wall-clock reads, CPU hardware capability flags (`hwcap`), and a strictly
/// monotonic fallback counter when direct vDSO timing is unavailable.
#[derive(Clone, Copy, Debug)]
pub struct ClockVdso {
    page: Option<*const ClockVdsoPage>,
    fallback_mono_ns: u64,
    fallback_step_ns: u64,
}

impl ClockVdso {
    /// Returns an unmapped [`ClockVdso`] that uses a local strictly increasing fallback counter.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            page: None,
            fallback_mono_ns: 0,
            fallback_step_ns: 1,
        }
    }

    /// Configures the initial fallback timestamp and per-call fallback increment when direct
    /// vDSO reads are unavailable.
    #[inline]
    pub const fn with_fallback(mut self, initial_ns: u64, step_ns: u64) -> Self {
        self.fallback_mono_ns = initial_ns;
        self.fallback_step_ns = if step_ns == 0 { 1 } else { step_ns };
        self
    }

    /// Wraps an already-mapped [`ClockVdsoPage`] pointer after validating `CLOCK_VDSO_MAGIC`.
    ///
    /// # Safety
    /// If `ptr` is non-null, it must point to a readable, page-aligned [`ClockVdsoPage`]
    /// that outlives this handle.
    #[inline]
    pub unsafe fn from_raw(ptr: *const ClockVdsoPage) -> Self {
        if ptr.is_null() {
            return Self::empty();
        }
        let page = unsafe { &*ptr };
        if page.magic == CLOCK_VDSO_MAGIC {
            Self {
                page: Some(ptr),
                fallback_mono_ns: 0,
                fallback_step_ns: 1,
            }
        } else {
            Self::empty()
        }
    }

    /// Maps Ring-0's read-only [`ClockVdsoPage`] via `OP_CLOCK_VDSO_MAP(0)` and validates
    /// [`CLOCK_VDSO_MAGIC`], falling back cleanly to [`Self::empty`] on failure.
    pub fn map<S: SyncSqeRunner + ?Sized>(sys: &mut S, next_ud: &mut u64) -> Self {
        let Ok(cqe) = sys.submit_sqe_sync(sqe_clock_vdso_map(0, bump_ud(next_ud))) else {
            return Self::empty();
        };
        if cqe.result < 0 || cqe.aux64 == 0 {
            return Self::empty();
        }
        // SAFETY: Ring-0 mapped a read-only, page-aligned `ClockVdsoPage` at `cqe.aux64`.
        unsafe { Self::from_raw(cqe.aux64 as *const ClockVdsoPage) }
    }

    /// Returns `true` if a valid kernel [`ClockVdsoPage`] is mapped.
    #[inline]
    pub const fn is_mapped(&self) -> bool {
        self.page.is_some()
    }

    /// Returns a shared reference to the underlying [`ClockVdsoPage`], if mapped.
    #[inline]
    pub fn page(&self) -> Option<&ClockVdsoPage> {
        // SAFETY: `self.page` was validated on construction and remains mapped.
        self.page.map(|p| unsafe { &*p })
    }

    /// Returns the CPU hardware capability bitmask (`hwcap`) advertised by Ring-0, if mapped.
    #[inline]
    pub fn hwcap(&self) -> Option<u64> {
        self.page().map(|p| p.hwcap)
    }

    /// Attempts a direct zero-syscall monotonic nanosecond read from [`ClockVdsoPage`].
    #[inline]
    pub fn try_mono_ns(&self) -> Option<u64> {
        self.page().and_then(ClockVdsoPage::read_mono_ns)
    }

    /// Reads the kernel timer-tick fallback monotonic timestamp from [`ClockVdsoPage`], if > 0.
    #[inline]
    pub fn kernel_fallback_mono_ns(&self) -> Option<u64> {
        let fb = self.page()?.fallback_mono_ns.load(Ordering::Acquire);
        (fb > 0).then_some(fb)
    }

    /// Reads a strictly non-decreasing monotonic nanosecond timestamp, falling back to the
    /// local counter if direct vDSO timing is unavailable or returns 0.
    #[inline]
    pub fn mono_ns(&mut self) -> u64 {
        if let Some(ns) = self.try_mono_ns()
            && ns > 0
        {
            if ns > self.fallback_mono_ns {
                self.fallback_mono_ns = ns;
            }
            return self.fallback_mono_ns;
        }
        self.fallback_mono_ns = self.fallback_mono_ns.saturating_add(self.fallback_step_ns);
        self.fallback_mono_ns
    }

    /// Reads monotonic nanoseconds from the vDSO page, falling back to `OP_SYS_INFO(3)` if
    /// the vDSO page is unmapped or direct counter reads are disabled.
    #[inline]
    pub fn mono_ns_or_sys_info<S: SyncSqeRunner + ?Sized>(
        &self,
        sys: &mut S,
        next_ud: &mut u64,
    ) -> Option<u64> {
        if let Some(ns) = self.try_mono_ns() {
            return Some(ns);
        }
        sys.submit_sqe_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: bump_ud(next_ud),
            args: [3, 0, 0, 0],
            ..Sqe::default()
        })
        .ok()
        .filter(|c| c.result >= 0)
        .map(|c| c.aux64)
    }

    /// Reads monotonic milliseconds via [`Self::mono_ns_or_sys_info`].
    #[inline]
    pub fn mono_ms_or_sys_info<S: SyncSqeRunner + ?Sized>(
        &self,
        sys: &mut S,
        next_ud: &mut u64,
    ) -> Option<u64> {
        self.mono_ns_or_sys_info(sys, next_ud)
            .map(|ns| ns / 1_000_000)
    }

    /// Returns the kernel RTC/SNTP wall-clock anchor `(wall_unix_secs, wall_mono_ns)` if set,
    /// using the `ClockVdsoPage::seq` seqlock to prevent torn `(wall_unix_secs, wall_mono_ns)` reads.
    #[inline]
    pub fn wall_anchor(&self) -> Option<(u64, u64)> {
        let page = self.page()?;
        for _ in 0..8 {
            let s1 = page.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let wall_secs = page.wall_unix_secs.load(Ordering::Relaxed);
            let wall_mono = page.wall_mono_ns.load(Ordering::Relaxed);
            core::sync::atomic::fence(Ordering::Acquire);
            let s2 = page.seq.load(Ordering::Acquire);
            if s1 == s2 {
                if wall_secs == 0 {
                    return None;
                }
                return Some((wall_secs, wall_mono));
            }
        }
        let wall_secs = page.wall_unix_secs.load(Ordering::Acquire);
        if wall_secs == 0 {
            return None;
        }
        let wall_mono = page.wall_mono_ns.load(Ordering::Acquire);
        Some((wall_secs, wall_mono))
    }

    /// Computes interpolated wall-clock Unix seconds at `now_mono_ns` from the vDSO anchor.
    #[inline]
    pub fn wall_unix_secs(&self, now_mono_ns: u64) -> Option<u64> {
        let (base_secs, base_mono) = self.wall_anchor()?;
        let delta_s = now_mono_ns.saturating_sub(base_mono) / 1_000_000_000;
        Some(base_secs.saturating_add(delta_s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{Cqe, errno};
    use core::sync::atomic::{AtomicU32, AtomicU64};

    struct MockSys {
        reply: Result<Cqe, i64>,
        last_sqe: Option<Sqe>,
    }

    impl SyncSqeRunner for MockSys {
        fn submit_sqe_sync(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
            self.last_sqe = Some(sqe);
            self.reply
        }
    }

    fn zeroed_page(magic: u64) -> ClockVdsoPage {
        ClockVdsoPage {
            magic,
            seq: AtomicU32::new(0),
            arch_id: 0,
            freq_hz: 0,
            base_ticks: 0,
            base_ns: 0,
            mult: 0,
            shift: 0,
            flags: 0,
            hwcap: 0xABCD,
            wall_unix_secs: AtomicU64::new(0),
            wall_mono_ns: AtomicU64::new(0),
            fallback_mono_ns: AtomicU64::new(0),
            _reserved: [0u8; cairn_abi::PAGE_SIZE - 88],
        }
    }

    #[test]
    fn clock_vdso_validates_magic_and_reads_wall_and_hwcap() {
        let bad = zeroed_page(0xDEAD);
        let bad_vdso = unsafe { ClockVdso::from_raw(&bad as *const _) };
        assert!(!bad_vdso.is_mapped());
        assert_eq!(bad_vdso.hwcap(), None);

        let good = zeroed_page(CLOCK_VDSO_MAGIC);
        good.wall_unix_secs.store(1_700_000_000, Ordering::Release);
        good.wall_mono_ns.store(5_000_000_000, Ordering::Release);
        good.fallback_mono_ns
            .store(9_000_000_000, Ordering::Release);

        let mut sys = MockSys {
            reply: Ok(Cqe {
                user_data: 1,
                result: 0,
                flags: 0,
                aux32: 0,
                aux64: (&good as *const ClockVdsoPage) as u64,
            }),
            last_sqe: None,
        };
        let mut ud = 0u64;
        let vdso = ClockVdso::map(&mut sys, &mut ud);
        assert!(vdso.is_mapped());
        assert_eq!(vdso.hwcap(), Some(0xABCD));
        assert_eq!(vdso.wall_anchor(), Some((1_700_000_000, 5_000_000_000)));
        assert_eq!(vdso.wall_unix_secs(12_500_000_000), Some(1_700_000_007));
        assert_eq!(vdso.kernel_fallback_mono_ns(), Some(9_000_000_000));
        assert_eq!(sys.last_sqe.unwrap().opcode, opcode::OP_CLOCK_VDSO_MAP);
    }

    #[test]
    fn clock_vdso_fallback_is_monotonic_and_sys_info_works() {
        let mut vdso = ClockVdso::empty().with_fallback(1_000, 500);
        assert_eq!(vdso.mono_ns(), 1_500);
        assert_eq!(vdso.mono_ns(), 2_000);

        let mut sys = MockSys {
            reply: Ok(Cqe {
                user_data: 1,
                result: 0,
                flags: 0,
                aux32: 0,
                aux64: 42_000_000,
            }),
            last_sqe: None,
        };
        let mut ud = 10u64;
        assert_eq!(vdso.mono_ns_or_sys_info(&mut sys, &mut ud), Some(42_000_000));
        assert_eq!(vdso.mono_ms_or_sys_info(&mut sys, &mut ud), Some(42));
        assert_eq!(sys.last_sqe.unwrap().opcode, opcode::OP_SYS_INFO);
        assert_eq!(sys.last_sqe.unwrap().args[0], 3);

        let mut fail_sys = MockSys {
            reply: Err(errno::ERR_NOSYS),
            last_sqe: None,
        };
        assert_eq!(vdso.mono_ns_or_sys_info(&mut fail_sys, &mut ud), None);
    }
}
