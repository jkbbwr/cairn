use cairn_abi::{Sqe, opcode};

use crate::rt::{read_vdso_mono_ns, with_runtime};

/// Monotonic nanoseconds elapsed since kernel boot.
///
/// Fast path reads the kernel-mapped read-only [`cairn_abi::ClockVdsoPage`] directly from
/// hardware counters (~15 ns, zero syscalls, zero locks). Falls back to `OP_SYS_INFO(2)`
/// when the vDSO page is unmapped (e.g. `TrustTier::Untrusted` or host unit tests).
#[inline]
pub fn now_ns() -> u64 {
    #[cfg(not(target_os = "none"))]
    if let Some(ns) = crate::mock::with_active_mock(|m| m.tick_mono_ns()) {
        return ns;
    }
    if let Some(ns) = read_vdso_mono_ns() {
        return ns;
    }
    with_runtime(|rt| rt.monotonic_ns_syscall()).unwrap_or(0)
}

/// Wall-clock UTC Unix timestamp in seconds read from the platform hardware RTC
/// (PL031 on `aarch64`, CMOS MC146818 on `x86_64`, Goldfish RTC on `riscv64`).
pub fn wall_clock_unix_secs() -> u64 {
    #[cfg(not(target_os = "none"))]
    if let Some(secs) = crate::mock::with_active_mock(|m| m.wall_unix_secs) {
        return secs;
    }
    with_runtime(|rt| {
        let ud = rt.alloc_ud();
        match rt.sys.submit_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: ud,
            args: [4, 0, 0, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => cqe.aux64,
            _ => 0,
        }
    })
    .unwrap_or(0)
}

/// Sleep for `duration_ns` nanoseconds using Ring-0's tickless timer deadline.
#[inline]
pub fn sleep_ns(duration_ns: u64) {
    #[cfg(not(target_os = "none"))]
    if crate::mock::with_active_mock(|m| m.sleep_ns(duration_ns)).is_some() {
        return;
    }
    let _ = with_runtime(|rt| rt.sleep_ns(duration_ns));
}

/// Sleep for `duration_ms` milliseconds.
#[inline]
pub fn sleep_ms(duration_ms: u64) {
    sleep_ns(duration_ms.saturating_mul(1_000_000));
}
