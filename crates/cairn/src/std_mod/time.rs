use cairn_abi::{Sqe, opcode};

use crate::rt::with_runtime;

/// Monotonic nanoseconds elapsed since kernel boot.
#[inline]
pub fn now_ns() -> u64 {
    with_runtime(|rt| rt.monotonic_ns()).unwrap_or(0)
}

/// Wall-clock UTC Unix timestamp in seconds read from the platform hardware RTC
/// (PL031 on `aarch64`, CMOS MC146818 on `x86_64`, Goldfish RTC on `riscv64`).
pub fn wall_clock_unix_secs() -> u64 {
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
    let _ = with_runtime(|rt| rt.sleep_ns(duration_ns));
}

/// Sleep for `duration_ms` milliseconds.
#[inline]
pub fn sleep_ms(duration_ms: u64) {
    sleep_ns(duration_ms.saturating_mul(1_000_000));
}
