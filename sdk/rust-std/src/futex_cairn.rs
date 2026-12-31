//! Cairn OS Ring-0 `OP_FUTEX` backend powering `Mutex`, `RwLock`, `Condvar`, `Once`, and `park`.

use crate::sync::atomic::Atomic;
use crate::sys::pal::ffi;
use crate::time::Duration;

pub type Futex = Atomic<Primitive>;
pub type Primitive = u32;

pub type SmallFutex = Atomic<SmallPrimitive>;
pub type SmallPrimitive = u32;

const CAIRN_ERR_TIMEOUT: i32 = -12;

pub fn futex_wait(futex: &Atomic<u32>, expected: u32, timeout: Option<Duration>) -> bool {
    let timeout_ns = match timeout {
        None => 0u64,
        Some(dur) => {
            let ns = dur.as_nanos();
            if ns == 0 {
                1u64
            } else if ns > u64::MAX as u128 {
                0u64
            } else {
                ns as u64
            }
        }
    };
    let rc = unsafe { ffi::cairn_futex_wait(futex.as_ptr(), expected, timeout_ns) };
    rc != CAIRN_ERR_TIMEOUT
}

#[inline]
pub fn futex_wake(futex: &Atomic<u32>) -> bool {
    unsafe { ffi::cairn_futex_wake(futex.as_ptr(), 1) > 0 }
}

#[inline]
pub fn futex_wake_all(futex: &Atomic<u32>) {
    unsafe {
        let _ = ffi::cairn_futex_wake(futex.as_ptr(), u32::MAX);
    }
}
