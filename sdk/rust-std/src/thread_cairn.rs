//! Cairn OS SMP multi-VCore `std::thread` backend (`OP_VCORE_CREATE` / `OP_VCORE_START`).

use crate::ffi::CStr;
use crate::io;
use crate::num::NonZeroUsize;
use crate::sys::pal::{ffi, map_cairn_error};
use crate::thread::ThreadInit;
use crate::time::Duration;

pub const DEFAULT_MIN_STACK_SIZE: usize = 64 * 1024;

pub struct Thread {
    handle: u64,
}

unsafe impl Send for Thread {}
unsafe impl Sync for Thread {}

impl Thread {
    pub unsafe fn new(stack: usize, init: Box<ThreadInit>) -> io::Result<Thread> {
        extern "C" fn thread_entry(raw_arg: usize) {
            unsafe {
                let init = Box::from_raw(raw_arg as *mut ThreadInit);
                let rust_start = init.init();
                rust_start();
            }
            unsafe {
                crate::sys::thread_local::key::run_dtors();
            }
        }

        let raw_arg = Box::into_raw(init) as usize;
        let rc = unsafe { ffi::cairn_thread_spawn(thread_entry, raw_arg, stack) };
        if rc <= 0 {
            unsafe {
                drop(Box::from_raw(raw_arg as *mut ThreadInit));
            }
            return Err(map_cairn_error(rc));
        }
        Ok(Self { handle: rc as u64 })
    }

    pub fn join(self) {
        let rc = unsafe { ffi::cairn_thread_join(self.handle) };
        debug_assert!(rc >= 0);
    }
}

pub fn set_name(_name: &CStr) {}

pub fn current_os_id() -> Option<u64> {
    None
}

pub fn available_parallelism() -> io::Result<NonZeroUsize> {
    let n = unsafe { ffi::cairn_thread_available_parallelism() }.max(1) as usize;
    Ok(unsafe { NonZeroUsize::new_unchecked(n) })
}

pub fn yield_now() {
    let _ = unsafe { ffi::cairn_yield() };
}

pub fn sleep(dur: Duration) {
    let ns = dur.as_nanos().min(u64::MAX as u128) as u64;
    if ns > 0 {
        unsafe { ffi::cairn_sleep_ns(ns) };
    }
}
