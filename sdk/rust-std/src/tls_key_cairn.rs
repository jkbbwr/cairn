//! Cairn OS per-thread hardware TLS keys (`TPIDR_EL0` / `IA32_FS_BASE` / `tp`).

use crate::ptr;
use crate::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use crate::sync::atomic::{Atomic, AtomicPtr, AtomicUsize};
use crate::sys::pal::ffi;

pub type Key = usize;
pub type Dtor = unsafe extern "C" fn(*mut u8);

const MAX_TLS_KEYS: usize = 128;

static NEXT_KEY: Atomic<usize> = AtomicUsize::new(1);
static DTORS: Atomic<*mut DtorNode> = AtomicPtr::new(ptr::null_mut());

struct DtorNode {
    key: Key,
    dtor: Dtor,
    next: *mut DtorNode,
}

pub fn create(dtor: Option<Dtor>) -> Key {
    let key = NEXT_KEY.fetch_add(1, Relaxed);
    rtassert!(key > 0 && key < MAX_TLS_KEYS);
    if let Some(f) = dtor {
        let node = Box::into_raw(Box::new(DtorNode {
            key,
            dtor: f,
            next: ptr::null_mut(),
        }));
        let mut head = DTORS.load(Acquire);
        loop {
            unsafe {
                (*node).next = head;
            }
            match DTORS.compare_exchange_weak(head, node, Release, Acquire) {
                Ok(_) => break,
                Err(cur) => head = cur,
            }
        }
    }
    key
}

#[inline]
pub unsafe fn set(key: Key, value: *mut u8) {
    unsafe { ffi::cairn_tls_set(key, value) };
}

#[inline]
pub unsafe fn get(key: Key) -> *mut u8 {
    unsafe { ffi::cairn_tls_get(key) }
}

#[inline]
pub unsafe fn destroy(_key: Key) {}

#[inline(never)]
pub unsafe fn run_dtors() {
    for _ in 0..5 {
        let mut any_run = false;
        let mut cur = DTORS.load(Acquire);
        while !cur.is_null() {
            let key = unsafe { (*cur).key };
            let dtor = unsafe { (*cur).dtor };
            let val = unsafe { get(key) };
            if !val.is_null() {
                unsafe {
                    set(key, ptr::null_mut());
                    dtor(val);
                }
                any_run = true;
            }
            cur = unsafe { (*cur).next };
        }
        if !any_run {
            break;
        }
    }
    crate::rt::thread_cleanup();
}
