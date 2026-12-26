#![no_std]

//! Standalone bare-metal staticlib runtime for Cairn OS C11, C++20, and Zig executables.
//!
//! Bundles all `extern "C"` symbols from `cairn-sys` together with a bare-metal
//! `#[panic_handler]` and freestanding memory intrinsics (`memcpy`, `memmove`, `memset`,
//! `memcmp`, `strlen`) so external compilers (`zig cc`, `zig c++`, `zig build`) can link
//! standalone Cairn `ET_EXEC` ELFs directly against `libcairn_c_rt.a`.

extern crate cairn_sys;

use core::ffi::{c_char, c_int, c_void};
use core::panic::PanicInfo;

use cairn_sys::cairn_abi::enter_flags;
use cairn_sys::cairn_rt::ring_enter;

#[repr(transparent)]
struct SymPtr(*const ());

// SAFETY: Function pointers are immutable addresses safe to share across threads.
unsafe impl Sync for SymPtr {}

/// Keeps every `cairn-sys` C ABI symbol alive in the staticlib archive so the linker
/// can resolve any subset referenced by C11, C++20, or Zig applications.
#[used]
static KEEP_CAIRN_SYS_SYMBOLS: [SymPtr; 39] = [
    SymPtr(cairn_sys::cairn_ring_enter as *const ()),
    SymPtr(cairn_sys::cairn_yield as *const ()),
    SymPtr(cairn_sys::cairn_abi_version as *const ()),
    SymPtr(cairn_sys::cairn_sqe_nop as *const ()),
    SymPtr(cairn_sys::cairn_sqe_cap_mint as *const ()),
    SymPtr(cairn_sys::cairn_sqe_cap_revoke as *const ()),
    SymPtr(cairn_sys::cairn_sqe_cap_close as *const ()),
    SymPtr(cairn_sys::cairn_sqe_doorbell_ring as *const ()),
    SymPtr(cairn_sys::cairn_sqe_console_write_inline as *const ()),
    SymPtr(cairn_sys::cairn_sqe_timer_arm as *const ()),
    SymPtr(cairn_sys::cairn_sqe_anon_range_add as *const ()),
    SymPtr(cairn_sys::cairn_runtime_init as *const ()),
    SymPtr(cairn_sys::cairn_heap_init as *const ()),
    SymPtr(cairn_sys::cairn_domain_id as *const ()),
    SymPtr(cairn_sys::cairn_submit_sqe as *const ()),
    SymPtr(cairn_sys::cairn_console_write as *const ()),
    SymPtr(cairn_sys::cairn_console_read as *const ()),
    SymPtr(cairn_sys::cairn_time_ns as *const ()),
    SymPtr(cairn_sys::cairn_sleep_ms as *const ()),
    SymPtr(cairn_sys::cairn_alloc as *const ()),
    SymPtr(cairn_sys::cairn_free as *const ()),
    SymPtr(cairn_sys::cairn_app_init as *const ()),
    SymPtr(cairn_sys::cairn_app_argc as *const ()),
    SymPtr(cairn_sys::cairn_app_arg as *const ()),
    SymPtr(cairn_sys::cairn_app_is_interactive as *const ()),
    SymPtr(cairn_sys::cairn_app_exit as *const ()),
    SymPtr(cairn_sys::cairn_puts as *const ()),
    SymPtr(cairn_sys::cairn_write as *const ()),
    SymPtr(cairn_sys::cairn_read as *const ()),
    SymPtr(cairn_sys::cairn_flush as *const ()),
    SymPtr(cairn_sys::cairn_store_get as *const ()),
    SymPtr(cairn_sys::cairn_store_put as *const ()),
    SymPtr(cairn_sys::cairn_fs_read as *const ()),
    SymPtr(cairn_sys::cairn_fs_write as *const ()),
    SymPtr(cairn_sys::cairn_clock_ns as *const ()),
    SymPtr(cairn_sys::cairn_sleep_ns as *const ()),
    SymPtr(cairn_sys::cairn_cap_grant_count as *const ()),
    SymPtr(cairn_sys::cairn_cap_claim as *const ()),
    SymPtr(cairn_sys::cairn_cap_close as *const ()),
];

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
        core::hint::spin_loop();
    }
}

/// Freestanding `strlen` for C/C++ callers and `core::ffi::CStr` if needed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
    let p = s.cast::<u8>();
    let mut n = 0usize;
    unsafe {
        while core::ptr::read_volatile(p.add(n)) != 0 {
            n += 1;
        }
    }
    n
}

/// Freestanding `memcpy` (non-overlapping).
/// Uses volatile byte accesses so LLVM never lowers the loop into a recursive `memcpy` call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    let d = dst.cast::<u8>();
    let s = src.cast::<u8>();
    let mut i = 0usize;
    unsafe {
        while i < n {
            core::ptr::write_volatile(d.add(i), core::ptr::read_volatile(s.add(i)));
            i += 1;
        }
    }
    dst
}

/// Freestanding `memmove` (overlap-safe).
/// Uses volatile byte accesses so LLVM never lowers the loop into a recursive `memmove` call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    let d = dst.cast::<u8>();
    let s = src.cast::<u8>();
    unsafe {
        if (d as usize) < (s as usize) {
            let mut i = 0usize;
            while i < n {
                core::ptr::write_volatile(d.add(i), core::ptr::read_volatile(s.add(i)));
                i += 1;
            }
        } else {
            let mut i = n;
            while i > 0 {
                i -= 1;
                core::ptr::write_volatile(d.add(i), core::ptr::read_volatile(s.add(i)));
            }
        }
    }
    dst
}

/// Freestanding `memset`.
/// Uses volatile byte stores so LLVM never lowers the loop into a recursive `memset` call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut c_void, val: c_int, n: usize) -> *mut c_void {
    let d = dst.cast::<u8>();
    let byte = val as u8;
    let mut i = 0usize;
    unsafe {
        while i < n {
            core::ptr::write_volatile(d.add(i), byte);
            i += 1;
        }
    }
    dst
}

/// Freestanding `memcmp`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
    let pa = a.cast::<u8>();
    let pb = b.cast::<u8>();
    let mut i = 0usize;
    unsafe {
        while i < n {
            let av = core::ptr::read_volatile(pa.add(i));
            let bv = core::ptr::read_volatile(pb.add(i));
            if av != bv {
                return (av as c_int) - (bv as c_int);
            }
            i += 1;
        }
    }
    0
}
