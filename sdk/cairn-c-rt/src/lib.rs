#![no_std]

//! Standalone bare-metal staticlib runtime for Cairn OS C11, C++20, and Zig executables.
//!
//! Provides a unified per-domain [`Runtime`], [`ProcClient`] (`cairn.proc.v1`),
//! [`DemandZeroHeap`], and mutable scoped environment overlay behind stable `extern "C"`
//! symbols paired with `include/cairn.h`, `include/cairn_app.h`, `include/cairn.hpp`, and
//! `sdk/zig/cairn.zig`. Also supplies bare-metal `#[panic_handler]` and freestanding
//! memory intrinsics (`memcpy`, `memmove`, `memset`, `memcmp`, `strlen`) on `target_os = "none"`.

#[cfg(test)]
extern crate std;

mod app;
mod l0;

pub use app::*;
pub use l0::*;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use cairn_abi::{CapId, Cqe, Sqe, enter_flags, errno, opcode, sqe_flags};
use cairn_rt::{UserBootstrap, ring_enter};
use cairn_std::app::{MAX_CONSOLE_INLINE_LEN, Runtime, sqe_console_write_inline, sqe_timer_arm};
use cairn_std::{DemandZeroHeap, alloc_heap::anon_range_add_sqe};
use cairn_svc::{NetServiceClient, ProcClient};

/// Cairn userland C ABI version `1.0` (`0x0001_0000`).
pub const CAIRN_ABI_VERSION: u32 = 0x0001_0000;

/// Default demand-zero heap base virtual address attempted during `cairn_runtime_init` / `cairn_app_init`.
pub const DEFAULT_HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;

/// Default demand-zero heap virtual reservation size (8 MiB, lazily faulted on demand).
pub const DEFAULT_HEAP_SIZE_BYTES: usize = 8 * 1024 * 1024;

/// Capacity of the internal line-buffered stdout staging buffer used by `cairn_write`/`cairn_puts`.
pub(crate) const APP_OUT_BUF_CAP: usize = 512;

pub(crate) struct AppState {
    pub(crate) rt: Runtime,
    pub(crate) proc: Option<ProcClient>,
    pub(crate) net_direct: Option<NetServiceClient>,
    pub(crate) fb: Option<l0::FbClientState>,
    pub(crate) audio: Option<l0::AudioClientState>,
    pub(crate) wx: l0::WxState,
    pub(crate) out_buf: [u8; APP_OUT_BUF_CAP],
    pub(crate) out_len: usize,
}

impl AppState {
    pub(crate) fn new(
        rt: Runtime,
        proc: Option<ProcClient>,
        net_direct: Option<NetServiceClient>,
    ) -> Self {
        Self {
            rt,
            proc,
            net_direct,
            fb: None,
            audio: None,
            wx: l0::WxState::new(),
            out_buf: [0; APP_OUT_BUF_CAP],
            out_len: 0,
        }
    }
}

pub(crate) struct RuntimeCell {
    lock: AtomicBool,
    inner: UnsafeCell<Option<AppState>>,
}

// SAFETY: Access to `inner` is serialized by the `AtomicBool` spinlock with
// Acquire/Release ordering.
unsafe impl Sync for RuntimeCell {}

impl RuntimeCell {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(None),
        }
    }

    #[inline]
    pub(crate) fn with_lock<R>(&self, f: impl FnOnce(&mut Option<AppState>) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }

        struct Guard<'a>(&'a AtomicBool);
        impl Drop for Guard<'_> {
            #[inline]
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }

        let _guard = Guard(&self.lock);
        // SAFETY: Spinlock guarantees exclusive access to `self.inner`.
        let slot = unsafe { &mut *self.inner.get() };
        f(slot)
    }
}

pub(crate) static RUNTIME: RuntimeCell = RuntimeCell::new();
pub(crate) static GLOBAL_HEAP: DemandZeroHeap = DemandZeroHeap::new();

#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

// ---------------------------------------------------------------------------
// Core single-trap & ABI metadata
// ---------------------------------------------------------------------------

/// Executes the single-trap `ring_enter(flags, min_complete, deadline_ns)` syscall.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_ring_enter(flags: u64, min_complete: u64, deadline_ns: u64) -> i64 {
    ring_enter(flags, min_complete, deadline_ns)
}

/// Voluntarily yields the calling VCore's remaining time slice.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_yield() -> i64 {
    ring_enter(enter_flags::YIELD, 0, 0)
}

/// Returns the Cairn userland C ABI version (`0x0001_0000` = v1.0).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_abi_version() -> u32 {
    CAIRN_ABI_VERSION
}

// ---------------------------------------------------------------------------
// Pure SQE builders (zero side effects, null-safe)
// ---------------------------------------------------------------------------

/// Writes an `OP_NOP` SQE to `*out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_sqe_nop(out: *mut Sqe, user_data: u64) {
    if out.is_null() {
        return;
    }
    unsafe {
        out.write(Sqe::nop(user_data));
    }
}

/// Writes an `OP_CAP_MINT` SQE deriving `dst_cap` from `src_cap` with attenuated `rights`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_sqe_cap_mint(
    out: *mut Sqe,
    src_cap: u32,
    rights: u32,
    dst_cap: u32,
    user_data: u64,
) {
    if out.is_null() {
        return;
    }
    unsafe {
        out.write(Sqe {
            opcode: opcode::OP_CAP_MINT,
            flags: 0,
            cap_or_grant: src_cap,
            user_data,
            slab_slot: 0,
            slab_gen: 0,
            slot_idx: 0,
            slab_offset: 0,
            len: 0,
            args: [rights as u64, dst_cap as u64, 0, 0],
        });
    }
}

/// Writes an `OP_CAP_REVOKE` SQE revoking descendants of `cap`.
///
/// Pass a non-zero `force_cascade` to set `sqe_flags::FORCE_CASCADE`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_sqe_cap_revoke(
    out: *mut Sqe,
    cap: u32,
    force_cascade: u32,
    user_data: u64,
) {
    if out.is_null() {
        return;
    }
    unsafe {
        out.write(Sqe {
            opcode: opcode::OP_CAP_REVOKE,
            flags: if force_cascade != 0 {
                sqe_flags::FORCE_CASCADE
            } else {
                0
            },
            cap_or_grant: cap,
            user_data,
            slab_slot: 0,
            slab_gen: 0,
            slot_idx: 0,
            slab_offset: 0,
            len: 0,
            args: [0; 4],
        });
    }
}

/// Writes an `OP_CAP_CLOSE` SQE closing CSpace slot `cap`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_sqe_cap_close(out: *mut Sqe, cap: u32, user_data: u64) {
    if out.is_null() {
        return;
    }
    unsafe {
        out.write(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            flags: 0,
            cap_or_grant: cap,
            user_data,
            slab_slot: 0,
            slab_gen: 0,
            slot_idx: 0,
            slab_offset: 0,
            len: 0,
            args: [0; 4],
        });
    }
}

/// Writes an `OP_DOORBELL_RING` SQE targeting `doorbell_cap`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_sqe_doorbell_ring(
    out: *mut Sqe,
    doorbell_cap: u32,
    user_data: u64,
) {
    if out.is_null() {
        return;
    }
    unsafe {
        out.write(Sqe {
            opcode: opcode::OP_DOORBELL_RING,
            flags: 0,
            cap_or_grant: doorbell_cap,
            user_data,
            slab_slot: 0,
            slab_gen: 0,
            slot_idx: 0,
            slab_offset: 0,
            len: 0,
            args: [0; 4],
        });
    }
}

/// Writes an inline `OP_CONSOLE_WRITE` SQE carrying up to 24 bytes from `[ptr, ptr + len)`.
///
/// Returns the number of bytes actually encoded into the SQE (`min(len, 24)`), or `0` if
/// `out` or `ptr` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_sqe_console_write_inline(
    out: *mut Sqe,
    ptr: *const u8,
    len: usize,
    user_data: u64,
) -> usize {
    if out.is_null() {
        return 0;
    }
    if ptr.is_null() || len == 0 {
        unsafe {
            out.write(sqe_console_write_inline(&[], user_data));
        }
        return 0;
    }
    let clamped = len.min(MAX_CONSOLE_INLINE_LEN);
    let bytes = unsafe { core::slice::from_raw_parts(ptr, clamped) };
    unsafe {
        out.write(sqe_console_write_inline(bytes, user_data));
    }
    clamped
}

/// Writes an `OP_TIMER_ARM` SQE arming a relative (`relative != 0`) or absolute (`relative == 0`)
/// timer deadline in nanoseconds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_sqe_timer_arm(
    out: *mut Sqe,
    delay_ns: u64,
    relative: u32,
    user_data: u64,
) {
    if out.is_null() {
        return;
    }
    unsafe {
        out.write(sqe_timer_arm(delay_ns, relative != 0, user_data));
    }
}

/// Writes an `OP_ANON_RANGE_ADD` SQE registering `[start_va, start_va + len)` on
/// `CapId::SELF_DOMAIN` for lazy demand-zero backing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_sqe_anon_range_add(
    out: *mut Sqe,
    start_va: u64,
    len: u64,
    user_data: u64,
) {
    if out.is_null() {
        return;
    }
    let mut sqe = anon_range_add_sqe(0, 0, user_data);
    sqe.args = [start_va, len, 0, 0];
    sqe.cap_or_grant = CapId::SELF_DOMAIN.raw();
    unsafe {
        out.write(sqe);
    }
}

// ---------------------------------------------------------------------------
// Per-domain single-VCore runtime & demand-zero heap
// ---------------------------------------------------------------------------

/// Initializes the per-domain static [`Runtime`] from `_start(boot_ptr)` and attempts to
/// activate the default lazy demand-zero heap (`DEFAULT_HEAP_BASE_VA`, `DEFAULT_HEAP_SIZE_BYTES`).
///
/// Returns `0` on success or a negative Cairn error code (`ERR_INVAL`) if `boot_ptr` or
/// its System ring descriptor is invalid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_runtime_init(boot_ptr: usize) -> i32 {
    #[cfg(not(target_os = "none"))]
    if boot_ptr == 0 {
        return errno::ERR_INVAL as i32;
    }

    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    if boot.sys_prod_va == 0
        || boot.sys_cons_va == 0
        || boot.sys_sq_va == 0
        || boot.sys_cq_va == 0
        || !boot.sys_sq_len.is_power_of_two()
        || boot.sys_sq_len < 2
        || !boot.sys_cq_len.is_power_of_two()
        || boot.sys_cq_len < 2
    {
        return errno::ERR_INVAL as i32;
    }

    let mut rt = unsafe { Runtime::from_bootstrap(boot) };

    if GLOBAL_HEAP.bytes_capacity() == 0 {
        let _ = rt.enable_heap(&GLOBAL_HEAP, DEFAULT_HEAP_BASE_VA, DEFAULT_HEAP_SIZE_BYTES);
    }

    l0::env_overlay_reset();
    RUNTIME.with_lock(|slot| {
        *slot = Some(AppState::new(rt, None, None));
    });
    0
}

/// Explicitly registers `[base_va, base_va + size_bytes)` via `OP_ANON_RANGE_ADD` and
/// activates the C ABI demand-zero heap (`cairn_alloc` / `cairn_free`) over that region.
///
/// Returns `0` on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_heap_init(base_va: usize, size_bytes: usize) -> i64 {
    if base_va == 0 || size_bytes == 0 {
        return errno::ERR_INVAL;
    }
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => match state.rt.enable_heap(&GLOBAL_HEAP, base_va, size_bytes) {
            Ok(()) => errno::OK,
            Err(e) => e,
        },
        None => errno::ERR_INVAL,
    })
}

/// Returns the initialized domain's ID, or `u32::MAX` if `cairn_runtime_init` has not run.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_domain_id() -> u32 {
    RUNTIME.with_lock(|slot| match slot.as_ref() {
        Some(state) => state.rt.domain_id(),
        None => u32::MAX,
    })
}

/// Submits a raw `Sqe` synchronously on the initialized domain's System ring and writes
/// the resulting `Cqe` to `*out_cqe` (if non-null).
///
/// Returns `Cqe.result` on completion, or a negative Cairn error code on transport failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_submit_sqe(sqe: *const Sqe, out_cqe: *mut Cqe) -> i64 {
    if sqe.is_null() {
        return errno::ERR_INVAL;
    }
    let sqe_val = unsafe { sqe.read() };
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => match state.rt.sys().submit_sync(sqe_val) {
            Ok(cqe) => {
                if !out_cqe.is_null() {
                    unsafe {
                        out_cqe.write(cqe);
                    }
                }
                cqe.result
            }
            Err(e) => e,
        },
        None => errno::ERR_INVAL,
    })
}

/// Writes `len` bytes from `ptr` to the Cairn console.
///
/// Uses zero-copy slab slot `0` when available and falls back to 24-byte inline chunks.
/// Returns bytes written (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_console_write(ptr: *const u8, len: usize) -> i64 {
    if len == 0 {
        return 0;
    }
    if ptr.is_null() {
        return errno::ERR_INVAL;
    }
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => match state.rt.write_console(bytes) {
            Ok(n) => n as i64,
            Err(e) => e,
        },
        None => errno::ERR_INVAL,
    })
}

/// Non-blocking console read of up to `max_len` bytes into `out`.
///
/// Returns the number of bytes read (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_console_read(out: *mut u8, max_len: usize) -> i64 {
    if max_len == 0 {
        return 0;
    }
    if out.is_null() {
        return errno::ERR_INVAL;
    }
    let buf = unsafe { core::slice::from_raw_parts_mut(out, max_len) };
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => match state.rt.read_console(buf) {
            Ok(n) => n as i64,
            Err(e) => e,
        },
        None => errno::ERR_INVAL,
    })
}

/// Returns the monotonic kernel timestamp in nanoseconds via `OP_SYS_INFO(3)`
/// (or `0` if uninitialized / unavailable).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_time_ns() -> u64 {
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => state.rt.monotonic_ns(),
        None => 0,
    })
}

/// Parks the calling VCore for at least `ms` milliseconds.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_sleep_ms(ms: u64) {
    RUNTIME.with_lock(|slot| {
        if let Some(state) = slot.as_mut() {
            state.rt.sleep_ms(ms);
        }
    });
}

/// Allocates `size` bytes aligned to `align` from the domain's [`DemandZeroHeap`].
///
/// If `align == 0`, defaults to pointer alignment (`align_of::<usize>()`).
/// Returns null if `size == 0`, `align` is not a power of two, or the heap is uninitialized / exhausted.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_alloc(size: usize, align: usize) -> *mut u8 {
    if size == 0 {
        return ptr::null_mut();
    }
    let effective_align = if align == 0 {
        core::mem::align_of::<usize>()
    } else {
        align
    };
    let Ok(layout) = Layout::from_size_align(size, effective_align) else {
        return ptr::null_mut();
    };
    // SAFETY: `layout` is valid with non-zero size.
    unsafe { GLOBAL_HEAP.alloc(layout) }
}

/// Frees a block previously returned by [`cairn_alloc`] with the same `size` and `align`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_free(ptr: *mut u8, size: usize, align: usize) {
    if ptr.is_null() || size == 0 {
        return;
    }
    let effective_align = if align == 0 {
        core::mem::align_of::<usize>()
    } else {
        align
    };
    let Ok(layout) = Layout::from_size_align(size, effective_align) else {
        return;
    };
    // SAFETY: Caller guarantees `ptr` was allocated with `layout` from `GLOBAL_HEAP`.
    unsafe {
        GLOBAL_HEAP.dealloc(ptr, layout);
    }
}

// ---------------------------------------------------------------------------
// Bare-metal panic handler and freestanding memory intrinsics
// ---------------------------------------------------------------------------

#[cfg(target_os = "none")]
mod bare_metal {
    use core::ffi::{c_char, c_int, c_void};
    use core::panic::PanicInfo;

    use cairn_abi::enter_flags;
    use cairn_rt::ring_enter;

    #[panic_handler]
    fn panic(_info: &PanicInfo<'_>) -> ! {
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
            core::hint::spin_loop();
        }
    }

    /// Freestanding word-wise `strlen` for C/C++ callers and `core::ffi::CStr`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
        let start = s.cast::<u8>();
        let mut p = start;
        unsafe {
            while ((p as usize) & 7) != 0 {
                if *p == 0 {
                    return p.offset_from(start) as usize;
                }
                p = p.add(1);
            }
            const LO_MASK: u64 = 0x0101_0101_0101_0101;
            const HI_MASK: u64 = 0x8080_8080_8080_8080;
            loop {
                let w = *(p as *const u64);
                let has_zero = w.wrapping_sub(LO_MASK) & !w & HI_MASK;
                if has_zero != 0 {
                    return (p.offset_from(start) as usize)
                        + (has_zero.trailing_zeros() as usize >> 3);
                }
                p = p.add(8);
            }
        }
    }

    /// Freestanding `memcpy` (non-overlapping).
    /// On bare-metal `aarch64`, `x86_64`, and `riscv64`, `cairn-std` provides `mem_fast`.
    #[cfg(not(all(
        target_os = "none",
        any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "riscv64")
    )))]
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
    /// On bare-metal `aarch64`, `x86_64`, and `riscv64`, `cairn-std` provides `mem_fast`.
    #[cfg(not(all(
        target_os = "none",
        any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "riscv64")
    )))]
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memmove(
        dst: *mut c_void,
        src: *const c_void,
        n: usize,
    ) -> *mut c_void {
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
    /// On bare-metal `aarch64`, `x86_64`, and `riscv64`, `cairn-std` provides `mem_fast`.
    #[cfg(not(all(
        target_os = "none",
        any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "riscv64")
    )))]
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

    /// Freestanding word-wise `memcmp`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
        let mut pa = a.cast::<u8>();
        let mut pb = b.cast::<u8>();
        let mut rem = n;
        unsafe {
            while rem >= 8 {
                let wa = core::ptr::read_unaligned(pa as *const u64);
                let wb = core::ptr::read_unaligned(pb as *const u64);
                if wa != wb {
                    let diff = wa ^ wb;
                    let byte_idx = (diff.trailing_zeros() >> 3) as usize;
                    let av = *pa.add(byte_idx);
                    let bv = *pb.add(byte_idx);
                    return (av as c_int) - (bv as c_int);
                }
                pa = pa.add(8);
                pb = pb.add(8);
                rem -= 8;
            }
            while rem > 0 {
                let av = *pa;
                let bv = *pb;
                if av != bv {
                    return (av as c_int) - (bv as c_int);
                }
                pa = pa.add(1);
                pb = pb.add(1);
                rem -= 1;
            }
        }
        0
    }
}
