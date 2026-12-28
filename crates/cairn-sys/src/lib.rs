#![no_std]

//! Cairn OS pure-Cairn userland C ABI (`cairn-sys`).
//!
//! Provides a clean, zero-POSIX alternative to `libc` for pure-Cairn C, Zig, and C++
//! programs (paired with `include/cairn.h`). Exposes a stable `extern "C"` ABI over:
//!
//! - Single-trap `ring_enter` / `yield`
//! - System SQE constructors (`OP_NOP`, `OP_CAP_MINT`, `OP_CAP_REVOKE`, `OP_CAP_CLOSE`,
//!   `OP_DOORBELL_RING`, inline `OP_CONSOLE_WRITE`, `OP_TIMER_ARM`, `OP_ANON_RANGE_ADD`)
//! - Per-domain single-VCore [`Runtime`] lifecycle (`cairn_runtime_init`, console I/O,
//!   monotonic clock, sleep, and raw SQE submission)
//! - High-level application runtime (`cairn_app_init`, `cairn.proc.v1` I/O, store/fs,
//!   launch arguments, capability grant claiming, and clean exit — paired with `include/cairn_app.h`)
//! - Demand-zero heap allocation (`cairn_alloc` / `cairn_free` / `cairn_heap_init`)
//!   backed by [`DemandZeroHeap`].

#[cfg(test)]
extern crate std;

mod app;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

pub use app::*;
pub use cairn_abi;
pub use cairn_rt;
pub use cairn_std;
pub use cairn_svc;

use cairn_abi::{CapId, Cqe, Sqe, enter_flags, errno, opcode, sqe_flags};
use cairn_rt::{UserBootstrap, ring_enter};
use cairn_std::app::{
    MAX_CONSOLE_INLINE_LEN, Runtime, sqe_console_write_inline, sqe_timer_arm,
};
use cairn_std::{DemandZeroHeap, alloc_heap::anon_range_add_sqe};
use cairn_svc::ProcClient;

/// Cairn userland C ABI version `1.0` (`0x0001_0000`).
pub const CAIRN_ABI_VERSION: u32 = 0x0001_0000;

/// Default demand-zero heap base virtual address attempted during `cairn_runtime_init`.
pub const DEFAULT_HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;

/// Default demand-zero heap virtual reservation size (8 MiB, lazily faulted on demand).
pub const DEFAULT_HEAP_SIZE_BYTES: usize = 256 * 1024 * 1024;

/// Capacity of the internal line-buffered stdout staging buffer used by `cairn_write`/`cairn_puts`.
pub(crate) const APP_OUT_BUF_CAP: usize = 512;

pub(crate) struct AppState {
    pub(crate) rt: Runtime,
    pub(crate) proc: Option<ProcClient>,
    pub(crate) out_buf: [u8; APP_OUT_BUF_CAP],
    pub(crate) out_len: usize,
}

impl AppState {
    pub(crate) fn new(rt: Runtime, proc: Option<ProcClient>) -> Self {
        Self {
            rt,
            proc,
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

    // Lazily register a default demand-zero heap if none has been configured yet.
    // Failure (e.g. restricted domain or host test harness) is non-fatal: callers can
    // still use console/clock/rings or call `cairn_heap_init` with a custom VA range.
    if GLOBAL_HEAP.bytes_capacity() == 0 {
        let _ = rt.enable_heap(&GLOBAL_HEAP, DEFAULT_HEAP_BASE_VA, DEFAULT_HEAP_SIZE_BYTES);
    }

    RUNTIME.with_lock(|slot| {
        *slot = Some(AppState::new(rt, None));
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

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ActiveBitmap, ConsumerControl, ProducerControl, RingConsumer};
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::vec;

    #[repr(align(4096))]
    struct AlignedBacking([u8; 64 * 1024]);

    #[test]
    fn abi_version_and_host_ring_enter_yield() {
        assert_eq!(cairn_abi_version(), 0x0001_0000);
        assert_eq!(cairn_ring_enter(enter_flags::SUBMIT, 0, 0), errno::ERR_NOSYS);
        assert_eq!(cairn_yield(), errno::ERR_NOSYS);
    }

    #[test]
    fn sqe_builders_and_null_safety() {
        // Null pointers must not fault.
        unsafe {
            cairn_sqe_nop(ptr::null_mut(), 1);
            cairn_sqe_cap_mint(ptr::null_mut(), 1, 2, 3, 4);
            cairn_sqe_cap_revoke(ptr::null_mut(), 1, 1, 2);
            cairn_sqe_cap_close(ptr::null_mut(), 1, 2);
            cairn_sqe_doorbell_ring(ptr::null_mut(), 1, 2);
            assert_eq!(cairn_sqe_console_write_inline(ptr::null_mut(), ptr::null(), 5, 1), 0);
            cairn_sqe_timer_arm(ptr::null_mut(), 100, 1, 2);
            cairn_sqe_anon_range_add(ptr::null_mut(), 0x1000, 0x1000, 2);
        }

        let mut sqe = Sqe::default();

        unsafe { cairn_sqe_nop(&mut sqe, 11) };
        assert_eq!(sqe, Sqe::nop(11));

        unsafe { cairn_sqe_cap_mint(&mut sqe, 4, 0x3, 9, 22) };
        assert_eq!(sqe.opcode, opcode::OP_CAP_MINT);
        assert_eq!(sqe.cap_or_grant, 4);
        assert_eq!(sqe.user_data, 22);
        assert_eq!(sqe.args, [0x3, 9, 0, 0]);

        unsafe { cairn_sqe_cap_revoke(&mut sqe, 5, 1, 33) };
        assert_eq!(sqe.opcode, opcode::OP_CAP_REVOKE);
        assert_eq!(sqe.cap_or_grant, 5);
        assert_eq!(sqe.flags, sqe_flags::FORCE_CASCADE);
        assert_eq!(sqe.user_data, 33);

        unsafe { cairn_sqe_cap_revoke(&mut sqe, 5, 0, 34) };
        assert_eq!(sqe.flags, 0);

        unsafe { cairn_sqe_cap_close(&mut sqe, 6, 44) };
        assert_eq!(sqe.opcode, opcode::OP_CAP_CLOSE);
        assert_eq!(sqe.cap_or_grant, 6);
        assert_eq!(sqe.user_data, 44);

        unsafe { cairn_sqe_doorbell_ring(&mut sqe, 7, 55) };
        assert_eq!(sqe.opcode, opcode::OP_DOORBELL_RING);
        assert_eq!(sqe.cap_or_grant, 7);
        assert_eq!(sqe.user_data, 55);

        let msg = b"pure-cairn-abi-over-24-bytes-truncated";
        let n = unsafe { cairn_sqe_console_write_inline(&mut sqe, msg.as_ptr(), msg.len(), 66) };
        assert_eq!(n, 24);
        assert_eq!(sqe.opcode, opcode::OP_CONSOLE_WRITE);
        assert_eq!(sqe.flags, 1);
        assert_eq!(sqe.len, 24);
        assert_eq!(&sqe.args[0].to_le_bytes(), &msg[0..8]);
        assert_eq!(&sqe.args[1].to_le_bytes(), &msg[8..16]);
        assert_eq!(&sqe.args[2].to_le_bytes(), &msg[16..24]);

        unsafe { cairn_sqe_timer_arm(&mut sqe, 5_000_000, 1, 77) };
        assert_eq!(sqe.opcode, opcode::OP_TIMER_ARM);
        assert_eq!(sqe.flags, 1);
        assert_eq!(sqe.args[0], 5_000_000);

        unsafe { cairn_sqe_anon_range_add(&mut sqe, 0x2000_0000, 0x10_0000, 88) };
        assert_eq!(sqe.opcode, opcode::OP_ANON_RANGE_ADD);
        assert_eq!(sqe.cap_or_grant, CapId::SELF_DOMAIN.raw());
        assert_eq!(sqe.args, [0x2000_0000, 0x10_0000, 0, 0]);
        assert_eq!(sqe.user_data, 88);
    }

    #[test]
    fn runtime_init_console_time_and_heap_alloc_free() {
        let _guard = TEST_LOCK.lock().unwrap();

        // Reject null bootstrap pointer on host.
        assert_eq!(unsafe { cairn_runtime_init(0) }, errno::ERR_INVAL as i32);

        const LEN: u32 = 16;
        let mut prod = Box::new(ProducerControl::new());
        let mut cons = Box::new(ConsumerControl::new());
        let mut sq = vec![Sqe::default(); LEN as usize].into_boxed_slice();
        let mut cq = vec![Cqe::default(); LEN as usize].into_boxed_slice();
        let bitmap = Box::new(ActiveBitmap::new());
        let mut slab = vec![0u8; 4 * 256].into_boxed_slice();

        let prod_nn = NonNull::new(prod.as_mut() as *mut ProducerControl).unwrap();
        let cons_nn = NonNull::new(cons.as_mut() as *mut ConsumerControl).unwrap();
        let sq_nn = NonNull::new(sq.as_mut_ptr()).unwrap();
        let cq_nn = NonNull::new(cq.as_mut_ptr()).unwrap();
        let mut consumer =
            unsafe { RingConsumer::new(prod_nn, cons_nn, sq_nn, LEN, cq_nn, LEN) };

        let boot = UserBootstrap {
            sys_prod_va: prod_nn.as_ptr() as usize,
            sys_cons_va: cons_nn.as_ptr() as usize,
            sys_sq_va: sq_nn.as_ptr() as usize,
            sys_cq_va: cq_nn.as_ptr() as usize,
            sys_sq_len: LEN,
            sys_cq_len: LEN,
            active_bitmap_va: (&*bitmap as *const ActiveBitmap) as usize,
            peer_prod_va: 0,
            peer_cons_va: 0,
            peer_sq_va: 0,
            peer_cq_va: 0,
            peer_ring_len: 0,
            slab_va: slab.as_mut_ptr() as usize,
            slab_slot: 1,
            slab_gen: 2,
            slab_slot_size: 256,
            slab_slot_count: 4,
            peer_doorbell_cap: 0,
            cap_endpoint_cap: 0,
            peer_watch_idx: 0,
            domain_id: 77,
            is_producer: 0,
        };

        assert_eq!(
            unsafe { cairn_runtime_init(&boot as *const UserBootstrap as usize) },
            0
        );
        assert_eq!(cairn_domain_id(), 77);

        // Drain the optional OP_ANON_RANGE_ADD SQE staged by cairn_runtime_init.
        let init_sqe = consumer.pop_sqe().expect("expected OP_ANON_RANGE_ADD");
        assert_eq!(init_sqe.opcode, opcode::OP_ANON_RANGE_ADD);
        assert_eq!(
            init_sqe.args,
            [DEFAULT_HEAP_BASE_VA as u64, DEFAULT_HEAP_SIZE_BYTES as u64, 0, 0]
        );

        // Console write stages a zero-copy slab SQE.
        let greeting = b"hello from C";
        let wrc = unsafe { cairn_console_write(greeting.as_ptr(), greeting.len()) };
        assert_eq!(wrc, errno::ERR_NOSYS);
        let wsqe = consumer.pop_sqe().expect("expected OP_CONSOLE_WRITE");
        assert_eq!(wsqe.opcode, opcode::OP_CONSOLE_WRITE);
        assert_eq!(wsqe.len as usize, greeting.len());
        assert_eq!(&slab[..greeting.len()], greeting);

        // Console read stages an inline OP_CONSOLE_READ SQE.
        let mut rx = [0u8; 4];
        let rrc = unsafe { cairn_console_read(rx.as_mut_ptr(), rx.len()) };
        assert_eq!(rrc, errno::ERR_NOSYS);
        let rsqe = consumer.pop_sqe().expect("expected OP_CONSOLE_READ");
        assert_eq!(rsqe.opcode, opcode::OP_CONSOLE_READ);
        assert_eq!(rsqe.flags, 1);

        // Time and sleep stage OP_SYS_INFO(3) and OP_TIMER_ARM.
        assert_eq!(cairn_time_ns(), 0);
        let tsqe = consumer.pop_sqe().expect("expected OP_SYS_INFO");
        assert_eq!(tsqe.opcode, opcode::OP_SYS_INFO);
        assert_eq!(tsqe.args[0], 3);

        cairn_sleep_ms(10);
        let sleep_sqe = consumer.pop_sqe().expect("expected pure timer OP_WAIT_ANY");
        assert_eq!(sleep_sqe.opcode, opcode::OP_WAIT_ANY);
        assert_eq!(sleep_sqe.args[0], CapId::INVALID.raw() as u64);
        assert_eq!(sleep_sqe.args[1], CapId::INVALID.raw() as u64);
        assert_eq!(sleep_sqe.args[2], CapId::INVALID.raw() as u64);
        assert_eq!(sleep_sqe.args[3], 10_000_000);

        // Back GLOBAL_HEAP with aligned host RAM and exercise cairn_alloc / cairn_free.
        let mut backing = Box::new(AlignedBacking([0u8; 64 * 1024]));
        unsafe {
            GLOBAL_HEAP.init(backing.0.as_mut_ptr() as usize, backing.0.len());
        }
        assert!(cairn_alloc(0, 8).is_null());
        assert!(cairn_alloc(64, 3).is_null()); // non-power-of-two align

        let p1 = cairn_alloc(128, 64);
        assert!(!p1.is_null());
        assert_eq!((p1 as usize) % 64, 0);
        unsafe {
            ptr::write_bytes(p1, 0xCC, 128);
        }

        let p2 = cairn_alloc(32, 0); // default alignment
        assert!(!p2.is_null());
        assert_eq!((p2 as usize) % core::mem::align_of::<usize>(), 0);

        unsafe {
            cairn_free(p1, 128, 64);
            cairn_free(p2, 32, 0);
            cairn_free(ptr::null_mut(), 32, 8);
        }
        assert_eq!(GLOBAL_HEAP.bytes_used(), 0);

        // Clean up global state before dropping local ring buffers.
        RUNTIME.with_lock(|slot| {
            *slot = None;
        });
        unsafe {
            GLOBAL_HEAP.init(0, 0);
        }
    }
}
