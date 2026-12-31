//! Multi-VCore threads, hardware TLS keys, and Ring-0 `OP_FUTEX` synchronization C ABI.
//!
//! Provides the minimal lock-free SMP primitives required by Rust's `std` PAL
//! (`std::sync::{Mutex, RwLock, Condvar, Once}`, `std::thread`, and `thread_local!`)
//! and freestanding C11 multi-threaded apps over Cairn's `OP_FUTEX`, `OP_VCORE_CREATE`,
//! `OP_VCORE_START`, `OP_VCORE_STOP`, `OP_VCORE_EXIT`, and `OP_VCORE_SET_TLS`.

use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, cap_rights,
    enter_flags, errno, opcode,
};
#[cfg(target_os = "none")]
use cairn_rt::sqe_vcore_set_tls;
use cairn_rt::{SystemRing, ring_enter, sqe_futex_wait, sqe_futex_wake, sqe_vcore_exit};

use crate::RUNTIME;

const MAX_THREADS: usize = 32;
const TLS_SLOTS_PER_THREAD: usize = 128;
const DEFAULT_THREAD_STACK_BYTES: usize = 64 * 1024;
const MAX_THREAD_STACK_BYTES: usize = 4 * 1024 * 1024;
const VCORE_SYS_SQ_LEN: u32 = 32;
const VCORE_SYS_CQ_LEN: u32 = 64;

const SLOT_FREE: u32 = 0;
const SLOT_RUNNING: u32 = 1;
const SLOT_FINISHED: u32 = 2;

static TLS_ENABLED: AtomicBool = AtomicBool::new(false);

#[repr(C)]
struct CairnVCoreTls {
    /// Offset 0: self-pointer so `x86_64` loads `&CairnVCoreTls` via `mov reg, qword ptr fs:[0]`.
    self_ptr: usize,
    vcore_idx: usize,
    next_ud: u64,
    sys: Option<SystemRing>,
    tls_slots: [*mut u8; TLS_SLOTS_PER_THREAD],
}

impl CairnVCoreTls {
    const fn new() -> Self {
        Self {
            self_ptr: 0,
            vcore_idx: 0,
            next_ud: 0x7000_0000_0000_0001,
            sys: None,
            tls_slots: [core::ptr::null_mut(); TLS_SLOTS_PER_THREAD],
        }
    }

    #[inline]
    fn alloc_ud(&mut self) -> u64 {
        let ud = self.next_ud;
        self.next_ud = ud.wrapping_add(1).max(1);
        ud
    }
}

struct SyncTlsCell(UnsafeCell<CairnVCoreTls>);
// SAFETY: Each index `0..MAX_THREADS` is exclusively owned by its corresponding VCore.
unsafe impl Sync for SyncTlsCell {}

static VCORE_TLS: [SyncTlsCell; MAX_THREADS] = [const { SyncTlsCell(UnsafeCell::new(CairnVCoreTls::new())) }; MAX_THREADS];

struct ThreadSlot {
    state: AtomicU32,
    vcore_cap: AtomicU32,
    stack_mem_cap: AtomicU32,
    stack_va: AtomicU64,
    stack_bytes: AtomicU64,
    entry: AtomicUsize,
    arg: AtomicUsize,
}

impl ThreadSlot {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(SLOT_FREE),
            vcore_cap: AtomicU32::new(CapId::INVALID.raw()),
            stack_mem_cap: AtomicU32::new(CapId::INVALID.raw()),
            stack_va: AtomicU64::new(0),
            stack_bytes: AtomicU64::new(0),
            entry: AtomicUsize::new(0),
            arg: AtomicUsize::new(0),
        }
    }
}

static THREAD_SLOTS: [ThreadSlot; MAX_THREADS] = [const { ThreadSlot::new() }; MAX_THREADS];

#[inline(always)]
fn read_tls_ptr() -> usize {
    if !TLS_ENABLED.load(Ordering::Acquire) {
        return 0;
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let ptr: usize;
        unsafe {
            core::arch::asm!(
                "mrs {0}, tpidr_el0",
                out(reg) ptr,
                options(nomem, nostack, preserves_flags),
            );
        }
        ptr
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let ptr: usize;
        unsafe {
            core::arch::asm!(
                "mov {0}, qword ptr fs:[0]",
                out(reg) ptr,
                options(readonly, nostack, preserves_flags),
            );
        }
        ptr
    }

    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        let ptr: usize;
        unsafe {
            core::arch::asm!(
                "mv {0}, tp",
                out(reg) ptr,
                options(nomem, nostack, preserves_flags),
            );
        }
        ptr
    }

    #[cfg(not(all(
        target_os = "none",
        any(
            target_arch = "aarch64",
            target_arch = "x86_64",
            target_arch = "riscv64"
        )
    )))]
    {
        0
    }
}

#[inline]
unsafe fn current_tls_mut() -> Option<&'static mut CairnVCoreTls> {
    let ptr = read_tls_ptr();
    if ptr == 0 {
        None
    } else {
        Some(unsafe { &mut *(ptr as *mut CairnVCoreTls) })
    }
}

/// Initializes VCore 0's hardware TLS pointer (`TPIDR_EL0` / `IA32_FS_BASE` / `tp`) during
/// `cairn_app_init` so `cairn_tls_get`/`set` work lock-free on VCore 0 and all spawned threads.
pub(crate) fn init_vcore0_tls(rt: &mut cairn_std::app::Runtime) {
    let tls_ptr = VCORE_TLS[0].0.get();
    // SAFETY: Called once during single-threaded startup on VCore 0.
    unsafe {
        (*tls_ptr).self_ptr = tls_ptr as usize;
        (*tls_ptr).vcore_idx = 0;
        (*tls_ptr).sys = None;
        (*tls_ptr).tls_slots = [core::ptr::null_mut(); TLS_SLOTS_PER_THREAD];
    }
    #[cfg(target_os = "none")]
    {
        let ud = rt.next_user_data();
        if rt
            .sys()
            .submit_sync(sqe_vcore_set_tls(tls_ptr as usize as u64, ud))
            .is_ok()
        {
            TLS_ENABLED.store(true, Ordering::Release);
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = rt;
    }
}

#[inline]
fn with_current_sys<R>(f: impl FnOnce(&mut SystemRing, u64) -> R) -> Option<R> {
    // Secondary VCores own their own `SystemRing` inside hardware TLS (zero lock contention).
    if let Some(tls) = unsafe { current_tls_mut() }
        && tls.sys.is_some()
    {
        let ud = tls.alloc_ud();
        let sys = tls.sys.as_mut().unwrap();
        return Some(f(sys, ud));
    }
    // VCore 0 uses `RUNTIME`'s `SystemRing`.
    RUNTIME.with_lock(|slot| {
        let state = slot.as_mut()?;
        let ud = state.rt.next_user_data();
        Some(f(state.rt.sys(), ud))
    })
}

extern "C" fn thread_trampoline(
    slot_idx: usize,
    vcore_idx: usize,
    sysring_base_va: usize,
) -> ! {
    if slot_idx > 0 && slot_idx < MAX_THREADS && sysring_base_va != 0 {
        let tls_ptr = VCORE_TLS[slot_idx].0.get();
        let prod_va = sysring_base_va;
        let cons_va = sysring_base_va + PAGE_SIZE;
        // SAFETY: Ring-0 mapped this VCore's dedicated 3-page SystemRing region at `sysring_base_va`.
        unsafe {
            let ring = RingProducer::new(
                NonNull::new_unchecked(prod_va as *mut ProducerControl),
                NonNull::new_unchecked(cons_va as *mut ConsumerControl),
                NonNull::new_unchecked((prod_va + 64) as *mut Sqe),
                VCORE_SYS_SQ_LEN,
                NonNull::new_unchecked((cons_va + 64) as *mut Cqe),
                VCORE_SYS_CQ_LEN,
            );
            let sys = SystemRing::new(ring);
            (*tls_ptr).self_ptr = tls_ptr as usize;
            (*tls_ptr).vcore_idx = vcore_idx;
            (*tls_ptr).next_ud = 0x7000_0000_0000_0001u64
                .wrapping_add((slot_idx as u64).wrapping_mul(0x0001_0000_0000));
            (*tls_ptr).sys = Some(sys);
        }

        let entry_raw = THREAD_SLOTS[slot_idx].entry.load(Ordering::Acquire);
        let arg = THREAD_SLOTS[slot_idx].arg.load(Ordering::Acquire);
        if entry_raw != 0 {
            let entry: extern "C" fn(usize) = unsafe { core::mem::transmute(entry_raw) };
            entry(arg);
        }

        // Publish completion and wake any joiner parked in `OP_FUTEX(WAIT)`.
        THREAD_SLOTS[slot_idx]
            .state
            .store(SLOT_FINISHED, Ordering::Release);
        let state_addr = (&THREAD_SLOTS[slot_idx].state as *const AtomicU32) as usize as u64;
        unsafe {
            if let Some(sys) = (*tls_ptr).sys.as_mut() {
                let ud = (*tls_ptr).alloc_ud();
                let _ = sys.submit_sync(sqe_futex_wake(state_addr, u32::MAX, ud));
                let _ = sys.push_sqe(sqe_vcore_exit(0));
                let _ = sys.inner_mut().flush_sq();
            }
        }
        let _ = ring_enter(enter_flags::SUBMIT, 0, 0);
    }

    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

/// Parks the calling VCore while `*addr == expected` for up to `timeout_ns` (`0` = indefinite).
/// Returns `0` on wake or value mismatch, or `CAIRN_ERR_TIMEOUT` on timeout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_futex_wait(
    addr: *const u32,
    expected: u32,
    timeout_ns: u64,
) -> i32 {
    if addr.is_null() {
        return errno::ERR_INVAL as i32;
    }
    let atom = unsafe { &*(addr as *const AtomicU32) };
    if atom.load(Ordering::Acquire) != expected {
        return 0;
    }

    let uaddr = addr as usize as u64;
    let res = with_current_sys(|sys, ud| {
        if atom.load(Ordering::Acquire) != expected {
            return 0i64;
        }
        let _ = sys.drain_cq(|_| {});
        match sys.submit_sync(sqe_futex_wait(uaddr, expected, timeout_ns, ud)) {
            Ok(cqe) => cqe.result,
            Err(e) => e,
        }
    });

    match res {
        Some(r) if r == errno::ERR_TIMEOUT => errno::ERR_TIMEOUT as i32,
        Some(_) => 0,
        None => {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
            0
        }
    }
}

/// Wakes up to `count` VCores parked on `addr` via `OP_FUTEX(WAKE)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_futex_wake(addr: *const u32, count: u32) -> u32 {
    if addr.is_null() || count == 0 {
        return 0;
    }
    let uaddr = addr as usize as u64;
    with_current_sys(|sys, ud| match sys.submit_sync(sqe_futex_wake(uaddr, count, ud)) {
        Ok(cqe) if cqe.result > 0 => cqe.result as u32,
        _ => 0,
    })
    .unwrap_or(0)
}

/// Spawns a new SMP VCore thread executing `entry(arg)` on a fresh `stack_bytes`-byte stack
/// (`0` selects default 64 KiB). Returns thread handle (`1..31`) or negative Cairn errno.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_thread_spawn(
    entry: extern "C" fn(usize),
    arg: usize,
    stack_bytes: usize,
) -> i64 {
    let aligned_stack = if stack_bytes == 0 {
        DEFAULT_THREAD_STACK_BYTES
    } else {
        stack_bytes
            .clamp(DEFAULT_THREAD_STACK_BYTES, MAX_THREAD_STACK_BYTES)
            .div_ceil(PAGE_SIZE)
            * PAGE_SIZE
    } as u64;

    let mut claimed: Option<usize> = None;
    for idx in 1..MAX_THREADS {
        if THREAD_SLOTS[idx]
            .state
            .compare_exchange(SLOT_FREE, SLOT_RUNNING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            claimed = Some(idx);
            break;
        }
    }
    let Some(slot_idx) = claimed else {
        return errno::ERR_NOMEM;
    };

    let tls_ptr = VCORE_TLS[slot_idx].0.get();
    unsafe {
        (*tls_ptr).self_ptr = tls_ptr as usize;
        (*tls_ptr).vcore_idx = 0;
        (*tls_ptr).sys = None;
        (*tls_ptr).tls_slots = [core::ptr::null_mut(); TLS_SLOTS_PER_THREAD];
    }

    THREAD_SLOTS[slot_idx]
        .entry
        .store(entry as usize, Ordering::Release);
    THREAD_SLOTS[slot_idx].arg.store(arg, Ordering::Release);

    let spawn_res = RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return Err(errno::ERR_INVAL);
        };
        let stack_pages = aligned_stack / PAGE_SIZE as u64;
        let ud_alloc = state.rt.next_user_data();
        let alloc_cqe = state.rt.sys().submit_sync(Sqe {
            opcode: opcode::OP_MEM_ALLOC,
            cap_or_grant: CapId::SELF_QUOTA.raw(),
            user_data: ud_alloc,
            args: [stack_pages, 0, 0, 0],
            ..Sqe::default()
        })?;
        if alloc_cqe.result < 0 {
            return Err(alloc_cqe.result);
        }
        let stack_mem_cap = CapId(alloc_cqe.result as u32);

        let ud_map = state.rt.next_user_data();
        let map_cqe = state.rt.sys().submit_sync(Sqe {
            opcode: opcode::OP_MEM_MAP,
            cap_or_grant: stack_mem_cap.raw(),
            user_data: ud_map,
            args: [
                CapId::SELF_DOMAIN.raw() as u64,
                0, // auto-VMA allocation
                (cap_rights::READ | cap_rights::WRITE) as u64,
                0,
            ],
            ..Sqe::default()
        });
        let stack_va = match map_cqe {
            Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => cqe.aux64,
            Ok(cqe) => {
                let ud_rev = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud_rev,
                    ..Sqe::default()
                });
                return Err(if cqe.result < 0 {
                    cqe.result
                } else {
                    errno::ERR_NOMEM
                });
            }
            Err(e) => {
                let ud_rev = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud_rev,
                    ..Sqe::default()
                });
                return Err(e);
            }
        };

        let stack_top = stack_va + aligned_stack;
        let ud_vc = state.rt.next_user_data();
        let vc_cqe = state.rt.sys().submit_sync(Sqe {
            opcode: opcode::OP_VCORE_CREATE,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: ud_vc,
            args: [
                thread_trampoline as *const () as usize as u64,
                stack_top,
                slot_idx as u64,
                tls_ptr as usize as u64,
            ],
            ..Sqe::default()
        });
        let vcore_cap = match vc_cqe {
            Ok(cqe) if cqe.result >= 0 => CapId(cqe.result as u32),
            Ok(cqe) => {
                let ud_u = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(Sqe {
                    opcode: opcode::OP_MEM_UNMAP,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: ud_u,
                    args: [stack_va, aligned_stack, 0, 0],
                    ..Sqe::default()
                });
                let ud_r = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud_r,
                    ..Sqe::default()
                });
                return Err(if cqe.result < 0 {
                    cqe.result
                } else {
                    errno::ERR_NOMEM
                });
            }
            Err(e) => {
                let ud_u = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(Sqe {
                    opcode: opcode::OP_MEM_UNMAP,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: ud_u,
                    args: [stack_va, aligned_stack, 0, 0],
                    ..Sqe::default()
                });
                let ud_r = state.rt.next_user_data();
                let _ = state.rt.sys().submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud_r,
                    ..Sqe::default()
                });
                return Err(e);
            }
        };

        THREAD_SLOTS[slot_idx]
            .vcore_cap
            .store(vcore_cap.raw(), Ordering::Release);
        THREAD_SLOTS[slot_idx]
            .stack_mem_cap
            .store(stack_mem_cap.raw(), Ordering::Release);
        THREAD_SLOTS[slot_idx]
            .stack_va
            .store(stack_va, Ordering::Release);
        THREAD_SLOTS[slot_idx]
            .stack_bytes
            .store(aligned_stack, Ordering::Release);
        Ok(())
    });

    match spawn_res {
        Ok(()) => slot_idx as i64,
        Err(e) => {
            THREAD_SLOTS[slot_idx]
                .state
                .store(SLOT_FREE, Ordering::Release);
            e
        }
    }
}

/// Joins thread `handle` returned by [`cairn_thread_spawn`], reclaiming its VCore and stack.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_thread_join(handle: u64) -> i64 {
    let idx = handle as usize;
    if idx == 0 || idx >= MAX_THREADS {
        return errno::ERR_INVAL;
    }
    let slot = &THREAD_SLOTS[idx];
    if slot.state.load(Ordering::Acquire) == SLOT_FREE {
        return errno::ERR_INVAL;
    }

    while slot.state.load(Ordering::Acquire) == SLOT_RUNNING {
        let addr = (&slot.state as *const AtomicU32) as *const u32;
        unsafe {
            let _ = cairn_futex_wait(addr, SLOT_RUNNING, 0);
        }
    }

    let vcore_cap = CapId(slot.vcore_cap.swap(CapId::INVALID.raw(), Ordering::AcqRel));
    let stack_mem_cap = CapId(slot.stack_mem_cap.swap(CapId::INVALID.raw(), Ordering::AcqRel));
    let stack_va = slot.stack_va.swap(0, Ordering::AcqRel);
    let stack_bytes = slot.stack_bytes.swap(0, Ordering::AcqRel);

    RUNTIME.with_lock(|rt_slot| {
        let Some(state) = rt_slot.as_mut() else {
            return;
        };
        if vcore_cap != CapId::INVALID {
            let ud = state.rt.next_user_data();
            let _ = state.rt.sys().submit_sync(Sqe {
                opcode: opcode::OP_VCORE_STOP,
                cap_or_grant: vcore_cap.raw(),
                user_data: ud,
                ..Sqe::default()
            });
            let ud = state.rt.next_user_data();
            let _ = state.rt.sys().submit_sync(Sqe {
                opcode: opcode::OP_CAP_REVOKE,
                cap_or_grant: vcore_cap.raw(),
                user_data: ud,
                ..Sqe::default()
            });
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        }
        if stack_va != 0 && stack_bytes > 0 {
            let ud = state.rt.next_user_data();
            let _ = state.rt.sys().submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: ud,
                args: [stack_va, stack_bytes, 0, 0],
                ..Sqe::default()
            });
        }
        if stack_mem_cap != CapId::INVALID {
            let ud = state.rt.next_user_data();
            let _ = state.rt.sys().submit_sync(Sqe {
                opcode: opcode::OP_CAP_REVOKE,
                cap_or_grant: stack_mem_cap.raw(),
                user_data: ud,
                ..Sqe::default()
            });
        }
    });

    slot.state.store(SLOT_FREE, Ordering::Release);
    errno::OK
}

/// Returns the number of online hardware CPUs available (`>= 1`).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_thread_available_parallelism() -> u32 {
    with_current_sys(|sys, ud| {
        match sys.submit_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: ud,
            args: [0, 0, 0, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result > 0 => (cqe.result as u32).max(1),
            _ => 1,
        }
    })
    .unwrap_or(1)
}

/// Reads per-thread TLS pointer slot `key` (`0..128`) from hardware TLS (`NULL` if unset).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_tls_get(key: usize) -> *mut u8 {
    if key >= TLS_SLOTS_PER_THREAD {
        return core::ptr::null_mut();
    }
    if let Some(tls) = unsafe { current_tls_mut() } {
        tls.tls_slots[key]
    } else {
        // Fallback for VCore 0 if TLS was not yet enabled.
        unsafe { (*VCORE_TLS[0].0.get()).tls_slots[key] }
    }
}

/// Writes per-thread TLS pointer slot `key` (`0..128`) in hardware TLS.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_tls_set(key: usize, val: *mut u8) {
    if key >= TLS_SLOTS_PER_THREAD {
        return;
    }
    if let Some(tls) = unsafe { current_tls_mut() } {
        tls.tls_slots[key] = val;
    } else {
        unsafe {
            (*VCORE_TLS[0].0.get()).tls_slots[key] = val;
        }
    }
}
