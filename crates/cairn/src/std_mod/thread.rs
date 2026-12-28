use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use cairn_abi::{CapId, PAGE_SIZE, Sqe, cap_rights, enter_flags, errno, opcode};
use cairn_rt::{ring_enter, sqe_futex_wake, sqe_vcore_exit};

use crate::error::{Error, Result};
use crate::rt::{VCoreLocal, with_vcore_sys};
use crate::std_mod::sync::{Mutex, futex_wait};

/// Dedicated stack size per spawned VCore thread (64 KiB = 16 pages).
const THREAD_STACK_PAGES: u64 = 16;
const THREAD_STACK_BYTES: u64 = THREAD_STACK_PAGES * (PAGE_SIZE as u64);

/// Completion state machine stored in [`ThreadShared::state`] (backed by `OP_FUTEX`).
const STATE_RUNNING: u32 = 0;
/// Worker has written its result and is freeing `VCoreLocal` / clearing TLS prior to exit.
const STATE_FINISHING: u32 = 1;
/// Worker has freed `VCoreLocal`, cleared TLS, and is entering `OP_VCORE_EXIT`.
const STATE_FINISHED: u32 = 2;
const STATE_DETACHED: u32 = 3;

/// Ticket held by a detached worker until it finishes freeing `VCoreLocal` and enters
/// `OP_VCORE_EXIT` so another VCore can safely stop it, unmap its stack, and revoke its caps.
struct ReapTicket {
    vcore_cap: CapId,
    stack_mem_cap: CapId,
    stack_va: u64,
    ready: AtomicBool,
}

static DETACHED_REAP_QUEUE: Mutex<Vec<Arc<ReapTicket>>> = Mutex::new(Vec::new());

fn reclaim_vcore_resources(vcore_cap: CapId, stack_mem_cap: CapId, stack_va: u64) {
    let _ = with_vcore_sys(|sys, vc| {
        if vcore_cap != CapId::INVALID {
            let ud = vc.alloc_ud();
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_VCORE_STOP,
                cap_or_grant: vcore_cap.raw(),
                user_data: ud,
                ..Sqe::default()
            });
            let ud = vc.alloc_ud();
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_REVOKE,
                cap_or_grant: vcore_cap.raw(),
                user_data: ud,
                ..Sqe::default()
            });
            // Yield once so any remote CPU processing the kill/exit reschedule finishes
            // switching off the exiting VCore before its stack PTEs are unmapped.
            yield_now();
        }
        if stack_va != 0 {
            let ud = vc.alloc_ud();
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: ud,
                args: [stack_va, THREAD_STACK_BYTES, 0, 0],
                ..Sqe::default()
            });
        }
        if stack_mem_cap != CapId::INVALID {
            let ud = vc.alloc_ud();
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_REVOKE,
                cap_or_grant: stack_mem_cap.raw(),
                user_data: ud,
                ..Sqe::default()
            });
        }
    });
}

/// Reclaim any detached VCore threads that have finished executing and dropped their ticket ref.
fn reap_detached_threads() {
    let ready: Vec<Arc<ReapTicket>> = {
        let mut queue = DETACHED_REAP_QUEUE.lock();
        if queue.is_empty() {
            return;
        }
        let mut ready = Vec::new();
        let mut i = 0;
        while i < queue.len() {
            if queue[i].ready.load(Ordering::Acquire) && Arc::strong_count(&queue[i]) == 1 {
                ready.push(queue.swap_remove(i));
            } else {
                i += 1;
            }
        }
        ready
    };

    for ticket in ready {
        reclaim_vcore_resources(ticket.vcore_cap, ticket.stack_mem_cap, ticket.stack_va);
    }
}

struct ThreadShared<T> {
    /// `STATE_RUNNING` (0) -> `STATE_FINISHED` (1) or `STATE_DETACHED` (2).
    state: AtomicU32,
    /// Published by `spawn` immediately after `OP_VCORE_CREATE` returns (`CapId::INVALID` until then).
    vcore_cap: AtomicU32,
    stack_mem_cap: CapId,
    stack_va: u64,
    result: UnsafeCell<Option<T>>,
}

// SAFETY: The spawned VCore writes `result` once before transitioning `state` with
// `Ordering::AcqRel`. `JoinHandle::join` reads `result` only after observing `STATE_FINISHED`
// with `Ordering::Acquire` and `Arc::strong_count == 1`.
unsafe impl<T: Send> Sync for ThreadShared<T> {}

struct ThreadStart<F, T> {
    func: F,
    shared: Arc<ThreadShared<T>>,
}

extern "C" fn thread_trampoline<F, T>(
    arg0: usize,
    vcore_idx: usize,
    sysring_base_va: usize,
) -> !
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    // Initialize this VCore's dedicated hardware-TLS `VCoreLocal` (pointing to our own
    // kernel-mapped SystemRing + ActiveBitmap) before running user code.
    // SAFETY: Ring-0 pre-installed our `VCoreLocal` pointer in hardware TLS and passed
    // our `vcore_idx` and 3-page `sysring_base_va` in `arg1`/`arg2`.
    unsafe {
        VCoreLocal::init_secondary(vcore_idx, sysring_base_va);
    }

    // SAFETY: `spawn` allocated `ThreadStart` via `Box::into_raw` and passed it once in `arg0`.
    let start = unsafe { Box::from_raw(arg0 as *mut ThreadStart<F, T>) };
    let ThreadStart { func, shared } = *start;
    let val = func();
    // SAFETY: Exclusive single write prior to publishing completion via `state`.
    unsafe {
        *shared.result.get() = Some(val);
    }

    // Step 1: Claim joined vs detached path while `VCoreLocal`, heap, and futexes are still
    // active. Detached workers enqueue a `ReapTicket` with `ready = false` and drop `shared`
    // before freeing `VCoreLocal` so `reap_detached_threads` cannot race with cleanup.
    enum ExitTarget<T> {
        Joined(Arc<ThreadShared<T>>),
        Detached(Arc<ReapTicket>),
    }

    let exit_target = match shared.state.compare_exchange(
        STATE_RUNNING,
        STATE_FINISHING,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => ExitTarget::Joined(shared),
        Err(_) => {
            // Handle was detached while we were running: drop unused return value and
            // enqueue a not-yet-ready ticket so another VCore reaps us only after TLS cleanup.
            // SAFETY: Handle already detached and dropped its `Arc`, so we hold exclusive access.
            unsafe {
                *shared.result.get() = None;
            }
            let mut vcore_raw = shared.vcore_cap.load(Ordering::Acquire);
            while vcore_raw == CapId::INVALID.raw() {
                yield_now();
                vcore_raw = shared.vcore_cap.load(Ordering::Acquire);
            }
            let ticket = Arc::new(ReapTicket {
                vcore_cap: CapId(vcore_raw),
                stack_mem_cap: shared.stack_mem_cap,
                stack_va: shared.stack_va,
                ready: AtomicBool::new(false),
            });
            {
                let mut queue = DETACHED_REAP_QUEUE.lock();
                queue.push(Arc::clone(&ticket));
            }
            drop(shared);
            ExitTarget::Detached(ticket)
        }
    };

    // Step 2: Detach `SystemRing`, park any per-VCore `net-svc` channel, clear hardware TLS
    // (`OP_VCORE_SET_TLS`), and free `Box<VCoreLocal>` via `DemandZeroHeap` BEFORE publishing
    // `STATE_FINISHED` / `ticket.ready`. No heap allocations, deallocations, or locks follow.
    // SAFETY: All user work and heap-backed handles are done; no further TLS accesses follow.
    let mut sys_opt = unsafe { VCoreLocal::take_sys_and_free_secondary() };

    // Step 3: Publish completion, wake any joiner using our detached `SystemRing`, stage
    // `OP_VCORE_EXIT` into the System SQ, and drop our final `Arc` (guaranteed strong_count >= 2,
    // so only an atomic decrement with zero heap deallocation) right before trapping to exit.
    match exit_target {
        ExitTarget::Joined(shared) => {
            shared.state.store(STATE_FINISHED, Ordering::Release);
            if let Some(sys) = sys_opt.as_mut() {
                let uaddr = (&shared.state as *const AtomicU32) as usize as u64;
                let _ = sys.submit_sync(sqe_futex_wake(uaddr, u32::MAX, 0x7FFF_FFFF_0001));
                let _ = sys.push_sqe(sqe_vcore_exit(0));
                let _ = sys.inner_mut().flush_sq();
            }
            drop(shared);
        }
        ExitTarget::Detached(ticket) => {
            if let Some(sys) = sys_opt.as_mut() {
                let _ = sys.push_sqe(sqe_vcore_exit(0));
                let _ = sys.inner_mut().flush_sq();
            }
            ticket.ready.store(true, Ordering::Release);
            drop(ticket);
        }
    }

    // Step 4: Enter Ring-0 immediately to execute the staged `OP_VCORE_EXIT` (never returns).
    if sys_opt.is_some() {
        let _ = ring_enter(enter_flags::SUBMIT, 0, 0);
    }

    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

/// Handle to a spawned SMP VCore thread, allowing the caller to wait for completion and
/// reclaim its dedicated stack and VCore capability.
///
/// Dropping a `JoinHandle` without calling [`JoinHandle::join`] safely detaches the thread
/// (if still running, scheduling its resources for reclamation upon exit) or immediately
/// reclaims its VCore and stack capabilities (if already finished).
pub struct JoinHandle<T> {
    vcore_cap: CapId,
    stack_mem_cap: CapId,
    stack_va: u64,
    joined: bool,
    shared: Arc<ThreadShared<T>>,
}

impl<T: Send + 'static> JoinHandle<T> {
    /// Wait for the spawned VCore to finish using `OP_FUTEX`, reclaim its stack and VCore
    /// capability, and return its computed value `T`.
    pub fn join(mut self) -> Result<T> {
        self.joined = true;

        // Park via `OP_FUTEX` outside `GLOBAL_RT` while worker is running or finishing cleanup.
        loop {
            let st = self.shared.state.load(Ordering::Acquire);
            if st == STATE_FINISHED {
                break;
            }
            futex_wait(&self.shared.state, st, 0);
        }
        while Arc::strong_count(&self.shared) > 1 {
            yield_now();
        }

        reclaim_vcore_resources(self.vcore_cap, self.stack_mem_cap, self.stack_va);
        reap_detached_threads();

        // SAFETY: `state == STATE_FINISHED` (Acquire) and `Arc::strong_count == 1`, so we have
        // exclusive access to `self.shared.result`.
        let val = unsafe { (*self.shared.result.get()).take() };
        val.ok_or(Error::Errno(errno::ERR_INVAL))
    }
}

impl<T> Drop for JoinHandle<T> {
    fn drop(&mut self) {
        if self.joined {
            return;
        }
        match self.shared.state.compare_exchange(
            STATE_RUNNING,
            STATE_DETACHED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                // Worker is still running and will enqueue itself on `DETACHED_REAP_QUEUE` on exit.
            }
            Err(_) => {
                // Worker already transitioned to `STATE_FINISHING` or `STATE_FINISHED`:
                // wait until it finishes freeing `VCoreLocal` and releases its `Arc`.
                loop {
                    let st = self.shared.state.load(Ordering::Acquire);
                    if st == STATE_FINISHED {
                        break;
                    }
                    futex_wait(&self.shared.state, st, 0);
                }
                while Arc::strong_count(&self.shared) > 1 {
                    yield_now();
                }
                reclaim_vcore_resources(self.vcore_cap, self.stack_mem_cap, self.stack_va);
            }
        }
        reap_detached_threads();
    }
}

/// Spawn a new thread running `f` concurrently on a dedicated SMP VCore inside this domain.
///
/// Allocates a 64 KiB thread stack via `OP_MEM_ALLOC` + `OP_MEM_MAP(va = 0)` (kernel VMA
/// auto-allocator) and starts a new VCore on `CapId::SELF_DOMAIN` via `OP_VCORE_CREATE`.
pub fn spawn<F, T>(f: F) -> Result<JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    reap_detached_threads();

    with_vcore_sys(|sys, vc| {
        // 1. Allocate 64 KiB (16 pages) backing memory billed to SELF_QUOTA.
        let ud = vc.alloc_ud();
        let alloc_cqe = sys
            .submit_sync(Sqe {
                opcode: opcode::OP_MEM_ALLOC,
                cap_or_grant: CapId::SELF_QUOTA.raw(),
                user_data: ud,
                args: [THREAD_STACK_PAGES, 0, 0, 0],
                ..Sqe::default()
            })
            .map_err(Error::Errno)?;
        if alloc_cqe.result < 0 {
            return Err(Error::Errno(alloc_cqe.result));
        }
        let stack_mem_cap = CapId(alloc_cqe.result as u32);

        // 2. Map RW into SELF_DOMAIN using `va = 0` so Ring-0 auto-allocates a disjoint VMA.
        let ud = vc.alloc_ud();
        let map_res = sys
            .submit_sync(Sqe {
                opcode: opcode::OP_MEM_MAP,
                cap_or_grant: stack_mem_cap.raw(),
                user_data: ud,
                args: [
                    CapId::SELF_DOMAIN.raw() as u64,
                    0,
                    (cap_rights::READ | cap_rights::WRITE) as u64,
                    0,
                ],
                ..Sqe::default()
            })
            .map_err(Error::Errno);
        let stack_va = match map_res {
            Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => cqe.aux64,
            Ok(cqe) => {
                let ud = vc.alloc_ud();
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
                return Err(Error::Errno(if cqe.result < 0 {
                    cqe.result
                } else {
                    errno::ERR_INVAL
                }));
            }
            Err(e) => {
                let ud = vc.alloc_ud();
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
                return Err(e);
            }
        };

        let shared = Arc::new(ThreadShared {
            state: AtomicU32::new(STATE_RUNNING),
            vcore_cap: AtomicU32::new(CapId::INVALID.raw()),
            stack_mem_cap,
            stack_va,
            result: UnsafeCell::new(None),
        });
        let start_ptr = Box::into_raw(Box::new(ThreadStart {
            func: f,
            shared: Arc::clone(&shared),
        }));
        let vcore_local_ptr = VCoreLocal::alloc_placeholder();

        // 3. Create & schedule the new VCore on SELF_DOMAIN with `start_ptr` in `arg0`
        //    and `vcore_local_ptr` installed directly into hardware TLS (`args[3]`).
        let ud = vc.alloc_ud();
        let vcore_res = sys
            .submit_sync(Sqe {
                opcode: opcode::OP_VCORE_CREATE,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: ud,
                args: [
                    thread_trampoline::<F, T> as *const () as usize as u64,
                    stack_va.wrapping_add(THREAD_STACK_BYTES),
                    start_ptr as usize as u64,
                    vcore_local_ptr as usize as u64,
                ],
                ..Sqe::default()
            })
            .map_err(Error::Errno);

        let vcore_cap = match vcore_res {
            Ok(cqe) if cqe.result >= 0 => CapId(cqe.result as u32),
            Ok(cqe) => {
                // SAFETY: VCore creation failed so ownership never transferred.
                unsafe {
                    drop(Box::from_raw(vcore_local_ptr));
                    drop(Box::from_raw(start_ptr));
                }
                let ud = vc.alloc_ud();
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_MEM_UNMAP,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: ud,
                    args: [stack_va, THREAD_STACK_BYTES, 0, 0],
                    ..Sqe::default()
                });
                let ud = vc.alloc_ud();
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
                return Err(Error::Errno(cqe.result));
            }
            Err(e) => {
                // SAFETY: VCore creation failed so ownership never transferred.
                unsafe {
                    drop(Box::from_raw(vcore_local_ptr));
                    drop(Box::from_raw(start_ptr));
                }
                let ud = vc.alloc_ud();
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_MEM_UNMAP,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: ud,
                    args: [stack_va, THREAD_STACK_BYTES, 0, 0],
                    ..Sqe::default()
                });
                let ud = vc.alloc_ud();
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
                return Err(e);
            }
        };

        shared.vcore_cap.store(vcore_cap.raw(), Ordering::Release);

        Ok(JoinHandle {
            vcore_cap,
            stack_mem_cap,
            stack_va,
            joined: false,
            shared,
        })
    })
    .unwrap_or(Err(Error::NotAvailable("cairn runtime")))
}

/// Cooperatively yield the calling VCore's remaining time slice to the Ring-0 scheduler.
#[inline]
pub fn yield_now() {
    let _ = ring_enter(enter_flags::YIELD, 0, 0);
}

/// Return the number of online CPU cores reported by Ring-0 (`OP_SYS_INFO(0)`), clamped to `>= 1`.
pub fn available_parallelism() -> usize {
    with_vcore_sys(|sys, vc| {
        let ud = vc.alloc_ud();
        match sys.submit_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: ud,
            args: [0, 0, 0, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result > 0 => cqe.result as usize,
            _ => 1,
        }
    })
    .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_api_without_runtime_is_safe() {
        assert_eq!(available_parallelism(), 1);
        assert!(matches!(spawn(|| 42u32), Err(Error::NotAvailable(_))));
    }
}
