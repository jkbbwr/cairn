use alloc::boxed::Box;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use cairn_abi::{CapId, PAGE_SIZE, Sqe, cap_rights, enter_flags, errno, opcode};
use cairn_rt::ring_enter;

use crate::error::{Error, Result};
use crate::rt::{try_with_runtime, with_runtime};

/// Dedicated stack size per spawned VCore thread (64 KiB = 16 pages).
const THREAD_STACK_PAGES: u64 = 16;
const THREAD_STACK_BYTES: u64 = THREAD_STACK_PAGES * (PAGE_SIZE as u64);

struct ThreadShared<T> {
    done: AtomicBool,
    result: UnsafeCell<Option<T>>,
}

// SAFETY: The spawned VCore writes `result` once before publishing `done = true` with
// `Ordering::Release`. `JoinHandle::join` reads `result` only after observing `done == true`
// with `Ordering::Acquire` and `Arc::strong_count == 1`.
unsafe impl<T: Send> Sync for ThreadShared<T> {}

struct ThreadStart<F, T> {
    func: F,
    shared: Arc<ThreadShared<T>>,
}

extern "C" fn thread_trampoline<F, T>(arg0: usize) -> !
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    // SAFETY: `spawn` allocated `ThreadStart` via `Box::into_raw` and passed it once in `arg0`.
    let start = unsafe { Box::from_raw(arg0 as *mut ThreadStart<F, T>) };
    let ThreadStart { func, shared } = *start;
    let val = func();
    // SAFETY: Exclusive single write prior to releasing `done = true`.
    unsafe {
        *shared.result.get() = Some(val);
    }
    shared.done.store(true, Ordering::Release);
    drop(shared);
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

/// Handle to a spawned SMP VCore thread, allowing the caller to wait for completion and
/// reclaim its dedicated stack and VCore capability.
pub struct JoinHandle<T> {
    vcore_cap: CapId,
    stack_mem_cap: CapId,
    stack_va: u64,
    shared: Arc<ThreadShared<T>>,
}

impl<T: Send + 'static> JoinHandle<T> {
    /// Wait for the spawned VCore to finish, reclaim its stack and VCore capability, and
    /// return its computed value `T`.
    pub fn join(self) -> Result<T> {
        // Wait outside `GLOBAL_RT` so the worker thread can call `cairn::std::*` safely.
        while !self.shared.done.load(Ordering::Acquire)
            || Arc::strong_count(&self.shared) > 1
        {
            yield_now();
        }

        let vcore_cap = self.vcore_cap;
        let stack_mem_cap = self.stack_mem_cap;
        let stack_va = self.stack_va;

        let _ = try_with_runtime(|rt| {
            let ud = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_VCORE_STOP,
                cap_or_grant: vcore_cap.raw(),
                user_data: ud,
                ..Sqe::default()
            });
            let ud = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_REVOKE,
                cap_or_grant: vcore_cap.raw(),
                user_data: ud,
                ..Sqe::default()
            });
            let ud = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: ud,
                args: [stack_va, THREAD_STACK_BYTES, 0, 0],
                ..Sqe::default()
            });
            let ud = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_REVOKE,
                cap_or_grant: stack_mem_cap.raw(),
                user_data: ud,
                ..Sqe::default()
            });
            Ok(())
        });

        // SAFETY: `done == true` (Acquire) and `Arc::strong_count == 1`, so we have
        // exclusive access to `self.shared.result`.
        let val = unsafe { (*self.shared.result.get()).take() };
        val.ok_or(Error::Errno(errno::ERR_INVAL))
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
    try_with_runtime(|rt| {
        // 1. Allocate 64 KiB (16 pages) backing memory billed to SELF_QUOTA.
        let ud = rt.alloc_ud();
        let alloc_cqe = rt
            .sys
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
        let ud = rt.alloc_ud();
        let map_res = rt
            .sys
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
                let ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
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
                let ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
                return Err(e);
            }
        };

        let shared = Arc::new(ThreadShared {
            done: AtomicBool::new(false),
            result: UnsafeCell::new(None),
        });
        let start_ptr = Box::into_raw(Box::new(ThreadStart {
            func: f,
            shared: Arc::clone(&shared),
        }));

        // 3. Create & schedule the new VCore on SELF_DOMAIN with `start_ptr` in `arg0`.
        let ud = rt.alloc_ud();
        let vcore_res = rt
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_VCORE_CREATE,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: ud,
                args: [
                    thread_trampoline::<F, T> as *const () as usize as u64,
                    stack_va.wrapping_add(THREAD_STACK_BYTES),
                    start_ptr as usize as u64,
                    0,
                ],
                ..Sqe::default()
            })
            .map_err(Error::Errno);

        let vcore_cap = match vcore_res {
            Ok(cqe) if cqe.result >= 0 => CapId(cqe.result as u32),
            Ok(cqe) => {
                // SAFETY: VCore creation failed so ownership of `start_ptr` never transferred.
                unsafe {
                    drop(Box::from_raw(start_ptr));
                }
                let ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_MEM_UNMAP,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: ud,
                    args: [stack_va, THREAD_STACK_BYTES, 0, 0],
                    ..Sqe::default()
                });
                let ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
                return Err(Error::Errno(cqe.result));
            }
            Err(e) => {
                // SAFETY: VCore creation failed so ownership of `start_ptr` never transferred.
                unsafe {
                    drop(Box::from_raw(start_ptr));
                }
                let ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_MEM_UNMAP,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: ud,
                    args: [stack_va, THREAD_STACK_BYTES, 0, 0],
                    ..Sqe::default()
                });
                let ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
                return Err(e);
            }
        };

        Ok(JoinHandle {
            vcore_cap,
            stack_mem_cap,
            stack_va,
            shared,
        })
    })
}

/// Cooperatively yield the calling VCore's remaining time slice to the Ring-0 scheduler.
#[inline]
pub fn yield_now() {
    let _ = ring_enter(enter_flags::YIELD, 0, 0);
}

/// Return the number of online CPU cores reported by Ring-0 (`OP_SYS_INFO(0)`), clamped to `>= 1`.
pub fn available_parallelism() -> usize {
    with_runtime(|rt| {
        let ud = rt.alloc_ud();
        match rt.sys.submit_sync(Sqe {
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
