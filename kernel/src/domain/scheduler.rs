//! SMP VCore scheduling, dedicated `SQPOLL` core loop, timer/IRQ polling,
//! lock-free idle fast-path dispatch, and userspace-kernel register context transfer.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use cairn_abi::kmsg::cpu_role;
use cairn_abi::{
    CapId, Cqe, PAGE_SIZE, Sqe, SyscallTrapFrame, TrustTier, cqe_flags, enter_flags, errno,
    flight_event, futex_op, opcode, sqe_flags, trap_arch,
};
use cairn_core::flight::emit_flight;

use crate::arch::MAX_CPUS;
use crate::arch::user::{self, UserContext, UserExit};
use crate::arch::vspace::VSpace;
use crate::boot;
use crate::hw;
use crate::mm::frame::{self, PhysAddr};
use crate::sqpoll;

use super::state::{
    CONSOLE_OWNED_BY_USER, CORE_IDLE_DOMAIN, CORE_STATES, CPU_RUNQUEUES, DomainMemLock,
    EARLIEST_DMA_DRAIN_DEADLINE_NS, EARLIEST_ESCROW_EXPIRY_NS, GLOBAL_DOORBELL_WAIT_ANY_COUNT,
    GLOBAL_IRQ_WAIT_ANY_COUNT, GLOBAL_PENDING_WAIT_ANY_COUNT, GLOBAL_QSBR_EPOCH,
    GLOBAL_RUNNABLE_COUNT, HAS_CONSOLE_WAITERS, IDLE_SCHED_CORES, IPC_STATE, IRQ_STATE,
    LAST_HOUSEKEEP_NS, PENDING_QSBR_RECLAIM, PENDING_WAIT_DEADLINES, Ring0WriterGuard, SCHED,
    SCHED_READY,
    SCHED_WAKE_SEQ, SHUTDOWN_PARKED_CPUS, SQPOLL_SLEEPING, SYSTEM_SHUTTING_DOWN, TIMER_STATE,
    VCORE_FAST_DEAD, VCORE_FAST_PARKED, VCORE_FAST_RUNNABLE, VCoreFastState, VCoreSchedHandle,
    decrement_global_runnable, domain_meta, register_futex_deadline, register_vcore_deadline,
    sync_escrow_expiry_deadline,
};

/// Off-hot-path external IRQ / DMA housekeeping cadence (2 ms).
const HOUSEKEEP_CADENCE_NS: u64 = 2_000_000;
/// Timeslice quantum for `User` / `Untrusted` VCores before mandatory rotation (4 ms).
const USER_SLICE_NS: u64 = 4_000_000;
/// Timeslice quantum for `Kernel` / `System` VCores before fair rotation (8 ms).
const SYSTEM_SLICE_NS: u64 = 8_000_000;

/// Count of live domains with `SQPOLL` enabled.
///
/// While `0`, Core 1 adaptively participates in `smp_vcore_scheduler_loop` so no physical
/// core sits idle when no domain uses `SQPOLL`. As soon as any domain enables `SQPOLL`
/// (`SQPOLL_DOMAIN_COUNT > 0`), Core 1 immediately transitions to dedicated `SQPOLL` mode.
pub(super) static SQPOLL_DOMAIN_COUNT: AtomicU32 = AtomicU32::new(0);

#[inline]
pub(super) fn sqpoll_mode_active() -> bool {
    SQPOLL_DOMAIN_COUNT.load(Ordering::Acquire) > 0 || sqpoll::active_count() > 0
}

/// Called when a domain enables `SQPOLL` via `OP_SQPOLL_ENABLE`.
#[inline]
pub(super) fn on_sqpoll_domain_enabled() {
    SQPOLL_DOMAIN_COUNT.fetch_add(1, Ordering::AcqRel);
    wake_sqpoll_core();
}

/// Called during domain teardown if the tearing-down domain had `SQPOLL` enabled.
#[inline]
pub(super) fn on_sqpoll_domain_disabled() {
    let mut cur = SQPOLL_DOMAIN_COUNT.load(Ordering::Acquire);
    while cur > 0 {
        match SQPOLL_DOMAIN_COUNT.compare_exchange_weak(
            cur,
            cur - 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(prev) => {
                if prev == 1 {
                    wake_sqpoll_core();
                }
                return;
            }
            Err(actual) => cur = actual,
        }
    }
}

/// Parks this CPU permanently in an interrupt-masked halt loop when graceful system shutdown
/// or reboot has been initiated via `OP_SYSTEM_SHUTDOWN`.
#[inline]
fn park_if_shutting_down() {
    if SYSTEM_SHUTTING_DOWN.load(Ordering::Acquire) {
        crate::arch::disable_interrupts();
        SHUTDOWN_PARKED_CPUS.fetch_add(1, Ordering::AcqRel);
        loop {
            crate::arch::wait_for_interrupt();
        }
    }
}
use super::{
    CONSOLE_WRITE_FLAG_INLINE, DEFAULT_ESCROW_TTL_NS, DOMAIN_STATE_RUNNING, FutexWaiter, IrqWatch,
    KernelRuntime, MAX_ANON_RANGES, MAX_CONSOLE_RX_BUF, MAX_FUTEX_WAITERS, MAX_PENDING_WAIT_ANY,
    MAX_USER_VA_END, PendingWaitAny, RESERVED_CTRL_CQ_HEADROOM, SQPOLL_IDLE_TIMEOUT_NS,
    SYS_PROD_VA, VCORE_WAKE_WATCH_IDX, VCoreState, VSpaceToken, WaitSource,
    complete_system_ring_wait_any_lockfree, enqueue_and_wake_slot,
    migrate_sqpoll_cpu_runqueue_lockfree, refresh_system_telemetry_if_due_lockfree,
    try_handle_demand_zero_fault, validate_user_va_range, wake_vcore_sched_if_parked,
};
use cairn_rt::USER_BOOTSTRAP_VA;

/// Handle to the currently picked VCore owned by a scheduler CPU loop.
pub(super) struct PickedVCore {
    dom_idx: usize,
    vcore_idx: usize,
    dom_id: u32,
    tier: TrustTier,
    vspace_token: VSpaceToken,
    dom_mem: Arc<DomainMemLock>,
    vcore_fast: Option<Arc<VCoreFastState>>,
    sched: Arc<VCoreSchedHandle>,
}

impl PickedVCore {
    #[inline]
    fn from_handle(sched: Arc<VCoreSchedHandle>) -> Self {
        Self {
            dom_idx: sched.dom_idx,
            vcore_idx: sched.vcore_idx,
            dom_id: sched.dom_id,
            tier: sched.tier,
            vspace_token: sched.vspace_token,
            dom_mem: Arc::clone(&sched.dom_mem),
            vcore_fast: sched.vcore_fast.clone(),
            sched,
        }
    }
}

/// Outcome of a single SQE attempted on the zero-`SCHED` syscall fast path.
enum FastSqeResult {
    /// SQE completed with zero `SCHED` lock acquisition and produced an immediate CQE.
    Completed(Cqe),
    /// Async SQE (`OP_TIMER_ARM`, `OP_WAIT_ANY(SELF_SYSTEM_RING)`, `OP_FUTEX(WAIT)`) armed
    /// with zero `SCHED` lock acquisition; advance SQ without pushing an immediate CQE.
    Deferred,
    /// SQE (doorbell ring) completed and committed, but target has a complex `OP_WAIT_ANY`
    /// or transitioned to SQPOLL; wake/poll target under `SCHED` before resuming.
    CompletedNeedWake {
        cqe: Cqe,
        target_domain_id: u32,
        target_vcore: usize,
        watch_idx: u32,
        watch_gen: u64,
        watch_cqe_pushed: bool,
    },
    /// SQE requires Level 1 `SCHED` (leave unpopped on the SQ for `drain_system_sq`).
    FallbackToSched,
}

/// Post-Dekker wakeup target captured by the zero-`SCHED` doorbell fast path.
type FastWakeTarget = (u32, usize, u32, u64, bool);

/// Outcome of attempting to handle an entire `UserExit::RingEnter` without Level 1 `SCHED`.
enum FastEnterOutcome {
    /// Entire `RingEnter` (all submitted SQEs + `WAIT` readiness) completed with zero `SCHED`
    /// lock acquisition, zero `VSpace` switch, and zero FPU flush; caller resumes directly.
    Resumed,
    /// All submitted SQEs completed, and `WAIT` deadline already expired (`ERR_TIMEOUT`).
    TimedOut,
    /// All submitted SQEs completed, and `WAIT` needs to park this VCore cleanly without `SCHED`.
    NeedPark { min_complete: u64, deadline_ns: u64 },
    /// Must enter Level 1 `SCHED` (for remaining slow SQEs or complex post-Dekker wake).
    Fallthrough {
        wake_target: Option<FastWakeTarget>,
    },
}

/// Attempts to execute a single System SQE completely without acquiring Level 1 [`SCHED`].
///
/// Lock hierarchy strictly respected:
/// - Level 0 atomics (`DOMAIN_META`, `GLOBAL_DOORBELL_WAIT_ANY_COUNT`, `ActiveBitmap`)
/// - Level 2 (`dom_mem.lock()` OR `VCoreSchedHandle::lock()`, NEVER nested with each other)
/// - Level 3 strict leaf locks (`IPC_STATE`, `CPU_RUNQUEUES`, or `VCoreFastState::sys_ring`,
///   never nested; caller's own `sys_ring` lock is NOT held while this function runs).
fn try_fast_execute_sqe(
    dom_mem: &Arc<DomainMemLock>,
    caller_sched: &Arc<VCoreSchedHandle>,
    caller_fast: &VCoreFastState,
    local_ctx: &mut UserContext,
    sqe: Sqe,
) -> FastSqeResult {
    match sqe.opcode {
        opcode::OP_NOP => {
            if let Some(meta) = domain_meta(dom_mem.domain_id) {
                meta.last_nop_user_data
                    .store(sqe.user_data, Ordering::Release);
            }
            FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::OK, 0))
        }

        opcode::OP_RANDOM => {
            if (sqe.flags & sqe_flags::RANDOM_INLINE) != 0 {
                let val = crate::rng::next_u64();
                return FastSqeResult::Completed(Cqe {
                    user_data: sqe.user_data,
                    result: 8,
                    flags: 0,
                    aux32: 0,
                    aux64: val,
                });
            }
            if sqe.len == 0 {
                return FastSqeResult::Completed(Cqe::simple(sqe.user_data, 0, 0));
            }
            let mem = dom_mem.lock();
            if mem.dead || mem.slab_pa.is_null() {
                return FastSqeResult::Completed(Cqe::simple(
                    sqe.user_data,
                    errno::ERR_REVOKED,
                    0,
                ));
            }
            let offset = match mem.slab_meta.validate_range(
                sqe.slab_gen,
                sqe.slot_idx,
                sqe.slab_offset,
                sqe.len,
            ) {
                Ok(off) => off,
                Err(e) => return FastSqeResult::Completed(Cqe::simple(sqe.user_data, e, 0)),
            };
            let ptr = unsafe { frame::phys_to_virt(mem.slab_pa).add(offset) };
            let dst = unsafe { core::slice::from_raw_parts_mut(ptr, sqe.len as usize) };
            crate::rng::fill_bytes(dst);
            FastSqeResult::Completed(Cqe::simple(sqe.user_data, sqe.len as i64, 0))
        }

        opcode::OP_SYS_INFO => {
            crate::vdso::update_fallback_mono(crate::arch::monotonic_ns());
            let (total_frames, free_frames) = frame::stats();
            let cqe = match sqe.args[0] {
                0 => Cqe {
                    user_data: sqe.user_data,
                    result: crate::arch::online_cpu_count() as i64,
                    flags: 0,
                    aux32: 0,
                    aux64: total_frames as u64,
                },
                1 => Cqe {
                    user_data: sqe.user_data,
                    result: free_frames as i64,
                    flags: 0,
                    aux32: 0,
                    aux64: sqpoll::total_serviced(),
                },
                2 => Cqe {
                    user_data: sqe.user_data,
                    result: dom_mem.domain_timestamp_ns() as i64,
                    flags: 0,
                    aux32: dom_mem.trust_tier as u32,
                    aux64: hw::iommu::active_kind() as u64,
                },
                3 => {
                    let cmdline = boot::init_cmdline();
                    let boot_mode = if cmdline.contains("gui") {
                        3
                    } else if cmdline.contains("shell") {
                        1
                    } else if cmdline.contains("bench") {
                        2
                    } else {
                        0
                    };
                    let now = dom_mem.domain_timestamp_ns();
                    Cqe {
                        user_data: sqe.user_data,
                        result: boot_mode,
                        flags: 0,
                        aux32: hw::iommu::active_kind(),
                        aux64: now,
                    }
                }
                4 => {
                    let unix_secs = hw::rtc::read_wall_clock_unix_secs();
                    crate::vdso::update_wall_clock(unix_secs, crate::arch::monotonic_ns());
                    Cqe {
                        user_data: sqe.user_data,
                        result: errno::OK,
                        flags: 0,
                        aux32: 0,
                        aux64: unix_secs,
                    }
                }
                _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
            };
            FastSqeResult::Completed(cqe)
        }

        opcode::OP_CONSOLE_WRITE => {
            if dom_mem.trust_tier > TrustTier::System {
                return FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
            }
            if sqe.flags == CONSOLE_WRITE_FLAG_INLINE {
                let len = (sqe.len as usize).min(24);
                let mut buf = [0u8; 24];
                buf[0..8].copy_from_slice(&sqe.args[0].to_le_bytes());
                buf[8..16].copy_from_slice(&sqe.args[1].to_le_bytes());
                buf[16..24].copy_from_slice(&sqe.args[2].to_le_bytes());
                for &b in &buf[..len] {
                    if b == b'\n' {
                        crate::arch::console_write_byte(b'\r');
                    }
                    crate::arch::console_write_byte(b);
                }
                return FastSqeResult::Completed(Cqe::simple(sqe.user_data, len as i64, 0));
            }
            let total_len = sqe.len as usize;
            let mut copied = 0usize;
            let mut chunk = [0u8; 256];
            while copied < total_len {
                let step = (total_len - copied).min(chunk.len());
                {
                    let mem = dom_mem.lock();
                    if mem.dead || mem.slab_pa.is_null() {
                        return FastSqeResult::Completed(Cqe::simple(
                            sqe.user_data,
                            errno::ERR_REVOKED,
                            0,
                        ));
                    }
                    let offset = match mem.slab_meta.validate_range(
                        sqe.slab_gen,
                        sqe.slot_idx,
                        sqe.slab_offset,
                        sqe.len,
                    ) {
                        Ok(off) => off,
                        Err(e) => {
                            return FastSqeResult::Completed(Cqe::simple(sqe.user_data, e, 0));
                        }
                    };
                    let ptr = unsafe { frame::phys_to_virt(mem.slab_pa).add(offset + copied) };
                    unsafe {
                        core::ptr::copy_nonoverlapping(ptr, chunk.as_mut_ptr(), step);
                    }
                }
                for &b in &chunk[..step] {
                    if b == b'\n' {
                        crate::arch::console_write_byte(b'\r');
                    }
                    crate::arch::console_write_byte(b);
                }
                copied += step;
            }
            FastSqeResult::Completed(Cqe::simple(sqe.user_data, sqe.len as i64, 0))
        }

        opcode::OP_ANON_RANGE_ADD => {
            if CapId(sqe.cap_or_grant) != CapId::SELF_DOMAIN {
                return FastSqeResult::FallbackToSched;
            }
            let start_va = sqe.args[0];
            let len = sqe.args[1];
            if (len & 0xFFF) != 0 {
                return FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
            }
            if let Err(e) = validate_user_va_range(start_va, len) {
                return FastSqeResult::Completed(Cqe::simple(sqe.user_data, e, 0));
            }
            let end_va = start_va + len;
            let sys_end = SYS_PROD_VA + (3 * PAGE_SIZE) as u64;
            let boot_va = USER_BOOTSTRAP_VA as u64;
            let boot_end = boot_va + PAGE_SIZE as u64;
            if (start_va < sys_end && end_va > SYS_PROD_VA)
                || (start_va < boot_end && end_va > boot_va)
            {
                return FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0));
            }
            let mut mem = dom_mem.lock();
            if mem.dead || mem.page_tables_freed {
                return FastSqeResult::FallbackToSched;
            }
            if mem.anon_ranges.len() >= MAX_ANON_RANGES {
                return FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0));
            }
            mem.anon_ranges.push((start_va, end_va));
            FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::OK, 0))
        }

        opcode::OP_TIMER_ARM => {
            let now = crate::arch::monotonic_ns();
            let deadline = if (sqe.flags & 1) != 0 {
                now.saturating_add(sqe.args[0])
            } else {
                sqe.args[0]
            };
            if now >= deadline {
                caller_sched.lock().timer_deadline_ns = None;
                caller_fast.pending_timer.store(false, Ordering::SeqCst);
                return FastSqeResult::Completed(Cqe {
                    user_data: sqe.user_data,
                    result: errno::OK,
                    flags: 0,
                    aux32: 0,
                    aux64: dom_mem.domain_timestamp_ns(),
                });
            }
            caller_fast.clear_pending_wakeup();
            caller_sched.lock().timer_deadline_ns = Some((deadline, sqe.user_data));
            caller_fast.pending_timer.store(true, Ordering::SeqCst);
            register_vcore_deadline(deadline, caller_sched);
            FastSqeResult::Deferred
        }

        opcode::OP_IRQ_ACK => {
            let Some(hw_irq) = dom_mem.lookup_irq_cap(sqe.cap_or_grant) else {
                return FastSqeResult::FallbackToSched;
            };
            IRQ_STATE.lock().pending_irqs.retain(|&irq| irq != hw_irq);
            crate::arch::unmask_external_irq(hw_irq);
            FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::OK, 0))
        }

        opcode::OP_VCORE_SET_TLS => {
            let tls_base = sqe.args[0];
            if tls_base > MAX_USER_VA_END {
                return FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
            }
            local_ctx.set_tls(tls_base);
            caller_sched.lock().ctx.set_tls(tls_base);
            FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::OK, 0))
        }

        opcode::OP_VCORE_WAKE => {
            let target_vcore = sqe.args[0] as usize;
            let Some(target_sched) = dom_mem.lookup_vcore_handle(target_vcore) else {
                return FastSqeResult::FallbackToSched;
            };
            let Some(ref target_fast) = target_sched.vcore_fast else {
                return FastSqeResult::FallbackToSched;
            };
            if target_fast.state.load(Ordering::Acquire) == VCORE_FAST_DEAD {
                return FastSqeResult::FallbackToSched;
            }
            let _ring0_guard = if target_vcore == 0 {
                match Ring0WriterGuard::try_enter(dom_mem.domain_id) {
                    Some(g) => Some(g),
                    None => return FastSqeResult::FallbackToSched,
                }
            } else {
                None
            };
            let transitioned = target_fast
                .active_bitmap()
                .mark_active(VCORE_WAKE_WATCH_IDX as usize);
            target_fast.signal_wakeup(VCORE_WAKE_WATCH_IDX);
            let mut watch_cqe_pushed = false;
            if transitioned || target_fast.pending_wait_any_count.load(Ordering::Acquire) > 0 {
                let mut ring = target_fast.lock_ring();
                if ring.consumer.cq_free_slots() > RESERVED_CTRL_CQ_HEADROOM {
                    let watch_cqe =
                        Cqe::watch(VCORE_WAKE_WATCH_IDX as u64, errno::OK, 0, 0, 0);
                    let _ = ring.consumer.push_cqe(watch_cqe);
                    ring.consumer.flush_cq();
                    watch_cqe_pushed = true;
                }
            }
            fence(Ordering::SeqCst);
            let mut all_waits_resolved = true;
            if target_fast.pending_wait_any_count.load(Ordering::Acquire) > 0 {
                all_waits_resolved = complete_system_ring_wait_any_lockfree(&target_sched);
            }
            fence(Ordering::SeqCst);
            if target_fast.state.load(Ordering::Acquire) == VCORE_FAST_PARKED {
                let _ = wake_vcore_sched_if_parked(&target_sched);
            }
            let cqe = Cqe::simple(sqe.user_data, errno::OK, 0);
            if all_waits_resolved {
                FastSqeResult::Completed(cqe)
            } else {
                FastSqeResult::CompletedNeedWake {
                    cqe,
                    target_domain_id: dom_mem.domain_id,
                    target_vcore,
                    watch_idx: VCORE_WAKE_WATCH_IDX,
                    watch_gen: 0,
                    watch_cqe_pushed,
                }
            }
        }

        opcode::OP_WAIT_ANY => {
            // Fast path for the universal Cairn idle-park pattern:
            // `OP_WAIT_ANY([SELF_SYSTEM_RING, INVALID, INVALID], timeout_ns)` when kernel
            // console RX polling is not required for this VCore.
            if sqe.args[0] == CapId::SELF_SYSTEM_RING.raw() as u64
                && sqe.args[1] == CapId::INVALID.raw() as u64
                && sqe.args[2] == CapId::INVALID.raw() as u64
                && (caller_sched.vcore_idx > 0
                    || dom_mem.trust_tier > TrustTier::System
                    || CONSOLE_OWNED_BY_USER.load(Ordering::Acquire))
            {
                if caller_fast.unread_cqes() > 0 {
                    return FastSqeResult::Completed(Cqe::simple(sqe.user_data, 1, 0));
                }
                let timeout_ns = sqe.args[3];
                if timeout_ns == 0 {
                    return FastSqeResult::Completed(Cqe::simple(
                        sqe.user_data,
                        errno::ERR_AGAIN,
                        0,
                    ));
                }
                let deadline_ns = crate::arch::monotonic_ns().saturating_add(timeout_ns);
                caller_fast.clear_pending_wakeup();
                let mut ready_now = false;
                let mut busy = false;
                {
                    let mut st = caller_sched.lock();
                    if st.pending_wait_any.len() >= MAX_PENDING_WAIT_ANY {
                        busy = true;
                    } else {
                        st.pending_wait_any.push(PendingWaitAny {
                            user_data: sqe.user_data,
                            caps: [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                            sources: [WaitSource::SystemRing, WaitSource::None, WaitSource::None],
                            deadline_ns,
                        });
                        let new_len = st.pending_wait_any.len() as u32;
                        GLOBAL_PENDING_WAIT_ANY_COUNT.fetch_add(1, Ordering::SeqCst);
                        caller_fast
                            .pending_wait_any_count
                            .store(new_len, Ordering::SeqCst);
                        // Dekker re-check after publishing `pending_wait_any_count` (`SeqCst`).
                        if caller_fast.unread_cqes() > 0 {
                            let _ = st.pending_wait_any.pop();
                            GLOBAL_PENDING_WAIT_ANY_COUNT.fetch_sub(1, Ordering::AcqRel);
                            caller_fast
                                .pending_wait_any_count
                                .store(st.pending_wait_any.len() as u32, Ordering::Release);
                            ready_now = true;
                        }
                    }
                }
                if busy {
                    return FastSqeResult::Completed(Cqe::simple(
                        sqe.user_data,
                        errno::ERR_BUSY,
                        0,
                    ));
                }
                if ready_now {
                    return FastSqeResult::Completed(Cqe::simple(sqe.user_data, 1, 0));
                }
                register_vcore_deadline(deadline_ns, caller_sched);
                return FastSqeResult::Deferred;
            }
            FastSqeResult::FallbackToSched
        }

        opcode::OP_FUTEX => {
            let uaddr = sqe.args[0];
            let op = sqe.args[1];
            let val = sqe.args[2];
            let timeout_ns = sqe.args[3];
            if uaddr < PAGE_SIZE as u64
                || (uaddr & 3) != 0
                || uaddr.checked_add(4).is_none_or(|e| e > MAX_USER_VA_END)
            {
                return FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
            }
            match op {
                futex_op::WAKE => {
                    let max_wake = val.min(MAX_FUTEX_WAITERS as u64) as usize;
                    // Dekker StoreLoad barrier pairing with `OP_FUTEX(WAIT)`'s `SeqCst`
                    // waiter-count publication before loading `*uaddr`.
                    fence(Ordering::SeqCst);
                    if max_wake == 0 || dom_mem.futex_waiter_count() == 0 {
                        return FastSqeResult::Completed(Cqe::simple(sqe.user_data, 0, 0));
                    }
                    let _ring0_guard = Ring0WriterGuard::try_enter(dom_mem.domain_id);
                    let dom_sqpoll = _ring0_guard.is_none();
                    let mut woken_waiters: Vec<FutexWaiter> = Vec::new();
                    let mut need_sched_fallback = false;
                    {
                        let mut mem = dom_mem.lock();
                        if dom_sqpoll
                            && mem
                                .futex_waiters
                                .iter()
                                .any(|w| w.uaddr == uaddr && w.vcore_idx == 0)
                        {
                            // VCore 0's SystemRing is owned by Core 1 SQPOLL: bail out BEFORE
                            // removing any waiter so Level 1 `SCHED` delivers the wake cleanly.
                            need_sched_fallback = true;
                        } else {
                            let mut i = 0usize;
                            while i < mem.futex_waiters.len() && woken_waiters.len() < max_wake {
                                if mem.futex_waiters[i].uaddr == uaddr {
                                    woken_waiters.push(mem.futex_waiters.remove(i));
                                } else {
                                    i += 1;
                                }
                            }
                            if !woken_waiters.is_empty() {
                                dom_mem.sync_futex_waiter_count(mem.futex_waiters.len());
                            }
                        }
                    }
                    if need_sched_fallback {
                        return FastSqeResult::FallbackToSched;
                    }
                    let woken = woken_waiters.len() as i64;
                    for w in woken_waiters {
                        if w.sched.dom_mem.is_dead() {
                            continue;
                        }
                        if let Some(ref wf) = w.sched.vcore_fast {
                            if wf.state.load(Ordering::Acquire) == VCORE_FAST_DEAD {
                                continue;
                            }
                            {
                                let mut ring = wf.lock_ring();
                                let _ = ring
                                    .consumer
                                    .push_cqe(Cqe::simple(w.user_data, errno::OK, 0));
                                ring.consumer.flush_cq();
                            }
                            if w.vcore_idx != caller_sched.vcore_idx {
                                let _ = wake_vcore_sched_if_parked(&w.sched);
                            }
                        }
                    }
                    FastSqeResult::Completed(Cqe::simple(sqe.user_data, woken, 0))
                }
                futex_op::WAIT => {
                    let expected = val as u32;
                    {
                        let mut mem = dom_mem.lock();
                        if mem.dead || mem.page_tables_freed {
                            return FastSqeResult::Completed(Cqe::simple(
                                sqe.user_data,
                                errno::ERR_REVOKED,
                                0,
                            ));
                        }
                        let Some(pa) = mem.vspace.translate(uaddr) else {
                            return FastSqeResult::Completed(Cqe::simple(
                                sqe.user_data,
                                errno::ERR_INVAL,
                                0,
                            ));
                        };
                        if !frame::is_usable_ram(pa.align_down()) {
                            return FastSqeResult::Completed(Cqe::simple(
                                sqe.user_data,
                                errno::ERR_PERM,
                                0,
                            ));
                        }
                        if mem.futex_waiters.len() >= MAX_FUTEX_WAITERS {
                            return FastSqeResult::Completed(Cqe::simple(
                                sqe.user_data,
                                errno::ERR_BUSY,
                                0,
                            ));
                        }
                        let prev_len = mem.futex_waiters.len();
                        dom_mem.sync_futex_waiter_count(prev_len + 1);
                        fence(Ordering::SeqCst);
                        let atomic_ptr = frame::phys_to_virt(pa) as *const AtomicU32;
                        let current = unsafe { (*atomic_ptr).load(Ordering::Acquire) };
                        if current != expected {
                            dom_mem.sync_futex_waiter_count(prev_len);
                            return FastSqeResult::Completed(Cqe::simple(
                                sqe.user_data,
                                errno::ERR_AGAIN,
                                0,
                            ));
                        }
                        let deadline_ns = if timeout_ns > 0 {
                            crate::arch::monotonic_ns().saturating_add(timeout_ns)
                        } else {
                            0
                        };
                        mem.futex_waiters.push(FutexWaiter {
                            vcore_idx: caller_sched.vcore_idx,
                            uaddr,
                            user_data: sqe.user_data,
                            deadline_ns,
                            sched: Arc::clone(caller_sched),
                        });
                        drop(mem);
                        if deadline_ns > 0 {
                            register_futex_deadline(deadline_ns, dom_mem);
                        }
                    }
                    caller_fast.clear_pending_wakeup();
                    FastSqeResult::Deferred
                }
                _ => FastSqeResult::Completed(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)),
            }
        }

        opcode::OP_DOORBELL_RING => {
            if GLOBAL_DOORBELL_WAIT_ANY_COUNT.load(Ordering::Acquire) > 0 {
                return FastSqeResult::FallbackToSched;
            }
            let Some(db_id) = dom_mem.lookup_doorbell_cap(sqe.cap_or_grant) else {
                return FastSqeResult::FallbackToSched;
            };
            let (target_dom_id, target_vcore, watch_idx, watch_gen, target_fast, target_sched) = {
                let mut ipc = IPC_STATE.lock();
                let Some(target) = ipc.doorbells.get_mut(db_id) else {
                    return FastSqeResult::FallbackToSched;
                };
                let Some(tf) = target.target_fast.as_ref() else {
                    return FastSqeResult::FallbackToSched;
                };
                let Some(ts) = target.target_sched.as_ref() else {
                    return FastSqeResult::FallbackToSched;
                };
                if tf.state.load(Ordering::Acquire) == VCORE_FAST_DEAD
                    || domain_meta(target.target_domain_id)
                        .is_none_or(|m| m.sqpoll_enabled.load(Ordering::Acquire))
                {
                    return FastSqeResult::FallbackToSched;
                }
                target.pending_signals = target.pending_signals.saturating_add(1);
                (
                    target.target_domain_id,
                    target.target_vcore,
                    target.watch_idx,
                    target.watch_gen,
                    Arc::clone(tf),
                    Arc::clone(ts),
                )
            };

            if let Some(meta) = domain_meta(target_dom_id) {
                meta.doorbell_seq.fetch_add(1, Ordering::Release);
            }
            let transitioned = target_fast.active_bitmap().mark_active(watch_idx as usize);
            target_fast.signal_wakeup(watch_idx);
            let mut watch_cqe_pushed = false;
            if transitioned || target_fast.pending_wait_any_count.load(Ordering::Acquire) > 0 {
                let mut ring = target_fast.lock_ring();
                // Re-check `sqpoll_enabled` while holding `target_fast.lock_ring()` so a
                // concurrent `OP_SQPOLL_ENABLE` + `sqpoll::register_ring` on another CPU can
                // never race with our CQ write.
                let sqpoll_now = domain_meta(target_dom_id)
                    .is_none_or(|m| m.sqpoll_enabled.load(Ordering::SeqCst));
                if !sqpoll_now && ring.consumer.cq_free_slots() > RESERVED_CTRL_CQ_HEADROOM {
                    let watch_cqe = Cqe::watch(
                        watch_idx as u64,
                        errno::OK,
                        cqe_flags::MORE,
                        watch_idx / 64,
                        watch_gen,
                    );
                    let _ = ring.consumer.push_cqe(watch_cqe);
                    ring.consumer.flush_cq();
                    watch_cqe_pushed = true;
                }
            }

            // Dekker SeqCst post-check: complete any pure `SystemRing` `OP_WAIT_ANY` and wake
            // any `Parked` target VCore directly via Level 2 `target_sched` without `SCHED`.
            fence(Ordering::SeqCst);
            let mut all_waits_resolved = true;
            if target_fast.pending_wait_any_count.load(Ordering::Acquire) > 0 {
                all_waits_resolved = complete_system_ring_wait_any_lockfree(&target_sched);
            }
            fence(Ordering::SeqCst);
            if target_fast.state.load(Ordering::Acquire) == VCORE_FAST_PARKED {
                let _ = wake_vcore_sched_if_parked(&target_sched);
            }

            let still_fast = all_waits_resolved
                && domain_meta(target_dom_id)
                    .is_some_and(|m| !m.sqpoll_enabled.load(Ordering::Acquire))
                && GLOBAL_DOORBELL_WAIT_ANY_COUNT.load(Ordering::Acquire) == 0;

            let cqe = Cqe::simple(sqe.user_data, errno::OK, 0);
            if still_fast {
                FastSqeResult::Completed(cqe)
            } else {
                FastSqeResult::CompletedNeedWake {
                    cqe,
                    target_domain_id: target_dom_id,
                    target_vcore: target_vcore as usize,
                    watch_idx,
                    watch_gen,
                    watch_cqe_pushed,
                }
            }
        }

        _ => FastSqeResult::FallbackToSched,
    }
}

/// Zero-`SCHED` fast-path `RingEnter` dispatcher.
///
/// Drains eligible SQEs from `vcore_fast` and checks `enter_flags::WAIT` completion
/// without acquiring Level 1 [`SCHED`], switching `VSpace`, or flushing FPU/SIMD state.
#[allow(clippy::too_many_arguments)]
fn try_fast_ring_enter(
    dom_mem: &Arc<DomainMemLock>,
    caller_sched: &Arc<VCoreSchedHandle>,
    vcore_fast: &VCoreFastState,
    local_ctx: &mut UserContext,
    flags: u64,
    min_complete: u64,
    deadline_ns: u64,
    now_ns: u64,
) -> FastEnterOutcome {
    struct FastEnterGuard<'a>(&'a VCoreFastState);
    impl Drop for FastEnterGuard<'_> {
        #[inline]
        fn drop(&mut self) {
            self.0.in_fast_ring_enter.store(false, Ordering::Release);
        }
    }

    let dom_id = dom_mem.domain_id;
    vcore_fast.in_fast_ring_enter.store(true, Ordering::SeqCst);
    let _enter_guard = FastEnterGuard(vcore_fast);
    if domain_meta(dom_id).is_none_or(|m| m.sqpoll_enabled.load(Ordering::SeqCst)) {
        return FastEnterOutcome::Fallthrough { wake_target: None };
    }

    let ts = dom_mem.coarsen_timestamp_ns(now_ns);
    let mut drained = false;
    let mut hit_slow = false;
    let mut wake_target: Option<FastWakeTarget> = None;
    let mut sqe_count = 0u64;
    let mut flight_buf = [cairn_abi::FlightRecord {
        timestamp_ns: 0,
        event_kind: 0,
        domain_id: 0,
        aux32: 0,
        arg0: 0,
        arg1: 0,
    }; 32];
    let mut flight_len = 0usize;

    #[inline]
    fn push_flight_rec(
        dom_mem: &DomainMemLock,
        buf: &mut [cairn_abi::FlightRecord; 32],
        len: &mut usize,
        rec: cairn_abi::FlightRecord,
    ) {
        if *len == buf.len() {
            dom_mem.flight_page().record_batch(&buf[..*len]);
            *len = 0;
        }
        buf[*len] = rec;
        *len += 1;
    }

    if (flags & enter_flags::SUBMIT) != 0 {
        let meta = domain_meta(dom_id);
        loop {
            let next_sqe = {
                let mut ring = vcore_fast.lock_ring();
                if meta.is_none_or(|m| m.sqpoll_enabled.load(Ordering::Acquire)) {
                    hit_slow = true;
                    break;
                }
                // Pure Level-0 burst fast path: drain consecutive `OP_NOP` SQEs under a
                // single `vcore_fast.lock_ring()` acquisition (cuts 65 ring locks -> 1).
                let mut last_nop_ud: Option<u64> = None;
                let mut next_non_nop = None;
                while let Some(sqe) = ring.consumer.peek_sqe() {
                    if sqe.opcode == opcode::OP_NOP {
                        drained = true;
                        ring.consumer.advance_sq();
                        let _ = ring
                            .consumer
                            .push_cqe(Cqe::simple(sqe.user_data, errno::OK, 0));
                        last_nop_ud = Some(sqe.user_data);
                        sqe_count += 1;
                        push_flight_rec(
                            dom_mem,
                            &mut flight_buf,
                            &mut flight_len,
                            cairn_abi::FlightRecord {
                                timestamp_ns: ts,
                                event_kind: flight_event::SQE_EXEC,
                                domain_id: dom_id as u16,
                                aux32: opcode::OP_NOP as u32,
                                arg0: sqe.user_data,
                                arg1: errno::OK as u64,
                            },
                        );
                    } else {
                        next_non_nop = Some(sqe);
                        break;
                    }
                }
                if let Some(ud) = last_nop_ud {
                    if let Some(m) = meta {
                        m.last_nop_user_data.store(ud, Ordering::Relaxed);
                    }
                }
                if next_non_nop.is_none() && drained {
                    ring.consumer.commit_sq();
                    ring.consumer.flush_cq();
                    drained = false;
                }
                next_non_nop
            };
            let Some(sqe) = next_sqe else {
                break;
            };
            let op = sqe.opcode;
            let ud = sqe.user_data;
            match try_fast_execute_sqe(dom_mem, caller_sched, vcore_fast, local_ctx, sqe) {
                FastSqeResult::Completed(cqe) => {
                    drained = true;
                    {
                        let mut ring = vcore_fast.lock_ring();
                        ring.consumer.advance_sq();
                        let _ = ring.consumer.push_cqe(cqe);
                    }
                    sqe_count += 1;
                    push_flight_rec(
                        dom_mem,
                        &mut flight_buf,
                        &mut flight_len,
                        cairn_abi::FlightRecord {
                            timestamp_ns: ts,
                            event_kind: flight_event::SQE_EXEC,
                            domain_id: dom_id as u16,
                            aux32: op as u32,
                            arg0: ud,
                            arg1: cqe.result as u64,
                        },
                    );
                }
                FastSqeResult::Deferred => {
                    drained = true;
                    {
                        let mut ring = vcore_fast.lock_ring();
                        ring.consumer.advance_sq();
                    }
                    sqe_count += 1;
                    push_flight_rec(
                        dom_mem,
                        &mut flight_buf,
                        &mut flight_len,
                        cairn_abi::FlightRecord {
                            timestamp_ns: ts,
                            event_kind: flight_event::SQE_EXEC,
                            domain_id: dom_id as u16,
                            aux32: op as u32,
                            arg0: ud,
                            arg1: 0,
                        },
                    );
                }
                FastSqeResult::CompletedNeedWake {
                    cqe,
                    target_domain_id,
                    target_vcore,
                    watch_idx,
                    watch_gen,
                    watch_cqe_pushed,
                } => {
                    drained = true;
                    {
                        let mut ring = vcore_fast.lock_ring();
                        ring.consumer.advance_sq();
                        let _ = ring.consumer.push_cqe(cqe);
                    }
                    sqe_count += 1;
                    push_flight_rec(
                        dom_mem,
                        &mut flight_buf,
                        &mut flight_len,
                        cairn_abi::FlightRecord {
                            timestamp_ns: ts,
                            event_kind: flight_event::SQE_EXEC,
                            domain_id: dom_id as u16,
                            aux32: op as u32,
                            arg0: ud,
                            arg1: cqe.result as u64,
                        },
                    );
                    wake_target = Some((
                        target_domain_id,
                        target_vcore,
                        watch_idx,
                        watch_gen,
                        watch_cqe_pushed,
                    ));
                    hit_slow = true;
                    break;
                }
                FastSqeResult::FallbackToSched => {
                    hit_slow = true;
                    break;
                }
            }
        }
        if drained {
            let mut ring = vcore_fast.lock_ring();
            ring.consumer.commit_sq();
            ring.consumer.flush_cq();
        }
        if sqe_count > 0 {
            dom_mem
                .telemetry()
                .sqes_processed
                .fetch_add(sqe_count, Ordering::Relaxed);
            if let Some(m) = meta {
                m.sqes_processed.fetch_add(sqe_count, Ordering::Relaxed);
            }
        }
    }

    if hit_slow {
        if flight_len > 0 {
            dom_mem.flight_page().record_batch(&flight_buf[..flight_len]);
        }
        return FastEnterOutcome::Fallthrough { wake_target };
    }

    if (flags & enter_flags::WAIT) != 0 {
        let ready = vcore_fast.unread_cqes() as u64;
        let has_pending_wait = vcore_fast.pending_wait_any_count.load(Ordering::Acquire) > 0
            || vcore_fast.pending_timer.load(Ordering::Acquire)
            || dom_mem.futex_waiter_count() > 0;
        let signal_pending = vcore_fast.pending_wakeup.swap(false, Ordering::AcqRel);
        let bm_pending = signal_pending
            || (!has_pending_wait
                && vcore_fast
                    .active_bitmap()
                    .any_pending(vcore_fast.watch_word_limit()));
        if ready < min_complete && !bm_pending {
            if deadline_ns > 0 && now_ns >= deadline_ns {
                dom_mem
                    .telemetry()
                    .ring_enters
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(meta) = domain_meta(dom_id) {
                    meta.ring_enters.fetch_add(1, Ordering::Relaxed);
                }
                push_flight_rec(
                    dom_mem,
                    &mut flight_buf,
                    &mut flight_len,
                    cairn_abi::FlightRecord {
                        timestamp_ns: ts,
                        event_kind: flight_event::RING_ENTER,
                        domain_id: dom_id as u16,
                        aux32: flags as u32,
                        arg0: min_complete,
                        arg1: deadline_ns,
                    },
                );
                dom_mem.flight_page().record_batch(&flight_buf[..flight_len]);
                return FastEnterOutcome::TimedOut;
            }
            if flight_len > 0 {
                dom_mem.flight_page().record_batch(&flight_buf[..flight_len]);
            }
            return FastEnterOutcome::NeedPark {
                min_complete,
                deadline_ns,
            };
        }
    }

    // Entire `RingEnter` completed without acquiring `SCHED`.
    dom_mem
        .telemetry()
        .ring_enters
        .fetch_add(1, Ordering::Relaxed);
    if let Some(meta) = domain_meta(dom_id) {
        meta.ring_enters.fetch_add(1, Ordering::Relaxed);
    }
    push_flight_rec(
        dom_mem,
        &mut flight_buf,
        &mut flight_len,
        cairn_abi::FlightRecord {
            timestamp_ns: ts,
            event_kind: flight_event::RING_ENTER,
            domain_id: dom_id as u16,
            aux32: flags as u32,
            arg0: min_complete,
            arg1: deadline_ns,
        },
    );
    dom_mem.flight_page().record_batch(&flight_buf[..flight_len]);
    FastEnterOutcome::Resumed
}

/// Result of the lock-free pre-check executed by idle scheduler cores before acquiring `SCHED`.
enum IdleWakeReason {
    WakePending,
    Runnable,
    Deadline,
    ExternalIrq(u32),
    ConsoleByte(u8),
    QsbrReclaim,
}

/// Wakes Core 1 via Dekker-safe flags + IPI whether it is parked in `SQPOLL` sleep,
/// parked in scheduler idle `WFI`/`HLT`, or executing a VCore in adaptive scheduler mode.
#[inline]
pub(super) fn wake_sqpoll_core() {
    if MAX_CPUS > 1 {
        CORE_STATES[1].wake_pending.store(true, Ordering::Release);
        CORE_STATES[1].need_resched.store(true, Ordering::Release);
    }
    fence(Ordering::SeqCst);
    let was_sleeping = SQPOLL_SLEEPING.swap(false, Ordering::AcqRel);
    let was_idle =
        (IDLE_SCHED_CORES.fetch_and(!(1u64 << 1), Ordering::AcqRel) & (1u64 << 1)) != 0;
    let running_vcore =
        MAX_CPUS > 1 && CORE_STATES[1].running_domain.load(Ordering::Acquire) != CORE_IDLE_DOMAIN;
    if was_sleeping || was_idle || running_vcore {
        crate::arch::send_ipi(1);
    }
}

/// Lock-free wake of a single sleeping scheduler core (if any) without bumping runnable counts.
#[inline]
pub(super) fn nudge_idle_scheduler_core_if_sleeping(exclude_cpu: u32) -> bool {
    nudge_idle_scheduler_core_prefer_if_sleeping(exclude_cpu, None)
}

static NEXT_IDLE_WAKE_CPU: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[inline]
pub(super) fn nudge_idle_scheduler_core_prefer_if_sleeping(
    exclude_cpu: u32,
    prefer_cpu: Option<u32>,
) -> bool {
    let exclude_bit = if (exclude_cpu as usize) < MAX_CPUS {
        1u64 << exclude_cpu
    } else {
        0
    };
    let mask = IDLE_SCHED_CORES.load(Ordering::Acquire) & !exclude_bit;
    if mask != 0 {
        let target = if let Some(pref) = prefer_cpu
            && (pref as usize) < MAX_CPUS
            && (mask & (1u64 << pref)) != 0
        {
            pref
        } else {
            // Round-robin across idle SMP cores to spread periodic wakeups evenly.
            let start = (NEXT_IDLE_WAKE_CPU.fetch_add(1, Ordering::Relaxed) as usize) % MAX_CPUS;
            let upper = mask >> start;
            if upper != 0 {
                (start as u32) + upper.trailing_zeros()
            } else {
                mask.trailing_zeros()
            }
        };
        if (target as usize) < MAX_CPUS {
            CORE_STATES[target as usize]
                .wake_pending
                .store(true, Ordering::Release);
        }
        IDLE_SCHED_CORES.fetch_and(!(1u64 << target), Ordering::AcqRel);
        crate::arch::send_ipi(target);
        true
    } else {
        false
    }
}

/// Lock-free pre-check executed by idle scheduler cores BEFORE grabbing `SCHED.lock()`.
///
/// Eliminates spinlock ping-pong across idle SMP cores on periodic timer ticks while
/// preserving instant wakeup for runnable VCores, targeted IPIs, expired timers/`OP_WAIT_ANY`
/// deadlines, external IRQs, interactive console input, and pending QSBR frame reclamation.
#[inline]
fn check_lockfree_work(cpu_idx: usize) -> Option<IdleWakeReason> {
    if cpu_idx == 1 && sqpoll_mode_active() {
        return Some(IdleWakeReason::WakePending);
    }
    if CORE_STATES[cpu_idx].wake_pending.swap(false, Ordering::AcqRel) {
        return Some(IdleWakeReason::WakePending);
    }
    if CORE_STATES[cpu_idx].local_runnable_hint.load(Ordering::Acquire) > 0
        || GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) > 0
    {
        return Some(IdleWakeReason::Runnable);
    }
    let deadline = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
    if deadline != u64::MAX && crate::arch::monotonic_ns() >= deadline {
        return Some(IdleWakeReason::Deadline);
    }
    if let Some(hw_irq) = crate::arch::pop_pending_external_irq() {
        return Some(IdleWakeReason::ExternalIrq(hw_irq));
    }
    if cpu_idx == 0 && HAS_CONSOLE_WAITERS.load(Ordering::Acquire) {
        if let Some(byte) = crate::arch::console_read_byte() {
            return Some(IdleWakeReason::ConsoleByte(byte));
        }
    }
    if cpu_idx == 0 && PENDING_QSBR_RECLAIM.load(Ordering::Acquire) {
        return Some(IdleWakeReason::QsbrReclaim);
    }
    None
}

/// Dekker re-check executed immediately after publishing `IDLE_SCHED_CORES` bit and `SeqCst`
/// fence. Avoids spinning against a preferred-core nudge by checking `seen_wake_seq` instead
/// of raw `GLOBAL_RUNNABLE_COUNT` when `check_global_runnable` is `false`.
#[inline]
fn check_dekker_before_sleep(
    cpu_idx: usize,
    seen_wake_seq: u64,
    check_global_runnable: bool,
) -> Option<IdleWakeReason> {
    if cpu_idx == 1 && sqpoll_mode_active() {
        return Some(IdleWakeReason::WakePending);
    }
    if CORE_STATES[cpu_idx].wake_pending.swap(false, Ordering::AcqRel) {
        return Some(IdleWakeReason::WakePending);
    }
    if CORE_STATES[cpu_idx].local_runnable_hint.load(Ordering::Acquire) > 0
        || SCHED_WAKE_SEQ.load(Ordering::Acquire) != seen_wake_seq
        || (check_global_runnable && GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) > 0)
    {
        return Some(IdleWakeReason::Runnable);
    }
    let deadline = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
    if deadline != u64::MAX && crate::arch::monotonic_ns() >= deadline {
        return Some(IdleWakeReason::Deadline);
    }
    if let Some(hw_irq) = crate::arch::pop_pending_external_irq() {
        return Some(IdleWakeReason::ExternalIrq(hw_irq));
    }
    if cpu_idx == 0 && HAS_CONSOLE_WAITERS.load(Ordering::Acquire) {
        if let Some(byte) = crate::arch::console_read_byte() {
            return Some(IdleWakeReason::ConsoleByte(byte));
        }
    }
    None
}

/// Zero-`SCHED` hardware external IRQ delivery.
///
/// Records `hw_irq` in Level 3 [`IRQ_STATE`], delivers watch CQEs + `ActiveBitmap` bits +
/// `OP_WAIT_ANY(SELF_SYSTEM_RING)` completions + parked-VCore wakeups directly through
/// Level 2 [`VCoreSchedHandle`] and Level 3 [`VCoreFastState::sys_ring`].
///
/// Returns `Ok(true)` if completely handled with zero `SCHED` lock acquisition,
/// `Ok(false)` if watch CQEs were delivered but a complex `OP_WAIT_ANY` (e.g. direct
/// `WaitSource::Irq`) requires Level 1 `SCHED` `poll_all_wait_any()`, or `Err(hw_irq)` if a
/// target watcher has `SQPOLL` enabled and must be delivered under `SCHED`.
fn deliver_external_irq_lockfree(hw_irq: u32) -> Result<bool, u32> {
    let watchers: Vec<IrqWatch> = {
        let mut irq_state = IRQ_STATE.lock();
        if !irq_state.pending_irqs.contains(&hw_irq) {
            irq_state.pending_irqs.push(hw_irq);
        }
        irq_state
            .watches
            .iter()
            .filter(|w| w.hw_irq == hw_irq)
            .cloned()
            .collect()
    };

    // Acquire VCore 0 SQPOLL writer guards for ALL live watchers upfront so we never
    // partially deliver an IRQ to some watchers and then bail out to `SCHED` (duplicating CQEs).
    let mut guards: Vec<Option<Ring0WriterGuard>> = Vec::with_capacity(watchers.len());
    for w in &watchers {
        if !w.target_sched.dom_mem.is_dead()
            && w.target_fast.state.load(Ordering::Acquire) != VCORE_FAST_DEAD
        {
            match Ring0WriterGuard::try_enter(w.domain_id) {
                Some(g) => guards.push(Some(g)),
                None => return Err(hw_irq),
            }
        } else {
            guards.push(None);
        }
    }

    let mut all_resolved = true;
    for (w, _guard) in watchers.into_iter().zip(guards.into_iter()) {
        if w.target_sched.dom_mem.is_dead()
            || w.target_fast.state.load(Ordering::Acquire) == VCORE_FAST_DEAD
        {
            continue;
        }
        w.target_fast
            .active_bitmap()
            .mark_active(w.watch_idx as usize);
        w.target_fast.signal_wakeup(w.watch_idx);
        {
            let mut ring = w.target_fast.lock_ring();
            let cqe = Cqe::watch(
                w.user_data,
                hw_irq as i64,
                cqe_flags::MORE,
                w.watch_idx / 64,
                w.watch_gen,
            );
            let _ = ring.consumer.push_cqe(cqe);
            ring.consumer.flush_cq();
        }
        fence(Ordering::SeqCst);
        if w.target_fast.pending_wait_any_count.load(Ordering::Acquire) > 0
            && !complete_system_ring_wait_any_lockfree(&w.target_sched)
        {
            all_resolved = false;
        }
        fence(Ordering::SeqCst);
        if w.target_fast.state.load(Ordering::Acquire) == VCORE_FAST_PARKED {
            let _ = wake_vcore_sched_if_parked(&w.target_sched);
        }
    }

    Ok(all_resolved && GLOBAL_IRQ_WAIT_ANY_COUNT.load(Ordering::Acquire) == 0)
}

/// Drains all queued hardware external IRQs without acquiring Level 1 [`SCHED`].
///
/// Returns `(fully_handled, deferred_sqpoll_irq)`:
/// - `fully_handled == true`: zero `SCHED` work required.
/// - `fully_handled == false`: caller must run `rt.poll_all_wait_any()` (and deliver
///   `deferred_sqpoll_irq` if `Some`) under `SCHED.lock()`.
fn drain_external_irqs_lockfree() -> (bool, Option<u32>) {
    let mut fully_handled = true;
    while let Some(hw_irq) = crate::arch::pop_pending_external_irq() {
        match deliver_external_irq_lockfree(hw_irq) {
            Ok(true) => {}
            Ok(false) => fully_handled = false,
            Err(sqpoll_irq) => return (false, Some(sqpoll_irq)),
        }
    }
    (fully_handled, None)
}

/// Zero-`SCHED` tickless timer, `OP_WAIT_ANY`, `Parked`, and `OP_FUTEX` deadline expiration.
///
/// Lock order strictly respected:
/// 1. Level 3 [`TIMER_STATE`] -> drain expired handles & recompute `PENDING_WAIT_DEADLINES` -> DROP.
/// 2. Level 2 `VCoreSchedHandle` / `DomainMemLock` -> clear expired entries -> DROP.
/// 3. Level 3 `VCoreFastState::sys_ring` / `CPU_RUNQUEUES` / `TIMER_STATE` (re-arm) -> DROP.
///
/// Returns `true` if ALL expired deadlines were resolved without Level 1 [`SCHED`]; returns
/// `false` only if an IOMMU DMA drain, escrow grant TTL, `WaitSource::OtherDomain` wait, or
/// `SQPOLL`-enabled timer expired and needs Level 1 `SCHED`.
fn poll_timers_and_deadlines_lockfree(now_ns: u64) -> bool {
    let (exp_vcores, exp_futexes) = TIMER_STATE.lock().drain_expired(now_ns);
    let mut need_sched = now_ns >= EARLIEST_DMA_DRAIN_DEADLINE_NS.load(Ordering::Acquire)
        || now_ns >= EARLIEST_ESCROW_EXPIRY_NS.load(Ordering::Acquire);

    for handle in exp_vcores {
        if handle.dom_mem.is_dead() {
            continue;
        }
        let _ring0_guard = if handle.vcore_idx == 0 {
            Ring0WriterGuard::try_enter(handle.dom_id)
        } else {
            None
        };
        let sqpoll_now = handle.vcore_idx == 0 && _ring0_guard.is_none();

        let mut rearm_dl: u64 = u64::MAX;
        let mut expired_timer_ud: Option<u64> = None;
        let mut expired_waits: Vec<Cqe> = Vec::new();
        let mut park_timed_out = false;
        let mut need_enqueue_park = false;

        {
            let mut st = handle.lock();
            if st.dead {
                continue;
            }
            if let Some((dl, ud)) = st.timer_deadline_ns {
                if now_ns >= dl {
                    if sqpoll_now {
                        need_sched = true;
                    } else {
                        st.timer_deadline_ns = None;
                        if let Some(ref vf) = handle.vcore_fast {
                            vf.pending_timer.store(false, Ordering::SeqCst);
                        }
                        expired_timer_ud = Some(ud);
                    }
                } else {
                    rearm_dl = rearm_dl.min(dl);
                }
            }

            if !st.pending_wait_any.is_empty() {
                let mut removed_total = 0u32;
                let mut removed_db = 0u32;
                let mut removed_irq = 0u32;
                let mut i = 0usize;
                while i < st.pending_wait_any.len() {
                    let w = st.pending_wait_any[i];
                    if w.deadline_ns > 0 && now_ns >= w.deadline_ns {
                        let has_other_domain = w
                            .sources
                            .iter()
                            .any(|s| matches!(s, WaitSource::OtherDomain(_)));
                        if has_other_domain || sqpoll_now {
                            need_sched = true;
                            i += 1;
                            continue;
                        }
                        if expired_waits.len() < MAX_PENDING_WAIT_ANY {
                            st.pending_wait_any.remove(i);
                            removed_total += 1;
                            if w.sources.iter().any(|s| {
                                matches!(s, WaitSource::Doorbell(_) | WaitSource::CapEndpoint(_))
                            }) {
                                removed_db += 1;
                            }
                            if w.sources.iter().any(|s| matches!(s, WaitSource::Irq(_))) {
                                removed_irq += 1;
                            }
                            expired_waits.push(Cqe::simple(w.user_data, errno::ERR_TIMEOUT, 0));
                            continue;
                        }
                    } else if w.deadline_ns > 0 {
                        rearm_dl = rearm_dl.min(w.deadline_ns);
                    }
                    i += 1;
                }
                if removed_total > 0 {
                    let rem_len = st.pending_wait_any.len() as u32;
                    GLOBAL_PENDING_WAIT_ANY_COUNT.fetch_sub(removed_total, Ordering::AcqRel);
                    if removed_db > 0 {
                        GLOBAL_DOORBELL_WAIT_ANY_COUNT.fetch_sub(removed_db, Ordering::AcqRel);
                    }
                    if removed_irq > 0 {
                        GLOBAL_IRQ_WAIT_ANY_COUNT.fetch_sub(removed_irq, Ordering::AcqRel);
                    }
                    if let Some(ref vf) = handle.vcore_fast {
                        vf.pending_wait_any_count.store(rem_len, Ordering::Release);
                    }
                }
            }

            if let VCoreState::Parked { deadline_ns, .. } = st.state {
                if deadline_ns > 0 {
                    if now_ns >= deadline_ns {
                        st.state = VCoreState::Runnable;
                        if let Some(ref vf) = handle.vcore_fast {
                            vf.state.store(VCORE_FAST_RUNNABLE, Ordering::SeqCst);
                        }
                        st.ctx.set_return(errno::ERR_TIMEOUT);
                        park_timed_out = true;
                        need_enqueue_park = st.running_on.is_none() && st.queued_on.is_none();
                    } else {
                        rearm_dl = rearm_dl.min(deadline_ns);
                    }
                }
            }
        }

        if expired_timer_ud.is_some() || !expired_waits.is_empty() {
            if let Some(ref vf) = handle.vcore_fast {
                if vf.state.load(Ordering::Acquire) != VCORE_FAST_DEAD {
                    {
                        let mut ring = vf.lock_ring();
                        if let Some(ud) = expired_timer_ud {
                            let ts = handle.dom_mem.domain_timestamp_ns();
                            let _ = ring.consumer.push_cqe(Cqe {
                                user_data: ud,
                                result: errno::OK,
                                flags: 0,
                                aux32: 0,
                                aux64: ts,
                            });
                        }
                        for cqe in &expired_waits {
                            let _ = ring.consumer.push_cqe(*cqe);
                        }
                        ring.consumer.flush_cq();
                    }
                    if expired_timer_ud.is_some()
                        && vf.pending_wait_any_count.load(Ordering::Acquire) > 0
                        && !complete_system_ring_wait_any_lockfree(&handle)
                    {
                        need_sched = true;
                    }
                }
            }
            let _ = wake_vcore_sched_if_parked(&handle);
        }

        if park_timed_out {
            if let Some(meta) = domain_meta(handle.dom_id) {
                let _ = meta.state.compare_exchange(
                    super::DOMAIN_STATE_PARKED as u8,
                    DOMAIN_STATE_RUNNING as u8,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
            }
            if need_enqueue_park {
                enqueue_and_wake_slot(&handle);
            }
        }

        if rearm_dl != u64::MAX && !handle.dom_mem.is_dead() {
            register_vcore_deadline(rearm_dl, &handle);
        }
    }

    for dom_mem in exp_futexes {
        if dom_mem.is_dead() {
            continue;
        }
        let _ring0_guard = Ring0WriterGuard::try_enter(dom_mem.domain_id);
        let dom_sqpoll = _ring0_guard.is_none();
        let mut expired_waiters: Vec<FutexWaiter> = Vec::new();
        let mut rearm_dl: u64 = u64::MAX;
        {
            let mut mem = dom_mem.lock();
            if mem.dead {
                continue;
            }
            let mut i = 0usize;
            while i < mem.futex_waiters.len() {
                let dl = mem.futex_waiters[i].deadline_ns;
                if dl > 0 && now_ns >= dl {
                    if dom_sqpoll && mem.futex_waiters[i].vcore_idx == 0 {
                        // Never touch VCore 0's SystemRing while Core 1 SQPOLL owns it;
                        // leave waiter in place for Level 1 `SCHED` `poll_domain_futex_timeouts`.
                        need_sched = true;
                        i += 1;
                    } else {
                        expired_waiters.push(mem.futex_waiters.remove(i));
                    }
                } else {
                    if dl > 0 {
                        rearm_dl = rearm_dl.min(dl);
                    }
                    i += 1;
                }
            }
            if !expired_waiters.is_empty() {
                dom_mem.sync_futex_waiter_count(mem.futex_waiters.len());
            }
        }
        if !expired_waiters.is_empty() {
            for w in expired_waiters {
                if w.sched.dom_mem.is_dead() {
                    continue;
                }
                if let Some(ref wf) = w.sched.vcore_fast {
                    if wf.state.load(Ordering::Acquire) == VCORE_FAST_DEAD {
                        continue;
                    }
                    {
                        let mut ring = wf.lock_ring();
                        let _ = ring
                            .consumer
                            .push_cqe(Cqe::simple(w.user_data, errno::ERR_TIMEOUT, 0));
                        ring.consumer.flush_cq();
                    }
                    let _ = wake_vcore_sched_if_parked(&w.sched);
                }
            }
        }
        if rearm_dl != u64::MAX && !dom_mem.is_dead() {
            register_futex_deadline(rearm_dl, &dom_mem);
        }
    }

    !need_sched
}

impl KernelRuntime {
    pub(super) fn deliver_external_irq(&mut self, hw_irq: u32) -> bool {
        let mut woke_any = false;
        let watchers: Vec<IrqWatch> = {
            let mut irq_state = IRQ_STATE.lock();
            if !irq_state.pending_irqs.contains(&hw_irq) {
                irq_state.pending_irqs.push(hw_irq);
            }
            irq_state
                .watches
                .iter()
                .filter(|w| w.hw_irq == hw_irq)
                .cloned()
                .collect()
        };
        for w in watchers {
            if let Some(tidx) = self.find_domain_idx(w.domain_id) {
                if self.domains[tidx].is_dead() {
                    continue;
                }
                let vidx = self.domains[tidx].resolve_live_vcore(w.vcore_idx as usize);
                if let Some(bm) = self.domains[tidx].vcores[vidx].active_bitmap() {
                    bm.mark_active(w.watch_idx as usize);
                }
                if let Some(sr) = self.domains[tidx].vcores[vidx].sys_ring.as_ref() {
                    sr.signal_wakeup(w.watch_idx);
                }
                let cqe = Cqe::watch(
                    w.user_data,
                    hw_irq as i64,
                    cqe_flags::MORE,
                    w.watch_idx / 64,
                    w.watch_gen,
                );
                self.push_system_cqe_vcore(tidx, vidx, cqe);
                woke_any = true;
            }
        }
        woke_any
    }

    pub(super) fn poll_external_irqs(&mut self) -> bool {
        let mut woke_any = false;
        let mut got_any_irq = false;
        while let Some(hw_irq) = crate::arch::pop_pending_external_irq() {
            got_any_irq = true;
            if self.deliver_external_irq(hw_irq) {
                woke_any = true;
            }
        }
        if got_any_irq && self.poll_all_wait_any() {
            woke_any = true;
        }
        woke_any
    }

    pub(super) fn poll_timers_and_deadlines(&mut self) {
        self.sched_hints_dirty = true;
        let now = crate::arch::monotonic_ns();
        let _ = self.escrow.purge_expired(now);
        if self.escrow.is_empty() {
            self.earliest_escrow_expiry_ns = u64::MAX;
            sync_escrow_expiry_deadline(u64::MAX);
        } else if now >= self.earliest_escrow_expiry_ns {
            self.earliest_escrow_expiry_ns = now.saturating_add(DEFAULT_ESCROW_TTL_NS);
            sync_escrow_expiry_deadline(self.earliest_escrow_expiry_ns);
        }
        for idx in 0..self.domains.len() {
            if self.domains[idx].is_dead() {
                continue;
            }
            let vcount = self.domains[idx].vcores.len();
            for vidx in 0..vcount {
                if self.domains[idx].vcores[vidx].state() == VCoreState::Dead {
                    continue;
                }
                if let Some(ud) = self.domains[idx].vcores[vidx].take_expired_timer(now) {
                    let ts = self.domain_timestamp_ns(idx);
                    let cqe = Cqe {
                        user_data: ud,
                        result: errno::OK,
                        flags: 0,
                        aux32: 0,
                        aux64: ts,
                    };
                    self.push_system_cqe_vcore(idx, vidx, cqe);
                }
                if self.domains[idx].vcores[vidx].has_pending_wait_any() {
                    let _ = self.poll_vcore_wait_any(idx, vidx, now);
                }
            }
            if self.domains[idx].futex_waiter_count() > 0 {
                let _ = self.poll_domain_futex_timeouts(idx, now);
            }
            let mut woke_timeout = false;
            let vcount = self.domains[idx].vcores.len();
            for vidx in 0..vcount {
                if let Some(need_enqueue) = self.domains[idx].vcores[vidx].try_timeout_parked(now) {
                    if need_enqueue {
                        self.enqueue_and_wake(idx, vidx);
                    }
                    woke_timeout = true;
                }
            }
            if woke_timeout {
                self.sync_domain_meta(idx);
            }
        }
    }

    /// Selects the next runnable, unowned VCore for `cpu_id` via the lock-free per-CPU
    /// runqueue + work-stealing picker (zero `SCHED` lock dependency), writing its context
    /// directly into `out_ctx` (zero stack `UserContext` copies).
    #[inline]
    pub(super) fn pick_next_vcore(
        &mut self,
        cpu_id: u32,
        out_ctx: &mut UserContext,
    ) -> Option<PickedVCore> {
        pick_next_vcore_lockfree(cpu_id, out_ctx)
    }
}

/// Pops the highest-priority (`Kernel < System < User < Untrusted`, FIFO within tier)
/// valid runnable, unowned [`VCoreSchedHandle`] from `CPU_RUNQUEUES[q_cpu]` without ever
/// acquiring Level 1 [`SCHED`].
///
/// Lock order is strictly respected:
/// 1. Acquire Level 3 `CPU_RUNQUEUES[q_cpu]` (`try_lock` for non-blocking remote stealing,
///    `lock` for local queue or fallback), inspect only immutable `entry.tier`, pop `Arc`,
///    and **DROP** Level 3.
/// 2. Acquire Level 2 `candidate.lock()` to verify `!dead && Runnable && running_on.is_none()
///    && queued_on == Some(q_cpu) && !dom_mem.is_dead()`, atomically claim `running_on = Some(cpu_id)`,
///    and copy `UserContext` directly into `out_ctx`.
fn pop_eligible_from_queue_lockfree<F>(
    q_cpu: usize,
    cpu_id: u32,
    use_try_lock: bool,
    require_smt_isolated: bool,
    is_smt_isolated: &F,
    out_ctx: &mut UserContext,
) -> Option<PickedVCore>
where
    F: Fn(TrustTier) -> bool,
{
    loop {
        let candidate = {
            let mut q = if use_try_lock {
                CPU_RUNQUEUES[q_cpu].try_lock()?
            } else {
                CPU_RUNQUEUES[q_cpu].lock()
            };
            let mut best_pos: Option<usize> = None;
            let mut best_prio: u8 = u8::MAX;
            for (pos, entry) in q.entries.iter().enumerate() {
                let tier = entry.tier;
                if !require_smt_isolated || is_smt_isolated(tier) {
                    let prio = tier as u8;
                    if prio < best_prio {
                        best_prio = prio;
                        best_pos = Some(pos);
                        if prio <= TrustTier::System as u8 {
                            // Fast path: Kernel/System FIFO hit, no need to scan further.
                            break;
                        }
                    }
                }
            }
            let chosen_pos = best_pos?;
            let handle = if chosen_pos == 0 {
                q.entries.pop_front()?
            } else {
                q.entries.remove(chosen_pos)?
            };
            CORE_STATES[q_cpu]
                .local_runnable_hint
                .store(q.entries.len() as u32, Ordering::Release);
            decrement_global_runnable(1);
            handle
        };

        // Level 3 queue lock is dropped before acquiring Level 2 `VCoreSchedHandle`.
        let mut st = candidate.lock();
        if st.dead
            || st.state != VCoreState::Runnable
            || st.running_on.is_some()
            || st.queued_on != Some(q_cpu)
            || candidate.dom_mem.is_dead()
        {
            if st.queued_on == Some(q_cpu) {
                st.queued_on = None;
            }
            drop(st);
            continue;
        }
        let cpu_idx = (cpu_id as usize).min(MAX_CPUS - 1);
        CORE_STATES[cpu_idx]
            .need_resched
            .store(false, Ordering::Release);
        st.queued_on = None;
        st.running_on = Some(cpu_id);
        st.last_cpu = Some(cpu_id);
        st.slice_used_ns = 0;
        out_ctx.clone_from(&st.ctx);
        CORE_STATES[cpu_idx].set_running(candidate.dom_id, candidate.tier);
        drop(st);
        return Some(PickedVCore::from_handle(candidate));
    }
}

/// Zero-`SCHED` per-CPU runqueue picker with cache-local pop, non-blocking `try_lock()`
/// busiest-first work-stealing, and starvation-free SMT-relaxed fallback.
pub(super) fn pick_next_vcore_lockfree(
    cpu_id: u32,
    out_ctx: &mut UserContext,
) -> Option<PickedVCore> {
    if GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }

    let cpu_idx = (cpu_id as usize).min(MAX_CPUS - 1);
    let sibling = cpu_idx ^ 1;
    let sibling_tier = CORE_STATES.get(sibling).and_then(|s| s.running_tier_opt());

    let is_smt_isolated = |tier: TrustTier| -> bool {
        if tier == TrustTier::Untrusted {
            sibling_tier.is_none_or(|t| t == TrustTier::Untrusted)
        } else {
            sibling_tier != Some(TrustTier::Untrusted)
        }
    };

    // Local runqueue pop (warm L1/L2 cache affinity) with SMT trust-tier isolation.
    if CORE_STATES[cpu_idx]
        .local_runnable_hint
        .load(Ordering::Acquire)
        > 0
    {
        if let Some(picked) = pop_eligible_from_queue_lockfree(
            cpu_idx,
            cpu_id,
            false,
            true,
            &is_smt_isolated,
            out_ctx,
        ) {
            return Some(picked);
        }
    }

    // Lock-free candidate discovery + busiest-first work-stealing:
    // first pass uses non-blocking `try_lock()` to avoid spin contention on hot remote
    // queues; second pass falls back to `lock()` if work still remains so no core idles.
    if GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) > 0 {
        let idle_mask = IDLE_SCHED_CORES.load(Ordering::Acquire);
        let mut candidates: [(usize, usize); MAX_CPUS] = [(0, 0); MAX_CPUS];
        let mut cand_count = 0usize;
        for c in 0..MAX_CPUS {
            if c == cpu_idx {
                continue;
            }
            let qlen = CORE_STATES[c].local_runnable_hint.load(Ordering::Acquire) as usize;
            if qlen == 0 {
                continue;
            }
            let busy_bonus = usize::from((idle_mask & (1u64 << c)) == 0);
            let score = (qlen << 1) | busy_bonus;
            candidates[cand_count] = (c, score);
            cand_count += 1;
        }
        for i in 1..cand_count {
            let key = candidates[i];
            let mut j = i;
            while j > 0 && candidates[j - 1].1 < key.1 {
                candidates[j] = candidates[j - 1];
                j -= 1;
            }
            candidates[j] = key;
        }
        for &(c, _) in &candidates[..cand_count] {
            if let Some(picked) = pop_eligible_from_queue_lockfree(
                c,
                cpu_id,
                true,
                true,
                &is_smt_isolated,
                out_ctx,
            ) {
                return Some(picked);
            }
        }
        if GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) > 0 {
            for &(c, _) in &candidates[..cand_count] {
                if let Some(picked) = pop_eligible_from_queue_lockfree(
                    c,
                    cpu_id,
                    false,
                    true,
                    &is_smt_isolated,
                    out_ctx,
                ) {
                    return Some(picked);
                }
            }
        }
    }

    // Starvation-free fallback if all queued VCores conflict with SMT sibling tier
    // (`cross_tier_barrier()` always runs on tier transitions).
    if GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) > 0 {
        if CORE_STATES[cpu_idx]
            .local_runnable_hint
            .load(Ordering::Acquire)
            > 0
        {
            if let Some(picked) = pop_eligible_from_queue_lockfree(
                cpu_idx,
                cpu_id,
                false,
                false,
                &is_smt_isolated,
                out_ctx,
            ) {
                return Some(picked);
            }
        }
        for c in 0..MAX_CPUS {
            if c == cpu_idx || CORE_STATES[c].local_runnable_hint.load(Ordering::Acquire) == 0 {
                continue;
            }
            if let Some(picked) = pop_eligible_from_queue_lockfree(
                c,
                cpu_id,
                false,
                false,
                &is_smt_isolated,
                out_ctx,
            ) {
                return Some(picked);
            }
        }
    }

    None
}

/// Entry point executed on secondary SMP cores (`cpu_id >= 1`).
///
/// - **Core 1** (`cpu_id == 1`): adaptive `SQPOLL` / VCore core. Participates in
///   `smp_vcore_scheduler_loop` whenever `SQPOLL_DOMAIN_COUNT == 0`, and immediately
///   switches into dedicated `SQPOLL` polling as soon as any domain enables `SQPOLL`.
/// - **Cores 2..N** (`cpu_id >= 2`): full SMP VCore scheduler cores executing runnable VCores
///   concurrently alongside Core 0 once `boot_root_supervisor` publishes `SCHED_READY`.
pub fn ap_main(cpu_id: u32) -> ! {
    let idx = (cpu_id as usize).min(MAX_CPUS - 1);
    if let Some(telem) = crate::kmsg::sys_telemetry() {
        telem.cpus[idx].online.store(1, Ordering::Release);
        let init_role = if cpu_id == 1 {
            cpu_role::SQPOLL
        } else {
            cpu_role::IDLE
        };
        telem.cpus[idx].role.store(init_role, Ordering::Release);
    }

    while !SCHED_READY.load(Ordering::Acquire) {
        park_if_shutting_down();
        fence(Ordering::SeqCst);
        CORE_STATES[idx].quiescent_epoch.store(
            GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
            Ordering::Release,
        );
        core::hint::spin_loop();
    }

    if cpu_id == 1 {
        loop {
            park_if_shutting_down();
            if sqpoll_mode_active() {
                sqpoll_core_loop_while_active(cpu_id);
            } else {
                smp_vcore_scheduler_loop_inner(cpu_id, true);
            }
        }
    }

    smp_vcore_scheduler_loop(cpu_id);
}

/// Dedicated `SQPOLL` loop executed on Core 1 while `SQPOLL_DOMAIN_COUNT > 0`,
/// with adaptive idle sleep. Returns cleanly back to `ap_main` when no domains remain
/// registered for `SQPOLL` so Core 1 can resume VCore scheduling.
fn sqpoll_core_loop_while_active(cpu_id: u32) {
    let cpu = crate::arch::current_cpu();
    let idx = (cpu_id as usize).min(MAX_CPUS - 1);
    if let Some(telem) = crate::kmsg::sys_telemetry() {
        telem.cpus[idx].online.store(1, Ordering::Release);
        telem.cpus[idx].role.store(cpu_role::SQPOLL, Ordering::Release);
        telem.cpus[idx].current_domain_id.store(0, Ordering::Relaxed);
    }

    crate::arch::enable_interrupts();
    let mut last_active_ns: u64 = crate::arch::monotonic_ns();

    loop {
        park_if_shutting_down();
        if !sqpoll_mode_active() {
            SQPOLL_SLEEPING.store(false, Ordering::Release);
            return;
        }

        let poll_start_ns = crate::arch::monotonic_ns();
        let serviced = sqpoll::poll_once();
        let now_ns = crate::arch::monotonic_ns();

        cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
        fence(Ordering::SeqCst);
        CORE_STATES[idx].quiescent_epoch.store(
            GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
            Ordering::Release,
        );

        // Lock-free cross-check: if a timer/wait deadline expired or runnable work is queued
        // while scheduler cores are sleeping, nudge one idle scheduler core without taking `SCHED`.
        let dl = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
        if (dl != u64::MAX && now_ns >= dl)
            || GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) > 0
        {
            nudge_idle_scheduler_core_if_sleeping(cpu_id);
        }

        let active_rings = sqpoll::active_count();
        if serviced > 0 {
            last_active_ns = now_ns;
        }

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            telem.cpus[idx].role.store(cpu_role::SQPOLL, Ordering::Relaxed);
            telem.cpus[idx].ipi_count.store(
                cpu.ipi_count.load(Ordering::Relaxed) as u64,
                Ordering::Relaxed,
            );
            telem
                .sqpoll_total_ops
                .store(sqpoll::total_serviced(), Ordering::Relaxed);
            if serviced > 0 {
                let busy_ns = now_ns.saturating_sub(poll_start_ns).max(1);
                telem.cpus[idx]
                    .sqpoll_ticks
                    .fetch_add(busy_ns, Ordering::Relaxed);
            }
        }

        if serviced > 0 {
            continue;
        }

        // Stay in active spin while at least one ring is registered and inside
        // the adaptive 5 ms idle grace window; otherwise enter Dekker-safe WFI/HLT sleep.
        let idle_elapsed = now_ns.saturating_sub(last_active_ns);
        if active_rings > 0 && last_active_ns != 0 && idle_elapsed < SQPOLL_IDLE_TIMEOUT_NS {
            let spin_start = crate::arch::monotonic_ns();
            core::hint::spin_loop();
            let spin_ns = crate::arch::monotonic_ns().saturating_sub(spin_start).max(1);
            if let Some(telem) = crate::kmsg::sys_telemetry() {
                telem.cpus[idx]
                    .sqpoll_ticks
                    .fetch_add(spin_ns, Ordering::Relaxed);
            }
            continue;
        }

        // Dekker sleep protocol: publish SQ_NOTIFY_ON_EMPTY + SQPOLL_SLEEPING, SeqCst fence,
        // and re-check both `CORE_STATES[idx].wake_pending` and active rings before parking.
        if active_rings > 0 {
            sqpoll::set_notify_on_empty(true);
            fence(Ordering::SeqCst);
            if sqpoll::poll_once() > 0 {
                last_active_ns = crate::arch::monotonic_ns();
                continue;
            }
        }

        // Re-publish QSBR quiescent epoch immediately before parking.
        fence(Ordering::SeqCst);
        CORE_STATES[idx].quiescent_epoch.store(
            GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
            Ordering::Release,
        );

        crate::arch::disable_interrupts();
        SQPOLL_SLEEPING.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        park_if_shutting_down();
        if !sqpoll_mode_active() {
            SQPOLL_SLEEPING.store(false, Ordering::Release);
            crate::arch::enable_interrupts();
            return;
        }
        if CORE_STATES[idx].wake_pending.swap(false, Ordering::AcqRel)
            || (active_rings > 0 && sqpoll::poll_once() > 0)
        {
            SQPOLL_SLEEPING.store(false, Ordering::Release);
            crate::arch::enable_interrupts();
            if sqpoll::active_count() > 0 {
                sqpoll::set_notify_on_empty(false);
                last_active_ns = crate::arch::monotonic_ns();
            }
            continue;
        }

        let sleep_start_ns = crate::arch::monotonic_ns();
        crate::arch::wait_for_interrupt_atomic();
        SQPOLL_SLEEPING.store(false, Ordering::Release);
        CORE_STATES[idx].wake_pending.store(false, Ordering::Relaxed);
        let sleep_ns = crate::arch::monotonic_ns()
            .saturating_sub(sleep_start_ns)
            .max(1);

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            telem.cpus[idx]
                .idle_ticks
                .fetch_add(sleep_ns, Ordering::Relaxed);
        }

        // If woken while rings are registered (e.g. OP_SQPOLL_ENABLE or SUBMIT kick),
        // grant a fresh 5 ms active polling window.
        if sqpoll::active_count() > 0 {
            sqpoll::set_notify_on_empty(false);
            last_active_ns = crate::arch::monotonic_ns();
        }
    }
}

/// True multi-core SMP VCore scheduler loop executed concurrently on Core 0 and Cores 2..N
/// (and adaptively on Core 1 whenever `SQPOLL_DOMAIN_COUNT == 0`).
pub(super) fn smp_vcore_scheduler_loop(cpu_id: u32) -> ! {
    smp_vcore_scheduler_loop_inner(cpu_id, false);
    unreachable!("non-stopping SMP VCore scheduler loop exited")
}

/// Shared SMP VCore scheduler loop. When `stop_on_sqpoll` is `true` (Core 1), yields back
/// to the caller immediately once any domain enables `SQPOLL`.
fn smp_vcore_scheduler_loop_inner(cpu_id: u32, stop_on_sqpoll: bool) {
    let cpu = crate::arch::current_cpu();
    let cpu_idx = (cpu_id as usize).min(MAX_CPUS - 1);
    let mut last_tier = TrustTier::System;

    if let Some(telem) = crate::kmsg::sys_telemetry() {
        telem.cpus[cpu_idx].online.store(1, Ordering::Release);
    }

    // Ensure IRQs are unmasked outside critical sections so AP/BSP cores service IPIs & timers.
    crate::arch::enable_interrupts();

    let mut picked: Option<PickedVCore> = None;
    let mut local_ctx = Box::new(UserContext::new(0, 0, 0));
    let mut next_ctx = Box::new(UserContext::new(0, 0, 0));
    let mut fpu_in_hw = false;
    let mut vspace_active = false;
    let mut fast_slice_ns: u64 = 0;
    let mut pending_wake: Option<IdleWakeReason> = None;

    loop {
        park_if_shutting_down();
        if picked.is_none() {
            // Never drop a destructively claimed `pending_wake` (Deadline / ExternalIrq) on
            // the Core 1 SQPOLL transition; drain it under `SCHED.lock()` first.
            if stop_on_sqpoll && sqpoll_mode_active() && pending_wake.is_none() {
                return;
            }
            let wake_reason = pending_wake.take().or_else(|| check_lockfree_work(cpu_idx));
            let Some(reason) = wake_reason else {
                // Fast lock-free idle park: no runnable work, no expired deadlines, no IRQs.
                if let Some(telem) = crate::kmsg::sys_telemetry() {
                    telem.cpus[cpu_idx].online.store(1, Ordering::Relaxed);
                    telem.cpus[cpu_idx]
                        .role
                        .store(cpu_role::IDLE, Ordering::Relaxed);
                    telem.cpus[cpu_idx]
                        .current_domain_id
                        .store(0, Ordering::Relaxed);
                    telem.cpus[cpu_idx].ipi_count.store(
                        cpu.ipi_count.load(Ordering::Relaxed) as u64,
                        Ordering::Relaxed,
                    );
                    if cpu_idx == 0 {
                        telem
                            .uptime_ns
                            .store(crate::arch::monotonic_ns(), Ordering::Relaxed);
                    }
                }
                cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
                CORE_STATES[cpu_idx].quiescent_epoch.store(
                    GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                    Ordering::Release,
                );
                let seen_seq = SCHED_WAKE_SEQ.load(Ordering::Acquire);
                crate::arch::disable_interrupts();
                IDLE_SCHED_CORES.fetch_or(1u64 << cpu_idx, Ordering::AcqRel);
                fence(Ordering::SeqCst);
                park_if_shutting_down();
                if let Some(r) = check_dekker_before_sleep(cpu_idx, seen_seq, true) {
                    IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
                    crate::arch::enable_interrupts();
                    pending_wake = Some(r);
                    continue;
                }
                let idle_start_ns = crate::arch::monotonic_ns();
                let next_deadline = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
                if next_deadline != u64::MAX {
                    crate::arch::arm_timer_deadline(idle_start_ns, next_deadline);
                }
                crate::arch::wait_for_interrupt_atomic();
                IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
                let idle_ns = crate::arch::monotonic_ns()
                    .saturating_sub(idle_start_ns)
                    .max(1);
                if let Some(telem) = crate::kmsg::sys_telemetry() {
                    telem.cpus[cpu_idx]
                        .idle_ticks
                        .fetch_add(idle_ns, Ordering::Relaxed);
                }
                continue;
            };

            // Zero-`SCHED` idle wakeup covering runnable work, external hardware
            // IRQs, tickless timer/wait/futex expiry, and 40 Hz system telemetry refresh.
            let mut need_sched_irqs = false;
            let mut deferred_sqpoll_irq: Option<u32> = None;
            let mut need_sched_timers = false;
            let now_fp = crate::arch::monotonic_ns();
            refresh_system_telemetry_if_due_lockfree(now_fp);

            if matches!(
                reason,
                IdleWakeReason::Runnable
                    | IdleWakeReason::WakePending
                    | IdleWakeReason::ExternalIrq(_)
                    | IdleWakeReason::Deadline
            ) {
                if let IdleWakeReason::ExternalIrq(hw_irq) = reason {
                    match deliver_external_irq_lockfree(hw_irq) {
                        Ok(true) => {}
                        Ok(false) => need_sched_irqs = true,
                        Err(sqpoll_irq) => {
                            need_sched_irqs = true;
                            deferred_sqpoll_irq = Some(sqpoll_irq);
                        }
                    }
                }
                if deferred_sqpoll_irq.is_none() && crate::arch::has_pending_external_irq() {
                    let (ok, sqpoll_irq) = drain_external_irqs_lockfree();
                    if !ok {
                        need_sched_irqs = true;
                        deferred_sqpoll_irq = sqpoll_irq;
                    }
                }
                if matches!(reason, IdleWakeReason::Deadline)
                    || now_fp >= PENDING_WAIT_DEADLINES.load(Ordering::Acquire)
                {
                    if !poll_timers_and_deadlines_lockfree(now_fp) {
                        need_sched_timers = true;
                    }
                }

                if !need_sched_irqs
                    && !need_sched_timers
                    && !PENDING_QSBR_RECLAIM.load(Ordering::Acquire)
                    && !(cpu_idx == 0 && HAS_CONSOLE_WAITERS.load(Ordering::Acquire))
                {
                    if stop_on_sqpoll && sqpoll_mode_active() {
                        migrate_sqpoll_cpu_runqueue_lockfree();
                        return;
                    }
                    let seen_seq_fp = SCHED_WAKE_SEQ.load(Ordering::Acquire);
                    if let Some(p) = pick_next_vcore_lockfree(cpu_id, &mut local_ctx) {
                        picked = Some(p);
                        fast_slice_ns = 0;
                        if GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) > 0 {
                            fence(Ordering::SeqCst);
                            let _ = nudge_idle_scheduler_core_if_sleeping(cpu_id);
                        }
                        continue;
                    }
                    // All external IRQs and timers were processed without `SCHED` and
                    // no VCore is runnable on this core: return directly to Dekker idle WFI/HLT.
                    if let Some(telem) = crate::kmsg::sys_telemetry() {
                        telem.cpus[cpu_idx].online.store(1, Ordering::Relaxed);
                        telem.cpus[cpu_idx]
                            .role
                            .store(cpu_role::IDLE, Ordering::Relaxed);
                        telem.cpus[cpu_idx]
                            .current_domain_id
                            .store(0, Ordering::Relaxed);
                        telem.cpus[cpu_idx].ipi_count.store(
                            cpu.ipi_count.load(Ordering::Relaxed) as u64,
                            Ordering::Relaxed,
                        );
                    }
                    cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
                    CORE_STATES[cpu_idx].quiescent_epoch.store(
                        GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                        Ordering::Release,
                    );
                    crate::arch::disable_interrupts();
                    IDLE_SCHED_CORES.fetch_or(1u64 << cpu_idx, Ordering::AcqRel);
                    fence(Ordering::SeqCst);
                    park_if_shutting_down();
                    if let Some(r) = check_dekker_before_sleep(cpu_idx, seen_seq_fp, false) {
                        IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
                        crate::arch::enable_interrupts();
                        pending_wake = Some(r);
                        continue;
                    }
                    let idle_start_ns = crate::arch::monotonic_ns();
                    let next_deadline = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
                    if next_deadline != u64::MAX {
                        crate::arch::arm_timer_deadline(idle_start_ns, next_deadline);
                    }
                    crate::arch::wait_for_interrupt_atomic();
                    IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
                    let idle_ns = crate::arch::monotonic_ns()
                        .saturating_sub(idle_start_ns)
                        .max(1);
                    if let Some(telem) = crate::kmsg::sys_telemetry() {
                        telem.cpus[cpu_idx]
                            .idle_ticks
                            .fetch_add(idle_ns, Ordering::Relaxed);
                    }
                    continue;
                }
            }

            let seen_seq = {
                let mut guard = SCHED.lock();
                let rt = guard.as_mut().expect("SCHED uninitialized");
                match reason {
                    IdleWakeReason::ExternalIrq(_) => {
                        if let Some(hw_irq) = deferred_sqpoll_irq.take() {
                            let _ = rt.deliver_external_irq(hw_irq);
                        }
                        if need_sched_irqs {
                            let _ = rt.poll_all_wait_any();
                        }
                    }
                    IdleWakeReason::ConsoleByte(b) => {
                        if rt.console_rx_buf.len() < MAX_CONSOLE_RX_BUF {
                            rt.console_rx_buf.push_back(b);
                        }
                        let _ = rt.poll_all_wait_any();
                    }
                    IdleWakeReason::WakePending
                    | IdleWakeReason::Runnable
                    | IdleWakeReason::Deadline
                    | IdleWakeReason::QsbrReclaim => {
                        if let Some(hw_irq) = deferred_sqpoll_irq.take() {
                            let _ = rt.deliver_external_irq(hw_irq);
                        }
                        if need_sched_irqs {
                            let _ = rt.poll_all_wait_any();
                        }
                    }
                }
                rt.sync_remote_quiescent_states();
                rt.drain_qsbr_reclaimable();
                let now_hk = crate::arch::monotonic_ns();
                LAST_HOUSEKEEP_NS.store(now_hk, Ordering::Relaxed);
                if now_hk >= rt.earliest_dma_drain_deadline_ns {
                    rt.poll_expired_dma_drains();
                    rt.sched_hints_dirty = true;
                }
                if need_sched_timers
                    || matches!(reason, IdleWakeReason::Deadline)
                    || now_hk >= PENDING_WAIT_DEADLINES.load(Ordering::Acquire)
                    || now_hk >= rt.earliest_escrow_expiry_ns
                {
                    rt.poll_timers_and_deadlines();
                }
                let _ = rt.poll_external_irqs();
                rt.refresh_system_telemetry_if_due(now_hk);
                let seen_seq_before_pick = SCHED_WAKE_SEQ.load(Ordering::Acquire);
                if stop_on_sqpoll && sqpoll_mode_active() {
                    rt.migrate_sqpoll_cpu_runqueue();
                    picked = None;
                    rt.sync_sched_fastpath_state(true);
                } else {
                    if let Some(p) = rt.pick_next_vcore(cpu_id, &mut local_ctx) {
                        picked = Some(p);
                        fast_slice_ns = 0;
                    } else {
                        picked = None;
                    }
                    rt.sync_sched_fastpath_state(picked.is_some());
                }
                seen_seq_before_pick
            };

            if stop_on_sqpoll && sqpoll_mode_active() {
                return;
            }

            if picked.is_none() {
                if let Some(telem) = crate::kmsg::sys_telemetry() {
                    telem.cpus[cpu_idx].online.store(1, Ordering::Relaxed);
                    telem.cpus[cpu_idx]
                        .role
                        .store(cpu_role::IDLE, Ordering::Relaxed);
                    telem.cpus[cpu_idx]
                        .current_domain_id
                        .store(0, Ordering::Relaxed);
                    telem.cpus[cpu_idx].ipi_count.store(
                        cpu.ipi_count.load(Ordering::Relaxed) as u64,
                        Ordering::Relaxed,
                    );
                }
                cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
                CORE_STATES[cpu_idx].quiescent_epoch.store(
                    GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                    Ordering::Release,
                );
                crate::arch::disable_interrupts();
                IDLE_SCHED_CORES.fetch_or(1u64 << cpu_idx, Ordering::AcqRel);
                fence(Ordering::SeqCst);
                park_if_shutting_down();
                if let Some(r) = check_dekker_before_sleep(cpu_idx, seen_seq, false) {
                    IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
                    crate::arch::enable_interrupts();
                    pending_wake = Some(r);
                    continue;
                }
                let idle_start_ns = crate::arch::monotonic_ns();
                let next_deadline = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
                if next_deadline != u64::MAX {
                    crate::arch::arm_timer_deadline(idle_start_ns, next_deadline);
                }
                crate::arch::wait_for_interrupt_atomic();
                IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
                let idle_ns = crate::arch::monotonic_ns()
                    .saturating_sub(idle_start_ns)
                    .max(1);
                if let Some(telem) = crate::kmsg::sys_telemetry() {
                    telem.cpus[cpu_idx]
                        .idle_ticks
                        .fetch_add(idle_ns, Ordering::Relaxed);
                }
                continue;
            }
        }

        let PickedVCore {
            dom_idx,
            vcore_idx,
            dom_id,
            tier,
            vspace_token,
            dom_mem,
            vcore_fast,
            sched,
        } = picked.take().expect("picked VCore");

        if tier != last_tier {
            crate::arch::cross_tier_barrier();
            last_tier = tier;
        }

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            let role = match tier {
                TrustTier::Kernel | TrustTier::System => cpu_role::SYSTEM,
                TrustTier::User => cpu_role::USER,
                TrustTier::Untrusted => cpu_role::UNTRUSTED,
            };
            telem.cpus[cpu_idx].online.store(1, Ordering::Relaxed);
            telem.cpus[cpu_idx].role.store(role, Ordering::Relaxed);
            telem.cpus[cpu_idx]
                .current_domain_id
                .store(dom_id, Ordering::Relaxed);
            telem.cpus[cpu_idx].ipi_count.store(
                cpu.ipi_count.load(Ordering::Relaxed) as u64,
                Ordering::Relaxed,
            );
        }

        // Publish `on_cpu` BEFORE verifying liveness so a concurrent `OP_VCORE_STOP` or
        // `teardown_domain` cannot race with userspace entry and unmap our stack/VSpace.
        sched.on_cpu.store(cpu_id, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        if dom_mem.is_dead()
            || vcore_fast
                .as_ref()
                .is_some_and(|vf| vf.state.load(Ordering::Acquire) == VCORE_FAST_DEAD)
        {
            if vspace_active {
                VSpace::activate_kernel();
                vspace_active = false;
            }
            sched.on_cpu.store(u32::MAX, Ordering::Release);
            CORE_STATES[cpu_idx].set_idle();
            {
                let mut st = sched.lock();
                if fpu_in_hw {
                    unsafe {
                        user::discard_fpu_on_switch_out(&mut fpu_in_hw);
                    }
                }
                st.running_on = None;
                st.slice_used_ns = 0;
            }
            drop(sched);
            drop(vcore_fast);
            drop(dom_mem);
            {
                let mut guard = SCHED.lock();
                let rt = guard.as_mut().expect("SCHED uninitialized");
                if vcore_idx >= 1
                    && !rt.domains[dom_idx].is_dead()
                    && rt.domains[dom_idx].vcores[vcore_idx].state() == VCoreState::Dead
                    && rt.domains[dom_idx].vcores[vcore_idx].sys_ring.is_some()
                {
                    rt.reclaim_vcore_sysring(dom_idx, vcore_idx);
                }
                if rt.domains[dom_idx].is_dead()
                    && !rt.domains[dom_idx].page_tables_freed
                    && !rt.domains[dom_idx].any_vcore_running()
                {
                    rt.finalize_dead_domain_resources(dom_idx);
                }
                rt.qsbr.quiescent_state(cpu_idx);
                rt.sync_sched_fastpath_state(false);
            }
            continue;
        }

        if !vspace_active {
            vspace_token.activate();
            vspace_active = true;
        }
        let enter_ns = crate::arch::monotonic_ns();
        let exit = unsafe { user::run_user(&mut local_ctx, &mut fpu_in_hw) };
        let exit_ns = crate::arch::monotonic_ns();
        park_if_shutting_down();

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            let user_ns = exit_ns.saturating_sub(enter_ns).max(1);
            telem.cpus[cpu_idx]
                .user_ticks
                .fetch_add(user_ns, Ordering::Relaxed);
        }

        // Lock-free 40 Hz telemetry & inline tickless timer/IRQ servicing BEFORE deciding
        // whether any fast path needs to fall back to Level 1 `SCHED`.
        refresh_system_telemetry_if_due_lockfree(exit_ns);
        let mut need_sched_timers = false;
        let mut need_sched_irqs = false;
        let mut deferred_sqpoll_irq: Option<u32> = None;
        if exit_ns >= PENDING_WAIT_DEADLINES.load(Ordering::Acquire)
            && !poll_timers_and_deadlines_lockfree(exit_ns)
        {
            need_sched_timers = true;
        }
        if crate::arch::has_pending_external_irq() {
            let (ok, sqpoll_irq) = drain_external_irqs_lockfree();
            if !ok {
                need_sched_irqs = true;
                deferred_sqpoll_irq = sqpoll_irq;
            }
        }

        // Lock-free fast-path pure `YIELD`: when no other VCore is runnable on this CPU or
        // globally, no reschedule/SQPOLL handoff is pending, no timer/wait deadline requires
        // `SCHED`, and this is a native (non-syscall-trapped) live domain, resume immediately
        // without acquiring `SCHED`, reloading `VSpace`, or flushing FPU state.
        if matches!(exit, UserExit::RingEnter { flags, .. } if flags == enter_flags::YIELD)
            && !need_sched_irqs
            && !need_sched_timers
            && !CORE_STATES[cpu_idx].need_resched.load(Ordering::Acquire)
            && !dom_mem.is_dead()
            && vcore_fast
                .as_ref()
                .is_none_or(|vf| vf.state.load(Ordering::Acquire) == VCORE_FAST_RUNNABLE)
            && CORE_STATES[cpu_idx]
                .local_runnable_hint
                .load(Ordering::Acquire)
                == 0
            && GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) == 0
            && !(stop_on_sqpoll && sqpoll_mode_active())
            && domain_meta(dom_id).is_some_and(|m| !m.syscall_trapped.load(Ordering::Acquire))
        {
            if let Some(telem) = crate::kmsg::sys_telemetry() {
                telem.trap_total_count.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(meta) = domain_meta(dom_id) {
                meta.ring_enters.fetch_add(1, Ordering::Relaxed);
            }
            cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
            CORE_STATES[cpu_idx].quiescent_epoch.store(
                GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                Ordering::Release,
            );
            local_ctx.set_return(errno::OK);
            picked = Some(PickedVCore {
                dom_idx,
                vcore_idx,
                dom_id,
                tier,
                vspace_token,
                dom_mem,
                vcore_fast,
                sched,
            });
            continue;
        }

        // Zero-`SCHED` Fast-Path Syscall Dispatcher (`OP_DOORBELL_RING`, `OP_NOP`, `OP_RANDOM`,
        // `OP_SYS_INFO`, `OP_CONSOLE_WRITE`, `OP_ANON_RANGE_ADD`, uncontended `OP_FUTEX`):
        // Drains eligible SQEs and resolves non-blocking `WAIT` without ever acquiring Level 1
        // `SCHED`, without switching `VSpace`, and without flushing live FPU/SIMD registers.
        let mut fast_wake_target: Option<FastWakeTarget> = None;
        let mut ring_enter_handled_fast = false;
        let slice_budget_fast = if tier <= TrustTier::System {
            SYSTEM_SLICE_NS
        } else {
            USER_SLICE_NS
        };
        let next_fast_slice_ns = fast_slice_ns.saturating_add(exit_ns.saturating_sub(enter_ns));
        if let UserExit::RingEnter {
            flags,
            min_complete,
            deadline_ns,
        } = exit
            && (flags & enter_flags::YIELD) == 0
            && !need_sched_irqs
            && !need_sched_timers
            && let Some(ref vf) = vcore_fast
            && !CORE_STATES[cpu_idx].need_resched.load(Ordering::Acquire)
            && !dom_mem.is_dead()
            && vf.state.load(Ordering::Acquire) == VCORE_FAST_RUNNABLE
            && !(stop_on_sqpoll && sqpoll_mode_active())
            && (next_fast_slice_ns < slice_budget_fast
                || GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) == 0)
            && domain_meta(dom_id).is_some_and(|m| {
                !m.syscall_trapped.load(Ordering::Acquire)
                    && !m.sqpoll_enabled.load(Ordering::Acquire)
            })
        {
            match try_fast_ring_enter(
                &dom_mem,
                &sched,
                vf,
                &mut local_ctx,
                flags,
                min_complete,
                deadline_ns,
                exit_ns,
            ) {
                outcome @ (FastEnterOutcome::Resumed | FastEnterOutcome::TimedOut) => {
                    let ret_code = if matches!(outcome, FastEnterOutcome::TimedOut) {
                        errno::ERR_TIMEOUT
                    } else {
                        errno::OK
                    };
                    if let Some(telem) = crate::kmsg::sys_telemetry() {
                        telem.trap_total_count.fetch_add(1, Ordering::Relaxed);
                    }
                    dom_mem
                        .telemetry()
                        .cpu_ns
                        .fetch_add(exit_ns.saturating_sub(enter_ns), Ordering::Relaxed);
                    fast_slice_ns = next_fast_slice_ns;
                    local_ctx.set_return(ret_code);
                    // Re-check liveness and reschedule flags AFTER `try_fast_ring_enter` BEFORE
                    // publishing QSBR quiescence or re-entering Ring 3 so a concurrent domain
                    // teardown/revoke cannot observe quiescence while this VSpace stays active.
                    if !CORE_STATES[cpu_idx].need_resched.load(Ordering::Acquire)
                        && !dom_mem.is_dead()
                        && vf.state.load(Ordering::Acquire) == VCORE_FAST_RUNNABLE
                        && !(stop_on_sqpoll && sqpoll_mode_active())
                        && domain_meta(dom_id)
                            .is_some_and(|m| !m.sqpoll_enabled.load(Ordering::Acquire))
                    {
                        cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
                        CORE_STATES[cpu_idx].quiescent_epoch.store(
                            GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                            Ordering::Release,
                        );
                        picked = Some(PickedVCore {
                            dom_idx,
                            vcore_idx,
                            dom_id,
                            tier,
                            vspace_token,
                            dom_mem,
                            vcore_fast,
                            sched,
                        });
                        continue;
                    }
                    ring_enter_handled_fast = true;
                }
                FastEnterOutcome::NeedPark {
                    min_complete: park_min,
                    deadline_ns: park_dl,
                } => {
                    // Zero-`SCHED` Dekker-safe `ring_enter(WAIT)` parking + immediate switch to
                    // next runnable VCore (or lock-free idle WFI/HLT).
                    if !CORE_STATES[cpu_idx].need_resched.load(Ordering::Acquire)
                        && !dom_mem.is_dead()
                        && !(stop_on_sqpoll && sqpoll_mode_active())
                        && !need_sched_irqs
                        && !need_sched_timers
                        && !PENDING_QSBR_RECLAIM.load(Ordering::Acquire)
                        && !(cpu_idx == 0 && HAS_CONSOLE_WAITERS.load(Ordering::Acquire))
                        && domain_meta(dom_id)
                            .is_some_and(|m| !m.sqpoll_enabled.load(Ordering::Acquire))
                    {
                        if let Some(telem) = crate::kmsg::sys_telemetry() {
                            telem.trap_total_count.fetch_add(1, Ordering::Relaxed);
                        }
                        dom_mem
                            .telemetry()
                            .cpu_ns
                            .fetch_add(exit_ns.saturating_sub(enter_ns), Ordering::Relaxed);
                        dom_mem
                            .telemetry()
                            .ring_enters
                            .fetch_add(1, Ordering::Relaxed);
                        if let Some(meta) = domain_meta(dom_id) {
                            meta.ring_enters.fetch_add(1, Ordering::Relaxed);
                        }
                        let ts = dom_mem.domain_timestamp_ns();
                        emit_flight(
                            dom_mem.flight_page(),
                            ts,
                            flight_event::RING_ENTER,
                            dom_id,
                            flags as u32,
                            park_min,
                            park_dl,
                        );
                        local_ctx.set_return(errno::OK);

                        // Detach VSpace BEFORE clearing `running_domain` and `on_cpu`.
                        VSpace::activate_kernel();
                        vspace_active = false;
                        sched.on_cpu.store(u32::MAX, Ordering::Release);
                        CORE_STATES[cpu_idx].set_idle();

                        enum FastParkAction {
                            Parked,
                            WokenEarly,
                            DeadCleanup,
                        }

                        let action = {
                            let mut st = sched.lock();
                            if st.dead
                                || st.state != VCoreState::Runnable
                                || sched.dom_mem.is_dead()
                            {
                                if fpu_in_hw {
                                    unsafe {
                                        user::discard_fpu_on_switch_out(&mut fpu_in_hw);
                                    }
                                }
                                st.running_on = None;
                                st.slice_used_ns = 0;
                                FastParkAction::DeadCleanup
                            } else {
                                // Dekker SeqCst publication under Level 2 `sched.lock()` so a
                                // concurrent zero-`SCHED` doorbell/futex wake cannot miss us.
                                vf.state.store(VCORE_FAST_PARKED, Ordering::SeqCst);
                                let ready_now = vf.unread_cqes() as u64;
                                let has_pending_wait =
                                    vf.pending_wait_any_count.load(Ordering::Acquire) > 0
                                        || vf.pending_timer.load(Ordering::Acquire)
                                        || dom_mem.futex_waiter_count() > 0;
                                let signal_pending =
                                    vf.pending_wakeup.swap(false, Ordering::AcqRel);
                                let bm_pending = signal_pending
                                    || (!has_pending_wait
                                        && vf
                                            .active_bitmap()
                                            .any_pending(vf.watch_word_limit()));
                                if ready_now >= park_min || bm_pending {
                                    vf.state.store(VCORE_FAST_RUNNABLE, Ordering::Release);
                                    CORE_STATES[cpu_idx].set_running(dom_id, tier);
                                    FastParkAction::WokenEarly
                                } else {
                                    st.ctx.commit_from_run(&mut local_ctx, fpu_in_hw);
                                    if fpu_in_hw {
                                        unsafe {
                                            user::flush_fpu_on_switch_out(
                                                &mut st.ctx,
                                                &mut fpu_in_hw,
                                            );
                                        }
                                    }
                                    st.state = VCoreState::Parked {
                                        min_complete: park_min,
                                        deadline_ns: park_dl,
                                    };
                                    st.running_on = None;
                                    st.slice_used_ns = 0;
                                    FastParkAction::Parked
                                }
                            }
                        };

                        match action {
                            FastParkAction::WokenEarly => {
                                fast_slice_ns = next_fast_slice_ns;
                                cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
                                CORE_STATES[cpu_idx].quiescent_epoch.store(
                                    GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                                    Ordering::Release,
                                );
                                picked = Some(PickedVCore {
                                    dom_idx,
                                    vcore_idx,
                                    dom_id,
                                    tier,
                                    vspace_token,
                                    dom_mem,
                                    vcore_fast,
                                    sched,
                                });
                                continue;
                            }
                            FastParkAction::Parked => {
                                if park_dl > 0 {
                                    register_vcore_deadline(park_dl, &sched);
                                }
                                cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
                                CORE_STATES[cpu_idx].quiescent_epoch.store(
                                    GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                                    Ordering::Release,
                                );
                                if let Some(next_p) =
                                    pick_next_vcore_lockfree(cpu_id, &mut local_ctx)
                                {
                                    picked = Some(next_p);
                                    fast_slice_ns = 0;
                                }
                                continue;
                            }
                            FastParkAction::DeadCleanup => {
                                let mut guard = SCHED.lock();
                                let rt = guard.as_mut().expect("SCHED uninitialized");
                                if vcore_idx >= 1
                                    && !rt.domains[dom_idx].is_dead()
                                    && rt.domains[dom_idx].vcores[vcore_idx].state()
                                        == VCoreState::Dead
                                    && rt.domains[dom_idx].vcores[vcore_idx].sys_ring.is_some()
                                {
                                    rt.reclaim_vcore_sysring(dom_idx, vcore_idx);
                                }
                                if rt.domains[dom_idx].is_dead()
                                    && !rt.domains[dom_idx].page_tables_freed
                                    && !rt.domains[dom_idx].any_vcore_running()
                                {
                                    rt.finalize_dead_domain_resources(dom_idx);
                                }
                                rt.qsbr.quiescent_state(cpu_idx);
                                rt.sync_sched_fastpath_state(false);
                                continue;
                            }
                        }
                    }
                }
                FastEnterOutcome::Fallthrough { wake_target } => {
                    fast_wake_target = wake_target;
                }
            }
        }

        // Zero-`SCHED` Demand-Zero Page Fault Fast Path (Level 2 `DomainMemLock` + Level 3 `QUOTAS`):
        // Resolves data page faults on registered `anon_ranges` (demand-zero heap / auto-growing
        // stack) without ever acquiring Level 1 `SCHED`, without switching `VSpace`, and without
        // flushing live FPU/SIMD registers.
        let mut fault_handled_fast = false;
        if let UserExit::PageFault {
            far,
            pc,
            is_write,
            is_exec,
            ..
        } = exit
            && !is_exec
            && try_handle_demand_zero_fault(&dom_mem, far, pc, is_write, exit_ns)
        {
            dom_mem
                .telemetry()
                .cpu_ns
                .fetch_add(exit_ns.saturating_sub(enter_ns), Ordering::Relaxed);
            fast_slice_ns = next_fast_slice_ns;
            if !need_sched_irqs
                && !need_sched_timers
                && !CORE_STATES[cpu_idx].need_resched.load(Ordering::Acquire)
                && !dom_mem.is_dead()
                && vcore_fast
                    .as_ref()
                    .is_none_or(|vf| vf.state.load(Ordering::Acquire) == VCORE_FAST_RUNNABLE)
                && !(stop_on_sqpoll && sqpoll_mode_active())
                && (next_fast_slice_ns < slice_budget_fast
                    || GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) == 0)
            {
                cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
                CORE_STATES[cpu_idx].quiescent_epoch.store(
                    GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                    Ordering::Release,
                );
                picked = Some(PickedVCore {
                    dom_idx,
                    vcore_idx,
                    dom_id,
                    tier,
                    vspace_token,
                    dom_mem,
                    vcore_fast,
                    sched,
                });
                continue;
            }
            fault_handled_fast = true;
        }

        // Fast Path 2: Zero-`SCHED` timer-tick / external-IRQ / stray-IPI same-VCore resume with
        // warm `VSpace` and live FPU/SIMD registers (no global lock, no TLB/FPU flush).
        if matches!(exit, UserExit::Irq)
            && !need_sched_irqs
            && !need_sched_timers
            && !CORE_STATES[cpu_idx].need_resched.load(Ordering::Acquire)
            && !dom_mem.is_dead()
            && vcore_fast
                .as_ref()
                .is_none_or(|vf| vf.state.load(Ordering::Acquire) == VCORE_FAST_RUNNABLE)
            && !(stop_on_sqpoll && sqpoll_mode_active())
            && !PENDING_QSBR_RECLAIM.load(Ordering::Acquire)
            && !(cpu_idx == 0 && HAS_CONSOLE_WAITERS.load(Ordering::Acquire))
            && (next_fast_slice_ns < slice_budget_fast
                || GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) == 0)
        {
            dom_mem
                .telemetry()
                .cpu_ns
                .fetch_add(exit_ns.saturating_sub(enter_ns), Ordering::Relaxed);
            fast_slice_ns = next_fast_slice_ns;
            cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
            CORE_STATES[cpu_idx].quiescent_epoch.store(
                GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                Ordering::Release,
            );
            picked = Some(PickedVCore {
                dom_idx,
                vcore_idx,
                dom_id,
                tier,
                vspace_token,
                dom_mem,
                vcore_fast,
                sched,
            });
            continue;
        }

        // Fast Path 3: Zero-`SCHED` context switch + work-stealing on pure `YIELD` or
        // timer slice-expiry / external-IRQ / priority-preemption IPI.
        let is_pure_yield = matches!(exit, UserExit::RingEnter { flags, .. } if flags == enter_flags::YIELD)
            && domain_meta(dom_id).is_some_and(|m| !m.syscall_trapped.load(Ordering::Acquire));
        if (is_pure_yield || matches!(exit, UserExit::Irq))
            && !need_sched_irqs
            && !need_sched_timers
            && !dom_mem.is_dead()
            && vcore_fast
                .as_ref()
                .is_none_or(|vf| vf.state.load(Ordering::Acquire) == VCORE_FAST_RUNNABLE)
            && !(stop_on_sqpoll && sqpoll_mode_active())
            && !PENDING_QSBR_RECLAIM.load(Ordering::Acquire)
            && !(cpu_idx == 0 && HAS_CONSOLE_WAITERS.load(Ordering::Acquire))
        {
            dom_mem
                .telemetry()
                .cpu_ns
                .fetch_add(exit_ns.saturating_sub(enter_ns), Ordering::Relaxed);
            if is_pure_yield {
                if let Some(telem) = crate::kmsg::sys_telemetry() {
                    telem.trap_total_count.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(meta) = domain_meta(dom_id) {
                    meta.ring_enters.fetch_add(1, Ordering::Relaxed);
                }
                local_ctx.set_return(errno::OK);
            }

            // Detach user VSpace BEFORE clearing `running_domain` and `on_cpu`.
            VSpace::activate_kernel();
            vspace_active = false;
            sched.on_cpu.store(u32::MAX, Ordering::Release);
            CORE_STATES[cpu_idx]
                .need_resched
                .store(false, Ordering::Release);
            CORE_STATES[cpu_idx].set_idle();

            if let Some(next_p) = pick_next_vcore_lockfree(cpu_id, &mut next_ctx) {
                // Commit registers + flush/discard FPU under Level 2 `sched.lock()` BEFORE
                // clearing `running_on` and re-enqueueing `sched` so SMP migration is 100% safe.
                let (still_runnable, need_dead_cleanup) = {
                    let mut st = sched.lock();
                    let was_dead = st.dead || st.state == VCoreState::Dead;
                    if !was_dead {
                        st.ctx.commit_from_run(&mut local_ctx, fpu_in_hw);
                        if fpu_in_hw {
                            unsafe {
                                user::flush_fpu_on_switch_out(&mut st.ctx, &mut fpu_in_hw);
                            }
                        }
                    } else if fpu_in_hw {
                        unsafe {
                            user::discard_fpu_on_switch_out(&mut fpu_in_hw);
                        }
                    }
                    st.running_on = None;
                    st.slice_used_ns = 0;
                    let alive = !was_dead
                        && st.state == VCoreState::Runnable
                        && !sched.dom_mem.is_dead();
                    let dead_cleanup = was_dead || sched.dom_mem.is_dead();
                    (alive, dead_cleanup)
                };
                if still_runnable {
                    enqueue_and_wake_slot(&sched);
                } else if need_dead_cleanup {
                    let mut guard = SCHED.lock();
                    let rt = guard.as_mut().expect("SCHED uninitialized");
                    if vcore_idx >= 1
                        && !rt.domains[dom_idx].is_dead()
                        && rt.domains[dom_idx].vcores[vcore_idx].state() == VCoreState::Dead
                        && rt.domains[dom_idx].vcores[vcore_idx].sys_ring.is_some()
                    {
                        rt.reclaim_vcore_sysring(dom_idx, vcore_idx);
                    }
                    if rt.domains[dom_idx].is_dead()
                        && !rt.domains[dom_idx].page_tables_freed
                        && !rt.domains[dom_idx].any_vcore_running()
                    {
                        rt.finalize_dead_domain_resources(dom_idx);
                    }
                }
                cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
                CORE_STATES[cpu_idx].quiescent_epoch.store(
                    GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                    Ordering::Release,
                );
                picked = Some(next_p);
                core::mem::swap(&mut local_ctx, &mut next_ctx);
                fast_slice_ns = 0;
                continue;
            }

            // No other eligible VCore was runnable on any core: re-verify outgoing VCore is
            // still alive & runnable, then keep running it with live FPU/SIMD state.
            let still_runnable = {
                let mut st = sched.lock();
                if !st.dead && st.state == VCoreState::Runnable && !sched.dom_mem.is_dead() {
                    st.slice_used_ns = 0;
                    CORE_STATES[cpu_idx].set_running(dom_id, tier);
                    true
                } else {
                    if fpu_in_hw {
                        unsafe {
                            user::discard_fpu_on_switch_out(&mut fpu_in_hw);
                        }
                    }
                    st.running_on = None;
                    st.slice_used_ns = 0;
                    false
                }
            };
            if still_runnable {
                fast_slice_ns = 0;
                cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
                CORE_STATES[cpu_idx].quiescent_epoch.store(
                    GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                    Ordering::Release,
                );
                picked = Some(PickedVCore {
                    dom_idx,
                    vcore_idx,
                    dom_id,
                    tier,
                    vspace_token,
                    dom_mem,
                    vcore_fast,
                    sched,
                });
                continue;
            }
            // Outgoing VCore died concurrently while checking queues: run dead cleanup under SCHED.
            {
                let mut guard = SCHED.lock();
                let rt = guard.as_mut().expect("SCHED uninitialized");
                if vcore_idx >= 1
                    && !rt.domains[dom_idx].is_dead()
                    && rt.domains[dom_idx].vcores[vcore_idx].state() == VCoreState::Dead
                    && rt.domains[dom_idx].vcores[vcore_idx].sys_ring.is_some()
                {
                    rt.reclaim_vcore_sysring(dom_idx, vcore_idx);
                }
                if rt.domains[dom_idx].is_dead()
                    && !rt.domains[dom_idx].page_tables_freed
                    && !rt.domains[dom_idx].any_vcore_running()
                {
                    rt.finalize_dead_domain_resources(dom_idx);
                }
                rt.qsbr.quiescent_state(cpu_idx);
                rt.sync_sched_fastpath_state(false);
            }
            continue;
        }
        // Detach the user VSpace and clear lock-free per-CPU running state + `on_cpu`
        // BEFORE re-acquiring `SCHED` so SMT siblings immediately see this core idle, dead
        // page tables are safe, and `OP_VCORE_STOP` can wait synchronously without deadlock.
        VSpace::activate_kernel();
        vspace_active = false;
        sched.on_cpu.store(u32::MAX, Ordering::Release);
        drop(sched);
        drop(vcore_fast);
        drop(dom_mem);
        let resched_requested = CORE_STATES[cpu_idx].need_resched.swap(false, Ordering::AcqRel);
        CORE_STATES[cpu_idx].set_idle();

        // Single `SCHED.lock()` acquisition: commit register state, advance QSBR, handle the
        // trap/IRQ, run off-hot-path housekeeping when due, and pick the next runnable VCore.
        let seen_seq = {
            let mut guard = SCHED.lock();
            let rt = guard.as_mut().expect("SCHED uninitialized");

            if !fault_handled_fast && !ring_enter_handled_fast && !rt.domains[dom_idx].is_dead() {
                rt.domains[dom_idx]
                    .telemetry()
                    .cpu_ns
                    .fetch_add(exit_ns.saturating_sub(enter_ns), Ordering::Relaxed);
            }

            {
                let vc = &mut rt.domains[dom_idx].vcores[vcore_idx];
                let mut st = vc.lock_sched();
                st.running_on = None;
                if st.state != VCoreState::Dead {
                    st.ctx.commit_from_run(&mut local_ctx, fpu_in_hw);
                }
            }

            // If this secondary VCore was stopped/revoked while running on our core,
            // reclaim its dedicated 3-page SystemRing/ActiveBitmap now that it trapped out.
            if vcore_idx >= 1
                && !rt.domains[dom_idx].is_dead()
                && rt.domains[dom_idx].vcores[vcore_idx].state() == VCoreState::Dead
                && rt.domains[dom_idx].vcores[vcore_idx].sys_ring.is_some()
            {
                rt.reclaim_vcore_sysring(dom_idx, vcore_idx);
            }

            // If this domain was killed while this VCore was running on our core, finish freeing
            // its page tables and owned frames now that no VCore is executing in its VSpace.
            if rt.domains[dom_idx].is_dead()
                && !rt.domains[dom_idx].page_tables_freed
                && !rt.domains[dom_idx].any_vcore_running()
            {
                rt.finalize_dead_domain_resources(dom_idx);
            }

            // Record QSBR quiescent state on every userspace -> kernel boundary; only scan
            // remote CPUs and drain when quarantined items are actually pending.
            rt.qsbr.quiescent_state(cpu_idx);
            if rt.qsbr.pending_count() > 0 {
                rt.sync_remote_quiescent_states();
                rt.drain_qsbr_reclaimable();
            }

            // Complete any post-Dekker wakeup detected by the zero-`SCHED` doorbell fast path,
            // preserving exact `op_doorbell_ring` `watch_cqe` semantics for `OP_WAIT_ANY`.
            if let Some((wake_dom_id, wake_vcore, watch_idx, watch_gen, watch_cqe_pushed)) =
                fast_wake_target.take()
            {
                if let Some(tidx) = rt.find_domain_idx(wake_dom_id) {
                    if !rt.domains[tidx].is_dead() {
                        let vidx = rt.domains[tidx].resolve_live_vcore(wake_vcore);
                        let has_wait_any = rt.domains[tidx].vcores[vidx].has_pending_wait_any();
                        let has_cq_room = rt.domains[tidx].vcores[vidx]
                            .sys_ring
                            .as_ref()
                            .is_some_and(|sr| {
                                sr.lock_ring().consumer.cq_free_slots() > RESERVED_CTRL_CQ_HEADROOM
                            });
                        if !watch_cqe_pushed && has_wait_any && has_cq_room {
                            let watch_cqe = Cqe::watch(
                                watch_idx as u64,
                                errno::OK,
                                cqe_flags::MORE,
                                watch_idx / 64,
                                watch_gen,
                            );
                            rt.push_system_cqe_vcore(tidx, vidx, watch_cqe);
                        } else {
                            let _ = rt.poll_vcore_wait_any(tidx, vidx, exit_ns);
                            let _ = rt.wake_vcore_if_parked(tidx, vidx);
                        }
                    }
                }
                if GLOBAL_DOORBELL_WAIT_ANY_COUNT.load(Ordering::Acquire) > 0 {
                    let _ = rt.poll_all_wait_any();
                }
            }

            let mut parked_during_trap = false;
            if !fault_handled_fast
                && !ring_enter_handled_fast
                && rt.domains[dom_idx].vcores[vcore_idx].state() != VCoreState::Dead
            {
                match exit {
                    UserExit::RingEnter {
                        flags,
                        min_complete,
                        deadline_ns,
                    } => {
                        if let Some(telem) = crate::kmsg::sys_telemetry() {
                            telem.trap_total_count.fetch_add(1, Ordering::Relaxed);
                        }
                        if let Some(sup_idx) = rt.domains[dom_idx].syscall_trap_supervisor {
                            let frame_pa = rt.domains[dom_idx].syscall_trap_frame_pa;
                            if sup_idx < rt.domains.len()
                                && !rt.domains[sup_idx].is_dead()
                                && frame_pa != 0
                            {
                                let st_trap = rt.domains[dom_idx].vcores[vcore_idx].lock_sched();
                                let ctx = &st_trap.ctx;
                                let trap_frame = {
                                    #[cfg(target_arch = "aarch64")]
                                    {
                                        SyscallTrapFrame {
                                            nr: ctx.x[8],
                                            args: [
                                                ctx.x[0], ctx.x[1], ctx.x[2], ctx.x[3], ctx.x[4],
                                                ctx.x[5],
                                            ],
                                            pc: ctx.elr_el1,
                                            sp: ctx.sp_el0,
                                            tls_base: ctx.tpidr_el0,
                                            ret: 0,
                                            child_domain_id: dom_id,
                                            child_vcore_id: vcore_idx as u32,
                                            arch_id: trap_arch::AARCH64,
                                            _pad: 0,
                                        }
                                    }
                                    #[cfg(target_arch = "x86_64")]
                                    {
                                        SyscallTrapFrame {
                                            nr: ctx.rax,
                                            args: [
                                                ctx.rdi, ctx.rsi, ctx.rdx, ctx.r10, ctx.r8, ctx.r9,
                                            ],
                                            pc: ctx.rip,
                                            sp: ctx.rsp,
                                            tls_base: ctx.fs_base,
                                            ret: 0,
                                            child_domain_id: dom_id,
                                            child_vcore_id: vcore_idx as u32,
                                            arch_id: trap_arch::X86_64,
                                            _pad: 0,
                                        }
                                    }
                                    #[cfg(target_arch = "riscv64")]
                                    {
                                        SyscallTrapFrame {
                                            nr: ctx.x[16],
                                            args: [
                                                ctx.x[9], ctx.x[10], ctx.x[11], ctx.x[12],
                                                ctx.x[13], ctx.x[14],
                                            ],
                                            pc: ctx.sepc,
                                            sp: ctx.x[1],
                                            tls_base: ctx.x[3],
                                            ret: 0,
                                            child_domain_id: dom_id,
                                            child_vcore_id: vcore_idx as u32,
                                            arch_id: trap_arch::RISCV64,
                                            _pad: 0,
                                        }
                                    }
                                };
                                drop(st_trap);
                                let slot_off = (vcore_idx % cairn_abi::SYSCALL_TRAP_FRAME_SLOTS)
                                    * cairn_abi::SYSCALL_TRAP_FRAME_STRIDE;
                                let frame_ptr = frame::phys_to_virt(PhysAddr(frame_pa))
                                    .wrapping_add(slot_off)
                                    as *mut SyscallTrapFrame;
                                unsafe {
                                    core::ptr::write_volatile(frame_ptr, trap_frame);
                                }
                                fence(Ordering::Release);
                                rt.domains[dom_idx].vcores[vcore_idx]
                                    .set_state(VCoreState::SyscallTrapped);
                                rt.sync_domain_meta(dom_idx);
                                let trap_cqe = Cqe {
                                    user_data: vcore_idx as u64,
                                    result: trap_frame.nr as i64,
                                    flags: cqe_flags::SYSCALL_TRAP,
                                    aux32: dom_id,
                                    aux64: trap_frame.pc,
                                };
                                rt.push_system_cqe(sup_idx, trap_cqe);
                            } else {
                                rt.teardown_domain(dom_idx);
                            }
                        } else {
                            rt.domains[dom_idx]
                                .telemetry()
                                .ring_enters
                                .fetch_add(1, Ordering::Relaxed);
                            if let Some(meta) = domain_meta(dom_id) {
                                meta.ring_enters.fetch_add(1, Ordering::Relaxed);
                            }
                            let ts = rt.domain_timestamp_ns(dom_idx);
                            emit_flight(
                                rt.domains[dom_idx].flight_page(),
                                ts,
                                flight_event::RING_ENTER,
                                dom_id,
                                flags as u32,
                                min_complete,
                                deadline_ns,
                            );

                            if (flags & enter_flags::SUBMIT) != 0 {
                                rt.drain_system_sq(dom_idx, vcore_idx);
                            }
                            if rt.domains[dom_idx].vcores[vcore_idx].state() != VCoreState::Dead {
                                rt.domains[dom_idx].vcores[vcore_idx]
                                    .lock_sched()
                                    .ctx
                                    .set_return(errno::OK);

                                if (flags & enter_flags::WAIT) != 0 {
                                    // Compute per-VCore futex waiter presence BEFORE acquiring
                                    // Level 2 `vc.lock_sched()` so Level 2 locks never nest.
                                    let has_futex_waiter = rt.domains[dom_idx].futex_waiter_count()
                                        > 0
                                        && rt.domains[dom_idx]
                                            .mem
                                            .lock()
                                            .futex_waiters
                                            .iter()
                                            .any(|w| w.vcore_idx == vcore_idx);
                                    let mut parked_now = false;
                                    {
                                        let vc = &rt.domains[dom_idx].vcores[vcore_idx];
                                        let mut st = vc.lock_sched();
                                        if st.state != VCoreState::Dead {
                                            // Dekker SeqCst publication under Level 2 `st` so a
                                            // concurrent zero-`SCHED` doorbell/futex wake can
                                            // neither miss us nor race with FPU flush.
                                            if let Some(ref vf) = vc.sys_ring {
                                                vf.state.store(VCORE_FAST_PARKED, Ordering::SeqCst);
                                            }
                                            let ready = vc.unread_cqes() as u64;
                                            let has_pending_wait = !st.pending_wait_any.is_empty()
                                                || st.timer_deadline_ns.is_some()
                                                || has_futex_waiter;
                                            let signal_pending = vc
                                                .sys_ring
                                                .as_ref()
                                                .is_some_and(|vf| {
                                                    vf.pending_wakeup.swap(false, Ordering::AcqRel)
                                                });
                                            let bm_pending = signal_pending
                                                || (!has_pending_wait
                                                    && vc.sys_ring.as_ref().is_some_and(|vf| {
                                                        vf.active_bitmap()
                                                            .any_pending(vf.watch_word_limit())
                                                    }));
                                            if ready < min_complete && !bm_pending {
                                                if deadline_ns > 0
                                                    && crate::arch::monotonic_ns() >= deadline_ns
                                                {
                                                    if let Some(ref vf) = vc.sys_ring {
                                                        vf.state.store(
                                                            VCORE_FAST_RUNNABLE,
                                                            Ordering::Release,
                                                        );
                                                    }
                                                    st.ctx.set_return(errno::ERR_TIMEOUT);
                                                } else {
                                                    if fpu_in_hw {
                                                        unsafe {
                                                            user::flush_fpu_on_switch_out(
                                                                &mut st.ctx,
                                                                &mut fpu_in_hw,
                                                            );
                                                        }
                                                    }
                                                    st.state = VCoreState::Parked {
                                                        min_complete,
                                                        deadline_ns,
                                                    };
                                                    parked_now = true;
                                                }
                                            } else if let Some(ref vf) = vc.sys_ring {
                                                vf.state
                                                    .store(VCORE_FAST_RUNNABLE, Ordering::Release);
                                            }
                                        }
                                    }
                                    if parked_now {
                                        parked_during_trap = true;
                                        if deadline_ns > 0 {
                                            register_vcore_deadline(
                                                deadline_ns,
                                                &rt.domains[dom_idx].vcores[vcore_idx].sched,
                                            );
                                        }
                                        rt.sync_domain_meta(dom_idx);
                                    }
                                }
                            }
                        }
                    }
                    UserExit::Irq => {}
                    UserExit::PageFault {
                        far,
                        pc,
                        esr,
                        is_write,
                        is_exec,
                    } => {
                        rt.handle_page_fault(
                            dom_idx, vcore_idx, dom_id, far, pc, esr, is_write, is_exec,
                        );
                    }
                    UserExit::Exception { ec, esr, elr, far } => {
                        rt.handle_exception(dom_idx, vcore_idx, dom_id, ec, esr, elr, far);
                    }
                }
            }

            // Deadline-gated housekeeping (zero wasted full-domain scans under global `SCHED`):
            // - `poll_timers_and_deadlines()` ONLY runs when a deadline actually expired.
            // - `poll_expired_dma_drains()` ONLY runs when a DMA drain deadline actually expired.
            // - `refresh_system_telemetry_if_due()` is lock-free 40 Hz.
            let is_irq = matches!(exit, UserExit::Irq);
            let last_hk = LAST_HOUSEKEEP_NS.load(Ordering::Relaxed);
            let mut did_housekeep = false;
            if let Some(hw_irq) = deferred_sqpoll_irq.take() {
                let _ = rt.deliver_external_irq(hw_irq);
            }
            if need_sched_irqs {
                let _ = rt.poll_all_wait_any();
            }
            let next_dl = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
            if exit_ns >= rt.earliest_dma_drain_deadline_ns {
                rt.poll_expired_dma_drains();
                rt.sched_hints_dirty = true;
                did_housekeep = true;
            }
            if need_sched_timers
                || (next_dl != u64::MAX && exit_ns >= next_dl)
                || exit_ns >= rt.earliest_escrow_expiry_ns
            {
                rt.poll_timers_and_deadlines();
                did_housekeep = true;
            }
            if is_irq || exit_ns.saturating_sub(last_hk) >= HOUSEKEEP_CADENCE_NS {
                LAST_HOUSEKEEP_NS.store(exit_ns, Ordering::Relaxed);
                let _ = rt.poll_external_irqs();
                rt.refresh_system_telemetry_if_due(exit_ns);
                did_housekeep = true;
            }

            let ran_ns = fast_slice_ns.saturating_add(exit_ns.saturating_sub(enter_ns));
            fast_slice_ns = 0;
            // Verify under Level 2 `sched.lock()` that this VCore is still unowned and unqueued
            // (not parked and concurrently woken/claimed by a zero-`SCHED` waker on another CPU).
            let (still_runnable, slice_expired) = if !parked_during_trap
                && !rt.domains[dom_idx].is_dead()
            {
                let slice_budget = if rt.domains[dom_idx].trust_tier <= TrustTier::System {
                    SYSTEM_SLICE_NS
                } else {
                    USER_SLICE_NS
                };
                let mut st = rt.domains[dom_idx].vcores[vcore_idx].lock_sched();
                if !st.dead
                    && st.state == VCoreState::Runnable
                    && st.running_on.is_none()
                    && st.queued_on.is_none()
                {
                    st.slice_used_ns = st.slice_used_ns.saturating_add(ran_ns);
                    (true, st.slice_used_ns >= slice_budget)
                } else {
                    (false, false)
                }
            } else {
                (false, false)
            };
            let explicit_yield =
                matches!(exit, UserExit::RingEnter { flags, .. } if (flags & enter_flags::YIELD) != 0);
            let wants_resched = resched_requested
                || is_irq
                || explicit_yield
                || (slice_expired && GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire) > 0);

            // Helper: flush live hardware FPU into outgoing VCore BEFORE re-enqueueing it so
            // no lock-free `pick_next_vcore_lockfree` on another CPU can ever see stale FPU state.
            let flush_outgoing_fpu = |rt: &mut KernelRuntime, fpu_flag: &mut bool| {
                if *fpu_flag {
                    let vc = &rt.domains[dom_idx].vcores[vcore_idx];
                    let mut st = vc.lock_sched();
                    if st.state != VCoreState::Dead {
                        unsafe {
                            user::flush_fpu_on_switch_out(&mut st.ctx, fpu_flag);
                        }
                    } else {
                        unsafe {
                            user::discard_fpu_on_switch_out(fpu_flag);
                        }
                    }
                }
            };

            let mut next_picked_ready = false;
            let mut seen_seq_before_pick = SCHED_WAKE_SEQ.load(Ordering::Acquire);

            if stop_on_sqpoll && sqpoll_mode_active() {
                if still_runnable {
                    rt.domains[dom_idx].vcores[vcore_idx]
                        .lock_sched()
                        .slice_used_ns = 0;
                    flush_outgoing_fpu(rt, &mut fpu_in_hw);
                    rt.enqueue_and_wake(dom_idx, vcore_idx);
                }
                rt.migrate_sqpoll_cpu_runqueue();
                picked = None;
                rt.sync_sched_fastpath_state(true);
            } else if still_runnable && wants_resched {
                // Preemption, slice expiry, or explicit `YIELD`: give other queued VCores
                // (prioritizing Kernel/System over User/Untrusted) first chance before resuming.
                rt.domains[dom_idx].vcores[vcore_idx]
                    .lock_sched()
                    .slice_used_ns = 0;
                seen_seq_before_pick = SCHED_WAKE_SEQ.load(Ordering::Acquire);
                if let Some(p) = rt.pick_next_vcore(cpu_id, &mut next_ctx) {
                    flush_outgoing_fpu(rt, &mut fpu_in_hw);
                    rt.enqueue_and_wake(dom_idx, vcore_idx);
                    picked = Some(p);
                    next_picked_ready = true;
                } else {
                    let dom = &mut rt.domains[dom_idx];
                    let tier_now = dom.trust_tier;
                    let sched_now = Arc::clone(&dom.vcores[vcore_idx].sched);
                    let claimed = {
                        let mut st = sched_now.lock();
                        if !st.dead
                            && st.state == VCoreState::Runnable
                            && st.running_on.is_none()
                            && st.queued_on.is_none()
                            && !sched_now.dom_mem.is_dead()
                        {
                            st.running_on = Some(cpu_id);
                            st.last_cpu = Some(cpu_id);
                            if cpu_idx < MAX_CPUS {
                                CORE_STATES[cpu_idx].set_running(dom_id, tier_now);
                            }
                            true
                        } else {
                            false
                        }
                    };
                    picked = if claimed {
                        Some(PickedVCore::from_handle(sched_now))
                    } else {
                        None
                    };
                }
                rt.sync_sched_fastpath_state(true);
            } else if still_runnable {
                // Non-yielding syscall / inline fault: keep running same VCore in O(1) when
                // local runqueue is empty; otherwise rotate fairly without exposing un-flushed FPU.
                seen_seq_before_pick = SCHED_WAKE_SEQ.load(Ordering::Acquire);
                let rotated = if CORE_STATES[cpu_idx]
                    .local_runnable_hint
                    .load(Ordering::Acquire)
                    > 0
                {
                    rt.pick_next_vcore(cpu_id, &mut next_ctx)
                } else {
                    None
                };
                if let Some(p) = rotated {
                    rt.domains[dom_idx].vcores[vcore_idx]
                        .lock_sched()
                        .slice_used_ns = 0;
                    flush_outgoing_fpu(rt, &mut fpu_in_hw);
                    rt.enqueue_and_wake(dom_idx, vcore_idx);
                    picked = Some(p);
                    next_picked_ready = true;
                } else {
                    let dom = &mut rt.domains[dom_idx];
                    let tier_now = dom.trust_tier;
                    let sched_now = Arc::clone(&dom.vcores[vcore_idx].sched);
                    let claimed = {
                        let mut st = sched_now.lock();
                        if !st.dead
                            && st.state == VCoreState::Runnable
                            && st.running_on.is_none()
                            && st.queued_on.is_none()
                            && !sched_now.dom_mem.is_dead()
                        {
                            st.running_on = Some(cpu_id);
                            st.last_cpu = Some(cpu_id);
                            if cpu_idx < MAX_CPUS {
                                CORE_STATES[cpu_idx].set_running(dom_id, tier_now);
                            }
                            true
                        } else {
                            false
                        }
                    };
                    picked = if claimed {
                        Some(PickedVCore::from_handle(sched_now))
                    } else {
                        None
                    };
                }
                rt.sync_sched_fastpath_state(picked.is_some());
            } else {
                // Outgoing VCore parked, faulted, trapped, or exited: pick next runnable VCore.
                seen_seq_before_pick = SCHED_WAKE_SEQ.load(Ordering::Acquire);
                if let Some(p) = rt.pick_next_vcore(cpu_id, &mut next_ctx) {
                    picked = Some(p);
                    next_picked_ready = true;
                } else {
                    picked = None;
                }
                if picked.is_none() && !did_housekeep {
                    let now_hk = crate::arch::monotonic_ns();
                    LAST_HOUSEKEEP_NS.store(now_hk, Ordering::Relaxed);
                    if now_hk >= rt.earliest_dma_drain_deadline_ns {
                        rt.poll_expired_dma_drains();
                        rt.sched_hints_dirty = true;
                    }
                    if now_hk >= PENDING_WAIT_DEADLINES.load(Ordering::Acquire)
                        || now_hk >= rt.earliest_escrow_expiry_ns
                    {
                        rt.poll_timers_and_deadlines();
                    }
                    let _ = rt.poll_external_irqs();
                    rt.refresh_system_telemetry_if_due(now_hk);
                    if !(stop_on_sqpoll && sqpoll_mode_active()) {
                        seen_seq_before_pick = SCHED_WAKE_SEQ.load(Ordering::Acquire);
                        if let Some(p) = rt.pick_next_vcore(cpu_id, &mut next_ctx) {
                            picked = Some(p);
                            next_picked_ready = true;
                        }
                    }
                }
                rt.sync_sched_fastpath_state(picked.is_some());
            }

            // SMP-safe lazy FPU switch-out flush:
            // - Same VCore resumed with live FPU state still in hardware (`same_vcore && fpu_in_hw`):
            //   leave live FPU/SIMD state in hardware (no save/restore) and refresh only the
            //   non-FPU registers (e.g. syscall return value).
            // - Otherwise (different VCore, or same VCore whose FPU was already flushed to `st.ctx`
            //   on park): reload full context from `next_ctx` / `st.ctx` so FPU/AVX/RVV state is intact.
            let same_vcore = matches!(
                picked,
                Some(ref p)
                    if p.dom_idx == dom_idx && p.vcore_idx == vcore_idx && p.dom_id == dom_id
            );
            if fpu_in_hw && !same_vcore {
                flush_outgoing_fpu(rt, &mut fpu_in_hw);
            }
            if let Some(ref p) = picked {
                if same_vcore && fpu_in_hw {
                    let st = p.sched.lock();
                    local_ctx.copy_non_fpu_from(&st.ctx);
                } else if next_picked_ready {
                    core::mem::swap(&mut local_ctx, &mut next_ctx);
                } else {
                    (*local_ctx).clone_from(&p.sched.lock().ctx);
                }
            }
            seen_seq_before_pick
        };

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            let kern_ns = crate::arch::monotonic_ns()
                .saturating_sub(exit_ns)
                .max(1);
            telem.cpus[cpu_idx]
                .kernel_ticks
                .fetch_add(kern_ns, Ordering::Relaxed);
        }

        if stop_on_sqpoll && sqpoll_mode_active() {
            return;
        }

        if picked.is_none() {
            // No immediately runnable VCore: enter Dekker-safe idle sleep without re-locking SCHED.
            if let Some(telem) = crate::kmsg::sys_telemetry() {
                telem.cpus[cpu_idx].online.store(1, Ordering::Relaxed);
                telem.cpus[cpu_idx]
                    .role
                    .store(cpu_role::IDLE, Ordering::Relaxed);
                telem.cpus[cpu_idx]
                    .current_domain_id
                    .store(0, Ordering::Relaxed);
                telem.cpus[cpu_idx].ipi_count.store(
                    cpu.ipi_count.load(Ordering::Relaxed) as u64,
                    Ordering::Relaxed,
                );
            }
            cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
            CORE_STATES[cpu_idx].quiescent_epoch.store(
                GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                Ordering::Release,
            );
            crate::arch::disable_interrupts();
            IDLE_SCHED_CORES.fetch_or(1u64 << cpu_idx, Ordering::AcqRel);
            fence(Ordering::SeqCst);
            park_if_shutting_down();
            if let Some(r) = check_dekker_before_sleep(cpu_idx, seen_seq, false) {
                IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
                crate::arch::enable_interrupts();
                pending_wake = Some(r);
                continue;
            }
            let idle_start_ns = crate::arch::monotonic_ns();
            let next_deadline = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
            if next_deadline != u64::MAX {
                crate::arch::arm_timer_deadline(idle_start_ns, next_deadline);
            }
            crate::arch::wait_for_interrupt_atomic();
            IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
            let idle_ns = crate::arch::monotonic_ns()
                .saturating_sub(idle_start_ns)
                .max(1);
            if let Some(telem) = crate::kmsg::sys_telemetry() {
                telem.cpus[cpu_idx]
                    .idle_ticks
                    .fetch_add(idle_ns, Ordering::Relaxed);
            }
        }
    }
}
