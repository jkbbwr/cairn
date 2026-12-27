//! SMP VCore scheduling, dedicated `SQPOLL` core loop, timer/IRQ polling,
//! lock-free idle fast-path dispatch, and userspace-kernel register context transfer.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use cairn_abi::kmsg::cpu_role;
use cairn_abi::{
    Cqe, SyscallTrapFrame, TrustTier, cqe_flags, enter_flags, errno, flight_event, trap_arch,
};
use cairn_core::flight::emit_flight;

use crate::arch::MAX_CPUS;
use crate::arch::user::{self, UserContext, UserExit};
use crate::arch::vspace::VSpace;
use crate::mm::frame::{self, PhysAddr};
use crate::sqpoll;

use super::state::{
    CORE_IDLE_DOMAIN, CORE_STATES, GLOBAL_QSBR_EPOCH, GLOBAL_RUNNABLE_COUNT, HAS_CONSOLE_WAITERS,
    IDLE_SCHED_CORES, PENDING_QSBR_RECLAIM, PENDING_WAIT_DEADLINES, SCHED, SCHED_READY,
    SCHED_WAKE_SEQ, SHUTDOWN_PARKED_CPUS, SQPOLL_SLEEPING, SYSTEM_SHUTTING_DOWN, domain_meta,
};

/// Count of live domains that have enabled zero-trap `SQPOLL`.
///
/// While `0`, Core 1 adaptively participates in `smp_vcore_scheduler_loop` so no physical
/// core sits idle when no domain uses `SQPOLL`. As soon as any domain enables `SQPOLL`
/// (`SQPOLL_DOMAIN_COUNT > 0`), Core 1 immediately transitions to dedicated `SQPOLL` mode.
pub(super) static SQPOLL_DOMAIN_COUNT: AtomicU32 = AtomicU32::new(0);

#[inline]
fn sqpoll_mode_active() -> bool {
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
    DEFAULT_ESCROW_TTL_NS, IrqWatch, KernelRuntime, MAX_CONSOLE_RX_BUF, SQPOLL_IDLE_TIMEOUT_NS,
    VCoreState, VSpaceToken,
};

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

/// Sends a wake IPI to one idle scheduler core (excluding `exclude_cpu`), preferring `prefer_cpu`
/// when idle so cache-warm VCores resume on their last physical core without bouncing.
#[inline]
pub(super) fn wake_idle_scheduler_core_prefer(exclude_cpu: u32, prefer_cpu: Option<u32>) {
    SCHED_WAKE_SEQ.fetch_add(1, Ordering::Release);
    GLOBAL_RUNNABLE_COUNT.fetch_add(1, Ordering::Release);
    fence(Ordering::SeqCst);
    nudge_idle_scheduler_core_prefer_if_sleeping(exclude_cpu, prefer_cpu);
}

/// Sends a wake IPI to one idle scheduler core (excluding `exclude_cpu`), if any core is idle.
#[inline]
pub(super) fn wake_idle_scheduler_core(exclude_cpu: u32) {
    wake_idle_scheduler_core_prefer(exclude_cpu, None);
}

/// Lock-free wake of a single sleeping scheduler core (if any) without bumping runnable counts.
#[inline]
pub(super) fn nudge_idle_scheduler_core_if_sleeping(exclude_cpu: u32) {
    nudge_idle_scheduler_core_prefer_if_sleeping(exclude_cpu, None);
}

#[inline]
fn nudge_idle_scheduler_core_prefer_if_sleeping(exclude_cpu: u32, prefer_cpu: Option<u32>) {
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
            mask.trailing_zeros()
        };
        if (target as usize) < MAX_CPUS {
            CORE_STATES[target as usize]
                .wake_pending
                .store(true, Ordering::Release);
        }
        IDLE_SCHED_CORES.fetch_and(!(1u64 << target), Ordering::AcqRel);
        crate::arch::send_ipi(target);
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
    if deadline != u64::MAX {
        let now = crate::arch::monotonic_ns();
        if now >= deadline
            && PENDING_WAIT_DEADLINES
                .compare_exchange(deadline, u64::MAX, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            return Some(IdleWakeReason::Deadline);
        }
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
    if deadline != u64::MAX {
        let now = crate::arch::monotonic_ns();
        if now >= deadline
            && PENDING_WAIT_DEADLINES
                .compare_exchange(deadline, u64::MAX, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            return Some(IdleWakeReason::Deadline);
        }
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

impl KernelRuntime {
    pub(super) fn deliver_external_irq(&mut self, hw_irq: u32) -> bool {
        let mut woke_any = false;
        if !self.pending_irqs.contains(&hw_irq) {
            self.pending_irqs.push(hw_irq);
        }
        let watchers: Vec<IrqWatch> = self
            .irq_watches
            .iter()
            .copied()
            .filter(|w| w.hw_irq == hw_irq)
            .collect();
        for w in watchers {
            if let Some(tidx) = self.find_domain_idx(w.domain_id) {
                if self.domains[tidx].is_dead() {
                    continue;
                }
                let vidx = self.domains[tidx].resolve_live_vcore(w.vcore_idx as usize);
                if let Some(bm) = self.domains[tidx].vcores[vidx].active_bitmap() {
                    bm.mark_active(w.watch_idx as usize);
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
        let now = crate::arch::monotonic_ns();
        let _ = self.escrow.purge_expired(now);
        if self.escrow.is_empty() {
            self.earliest_escrow_expiry_ns = u64::MAX;
        } else if now >= self.earliest_escrow_expiry_ns {
            self.earliest_escrow_expiry_ns = now.saturating_add(DEFAULT_ESCROW_TTL_NS);
        }
        let me = crate::arch::current_cpu().cpu_id;
        for idx in 0..self.domains.len() {
            if self.domains[idx].is_dead() {
                continue;
            }
            let vcount = self.domains[idx].vcores.len();
            for vidx in 0..vcount {
                if self.domains[idx].vcores[vidx].state == VCoreState::Dead {
                    continue;
                }
                if let Some((dl, ud)) = self.domains[idx].vcores[vidx].timer_deadline_ns {
                    if now >= dl {
                        self.domains[idx].vcores[vidx].timer_deadline_ns = None;
                        let ts = self.domain_timestamp_ns(idx);
                        let cqe = Cqe::watch(ud, errno::OK, 0, 0, ts);
                        self.push_system_cqe_vcore(idx, vidx, cqe);
                    }
                }
                if !self.domains[idx].vcores[vidx].pending_wait_any.is_empty() {
                    let _ = self.poll_vcore_wait_any(idx, vidx, now);
                }
            }
            if !self.domains[idx].futex_waiters.is_empty() {
                let _ = self.poll_domain_futex_timeouts(idx, now);
            }
            let mut woke_timeout = false;
            let mut pref_cpu = None;
            for vc in &mut self.domains[idx].vcores {
                if let VCoreState::Parked { deadline_ns, .. } = vc.state {
                    if deadline_ns > 0 && now >= deadline_ns {
                        vc.state = VCoreState::Runnable;
                        vc.ctx.set_return(errno::ERR_TIMEOUT);
                        if pref_cpu.is_none() {
                            pref_cpu = vc.last_cpu;
                        }
                        woke_timeout = true;
                    }
                }
            }
            if woke_timeout {
                self.sync_domain_meta(idx);
                wake_idle_scheduler_core_prefer(me, pref_cpu);
            }
        }
    }

    /// Selects the next runnable, unowned `(dom_idx, vcore_idx)` for `cpu_id`, respecting
    /// trust-tier SMT isolation (reading the SMT sibling's trust tier lock-free from
    /// `CORE_STATES[sibling].running_tier`), and marks it `running_on = Some(cpu_id)`.
    ///
    /// Zero heap allocations: scans runnable VCores directly without constructing a `Vec`.
    pub(super) fn pick_next_vcore(
        &mut self,
        cpu_id: u32,
    ) -> Option<(usize, usize, u32, TrustTier, VSpaceToken)> {
        let mut n: usize = 0;
        let mut first = (0usize, 0usize);
        for (didx, dom) in self.domains.iter().enumerate() {
            if dom.is_dead() {
                continue;
            }
            for (vidx, vc) in dom.vcores.iter().enumerate() {
                if vc.state == VCoreState::Runnable && vc.running_on.is_none() {
                    if n == 0 {
                        first = (didx, vidx);
                    }
                    n += 1;
                }
            }
        }
        if n == 0 {
            return None;
        }

        let start = self.sched_cursor % n;
        // Lock-free atomic SMT sibling trust-tier lookup.
        let sibling = (cpu_id as usize) ^ 1;
        let sibling_tier = CORE_STATES.get(sibling).and_then(|s| s.running_tier_opt());

        let is_smt_isolated = |tier: TrustTier| -> bool {
            if tier == TrustTier::Untrusted {
                sibling_tier.is_none_or(|t| t == TrustTier::Untrusted)
            } else {
                sibling_tier != Some(TrustTier::Untrusted)
            }
        };

        let (chosen_pos, chosen_didx, chosen_vidx) = if n == 1 {
            let (didx, vidx) = first;
            let tier = self.domains[didx].trust_tier;
            let last_cpu = self.domains[didx].vcores[vidx].last_cpu;
            // Pass 1: cache-warm affinity when this core was the VCore's last CPU.
            if last_cpu == Some(cpu_id) && is_smt_isolated(tier) {
                (0, didx, vidx)
            } else if is_smt_isolated(tier) {
                // Pass 2: if the sole runnable VCore belongs to another idle core, nudge
                // that preferred core instead of bouncing the VCore cold onto our core.
                let idle_mask = IDLE_SCHED_CORES.load(Ordering::Acquire);
                if let Some(pref) = last_cpu
                    && pref != cpu_id
                    && (pref as usize) < MAX_CPUS
                    && (idle_mask & (1u64 << pref)) != 0
                {
                    CORE_STATES[pref as usize]
                        .wake_pending
                        .store(true, Ordering::Release);
                    IDLE_SCHED_CORES.fetch_and(!(1u64 << pref), Ordering::AcqRel);
                    crate::arch::send_ipi(pref);
                    return None;
                }
                (0, didx, vidx)
            } else {
                // Starvation-free fallback (cross_tier_barrier() always runs on tier transitions).
                (0, didx, vidx)
            }
        } else {
            // Round-robin scan from `start`: find first SMT-isolated candidate at `pos >= start`,
            // else wrap to first SMT-isolated candidate at `pos < start`, else fallback `start`.
            let mut after_start: Option<(usize, usize, usize)> = None;
            let mut before_start: Option<(usize, usize, usize)> = None;
            let mut at_start: Option<(usize, usize, usize)> = None;
            let mut pos: usize = 0;

            'scan: for (didx, dom) in self.domains.iter().enumerate() {
                if dom.is_dead() {
                    continue;
                }
                let isolated = is_smt_isolated(dom.trust_tier);
                for (vidx, vc) in dom.vcores.iter().enumerate() {
                    if vc.state == VCoreState::Runnable && vc.running_on.is_none() {
                        if pos == start {
                            at_start = Some((pos, didx, vidx));
                        }
                        if isolated {
                            if pos >= start {
                                after_start = Some((pos, didx, vidx));
                                break 'scan;
                            } else if before_start.is_none() {
                                before_start = Some((pos, didx, vidx));
                            }
                        }
                        pos += 1;
                    }
                }
            }

            after_start
                .or(before_start)
                .or(at_start)
                .unwrap_or((0, first.0, first.1))
        };

        self.sched_cursor = (chosen_pos + 1) % n;

        let dom = &mut self.domains[chosen_didx];
        let dom_id = dom.id;
        let tier = dom.trust_tier;
        let vspace_token = VSpaceToken::from_vspace(&dom.vspace);
        let vc = &mut dom.vcores[chosen_vidx];
        vc.running_on = Some(cpu_id);
        vc.last_cpu = Some(cpu_id);
        if (cpu_id as usize) < MAX_CPUS {
            CORE_STATES[cpu_id as usize].set_running(dom_id, tier);
        }
        Some((chosen_didx, chosen_vidx, dom_id, tier, vspace_token))
    }
}

/// Entry point executed on secondary SMP cores (`cpu_id >= 1`).
///
/// - **Core 1** (`cpu_id == 1`): adaptive `SQPOLL` / VCore core. Participates in
///   `smp_vcore_scheduler_loop` whenever `SQPOLL_DOMAIN_COUNT == 0`, and immediately
///   switches into dedicated zero-trap `SQPOLL` polling as soon as any domain enables `SQPOLL`.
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

/// Dedicated zero-trap `SQPOLL` loop executed on Core 1 while `SQPOLL_DOMAIN_COUNT > 0`,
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

        // Stay in zero-trap active spin while at least one ring is registered and inside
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

        SQPOLL_SLEEPING.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        park_if_shutting_down();
        if !sqpoll_mode_active() {
            SQPOLL_SLEEPING.store(false, Ordering::Release);
            return;
        }
        if CORE_STATES[idx].wake_pending.swap(false, Ordering::AcqRel)
            || (active_rings > 0 && sqpoll::poll_once() > 0)
        {
            SQPOLL_SLEEPING.store(false, Ordering::Release);
            if sqpoll::active_count() > 0 {
                sqpoll::set_notify_on_empty(false);
                last_active_ns = crate::arch::monotonic_ns();
            }
            continue;
        }

        let sleep_start_ns = crate::arch::monotonic_ns();
        crate::arch::enable_interrupts();
        crate::arch::wait_for_interrupt();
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
        // grant a fresh 5 ms zero-trap polling window.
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

    let mut picked: Option<(usize, usize, u32, TrustTier, VSpaceToken)> = None;
    let mut local_ctx = UserContext::new(0, 0, 0);
    let mut fpu_in_hw = false;
    let mut pending_wake: Option<IdleWakeReason> = None;

    loop {
        park_if_shutting_down();
        if picked.is_none() {
            if stop_on_sqpoll && sqpoll_mode_active() {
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
                IDLE_SCHED_CORES.fetch_or(1u64 << cpu_idx, Ordering::AcqRel);
                fence(Ordering::SeqCst);
                park_if_shutting_down();
                if let Some(r) = check_dekker_before_sleep(cpu_idx, seen_seq, true) {
                    IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
                    pending_wake = Some(r);
                    continue;
                }
                let idle_start_ns = crate::arch::monotonic_ns();
                let next_deadline = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
                if next_deadline != u64::MAX {
                    crate::arch::arm_timer_deadline(idle_start_ns, next_deadline);
                }
                crate::arch::enable_interrupts();
                crate::arch::wait_for_interrupt();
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

            let seen_seq = {
                let mut guard = SCHED.lock();
                let rt = guard.as_mut().expect("SCHED uninitialized");
                match reason {
                    IdleWakeReason::ExternalIrq(hw_irq) => {
                        let _ = rt.deliver_external_irq(hw_irq);
                        let _ = rt.poll_all_wait_any();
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
                    | IdleWakeReason::QsbrReclaim => {}
                }
                rt.sync_remote_quiescent_states();
                rt.drain_qsbr_reclaimable();
                rt.poll_expired_dma_drains();
                rt.poll_timers_and_deadlines();
                let _ = rt.poll_external_irqs();
                rt.refresh_system_telemetry();
                if stop_on_sqpoll && sqpoll_mode_active() {
                    picked = None;
                    rt.sync_sched_fastpath_state(true);
                } else {
                    picked = rt.pick_next_vcore(cpu_id);
                    if let Some((nd, nv, _, _, _)) = picked {
                        local_ctx = rt.domains[nd].vcores[nv].ctx.clone();
                    }
                    // Only nudge another idle core if we took work (if `picked.is_none()`, either
                    // nothing is runnable or `pick_next_vcore` already nudged the preferred core).
                    rt.sync_sched_fastpath_state(picked.is_some());
                }
                SCHED_WAKE_SEQ.load(Ordering::Acquire)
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
                IDLE_SCHED_CORES.fetch_or(1u64 << cpu_idx, Ordering::AcqRel);
                fence(Ordering::SeqCst);
                park_if_shutting_down();
                if let Some(r) = check_dekker_before_sleep(cpu_idx, seen_seq, false) {
                    IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
                    pending_wake = Some(r);
                    continue;
                }
                let idle_start_ns = crate::arch::monotonic_ns();
                let next_deadline = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
                if next_deadline != u64::MAX {
                    crate::arch::arm_timer_deadline(idle_start_ns, next_deadline);
                }
                crate::arch::enable_interrupts();
                crate::arch::wait_for_interrupt();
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

        let (dom_idx, vcore_idx, dom_id, tier, vspace_token) =
            picked.take().expect("picked VCore");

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

        vspace_token.activate();
        let enter_ns = crate::arch::monotonic_ns();
        let exit = unsafe { user::run_user(&mut local_ctx, &mut fpu_in_hw) };
        let exit_ns = crate::arch::monotonic_ns();
        // Detach the user VSpace and clear lock-free per-CPU running state before re-acquiring
        // `SCHED` so SMT siblings immediately see this core idle and dead page tables are safe.
        VSpace::activate_kernel();
        let _resched_requested = CORE_STATES[cpu_idx].need_resched.swap(false, Ordering::AcqRel);
        CORE_STATES[cpu_idx].set_idle();
        park_if_shutting_down();

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            let user_ns = exit_ns.saturating_sub(enter_ns).max(1);
            telem.cpus[cpu_idx]
                .user_ticks
                .fetch_add(user_ns, Ordering::Relaxed);
        }

        // Single `SCHED.lock()` acquisition: commit register state, advance QSBR, handle the
        // trap/IRQ, poll deadlines/IRQs, and immediately select the next runnable VCore.
        let seen_seq = {
            let mut guard = SCHED.lock();
            let rt = guard.as_mut().expect("SCHED uninitialized");

            if !rt.domains[dom_idx].is_dead() {
                rt.domains[dom_idx]
                    .telemetry()
                    .cpu_ns
                    .fetch_add(exit_ns.saturating_sub(enter_ns), Ordering::Relaxed);
            }

            {
                let vc = &mut rt.domains[dom_idx].vcores[vcore_idx];
                vc.running_on = None;
                if vc.state != VCoreState::Dead {
                    vc.ctx.commit_from_run(&mut local_ctx, fpu_in_hw);
                }
            }

            // If this secondary VCore was stopped/revoked while running on our core,
            // reclaim its dedicated 3-page SystemRing/ActiveBitmap now that it trapped out.
            if vcore_idx >= 1
                && !rt.domains[dom_idx].is_dead()
                && rt.domains[dom_idx].vcores[vcore_idx].state == VCoreState::Dead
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

            // Record QSBR quiescent state on every userspace -> kernel boundary and drain frames.
            rt.qsbr.quiescent_state(cpu_idx);
            rt.sync_remote_quiescent_states();
            rt.drain_qsbr_reclaimable();

            if rt.domains[dom_idx].vcores[vcore_idx].state != VCoreState::Dead {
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
                                let ctx = &rt.domains[dom_idx].vcores[vcore_idx].ctx;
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
                                let frame_ptr = frame::phys_to_virt(PhysAddr(frame_pa))
                                    as *mut SyscallTrapFrame;
                                unsafe {
                                    core::ptr::write_volatile(frame_ptr, trap_frame);
                                }
                                fence(Ordering::Release);
                                rt.domains[dom_idx].vcores[vcore_idx].state =
                                    VCoreState::SyscallTrapped;
                                rt.sync_domain_meta(dom_idx);
                                let trap_cqe = Cqe {
                                    user_data: 0,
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
                            if rt.domains[dom_idx].vcores[vcore_idx].state != VCoreState::Dead {
                                rt.domains[dom_idx].vcores[vcore_idx]
                                    .ctx
                                    .set_return(errno::OK);

                                if (flags & enter_flags::WAIT) != 0 {
                                    let ready =
                                        rt.domains[dom_idx].vcores[vcore_idx].unread_cqes() as u64;
                                    let has_pending_wait = !rt.domains[dom_idx].vcores[vcore_idx]
                                        .pending_wait_any
                                        .is_empty()
                                        || rt.domains[dom_idx]
                                            .futex_waiters
                                            .iter()
                                            .any(|w| w.vcore_idx == vcore_idx);
                                    let bm_pending = !has_pending_wait
                                        && rt.domains[dom_idx].vcores[vcore_idx]
                                            .active_bitmap()
                                            .is_some_and(|bm| bm.any_pending(1));
                                    if ready < min_complete && !bm_pending {
                                        if deadline_ns > 0
                                            && crate::arch::monotonic_ns() >= deadline_ns
                                        {
                                            rt.domains[dom_idx].vcores[vcore_idx]
                                                .ctx
                                                .set_return(errno::ERR_TIMEOUT);
                                        } else {
                                            rt.domains[dom_idx].vcores[vcore_idx].state =
                                                VCoreState::Parked {
                                                    min_complete,
                                                    deadline_ns,
                                                };
                                            rt.sync_domain_meta(dom_idx);
                                        }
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

            rt.poll_expired_dma_drains();
            rt.poll_timers_and_deadlines();
            let _ = rt.poll_external_irqs();
            rt.refresh_system_telemetry();
            if stop_on_sqpoll && sqpoll_mode_active() {
                picked = None;
                rt.sync_sched_fastpath_state(true);
            } else {
                picked = rt.pick_next_vcore(cpu_id);
                rt.sync_sched_fastpath_state(picked.is_some());
            }

            // SMP-safe lazy FPU switch-out flush:
            // - Same VCore resumed: leave live FPU/SIMD state in hardware (zero save/restore!)
            //   and refresh only the non-FPU registers (e.g. syscall return value).
            // - Different VCore, idle, or SQPOLL transition: flush hardware FPU state into
            //   the outgoing VCore's UserContext BEFORE releasing `SCHED` so SMP migration is
            //   100% race-free with zero cross-CPU FPU IPIs.
            let same_vcore = matches!(
                picked,
                Some((nd, nv, ndid, _, _))
                    if nd == dom_idx && nv == vcore_idx && ndid == dom_id
            );
            if fpu_in_hw && !same_vcore {
                if rt.domains[dom_idx].vcores[vcore_idx].state != VCoreState::Dead {
                    unsafe {
                        user::flush_fpu_on_switch_out(
                            &mut rt.domains[dom_idx].vcores[vcore_idx].ctx,
                            &mut fpu_in_hw,
                        );
                    }
                } else {
                    unsafe {
                        user::discard_fpu_on_switch_out(&mut fpu_in_hw);
                    }
                }
            }
            if let Some((nd, nv, _, _, _)) = picked {
                if same_vcore {
                    local_ctx.copy_non_fpu_from(&rt.domains[nd].vcores[nv].ctx);
                } else {
                    local_ctx = rt.domains[nd].vcores[nv].ctx.clone();
                }
            }
            SCHED_WAKE_SEQ.load(Ordering::Acquire)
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
            IDLE_SCHED_CORES.fetch_or(1u64 << cpu_idx, Ordering::AcqRel);
            fence(Ordering::SeqCst);
            park_if_shutting_down();
            if let Some(r) = check_dekker_before_sleep(cpu_idx, seen_seq, false) {
                IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
                pending_wake = Some(r);
                continue;
            }
            let idle_start_ns = crate::arch::monotonic_ns();
            let next_deadline = PENDING_WAIT_DEADLINES.load(Ordering::Acquire);
            if next_deadline != u64::MAX {
                crate::arch::arm_timer_deadline(idle_start_ns, next_deadline);
            }
            crate::arch::enable_interrupts();
            crate::arch::wait_for_interrupt();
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
