//! SMP VCore scheduling, dedicated `SQPOLL` core loop, timer/IRQ polling, and
//! userspace-kernel register context transfer.

use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

use cairn_abi::kmsg::cpu_role;
use cairn_abi::{Cqe, TrustTier, cqe_flags, enter_flags, errno, flight_event};
use cairn_core::flight::emit_flight;

use crate::arch::MAX_CPUS;
use crate::arch::user::{self, UserContext, UserExit};
use crate::arch::vspace::VSpace;
use crate::sqpoll;

use super::{
    CPU_QUIESCENT_EPOCH, GLOBAL_QSBR_EPOCH, IDLE_SCHED_CORES, IrqWatch, KernelRuntime, SCHED,
    SCHED_READY, SQPOLL_IDLE_TIMEOUT_NS, SQPOLL_SLEEPING, VCoreState, VSpaceToken,
};

/// Wakes the dedicated `SQPOLL` core (Core 1) via IPI if it is currently parked in adaptive sleep.
#[inline]
pub(super) fn wake_sqpoll_core() {
    if SQPOLL_SLEEPING.swap(false, Ordering::AcqRel) {
        crate::arch::send_ipi(1);
    }
}

/// Sends a wake IPI to one idle scheduler core (excluding `exclude_cpu`), if any core is idle.
#[inline]
pub(super) fn wake_idle_scheduler_core(exclude_cpu: u32) {
    let exclude_bit = if (exclude_cpu as usize) < MAX_CPUS {
        1u64 << exclude_cpu
    } else {
        0
    };
    let mask = IDLE_SCHED_CORES.load(Ordering::Acquire) & !exclude_bit;
    if mask != 0 {
        let target = mask.trailing_zeros();
        IDLE_SCHED_CORES.fetch_and(!(1u64 << target), Ordering::AcqRel);
        crate::arch::send_ipi(target);
    }
}

impl KernelRuntime {
    pub(super) fn poll_external_irqs(&mut self) -> bool {
        let mut woke_any = false;
        let mut got_any_irq = false;
        while let Some(hw_irq) = crate::arch::pop_pending_external_irq() {
            got_any_irq = true;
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
                    self.domains[tidx]
                        .active_bitmap()
                        .mark_active(w.watch_idx as usize);
                    let cqe = Cqe::watch(
                        w.user_data,
                        hw_irq as i64,
                        cqe_flags::MORE,
                        w.watch_idx / 64,
                        w.watch_gen,
                    );
                    self.push_system_cqe(tidx, cqe);
                    woke_any = true;
                }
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
        let me = crate::arch::current_cpu().cpu_id;
        for idx in 0..self.domains.len() {
            if self.domains[idx].is_dead() {
                continue;
            }
            if let Some((dl, ud)) = self.domains[idx].timer_deadline_ns {
                if now >= dl {
                    self.domains[idx].timer_deadline_ns = None;
                    let ts = self.domain_timestamp_ns(idx);
                    let cqe = Cqe::watch(ud, errno::OK, 0, 0, ts);
                    self.push_system_cqe(idx, cqe);
                }
            }
            if !self.domains[idx].pending_wait_any.is_empty() {
                let _ = self.poll_domain_wait_any(idx, now);
            }
            let mut woke_timeout = false;
            for vc in &mut self.domains[idx].vcores {
                if let VCoreState::Parked { deadline_ns, .. } = vc.state {
                    if deadline_ns > 0 && now >= deadline_ns {
                        vc.state = VCoreState::Runnable;
                        vc.ctx.set_return(errno::ERR_TIMEOUT);
                        woke_timeout = true;
                    }
                }
            }
            if woke_timeout {
                wake_idle_scheduler_core(me);
            }
        }
    }

    /// Selects the next runnable, unowned `(dom_idx, vcore_idx)` for `cpu_id`, respecting
    /// trust-tier SMT isolation (avoiding co-scheduling `Untrusted` alongside `System`/`User`
    /// on an SMT sibling core when isolated cores or same-tier work exist), and marks it
    /// `running_on = Some(cpu_id)`.
    pub(super) fn pick_next_vcore(
        &mut self,
        cpu_id: u32,
    ) -> Option<(usize, usize, u32, TrustTier, VSpaceToken, UserContext)> {
        let mut candidates: Vec<(usize, usize)> = Vec::new();
        for (didx, dom) in self.domains.iter().enumerate() {
            if dom.is_dead() {
                continue;
            }
            for (vidx, vc) in dom.vcores.iter().enumerate() {
                if vc.state == VCoreState::Runnable && vc.running_on.is_none() {
                    candidates.push((didx, vidx));
                }
            }
        }
        if candidates.is_empty() {
            return None;
        }

        let n = candidates.len();
        let start = self.sched_cursor % n;
        let sibling = (cpu_id as usize) ^ 1;
        let sibling_tier = self.core_running_tier.get(sibling).copied().flatten();

        let is_smt_isolated = |tier: TrustTier| -> bool {
            if tier == TrustTier::Untrusted {
                sibling_tier.is_none_or(|t| t == TrustTier::Untrusted)
            } else {
                sibling_tier != Some(TrustTier::Untrusted)
            }
        };

        let mut chosen_pos = None;
        // Pass 1: cache-warm affinity — when a single VCore is runnable (e.g. `init` in
        // interactive shell), keep it glued to its last physical CPU instead of bouncing cores.
        // Under contention (n > 1), fall through to round-robin Pass 2 so a yielding VCore can
        // never re-pick itself and starve newly spawned VCores (`last_cpu == None`).
        if n == 1 {
            let (didx, vidx) = candidates[0];
            if self.domains[didx].vcores[vidx].last_cpu == Some(cpu_id)
                && is_smt_isolated(self.domains[didx].trust_tier)
            {
                chosen_pos = Some(0);
            }
        }
        // Pass 2: work-stealing — pick an SMT-isolated runnable VCore whose preferred core is
        // not currently idle (or if we're Core 0 / multiple candidates exist). If the only
        // runnable VCore belongs to another idle core, nudge that preferred core instead of
        // bouncing the VCore cold onto our core.
        if chosen_pos.is_none() {
            let idle_mask = IDLE_SCHED_CORES.load(Ordering::Acquire);
            for off in 0..n {
                let pos = (start + off) % n;
                let (didx, vidx) = candidates[pos];
                if !is_smt_isolated(self.domains[didx].trust_tier) {
                    continue;
                }
                if n == 1
                    && let Some(pref) = self.domains[didx].vcores[vidx].last_cpu
                    && pref != cpu_id
                    && (pref as usize) < MAX_CPUS
                    && (idle_mask & (1u64 << pref)) != 0
                {
                    IDLE_SCHED_CORES.fetch_and(!(1u64 << pref), Ordering::AcqRel);
                    crate::arch::send_ipi(pref);
                    return None;
                }
                chosen_pos = Some(pos);
                break;
            }
        }
        // Starvation-free fallback: if no SMT-isolated candidate exists, still pick the next
        // runnable VCore (cross_tier_barrier() always runs on tier transitions).
        let pos = chosen_pos.unwrap_or(start);
        self.sched_cursor = (pos + 1) % n;

        let (didx, vidx) = candidates[pos];
        let dom = &mut self.domains[didx];
        let dom_id = dom.id;
        let tier = dom.trust_tier;
        let vspace_token = VSpaceToken::from_vspace(&dom.vspace);
        let vc = &mut dom.vcores[vidx];
        vc.running_on = Some(cpu_id);
        vc.last_cpu = Some(cpu_id);
        let local_ctx = vc.ctx.clone();
        if (cpu_id as usize) < MAX_CPUS {
            self.core_running_tier[cpu_id as usize] = Some(tier);
        }
        Some((didx, vidx, dom_id, tier, vspace_token, local_ctx))
    }
}

/// Entry point executed on secondary SMP cores (`cpu_id >= 1`).
///
/// - **Core 1** (`cpu_id == 1`): dedicated zero-trap `SQPOLL` core polling registered rings
///   and advancing QSBR quiescent states with zero `SCHED` lock contention.
/// - **Cores 2..N** (`cpu_id >= 2`): full SMP VCore scheduler cores executing runnable VCores
///   concurrently alongside Core 0 once `boot_root_supervisor` publishes `SCHED_READY`.
pub fn ap_main(cpu_id: u32) -> ! {
    if cpu_id == 1 {
        sqpoll_core_loop(cpu_id);
    }

    let idx = (cpu_id as usize).min(MAX_CPUS - 1);
    if let Some(telem) = crate::kmsg::sys_telemetry() {
        telem.cpus[idx].online.store(1, Ordering::Release);
        telem.cpus[idx].role.store(cpu_role::IDLE, Ordering::Release);
    }

    while !SCHED_READY.load(Ordering::Acquire) {
        fence(Ordering::SeqCst);
        CPU_QUIESCENT_EPOCH[idx].store(
            GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
            Ordering::Release,
        );
        core::hint::spin_loop();
    }

    smp_vcore_scheduler_loop(cpu_id);
}

/// Dedicated zero-trap `SQPOLL` loop executed on Core 1 with adaptive idle sleep.
///
/// Actively spins with zero traps while registered rings are submitting work (plus a 5 ms
/// grace window after the last serviced SQE), then arms `SQ_NOTIFY_ON_EMPTY` with a full
/// Dekker re-check and parks in `wait_for_interrupt()` so idle systems burn ~0% CPU.
fn sqpoll_core_loop(cpu_id: u32) -> ! {
    let cpu = crate::arch::current_cpu();
    let idx = (cpu_id as usize).min(MAX_CPUS - 1);
    if let Some(telem) = crate::kmsg::sys_telemetry() {
        telem.cpus[idx].online.store(1, Ordering::Release);
        telem.cpus[idx].role.store(cpu_role::SQPOLL, Ordering::Release);
        telem.cpus[idx].current_domain_id.store(0, Ordering::Relaxed);
    }

    crate::arch::enable_interrupts();
    let mut last_active_ns: u64 = 0;

    loop {
        let poll_start_ns = crate::arch::monotonic_ns();
        let serviced = sqpoll::poll_once();
        let now_ns = crate::arch::monotonic_ns();

        cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
        fence(Ordering::SeqCst);
        CPU_QUIESCENT_EPOCH[idx].store(
            GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
            Ordering::Release,
        );

        let active_rings = sqpoll::active_count();
        if serviced > 0 {
            last_active_ns = now_ns;
        }

        if let Some(telem) = crate::kmsg::sys_telemetry() {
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

        // Dekker sleep protocol: publish SQ_NOTIFY_ON_EMPTY, SeqCst fence, re-check rings.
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
        CPU_QUIESCENT_EPOCH[idx].store(
            GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
            Ordering::Release,
        );

        let sleep_start_ns = crate::arch::monotonic_ns();
        SQPOLL_SLEEPING.store(true, Ordering::Release);
        crate::arch::enable_interrupts();
        crate::arch::wait_for_interrupt();
        SQPOLL_SLEEPING.store(false, Ordering::Release);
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

/// True multi-core SMP VCore scheduler loop executed concurrently on Core 0 and Cores 2..N.
///
/// Never holds `SCHED` while executing userspace (`user::run_user`).
pub(super) fn smp_vcore_scheduler_loop(cpu_id: u32) -> ! {
    let cpu = crate::arch::current_cpu();
    let cpu_idx = (cpu_id as usize).min(MAX_CPUS - 1);
    let mut last_tier = TrustTier::System;

    if let Some(telem) = crate::kmsg::sys_telemetry() {
        telem.cpus[cpu_idx].online.store(1, Ordering::Release);
    }

    // Ensure IRQs are unmasked outside critical sections so AP/BSP cores service IPIs & timers.
    crate::arch::enable_interrupts();

    loop {
        let picked = {
            let mut guard = SCHED.lock();
            let rt = guard.as_mut().expect("SCHED uninitialized");
            rt.sync_remote_quiescent_states();
            rt.drain_qsbr_reclaimable();
            rt.poll_expired_dma_drains();
            rt.poll_timers_and_deadlines();
            let _ = rt.poll_external_irqs();
            rt.refresh_system_telemetry();
            rt.pick_next_vcore(cpu_id)
        };

        let Some((dom_idx, vcore_idx, dom_id, tier, vspace_token, mut local_ctx)) = picked else {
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
            fence(Ordering::SeqCst);
            CPU_QUIESCENT_EPOCH[cpu_idx].store(
                GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                Ordering::Release,
            );
            let idle_start_ns = crate::arch::monotonic_ns();
            IDLE_SCHED_CORES.fetch_or(1u64 << cpu_idx, Ordering::AcqRel);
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
        let exit = unsafe { user::run_user(&mut local_ctx) };
        let exit_ns = crate::arch::monotonic_ns();
        // Detach the user VSpace before releasing `vc.running_on` so another core can safely
        // free a dead domain's page tables without any remote CPU still referencing them in CR3/satp.
        VSpace::activate_kernel();

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            let user_ns = exit_ns.saturating_sub(enter_ns).max(1);
            telem.cpus[cpu_idx]
                .user_ticks
                .fetch_add(user_ns, Ordering::Relaxed);
        }

        // Re-acquire SCHED to commit register state, advance QSBR, and handle the trap/IRQ.
        let mut guard = SCHED.lock();
        let rt = guard.as_mut().expect("SCHED uninitialized");
        rt.core_running_tier[cpu_idx] = None;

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
                vc.ctx = local_ctx;
            }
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

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            let kern_ns = crate::arch::monotonic_ns()
                .saturating_sub(exit_ns)
                .max(1);
            telem.cpus[cpu_idx]
                .kernel_ticks
                .fetch_add(kern_ns, Ordering::Relaxed);
        }

        if rt.domains[dom_idx].vcores[vcore_idx].state == VCoreState::Dead {
            continue;
        }

        match exit {
            UserExit::RingEnter {
                flags,
                min_complete,
                deadline_ns,
            } => {
                if let Some(telem) = crate::kmsg::sys_telemetry() {
                    telem.trap_total_count.fetch_add(1, Ordering::Relaxed);
                }
                rt.domains[dom_idx]
                    .telemetry()
                    .ring_enters
                    .fetch_add(1, Ordering::Relaxed);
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
                    rt.drain_system_sq(dom_idx);
                }
                if rt.domains[dom_idx].vcores[vcore_idx].state == VCoreState::Dead {
                    continue;
                }
                rt.domains[dom_idx].vcores[vcore_idx]
                    .ctx
                    .set_return(errno::OK);

                if (flags & enter_flags::WAIT) != 0 {
                    let ready = rt.domains[dom_idx].unread_cqes() as u64;
                    let has_pending_wait = !rt.domains[dom_idx].pending_wait_any.is_empty();
                    let bm_pending =
                        !has_pending_wait && rt.domains[dom_idx].active_bitmap().any_pending(1);
                    if ready < min_complete && !bm_pending {
                        if deadline_ns > 0 && crate::arch::monotonic_ns() >= deadline_ns {
                            rt.domains[dom_idx].vcores[vcore_idx]
                                .ctx
                                .set_return(errno::ERR_TIMEOUT);
                        } else {
                            rt.domains[dom_idx].vcores[vcore_idx].state = VCoreState::Parked {
                                min_complete,
                                deadline_ns,
                            };
                        }
                    }
                }
            }
            UserExit::Irq => {
                rt.poll_timers_and_deadlines();
                let _ = rt.poll_external_irqs();
            }
            UserExit::PageFault {
                far,
                pc,
                esr,
                is_write,
                is_exec,
            } => {
                rt.handle_page_fault(dom_idx, vcore_idx, dom_id, far, pc, esr, is_write, is_exec);
            }
            UserExit::Exception { ec, esr, elr, far } => {
                rt.handle_exception(dom_idx, vcore_idx, dom_id, ec, esr, elr, far);
            }
        }
    }
}
