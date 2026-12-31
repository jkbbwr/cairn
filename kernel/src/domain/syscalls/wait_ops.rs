//! IRQ claim/watch/ack, `OP_WAIT_ANY` readiness polling, and timer arming handlers.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use cairn_abi::{
    CapId, Cqe, PAGE_SIZE, Sqe, TrustTier, cap_rights, domain_priv, errno, flight_event, futex_op,
};
use cairn_core::cspace::CapKind;
use cairn_core::flight::emit_flight;
use cairn_rt::ACTIVE_BITMAP_WORDS;

use crate::domain::state::{
    GLOBAL_PENDING_WAIT_ANY_COUNT, HAS_CONSOLE_WAITERS, IPC_STATE, IRQ_STATE, NEXT_WATCH_GEN,
    domain_meta, register_futex_deadline, register_vcore_deadline,
};
use crate::domain::{
    DOMAIN_STATE_EXITED, DOMAIN_STATE_FAULTED, DOMAIN_STATE_PARKED, DOMAIN_STATE_RUNNING,
    FutexWaiter, IrqWatch, KernelRuntime, MAX_FUTEX_WAITERS, MAX_PENDING_WAIT_ANY,
    MAX_USER_VA_END, PendingWaitAny, VCoreState, WaitSource,
};

impl KernelRuntime {
    /// Toggles `PCI_COMMAND.INTX_DISABLE` on any PCI device owned by `domain_idx` (via an
    /// `IommuDomain` capability) whose interrupt line matches `hw_irq`.
    pub(in crate::domain) fn set_domain_pci_intx_for_irq(
        &self,
        domain_idx: usize,
        hw_irq: u32,
        enabled: bool,
    ) {
        if hw_irq == 0 || self.iommu_devices.is_empty() {
            return;
        }
        let mut candidate_devs: Vec<(u32, usize)> = Vec::new();
        for &(iommu_dom, dev_idx) in &self.iommu_devices {
            let irq_matches = crate::hw::iommu::with_hardware_state(|st| {
                st.device(dev_idx)
                    .is_some_and(|d| d.irq_line as u32 == hw_irq)
            });
            if irq_matches {
                candidate_devs.push((iommu_dom, dev_idx));
            }
        }
        if candidate_devs.is_empty() {
            return;
        }
        let cspace = &self.domains[domain_idx].cspace;
        for slot in 0..4096u32 {
            let Some(entry) = cspace.get_raw(CapId(slot)) else {
                continue;
            };
            if entry.kind != CapKind::IommuDomain {
                continue;
            }
            let dom_id = entry.object_id as u32;
            for &(iommu_dom, dev_idx) in &candidate_devs {
                if iommu_dom == dom_id {
                    let _ = crate::hw::iommu::set_pci_device_intx(dev_idx, enabled);
                }
            }
        }
    }

    pub(super) fn op_irq_claim(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if !self.domains[domain_idx].has_priv(domain_priv::IRQ) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let hw_irq = if sqe.args[0] == 0 {
            crate::arch::PLATFORM_CONSOLE_IRQ
        } else {
            sqe.args[0] as u32
        };
        let rights = cap_rights::WAIT | cap_rights::SIGNAL | cap_rights::GRANT | cap_rights::REVOKE;
        match self.alloc_cap(domain_idx, CapKind::Irq, hw_irq as u64, rights, None) {
            Ok((irq_cap, _)) => Cqe {
                user_data: sqe.user_data,
                result: irq_cap.raw() as i64,
                flags: 0,
                aux32: hw_irq,
                aux64: 0,
            },
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    pub(super) fn op_watch_add(&mut self, domain_idx: usize, vcore_idx: usize, sqe: Sqe) -> Cqe {
        let irq_cap = CapId(sqe.cap_or_grant);
        let watch_idx = sqe.args[0] as u32;
        if watch_idx >= (ACTIVE_BITMAP_WORDS as u32) * 64 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let hw_irq = match self.domains[domain_idx]
            .cspace
            .lookup(irq_cap, cap_rights::WAIT)
        {
            Ok(e) if e.kind == CapKind::Irq => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let dom_id = self.domains[domain_idx].id;
        let Some(sr) = self.domains[domain_idx]
            .vcores
            .get(vcore_idx)
            .and_then(|vc| vc.sys_ring.as_ref())
            .cloned()
        else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        let target_sched = Arc::clone(&self.domains[domain_idx].vcores[vcore_idx].sched);
        let watch_gen = NEXT_WATCH_GEN.fetch_add(1, Ordering::Relaxed);
        sr.record_watch_idx(watch_idx);
        IRQ_STATE.lock().add_watch(IrqWatch {
            hw_irq,
            domain_id: dom_id,
            vcore_idx: vcore_idx as u32,
            watch_idx,
            watch_gen,
            user_data: sqe.user_data,
            target_fast: sr,
            target_sched,
        });
        self.set_domain_pci_intx_for_irq(domain_idx, hw_irq, true);
        crate::arch::enable_external_irq(hw_irq);
        Cqe::simple(sqe.user_data, watch_gen as i64, 0)
    }

    pub(super) fn op_watch_del(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let irq_cap = CapId(sqe.cap_or_grant);
        let hw_irq = match self.domains[domain_idx]
            .cspace
            .lookup(irq_cap, cap_rights::WAIT)
        {
            Ok(e) if e.kind == CapKind::Irq => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let dom_id = self.domains[domain_idx].id;
        self.set_domain_pci_intx_for_irq(domain_idx, hw_irq, false);
        if IRQ_STATE.lock().remove_watch(dom_id, hw_irq) {
            crate::arch::mask_external_irq(hw_irq);
        }
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    pub(super) fn op_irq_ack(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let irq_cap = CapId(sqe.cap_or_grant);
        let hw_irq = match self.domains[domain_idx]
            .cspace
            .lookup(irq_cap, cap_rights::WAIT)
        {
            Ok(e) if e.kind == CapKind::Irq => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        IRQ_STATE.lock().pending_irqs.retain(|&irq| irq != hw_irq);
        crate::arch::unmask_external_irq(hw_irq);
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn is_wait_source_ready(
        &mut self,
        domain_idx: usize,
        vcore_idx: usize,
        source: WaitSource,
    ) -> bool {
        let dom_id = self.domains[domain_idx].id;
        match source {
            WaitSource::None => false,
            WaitSource::Doorbell(db_idx) => IPC_STATE.lock().is_doorbell_wait_ready(db_idx, dom_id),
            WaitSource::Irq(hw_irq) => IRQ_STATE.lock().pending_irqs.contains(&hw_irq),
            WaitSource::CapEndpoint(ep_id) => {
                if self.escrow.pending_for_endpoint(ep_id) > 0 {
                    return true;
                }
                IPC_STATE.lock().is_endpoint_ring_ready(ep_id, dom_id)
            }
            WaitSource::SystemRing => {
                if self.domains[domain_idx]
                    .vcores
                    .get(vcore_idx)
                    .is_some_and(|vc| vc.unread_cqes() > 0)
                {
                    return true;
                }
                vcore_idx == 0
                    && self.domains[domain_idx].trust_tier <= TrustTier::System
                    && self.poll_console_rx()
            }
            WaitSource::SelfConsole => {
                self.domains[domain_idx].trust_tier <= TrustTier::System && self.poll_console_rx()
            }
            WaitSource::OtherDomain(target_id) => {
                if let Some(meta) = domain_meta(target_id) {
                    if meta.exit_marker.load(Ordering::Acquire) != 0 {
                        return true;
                    }
                    let st = meta.state.load(Ordering::Acquire);
                    if st == DOMAIN_STATE_EXITED as u8 || st == DOMAIN_STATE_FAULTED as u8 {
                        return true;
                    }
                    if st == DOMAIN_STATE_RUNNING as u8 || st == DOMAIN_STATE_PARKED as u8 {
                        return false;
                    }
                }
                match self.find_domain_idx(target_id) {
                    None => true,
                    Some(tidx) => {
                        self.domains[tidx].is_dead()
                            || self.domains[tidx].inspect_state() == DOMAIN_STATE_FAULTED
                    }
                }
            }
        }
    }

    fn consume_wait_any_ready(
        &mut self,
        domain_idx: usize,
        sources: &[WaitSource; 3],
        mask: u32,
    ) {
        let dom_id = self.domains[domain_idx].id;
        let mut any_doorbell = false;
        for (i, &source) in sources.iter().enumerate() {
            if (mask & (1u32 << i)) != 0 && matches!(source, WaitSource::Doorbell(_)) {
                any_doorbell = true;
                break;
            }
        }
        if !any_doorbell {
            return;
        }
        let mut ipc = IPC_STATE.lock();
        for (i, &source) in sources.iter().enumerate() {
            if (mask & (1u32 << i)) == 0 {
                continue;
            }
            if let WaitSource::Doorbell(db_idx) = source {
                ipc.consume_doorbell_ready(db_idx, dom_id);
            }
        }
    }

    fn eval_wait_any_mask(
        &mut self,
        domain_idx: usize,
        vcore_idx: usize,
        sources: &[WaitSource; 3],
    ) -> u32 {
        let mut mask = 0u32;
        for (i, &source) in sources.iter().enumerate() {
            if source != WaitSource::None
                && self.is_wait_source_ready(domain_idx, vcore_idx, source)
            {
                mask |= 1u32 << i;
            }
        }
        if mask != 0 {
            self.consume_wait_any_ready(domain_idx, sources, mask);
        }
        mask
    }

    pub(in crate::domain) fn refresh_domain_wait_any_dag(&mut self, domain_idx: usize) {
        let dom_id = self.domains[domain_idx].id;
        let caller_tier = self.domains[domain_idx].trust_tier;
        let mut next_target: Option<(u32, TrustTier)> = None;
        let vcount = self.domains[domain_idx].vcores.len();
        'outer: for vi in 0..vcount {
            let waits: Vec<PendingWaitAny> = {
                let st = self.domains[domain_idx].vcores[vi].lock_sched();
                st.pending_wait_any.clone()
            };
            for w in waits {
                for src in w.sources {
                    if let WaitSource::OtherDomain(tid) = src {
                        if let Some(tidx) = self.find_domain_idx(tid)
                            && !self.domains[tidx].is_dead()
                        {
                            next_target = Some((tid, self.domains[tidx].trust_tier));
                            break 'outer;
                        }
                    }
                }
            }
        }
        match next_target {
            Some((target_id, target_tier)) => {
                let _ = self
                    .dag
                    .set_wait_intent(dom_id, caller_tier, target_id, target_tier);
            }
            None => {
                self.dag.clear_wait_intent(dom_id);
            }
        }
    }

    pub(in crate::domain) fn poll_vcore_wait_any(
        &mut self,
        domain_idx: usize,
        vcore_idx: usize,
        now_ns: u64,
    ) -> bool {
        if self.domains[domain_idx].is_dead()
            || vcore_idx >= self.domains[domain_idx].vcores.len()
            || self.domains[domain_idx].vcores[vcore_idx].state() == VCoreState::Dead
            || !self.domains[domain_idx].vcores[vcore_idx].has_pending_wait_any()
        {
            return false;
        }
        let mut completed: Vec<Cqe> = Vec::new();
        let mut removed_domain_wait = false;
        let snapshot = self.domains[domain_idx].vcores[vcore_idx].wait_any_snapshot();
        for wait in snapshot {
            let has_other_domain = wait
                .sources
                .iter()
                .any(|s| matches!(s, WaitSource::OtherDomain(_)));

            // Verify all watched capabilities remain live; wake immediately if revoked/closed.
            let mut cap_err = None;
            for &cap in &wait.caps {
                if cap != CapId::INVALID {
                    if let Err(e) = self.domains[domain_idx].cspace.lookup(cap, 0) {
                        cap_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = cap_err {
                if self.domains[domain_idx].vcores[vcore_idx]
                    .try_remove_wait_any(wait.user_data, wait.deadline_ns, wait.caps)
                    .is_some()
                {
                    if has_other_domain {
                        removed_domain_wait = true;
                    }
                    completed.push(Cqe::simple(wait.user_data, e, 0));
                }
                continue;
            }

            let mask = self.eval_wait_any_mask(domain_idx, vcore_idx, &wait.sources);
            if mask != 0 {
                if self.domains[domain_idx].vcores[vcore_idx]
                    .try_remove_wait_any(wait.user_data, wait.deadline_ns, wait.caps)
                    .is_some()
                {
                    if has_other_domain {
                        removed_domain_wait = true;
                    }
                    completed.push(Cqe::simple(wait.user_data, mask as i64, 0));
                }
                continue;
            }
            if wait.deadline_ns > 0 && now_ns >= wait.deadline_ns {
                if self.domains[domain_idx].vcores[vcore_idx]
                    .try_remove_wait_any(wait.user_data, wait.deadline_ns, wait.caps)
                    .is_some()
                {
                    if has_other_domain {
                        removed_domain_wait = true;
                    }
                    completed.push(Cqe::simple(wait.user_data, errno::ERR_TIMEOUT, 0));
                }
                continue;
            }
        }
        if removed_domain_wait {
            self.refresh_domain_wait_any_dag(domain_idx);
        }
        let woke = !completed.is_empty();
        if woke {
            self.sched_hints_dirty = true;
        }
        for cqe in completed {
            self.push_system_cqe_vcore_inner(domain_idx, vcore_idx, cqe);
        }
        woke
    }

    pub(in crate::domain) fn poll_domain_wait_any(&mut self, domain_idx: usize, now_ns: u64) -> bool {
        if self.domains[domain_idx].is_dead() || !self.domains[domain_idx].has_any_pending_wait_any()
        {
            return false;
        }
        let mut woke = false;
        let vcount = self.domains[domain_idx].vcores.len();
        for vidx in 0..vcount {
            if self.poll_vcore_wait_any(domain_idx, vidx, now_ns) {
                woke = true;
            }
        }
        woke
    }

    pub(in crate::domain) fn poll_all_wait_any(&mut self) -> bool {
        if GLOBAL_PENDING_WAIT_ANY_COUNT.load(Ordering::Acquire) == 0 {
            return false;
        }
        let now = crate::arch::monotonic_ns();
        let mut woke = false;
        for idx in 0..self.domains.len() {
            if self.poll_domain_wait_any(idx, now) {
                woke = true;
            }
        }
        woke
    }

    pub(super) fn op_wait_any(
        &mut self,
        domain_idx: usize,
        vcore_idx: usize,
        sqe: Sqe,
    ) -> Option<Cqe> {
        let timeout_ns = sqe.args[3];
        let dom_id = self.domains[domain_idx].id;
        let mut caps = [CapId::INVALID; 3];
        let mut sources = [WaitSource::None; 3];
        let mut active_count = 0usize;

        for i in 0..3 {
            let raw_u64 = sqe.args[i];
            if raw_u64 > u32::MAX as u64 {
                return Some(Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0));
            }
            let cap = CapId(raw_u64 as u32);
            caps[i] = cap;
            if cap == CapId::INVALID {
                continue;
            }
            active_count += 1;
            let entry = match self.domains[domain_idx].cspace.lookup(cap, 0) {
                Ok(e) => *e,
                Err(e) => return Some(Cqe::simple(sqe.user_data, e, 0)),
            };
            sources[i] = match entry.kind {
                CapKind::Doorbell => {
                    let db_idx = entry.object_id as usize;
                    if db_idx >= IPC_STATE.lock().doorbells.len() {
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0));
                    }
                    WaitSource::Doorbell(db_idx)
                }
                CapKind::Irq => {
                    if (entry.rights & cap_rights::WAIT) == 0 {
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                    }
                    let hw_irq = entry.object_id as u32;
                    WaitSource::Irq(hw_irq)
                }
                CapKind::CapEndpoint => {
                    if (entry.rights & cap_rights::READ) == 0 {
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                    }
                    WaitSource::CapEndpoint(entry.object_id)
                }
                CapKind::RingEndpoint => {
                    if (entry.rights & cap_rights::READ) == 0 {
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                    }
                    if entry.object_id != dom_id as u64 {
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0));
                    }
                    WaitSource::SystemRing
                }
                CapKind::Domain => {
                    if (entry.rights & cap_rights::READ) == 0 {
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                    }
                    let target_id = entry.object_id as u32;
                    if target_id == dom_id {
                        WaitSource::SelfConsole
                    } else {
                        WaitSource::OtherDomain(target_id)
                    }
                }
                _ => return Some(Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0)),
            };
        }

        if active_count == 0 {
            return Some(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
        }

        // Enforce DagWatchdog trust-tier inversion rule on any `WaitSource::OtherDomain`.
        let caller_tier = self.domains[domain_idx].trust_tier;
        let mut live_domain_target: Option<(u32, TrustTier)> = None;
        for &src in &sources {
            if let WaitSource::OtherDomain(target_id) = src {
                if let Some(tidx) = self.find_domain_idx(target_id) {
                    let target_tier = self.domains[tidx].trust_tier;
                    if !caller_tier.can_park_wait_on(target_tier) {
                        self.domains[domain_idx]
                            .telemetry()
                            .deadlock_injections
                            .fetch_add(1, Ordering::Relaxed);
                        let ts = self.domain_timestamp_ns(domain_idx);
                        emit_flight(
                            self.domains[domain_idx].flight_page(),
                            ts,
                            flight_event::DEADLOCK,
                            dom_id,
                            target_id,
                            errno::ERR_DEADLOCK as u64,
                            0,
                        );
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_DEADLOCK, 0));
                    }
                    if live_domain_target.is_none() && !self.domains[tidx].is_dead() {
                        live_domain_target = Some((target_id, target_tier));
                    }
                }
            }
        }

        // Immediate non-blocking readiness check.
        let mask = self.eval_wait_any_mask(domain_idx, vcore_idx, &sources);
        if mask != 0 {
            return Some(Cqe::simple(sqe.user_data, mask as i64, 0));
        }
        if timeout_ns == 0 {
            return Some(Cqe::simple(sqe.user_data, errno::ERR_AGAIN, 0));
        }
        if self.domains[domain_idx].vcores[vcore_idx].wait_any_len() >= MAX_PENDING_WAIT_ANY {
            return Some(Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0));
        }

        // Register blocking OtherDomain wait edge with DagWatchdog and break any cycle.
        if let Some((target_id, target_tier)) = live_domain_target {
            if self
                .dag
                .set_wait_intent(dom_id, caller_tier, target_id, target_tier)
                .is_err()
            {
                self.domains[domain_idx]
                    .telemetry()
                    .deadlock_injections
                    .fetch_add(1, Ordering::Relaxed);
                let ts = self.domain_timestamp_ns(domain_idx);
                emit_flight(
                    self.domains[domain_idx].flight_page(),
                    ts,
                    flight_event::DEADLOCK,
                    dom_id,
                    target_id,
                    errno::ERR_DEADLOCK as u64,
                    0,
                );
                return Some(Cqe::simple(sqe.user_data, errno::ERR_DEADLOCK, 0));
            }

            let victims = self.dag.detect_and_break_cycles();
            if !victims.is_empty() {
                let mut caller_victim = false;
                for &vid in &victims {
                    if vid == dom_id {
                        caller_victim = true;
                    }
                    if let Some(vidx) = self.find_domain_idx(vid) {
                        if self.domains[vidx].is_dead() {
                            continue;
                        }
                        self.domains[vidx]
                            .telemetry()
                            .deadlock_injections
                            .fetch_add(1, Ordering::Relaxed);
                        let ts = self.domain_timestamp_ns(vidx);
                        emit_flight(
                            self.domains[vidx].flight_page(),
                            ts,
                            flight_event::DEADLOCK,
                            vid,
                            dom_id,
                            errno::ERR_DEADLOCK as u64,
                            victims.len() as u64,
                        );
                        if vid != dom_id {
                            // Abort any pending OP_WAIT_ANY waiting on another domain in victim.
                            let mut aborted_cqes: Vec<(usize, Cqe)> = Vec::new();
                            let vcount = self.domains[vidx].vcores.len();
                            for vi in 0..vcount {
                                let snap = self.domains[vidx].vcores[vi].wait_any_snapshot();
                                for w in snap {
                                    if w.sources
                                        .iter()
                                        .any(|s| matches!(s, WaitSource::OtherDomain(_)))
                                        && self.domains[vidx].vcores[vi]
                                            .try_remove_wait_any(w.user_data, w.deadline_ns, w.caps)
                                            .is_some()
                                    {
                                        aborted_cqes.push((
                                            vi,
                                            Cqe::simple(w.user_data, errno::ERR_DEADLOCK, 0),
                                        ));
                                    }
                                }
                            }
                            if !aborted_cqes.is_empty() {
                                for (vi, cqe) in aborted_cqes {
                                    self.push_system_cqe_vcore(vidx, vi, cqe);
                                }
                            } else {
                                let mut woke = false;
                                let vcount = self.domains[vidx].vcores.len();
                                for vi in 0..vcount {
                                    if let Some(need_enqueue) = self.domains[vidx].vcores[vi]
                                        .try_wake_parked_with_result(errno::ERR_DEADLOCK)
                                    {
                                        if need_enqueue {
                                            self.enqueue_and_wake(vidx, vi);
                                        }
                                        woke = true;
                                    }
                                }
                                if woke {
                                    self.sync_domain_meta(vidx);
                                }
                            }
                        }
                    }
                }
                if caller_victim {
                    return Some(Cqe {
                        user_data: sqe.user_data,
                        result: errno::ERR_DEADLOCK,
                        flags: 0,
                        aux32: dom_id,
                        aux64: victims.len() as u64,
                    });
                }
            }
        }

        // Ensure hardware IRQ lines watched via `OP_WAIT_ANY` are enabled so IRQs wake us.
        for &src in &sources {
            if let WaitSource::Irq(hw_irq) = src {
                crate::arch::enable_external_irq(hw_irq);
            }
        }

        let deadline_ns = crate::arch::monotonic_ns().saturating_add(timeout_ns);
        if self.console_uart_mmio_owner.is_none()
            && self.domains[domain_idx].trust_tier <= TrustTier::System
            && sources.iter().any(|s| {
                matches!(s, WaitSource::SelfConsole)
                    || (vcore_idx == 0 && matches!(s, WaitSource::SystemRing))
            })
        {
            HAS_CONSOLE_WAITERS.store(true, Ordering::Release);
        }
        if let Some(sr) = self.domains[domain_idx].vcores[vcore_idx].sys_ring.as_ref() {
            sr.clear_pending_wakeup();
        }
        self.domains[domain_idx].vcores[vcore_idx].push_wait_any(PendingWaitAny {
            user_data: sqe.user_data,
            caps,
            sources,
            deadline_ns,
        });
        // Dekker re-check after publishing `pending_wait_any_count` (`SeqCst`) so a concurrent
        // zero-`SCHED` doorbell ring cannot be missed while registering this wait.
        let mask = self.eval_wait_any_mask(domain_idx, vcore_idx, &sources);
        if mask != 0 {
            if self.domains[domain_idx].vcores[vcore_idx]
                .try_remove_wait_any(sqe.user_data, deadline_ns, caps)
                .is_some()
            {
                if live_domain_target.is_some() {
                    self.refresh_domain_wait_any_dag(domain_idx);
                }
                return Some(Cqe::simple(sqe.user_data, mask as i64, 0));
            }
            // Already completed and pushed onto the SystemRing by a concurrent lock-free waker.
            return None;
        }
        register_vcore_deadline(deadline_ns, &self.domains[domain_idx].vcores[vcore_idx].sched);
        None
    }

    /// Arms a tickless per-VCore timer whose completion CQE is deferred until `deadline`
    /// expires (io_uring `IORING_OP_TIMEOUT` style).
    ///
    /// - `flags & 1 != 0`: relative delay in nanoseconds (`now + args[0]`).
    /// - `flags & 1 == 0`: absolute monotonic deadline (`args[0]`).
    /// - If `deadline <= now`, completes immediately with `errno::OK`.
    pub(super) fn op_timer_arm(
        &mut self,
        domain_idx: usize,
        vcore_idx: usize,
        sqe: Sqe,
    ) -> Option<Cqe> {
        let now = crate::arch::monotonic_ns();
        let deadline = if (sqe.flags & 1) != 0 {
            now.saturating_add(sqe.args[0])
        } else {
            sqe.args[0]
        };
        if now >= deadline {
            self.domains[domain_idx].vcores[vcore_idx].set_timer_deadline(None);
            let ts = self.domain_timestamp_ns(domain_idx);
            return Some(Cqe {
                user_data: sqe.user_data,
                result: errno::OK,
                flags: 0,
                aux32: 0,
                aux64: ts,
            });
        }
        if let Some(sr) = self.domains[domain_idx].vcores[vcore_idx].sys_ring.as_ref() {
            sr.clear_pending_wakeup();
        }
        self.domains[domain_idx].vcores[vcore_idx].set_timer_deadline(Some((
            deadline,
            sqe.user_data,
        )));
        register_vcore_deadline(deadline, &self.domains[domain_idx].vcores[vcore_idx].sched);
        None
    }

    pub(super) fn op_futex(
        &mut self,
        domain_idx: usize,
        vcore_idx: usize,
        sqe: Sqe,
    ) -> Option<Cqe> {
        let uaddr = sqe.args[0];
        let op = sqe.args[1];
        let val = sqe.args[2];
        let timeout_ns = sqe.args[3];

        // Validate 4-byte-aligned lower-half canonical user virtual address.
        if uaddr < PAGE_SIZE as u64
            || (uaddr & 3) != 0
            || uaddr.checked_add(4).is_none_or(|e| e > MAX_USER_VA_END)
        {
            return Some(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
        }

        match op {
            futex_op::WAIT => {
                let expected = val as u32;
                {
                    let mut mem = self.domains[domain_idx].mem.lock();
                    if mem.dead || mem.page_tables_freed {
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0));
                    }
                    let Some(pa) = mem.vspace.translate(uaddr) else {
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                    };
                    if !crate::mm::frame::is_usable_ram(pa.align_down()) {
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                    }
                    if mem.futex_waiters.len() >= MAX_FUTEX_WAITERS {
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0));
                    }
                    // True Dekker ordering against zero-`SCHED` `OP_FUTEX(WAKE)`: publish the
                    // incremented `futex_waiters_count` (`SeqCst`) + `SeqCst` fence BEFORE
                    // loading `*uaddr`, rolling back if the word already changed.
                    let prev_len = mem.futex_waiters.len();
                    self.domains[domain_idx]
                        .mem
                        .sync_futex_waiter_count(prev_len + 1);
                    core::sync::atomic::fence(Ordering::SeqCst);
                    let atomic_ptr = crate::mm::frame::phys_to_virt(pa) as *const AtomicU32;
                    let current = unsafe { (*atomic_ptr).load(Ordering::Acquire) };
                    if current != expected {
                        self.domains[domain_idx]
                            .mem
                            .sync_futex_waiter_count(prev_len);
                        return Some(Cqe::simple(sqe.user_data, errno::ERR_AGAIN, 0));
                    }
                    let deadline_ns = if timeout_ns > 0 {
                        crate::arch::monotonic_ns().saturating_add(timeout_ns)
                    } else {
                        0
                    };
                    let waiter_sched =
                        Arc::clone(&self.domains[domain_idx].vcores[vcore_idx].sched);
                    mem.futex_waiters.push(FutexWaiter {
                        vcore_idx,
                        uaddr,
                        user_data: sqe.user_data,
                        deadline_ns,
                        sched: waiter_sched,
                    });
                    drop(mem);
                    if deadline_ns > 0 {
                        register_futex_deadline(deadline_ns, &self.domains[domain_idx].mem);
                    }
                }
                if let Some(sr) = self.domains[domain_idx].vcores[vcore_idx].sys_ring.as_ref() {
                    sr.clear_pending_wakeup();
                }
                // Defer CQE completion until `futex_op::WAKE` or timeout; the calling VCore
                // parks cleanly when `enter_flags::WAIT` is requested (either in the same
                // `SUBMIT | WAIT` trap or after releasing userspace ring locks).
                None
            }
            futex_op::WAKE => {
                let max_wake = val.min(MAX_FUTEX_WAITERS as u64) as usize;
                core::sync::atomic::fence(Ordering::SeqCst);
                // Level 0 lock-free O(1) fast path for uncontended `Mutex::unlock` when no
                // sibling VCores are parked on any futex in this domain.
                if max_wake == 0 || self.domains[domain_idx].futex_waiter_count() == 0 {
                    return Some(Cqe::simple(sqe.user_data, 0, 0));
                }
                let mut woken = 0usize;
                let mut woken_waiters: Vec<FutexWaiter> = Vec::new();
                {
                    let mut mem = self.domains[domain_idx].mem.lock();
                    let mut i = 0usize;
                    while i < mem.futex_waiters.len() && woken < max_wake {
                        if mem.futex_waiters[i].uaddr == uaddr {
                            let w = mem.futex_waiters.remove(i);
                            woken_waiters.push(w);
                            woken += 1;
                        } else {
                            i += 1;
                        }
                    }
                    if woken > 0 {
                        self.domains[domain_idx]
                            .mem
                            .sync_futex_waiter_count(mem.futex_waiters.len());
                    }
                }
                for w in woken_waiters {
                    if w.vcore_idx >= self.domains[domain_idx].vcores.len()
                        || self.domains[domain_idx].vcores[w.vcore_idx].state() == VCoreState::Dead
                    {
                        continue;
                    }
                    let cqe = Cqe::simple(w.user_data, errno::OK, 0);
                    if w.vcore_idx == vcore_idx {
                        // Self-wake inside the active `drain_system_sq` batch.
                        if let Some(sr) = self.domains[domain_idx].vcores[vcore_idx]
                            .sys_ring
                            .as_ref()
                        {
                            let _ = sr.lock_ring().consumer.push_cqe(cqe);
                        }
                    } else {
                        // Deliver completion directly to `w.vcore_idx`'s own SystemRing and
                        // wake ONLY `w.vcore_idx` (preferring its last CPU).
                        self.push_system_cqe_vcore_inner(domain_idx, w.vcore_idx, cqe);
                    }
                }
                Some(Cqe::simple(sqe.user_data, woken as i64, 0))
            }
            _ => Some(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)),
        }
    }

    pub(in crate::domain) fn poll_domain_futex_timeouts(
        &mut self,
        domain_idx: usize,
        now_ns: u64,
    ) -> bool {
        if self.domains[domain_idx].is_dead() || self.domains[domain_idx].futex_waiter_count() == 0
        {
            return false;
        }
        let mut expired: Vec<FutexWaiter> = Vec::new();
        {
            let mut mem = self.domains[domain_idx].mem.lock();
            let mut i = 0usize;
            while i < mem.futex_waiters.len() {
                let dl = mem.futex_waiters[i].deadline_ns;
                if dl > 0 && now_ns >= dl {
                    let w = mem.futex_waiters.remove(i);
                    expired.push(w);
                } else {
                    i += 1;
                }
            }
            if !expired.is_empty() {
                self.domains[domain_idx]
                    .mem
                    .sync_futex_waiter_count(mem.futex_waiters.len());
            }
        }
        if expired.is_empty() {
            return false;
        }
        for w in expired {
            if w.vcore_idx < self.domains[domain_idx].vcores.len()
                && self.domains[domain_idx].vcores[w.vcore_idx].state() != VCoreState::Dead
            {
                self.push_system_cqe_vcore_inner(
                    domain_idx,
                    w.vcore_idx,
                    Cqe::simple(w.user_data, errno::ERR_TIMEOUT, 0),
                );
            }
        }
        true
    }
}
