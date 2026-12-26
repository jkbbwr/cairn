//! IRQ claim/watch/ack, `OP_WAIT_ANY` readiness polling, and timer arming handlers.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cairn_abi::{CapId, Cqe, Sqe, TrustTier, cap_rights, errno};
use cairn_core::cspace::CapKind;
use cairn_rt::ACTIVE_BITMAP_WORDS;

use crate::domain::state::{IPC_STATE, NEXT_WATCH_GEN, domain_meta};
use crate::domain::{
    DOMAIN_STATE_EXITED, DOMAIN_STATE_FAULTED, DOMAIN_STATE_PARKED, DOMAIN_STATE_RUNNING, IrqWatch,
    KernelRuntime, MAX_PENDING_WAIT_ANY, PendingWaitAny, WaitSource,
};

impl KernelRuntime {
    pub(super) fn op_irq_claim(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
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

    pub(super) fn op_watch_add(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
        self.irq_watches
            .retain(|w| !(w.domain_id == dom_id && w.hw_irq == hw_irq));
        let watch_gen = NEXT_WATCH_GEN.fetch_add(1, Ordering::Relaxed);
        self.irq_watches.push(IrqWatch {
            hw_irq,
            domain_id: dom_id,
            watch_idx,
            watch_gen,
            user_data: sqe.user_data,
        });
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
        self.irq_watches
            .retain(|w| !(w.domain_id == dom_id && w.hw_irq == hw_irq));
        if !self.irq_watches.iter().any(|w| w.hw_irq == hw_irq) {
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
        self.pending_irqs.retain(|&irq| irq != hw_irq);
        crate::arch::unmask_external_irq(hw_irq);
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn is_wait_source_ready(&mut self, domain_idx: usize, source: WaitSource) -> bool {
        let dom_id = self.domains[domain_idx].id;
        match source {
            WaitSource::None => false,
            WaitSource::Doorbell(db_idx) => IPC_STATE.lock().is_doorbell_wait_ready(db_idx, dom_id),
            WaitSource::Irq(hw_irq) => self.pending_irqs.contains(&hw_irq),
            WaitSource::CapEndpoint(ep_id) => {
                if self.escrow.pending_for_endpoint(ep_id) > 0 {
                    return true;
                }
                IPC_STATE.lock().is_endpoint_ring_ready(ep_id, dom_id)
            }
            WaitSource::SystemRing => {
                if self.domains[domain_idx].unread_cqes() > 0 {
                    return true;
                }
                self.domains[domain_idx].trust_tier <= TrustTier::System && self.poll_console_rx()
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

    fn eval_wait_any_mask(&mut self, domain_idx: usize, sources: &[WaitSource; 3]) -> u32 {
        let mut mask = 0u32;
        for (i, &source) in sources.iter().enumerate() {
            if source != WaitSource::None && self.is_wait_source_ready(domain_idx, source) {
                mask |= 1u32 << i;
            }
        }
        if mask != 0 {
            self.consume_wait_any_ready(domain_idx, sources, mask);
        }
        mask
    }

    pub(in crate::domain) fn poll_domain_wait_any(&mut self, domain_idx: usize, now_ns: u64) -> bool {
        if self.domains[domain_idx].is_dead() || self.domains[domain_idx].pending_wait_any.is_empty()
        {
            return false;
        }
        let mut completed: Vec<Cqe> = Vec::new();
        let mut i = 0usize;
        while i < self.domains[domain_idx].pending_wait_any.len() {
            let wait = self.domains[domain_idx].pending_wait_any[i];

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
                self.domains[domain_idx].pending_wait_any.remove(i);
                completed.push(Cqe::simple(wait.user_data, e, 0));
                continue;
            }

            let mask = self.eval_wait_any_mask(domain_idx, &wait.sources);
            if mask != 0 {
                self.domains[domain_idx].pending_wait_any.remove(i);
                completed.push(Cqe::simple(wait.user_data, mask as i64, 0));
                continue;
            }
            if wait.deadline_ns > 0 && now_ns >= wait.deadline_ns {
                self.domains[domain_idx].pending_wait_any.remove(i);
                completed.push(Cqe::simple(wait.user_data, errno::ERR_TIMEOUT, 0));
                continue;
            }
            i += 1;
        }
        let woke = !completed.is_empty();
        for cqe in completed {
            self.push_system_cqe_inner(domain_idx, cqe);
        }
        woke
    }

    pub(in crate::domain) fn poll_all_wait_any(&mut self) -> bool {
        if !self
            .domains
            .iter()
            .any(|d| !d.is_dead() && !d.pending_wait_any.is_empty())
        {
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

    pub(super) fn op_wait_any(&mut self, domain_idx: usize, sqe: Sqe) -> Option<Cqe> {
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

        // Immediate non-blocking readiness check.
        let mask = self.eval_wait_any_mask(domain_idx, &sources);
        if mask != 0 {
            return Some(Cqe::simple(sqe.user_data, mask as i64, 0));
        }
        if timeout_ns == 0 {
            return Some(Cqe::simple(sqe.user_data, errno::ERR_AGAIN, 0));
        }
        if self.domains[domain_idx].pending_wait_any.len() >= MAX_PENDING_WAIT_ANY {
            return Some(Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0));
        }

        // Ensure hardware IRQ lines watched via `OP_WAIT_ANY` are enabled so IRQs wake us.
        for &src in &sources {
            if let WaitSource::Irq(hw_irq) = src {
                crate::arch::enable_external_irq(hw_irq);
            }
        }

        let deadline_ns = crate::arch::monotonic_ns().saturating_add(timeout_ns);
        self.domains[domain_idx].pending_wait_any.push(PendingWaitAny {
            user_data: sqe.user_data,
            caps,
            sources,
            deadline_ns,
        });
        None
    }

    pub(super) fn op_timer_arm(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let deadline = if sqe.flags == 1 {
            crate::arch::monotonic_ns().saturating_add(sqe.args[0])
        } else {
            sqe.args[0]
        };
        self.domains[domain_idx].timer_deadline_ns = Some((deadline, sqe.user_data));
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }
}
