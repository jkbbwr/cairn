//! Capability minting, revocation, closing, inspection, and memory quota splitting handlers.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cairn_abi::{
    CapId, Cqe, PAGE_SIZE, Sqe, cap_rights, cqe_flags, errno, flight_event, sqe_flags,
};
use cairn_core::cdt::{CdtNodeId, DEFAULT_REVOKE_QUANTUM, RevokeProgress};
use cairn_core::cspace::{CapKind, NO_CDT_NODE};
use cairn_core::dma_drain::DEFAULT_DMA_DRAIN_WINDOW_NS;
use cairn_core::flight::emit_flight;
use cairn_core::qsbr::RetiredItem;
use cairn_core::quota::QuotaId;

use crate::domain::state::{
    IOMMU_DOMAINS_COUNT, IPC_STATE, IRQ_STATE, QUOTAS, sync_dma_drain_deadline,
    sync_escrow_expiry_deadline,
};
use crate::domain::{KernelRuntime, decode_vcore_obj_id};

impl KernelRuntime {
    pub(super) fn op_quota_split(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let parent_cap = CapId(sqe.cap_or_grant);
        let child_limit = sqe.args[0];
        let dst_slot = CapId(sqe.args[1] as u32);

        let (parent_qid, parent_cdt) = match self.domains[domain_idx]
            .cspace
            .lookup(parent_cap, cap_rights::GRANT)
        {
            Ok(e) if e.kind == CapKind::MemoryQuota => (QuotaId(e.object_id as u32), e.cdt_node),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        if parent_cdt != NO_CDT_NODE && !self.cdt.is_live(CdtNodeId(parent_cdt)) {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let child_qid = match QUOTAS.lock().split(parent_qid, child_limit) {
            Ok(q) => q,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        // A split quota is a distinct kernel object (`child_qid`); `MemoryQuotaTable`
        // tracks the parent->child budget hierarchy while its CDT root owns `child_qid`.
        // `dst_slot == 0` (or `CapId::INVALID`) auto-allocates any free CSpace slot.
        let rights = cap_rights::READ | cap_rights::GRANT | cap_rights::REVOKE;
        let res = if dst_slot.raw() == 0 || dst_slot == CapId::INVALID {
            self.alloc_cap(domain_idx, CapKind::MemoryQuota, child_qid.raw() as u64, rights, None)
                .map(|(slot, _)| slot)
        } else {
            self.insert_cap_at(
                domain_idx,
                dst_slot,
                CapKind::MemoryQuota,
                child_qid.raw() as u64,
                rights,
                None,
            )
            .map(|_| dst_slot)
        };
        match res {
            Ok(slot) => Cqe::simple(sqe.user_data, slot.raw() as i64, 0),
            Err(e) => {
                let _ = QUOTAS.lock().revoke(child_qid, true);
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    pub(super) fn op_cap_mint(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let src_cap = CapId(sqe.cap_or_grant);
        let new_rights = sqe.args[0] as u32;
        let dst_slot = CapId(sqe.args[1] as u32);

        let (kind, obj_id, src_rights, src_cdt) = match self.domains[domain_idx]
            .cspace
            .lookup(src_cap, cap_rights::GRANT)
        {
            Ok(e) => (e.kind, e.object_id, e.rights, e.cdt_node),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        if (new_rights & !src_rights) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if src_cdt != NO_CDT_NODE && !self.cdt.is_live(CdtNodeId(src_cdt)) {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let parent = if src_cdt != NO_CDT_NODE {
            Some((CdtNodeId(src_cdt), None))
        } else {
            None
        };
        let res = if dst_slot.raw() == 0 || dst_slot == CapId::INVALID {
            self.alloc_cap(domain_idx, kind, obj_id, new_rights, parent)
                .map(|(slot, _)| slot)
        } else {
            self.insert_cap_at(domain_idx, dst_slot, kind, obj_id, new_rights, parent)
                .map(|_| dst_slot)
        };
        match res {
            Ok(slot) => Cqe::simple(sqe.user_data, slot.raw() as i64, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    pub(super) fn op_cap_revoke(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let root_cap = CapId(sqe.cap_or_grant);
        let force_cascade = (sqe.flags & sqe_flags::FORCE_CASCADE) != 0;

        let (_, obj_id, root_cdt) = match self.domains[domain_idx]
            .cspace
            .lookup(root_cap, cap_rights::REVOKE)
        {
            Ok(e) => (e.kind, e.object_id, e.cdt_node),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        if root_cdt == NO_CDT_NODE {
            let _ = self.domains[domain_idx].cspace.remove(root_cap);
            self.domains[domain_idx]
                .mem
                .unregister_doorbell_cap(root_cap.raw());
            self.domains[domain_idx]
                .mem
                .unregister_irq_cap(root_cap.raw());
            return Cqe::simple(sqe.user_data, 1, 0);
        }

        let mut job = match self.cdt.begin_revoke(CdtNodeId(root_cdt)) {
            Ok(j) => j,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let mut revoked_domains: Vec<u32> = Vec::new();
        let mut revoked_vcores: Vec<u64> = Vec::new();
        let mut revoked_quotas: Vec<QuotaId> = Vec::new();
        let mut revoked_iommu_domains: Vec<u32> = Vec::new();
        let mut revoked_memories: Vec<u64> = Vec::new();
        let mut revoked_slabs: Vec<u64> = Vec::new();
        let mut revoked_endpoints: Vec<u64> = Vec::new();
        let mut revoked_irqs: Vec<(u32, u32)> = Vec::new();

        // Bounded 64-node work-quantum teardown loop (preemptible across slices).
        let domains = &mut self.domains;
        let escrow = &mut self.escrow;
        let qsbr = &mut self.qsbr;
        let total = loop {
            let progress = self
                .cdt
                .step_revoke(&mut job, DEFAULT_REVOKE_QUANTUM, |target| {
                    if let Some(dom) = domains.iter_mut().find(|d| d.id == target.domain_id) {
                        let _ = dom.cspace.remove(target.cap_id);
                        dom.mem.unregister_doorbell_cap(target.cap_id.raw());
                        dom.mem.unregister_irq_cap(target.cap_id.raw());
                    }
                    escrow.purge_cdt_node(target.node.0);
                    qsbr.retire(RetiredItem::CdtNode(target.node.0));
                    // Tear down the underlying kernel object ONLY when an explicit owner node
                    // (`is_owner == true`, set solely at `insert_root`) is revoked, preventing
                    // sibling derivatives reparented by `OP_CAP_CLOSE` from prematurely
                    // destroying shared objects.
                    if let Some(k) = CapKind::from_tag(target.kind_tag) {
                        if k == CapKind::Irq {
                            revoked_irqs.push((target.domain_id, target.object_id as u32));
                        }
                        if target.is_owner {
                            match k {
                                CapKind::Domain => revoked_domains.push(target.object_id as u32),
                                CapKind::VCore => revoked_vcores.push(target.object_id),
                                CapKind::MemoryQuota => {
                                    revoked_quotas.push(QuotaId(target.object_id as u32));
                                }
                                CapKind::IommuDomain => {
                                    revoked_iommu_domains.push(target.object_id as u32);
                                }
                                CapKind::Memory => {
                                    revoked_memories.push(target.object_id);
                                }
                                CapKind::BufferSlab => {
                                    revoked_slabs.push(target.object_id);
                                }
                                CapKind::CapEndpoint => {
                                    revoked_endpoints.push(target.object_id);
                                }
                                _ => {}
                            }
                        }
                    }
                });
            match progress {
                RevokeProgress::More { .. } => {}
                RevokeProgress::Done { total_revoked } => break total_revoked,
            }
        };

        let caller_id = self.domains[domain_idx].id;
        for did in revoked_domains {
            if let Some(didx) = self.find_domain_idx(did) {
                if did != caller_id {
                    self.teardown_domain(didx);
                }
            }
        }
        for vc_obj in revoked_vcores {
            let (target_did, vidx, cap_gen) = decode_vcore_obj_id(vc_obj);
            if let Some(didx) = self.find_domain_idx(target_did) {
                if vidx < self.domains[didx].vcores.len()
                    && self.domains[didx].vcores[vidx].generation == cap_gen
                {
                    self.kill_vcore(didx, vidx, true);
                }
            }
        }
        let mut retire_frames: Vec<(u64, u32)> = Vec::new();
        for mem_id in revoked_memories {
            if let Some(pos) = self.memory_objects.iter().position(|m| m.id == mem_id) {
                let mappings = core::mem::take(&mut self.memory_objects[pos].mappings);
                let _ = self.unmap_memory_object_mappings(&mappings);
                if self.memory_objects[pos].dma_pin_count > 0 {
                    // Defer physical frame retirement until all active DMA pins drop to 0.
                    self.memory_objects[pos].revoked = true;
                } else {
                    let mem = self.memory_objects.swap_remove(pos);
                    let refund_bytes = (mem.pages.len() * PAGE_SIZE) as u64;
                    for pa in mem.pages {
                        retire_frames.push((pa.0, 1));
                    }
                    QUOTAS.lock().refund(mem.owner_quota, refund_bytes);
                }
            }
        }
        for slab_id in revoked_slabs {
            if let Some(slab) = IPC_STATE.lock().remove_slab_by_id(slab_id) {
                let _ = self.unmap_slab_mappings(&slab.mappings);
                let refund_bytes = (slab.pages * PAGE_SIZE) as u64;
                retire_frames.push((slab.slab_pa.0, slab.pages as u32));
                QUOTAS.lock().refund(slab.owner_quota, refund_bytes);
            }
        }
        for (phys, pages) in retire_frames {
            self.qsbr
                .retire(RetiredItem::QuarantinedFrame { phys, pages });
        }
        for ep_id in revoked_endpoints {
            let _ = self.escrow.purge_endpoint(ep_id);
            self.teardown_peer_ring_by_endpoint(ep_id);
        }
        if self.escrow.is_empty() {
            self.earliest_escrow_expiry_ns = u64::MAX;
            sync_escrow_expiry_deadline(u64::MAX);
        }
        for (dom_id, hw_irq) in revoked_irqs {
            let didx_opt = self.find_domain_idx(dom_id);
            let still_has_cap = didx_opt
                .is_some_and(|didx| self.domains[didx].mem.has_irq_cap_for(hw_irq));
            if !still_has_cap {
                if let Some(didx) = didx_opt {
                    self.set_domain_pci_intx_for_irq(didx, hw_irq, false);
                }
                if IRQ_STATE.lock().remove_watch(dom_id, hw_irq) {
                    crate::arch::mask_external_irq(hw_irq);
                }
            }
        }
        for qid in revoked_quotas {
            let res = QUOTAS.lock().revoke(qid, force_cascade);
            for aqid in res.affected_quotas {
                if aqid == QuotaId(0) {
                    continue;
                }
                let live_domain_uses_quota = self
                    .domains
                    .iter()
                    .any(|d| !d.is_dead() && d.quota_id == aqid);
                if force_cascade || !live_domain_uses_quota {
                    self.reclaim_quota_backed_objects(aqid);
                    if !live_domain_uses_quota {
                        let mut quotas = QUOTAS.lock();
                        if let Some(used) = quotas.get(aqid).map(|q| q.used_bytes()) {
                            if used > 0 {
                                quotas.refund(aqid, used);
                            }
                        }
                    }
                }
            }
        }

        // Initiate bounded graceful DMA drain for any revoked IOMMU domain with active mappings,
        // or immediately reclaim the hardware IOMMU domain slot & page tables if no mappings remain.
        self.teardown_iommu_domains(revoked_iommu_domains);

        let ts = self.domain_timestamp_ns(domain_idx);
        emit_flight(
            self.domains[domain_idx].flight_page(),
            ts,
            flight_event::CAP_REVOKE,
            self.domains[domain_idx].id,
            root_cap.raw(),
            total as u64,
            obj_id,
        );

        self.advance_qsbr_epoch();
        self.sync_remote_quiescent_states();
        self.drain_qsbr_reclaimable();
        self.poll_all_wait_any();

        Cqe::simple(sqe.user_data, total as i64, 0)
    }

    pub(in crate::domain) fn teardown_iommu_domains(&mut self, mut iommu_domains: Vec<u32>) {
        if iommu_domains.is_empty() {
            return;
        }
        iommu_domains.sort_unstable();
        iommu_domains.dedup();
        let now_ns = crate::arch::monotonic_ns();
        for iommu_dom in iommu_domains {
            let mut matching: Vec<(u64, u64, u32)> = self
                .iommu_mappings
                .iter()
                .filter(|m| m.iommu_dom_id == iommu_dom)
                .map(|m| (m.iova, m.phys, m.owner_domain_id))
                .collect();
            if matching.is_empty() {
                crate::hw::iommu::with_backend(|be| be.free_domain(iommu_dom));
                self.iommu_devices.retain(|&(dom, _)| dom != iommu_dom);
                IOMMU_DOMAINS_COUNT.store(self.iommu_devices.len() as u32, Ordering::Relaxed);
                self.revoked_iommu_domains.retain(|&dom| dom != iommu_dom);
                continue;
            }
            if !self.revoked_iommu_domains.contains(&iommu_dom) {
                self.revoked_iommu_domains.push(iommu_dom);
            }
            matching.sort_by_key(|&(iova, _, owner)| (owner, iova));

            let mut i = 0usize;
            while i < matching.len() {
                let (base_iova, first_phys, owner_id) = matching[i];
                let mut phys_pages = Vec::new();
                phys_pages.push(first_phys);
                let mut expected_next = base_iova.wrapping_add(PAGE_SIZE as u64);
                i += 1;
                while i < matching.len()
                    && matching[i].2 == owner_id
                    && matching[i].0 == expected_next
                {
                    phys_pages.push(matching[i].1);
                    expected_next = expected_next.wrapping_add(PAGE_SIZE as u64);
                    i += 1;
                }

                let drain_id = self.dma_drain.begin_drain(
                    iommu_dom,
                    owner_id,
                    base_iova,
                    phys_pages,
                    now_ns,
                    DEFAULT_DMA_DRAIN_WINDOW_NS,
                );
                let drain_dl = now_ns.saturating_add(DEFAULT_DMA_DRAIN_WINDOW_NS);
                self.earliest_dma_drain_deadline_ns =
                    self.earliest_dma_drain_deadline_ns.min(drain_dl);
                sync_dma_drain_deadline(self.earliest_dma_drain_deadline_ns);
                if let Some(owner_idx) = self.find_domain_idx(owner_id) {
                    if !self.domains[owner_idx].is_dead() {
                        let revoke_cqe = Cqe {
                            user_data: 0,
                            result: drain_id as i64,
                            flags: cqe_flags::REVOKED,
                            aux32: iommu_dom,
                            aux64: base_iova,
                        };
                        self.push_system_cqe(owner_idx, revoke_cqe);
                    }
                }
            }
        }
    }

    pub(super) fn op_cap_close(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let cap_id = CapId(sqe.cap_or_grant);
        match self.domains[domain_idx].cspace.remove(cap_id) {
            Ok(removed) => {
                if removed.kind == CapKind::Doorbell {
                    self.domains[domain_idx]
                        .mem
                        .unregister_doorbell_cap(cap_id.raw());
                } else if removed.kind == CapKind::Irq {
                    self.domains[domain_idx]
                        .mem
                        .unregister_irq_cap(cap_id.raw());
                }
                let mut closed_owner = false;
                if removed.cdt_node != NO_CDT_NODE {
                    if removed.kind == CapKind::IommuDomain {
                        if let Ok(mut job) = self.cdt.begin_revoke(CdtNodeId(removed.cdt_node)) {
                            let domains = &mut self.domains;
                            let escrow = &mut self.escrow;
                            let qsbr = &mut self.qsbr;
                            loop {
                                let progress = self.cdt.step_revoke(
                                    &mut job,
                                    DEFAULT_REVOKE_QUANTUM,
                                    |target| {
                                        if let Some(dom) =
                                            domains.iter_mut().find(|d| d.id == target.domain_id)
                                        {
                                            let _ = dom.cspace.remove(target.cap_id);
                                        }
                                        escrow.purge_cdt_node(target.node.0);
                                        qsbr.retire(RetiredItem::CdtNode(target.node.0));
                                        if target.is_owner {
                                            closed_owner = true;
                                        }
                                    },
                                );
                                if matches!(progress, RevokeProgress::Done { .. }) {
                                    break;
                                }
                            }
                            if self.escrow.is_empty() {
                                self.earliest_escrow_expiry_ns = u64::MAX;
                                sync_escrow_expiry_deadline(u64::MAX);
                            }
                        }
                    } else {
                        let _ = self.escrow.purge_cdt_node(removed.cdt_node);
                        if self.escrow.is_empty() {
                            self.earliest_escrow_expiry_ns = u64::MAX;
                            sync_escrow_expiry_deadline(u64::MAX);
                        }
                        if let Ok(closed) = self.cdt.close_node(CdtNodeId(removed.cdt_node)) {
                            closed_owner = closed.is_owner;
                        }
                    }
                }
                if removed.kind == CapKind::Irq {
                    let dom_id = self.domains[domain_idx].id;
                    let hw_irq = removed.object_id as u32;
                    if !self.domains[domain_idx].mem.has_irq_cap_for(hw_irq) {
                        self.set_domain_pci_intx_for_irq(domain_idx, hw_irq, false);
                        if IRQ_STATE.lock().remove_watch(dom_id, hw_irq) {
                            crate::arch::mask_external_irq(hw_irq);
                        }
                    }
                }
                if removed.kind == CapKind::IommuDomain && closed_owner {
                    self.teardown_iommu_domains(alloc::vec![removed.object_id as u32]);
                }
                if self.domains[domain_idx].has_any_pending_wait_any() {
                    let _ = self.poll_domain_wait_any(domain_idx, crate::arch::monotonic_ns());
                }
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    pub(super) fn op_cap_inspect(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let slot_idx = sqe.args[0] as u32;
        if slot_idx >= 4096 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_cap, cap_rights::INSPECT)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        match self.domains[tidx].cspace.get_raw(CapId(slot_idx)) {
            None => Cqe::simple(sqe.user_data, 0, 0),
            Some(e) => Cqe {
                user_data: sqe.user_data,
                result: e.kind.tag() as i64,
                flags: if e.revoking { cqe_flags::REVOKED } else { 0 },
                aux32: e.rights,
                aux64: ((e.cdt_node as u64) << 32) | (e.object_id & 0xFFFF_FFFF),
            },
        }
    }
}
