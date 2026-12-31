//! Inter-domain IPC primitives: SPSC rings, peer ring attach/detach, doorbells,
//! shared buffer slabs, escrow capability transfers, ring tap interposition, and
//! CSpace/CDT capability insertion helpers.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, Sqe, cap_rights, cqe_flags,
    domain_priv, errno, flight_event, sqe_flags,
};
use cairn_core::cdt::CdtNodeId;
use cairn_core::cspace::{CapEntry, CapKind, L2_SLAB_BYTES, NO_CDT_NODE};
use cairn_core::escrow::GrantId;
use cairn_core::flight::emit_flight;
use cairn_core::qsbr::RetiredItem;
use cairn_core::quota::QuotaId;
use cairn_core::slab::BufferSlabMeta;
use cairn_rt::ACTIVE_BITMAP_WORDS;

use crate::arch::MapFlags;
use crate::mm::frame::{self, PhysAddr};
use crate::sqpoll;

use super::scheduler::wake_sqpoll_core;
use super::state::{
    GLOBAL_DOORBELL_WAIT_ANY_COUNT, IPC_STATE, NEXT_ENDPOINT_ID, NEXT_SLAB_ID, NEXT_SLAB_SLOT,
    NEXT_WATCH_GEN, QUOTAS, domain_meta, sync_escrow_expiry_deadline,
};
use super::{
    DEFAULT_ESCROW_TTL_NS, DoorbellTarget, KernelRuntime, PEER_RING_LEN, PeerRingMapping,
    RESERVED_CTRL_CQ_HEADROOM, RING_CREATE_FLAG_RESET, RingTapState, SLAB_SLOT_COUNT,
    SYS_CQ_LEN, SYS_SQ_LEN, SlabMapping, StandaloneSlab, WATCH_IDX_PEER, validate_user_va_range,
};

impl KernelRuntime {
    pub(super) fn push_system_cqe_vcore_inner(
        &mut self,
        target_idx: usize,
        target_vcore: usize,
        cqe: Cqe,
    ) {
        if self.domains[target_idx].is_dead() {
            return;
        }
        let vidx = self.domains[target_idx].resolve_live_vcore(target_vcore);
        if self.domains[target_idx].vcores[vidx].sys_ring.is_none() {
            return;
        }
        // If we are currently inside `drain_system_sq` for `(target_idx, vidx)`, stage the CQE
        // directly into the active ring consumer WITHOUT unregistering SQPOLL, rebuilding
        // cursors (which would rewind uncommitted `sq_head`/`cq_tail`), or re-registering SQPOLL
        // mid-batch; `drain_system_sq` commits, flushes, and re-registers on exit.
        let in_active_drain = self.active_sq_drain == Some((target_idx, vidx));
        let was_sqpoll = !in_active_drain && vidx == 0 && self.domains[target_idx].sqpoll_enabled;
        let dom_id = self.domains[target_idx].id;
        if was_sqpoll {
            sqpoll::unregister_domain(dom_id);
            if let Some(sr) = self.domains[target_idx].vcores[0].sys_ring.as_ref() {
                sr.lock_ring().rebuild_consumer();
            }
        }
        if let Some(sr) = self.domains[target_idx].vcores[vidx].sys_ring.as_ref() {
            let mut ring = sr.lock_ring();
            let _ = ring.consumer.push_cqe(cqe);
            if !in_active_drain {
                ring.consumer.flush_cq();
            }
        }
        if was_sqpoll && !self.domains[target_idx].is_dead() {
            if let Some(sr) = self.domains[target_idx].vcores[0].sys_ring.as_ref() {
                let prod_pa = sr.prod_pa;
                let cons_pa = sr.cons_pa;
                let prod_ptr = frame::phys_to_virt(prod_pa) as *const ProducerControl;
                let cons_ptr = frame::phys_to_virt(cons_pa) as *mut ConsumerControl;
                let sq_ptr = unsafe { frame::phys_to_virt(prod_pa).add(64) } as *const Sqe;
                let cq_ptr = unsafe { frame::phys_to_virt(cons_pa).add(64) } as *mut Cqe;
                {
                    let _ring_guard = sr.lock_ring();
                    let _ = unsafe {
                        sqpoll::register_ring(
                            dom_id, prod_ptr, cons_ptr, sq_ptr, SYS_SQ_LEN, cq_ptr, SYS_CQ_LEN,
                        )
                    };
                }
                wake_sqpoll_core();
            }
        }
        if !in_active_drain {
            let _ = self.wake_vcore_if_parked(target_idx, vidx);
        }
    }

    pub(super) fn push_system_cqe_vcore(
        &mut self,
        target_idx: usize,
        target_vcore: usize,
        cqe: Cqe,
    ) {
        let vidx = self.domains[target_idx].resolve_live_vcore(target_vcore);
        self.push_system_cqe_vcore_inner(target_idx, vidx, cqe);
        if self.domains[target_idx].vcores[vidx].has_pending_wait_any() {
            let _ = self.poll_vcore_wait_any(target_idx, vidx, crate::arch::monotonic_ns());
        }
    }

    pub(super) fn push_system_cqe(&mut self, target_idx: usize, cqe: Cqe) {
        self.push_system_cqe_vcore(target_idx, 0, cqe);
    }

    pub(super) fn insert_cap_at(
        &mut self,
        domain_idx: usize,
        slot: CapId,
        kind: CapKind,
        object_id: u64,
        rights: u32,
        parent_cdt: Option<(CdtNodeId, Option<u64>)>,
    ) -> Result<CdtNodeId, i64> {
        let domain_id = self.domains[domain_idx].id;
        let quota_id = self.domains[domain_idx].quota_id;

        // Validate slot bounds and occupancy BEFORE touching quota, CDT, or CSpace.
        {
            let cspace = &self.domains[domain_idx].cspace;
            if cspace.slot_gen(slot).is_none() {
                return Err(errno::ERR_INVAL);
            }
            if cspace.get_raw(slot).is_some() {
                return Err(errno::ERR_BUSY);
            }
        }

        // Determine if this slot's 64-entry L2 slab has never been allocated yet and charge
        // `L2_SLAB_BYTES` BEFORE modifying CDT/CSpace so quota failure leaks nothing.
        let l1_base = slot.raw() & !63u32;
        let needs_new_slab = (0..64u32)
            .all(|off| self.domains[domain_idx].cspace.slot_gen(CapId(l1_base | off)) == Some(0));
        if needs_new_slab {
            QUOTAS.lock().charge(quota_id, L2_SLAB_BYTES as u64)?;
        }

        let cdt_node = match parent_cdt {
            Some((parent, expected_gen)) => match self.cdt.derive_checked(
                parent,
                expected_gen,
                object_id,
                kind.tag(),
                domain_id,
                slot,
                rights,
            ) {
                Ok(n) => n,
                Err(e) => {
                    if needs_new_slab {
                        QUOTAS.lock().refund(quota_id, L2_SLAB_BYTES as u64);
                    }
                    return Err(e);
                }
            },
            None => self
                .cdt
                .insert_root(domain_id, slot, object_id, kind.tag(), rights),
        };
        let entry = CapEntry::new(kind, object_id, rights, cdt_node.0);
        match self.domains[domain_idx].cspace.insert_at(slot, entry) {
            Ok(actual_new_slab) => {
                if !actual_new_slab && needs_new_slab {
                    QUOTAS.lock().refund(quota_id, L2_SLAB_BYTES as u64);
                } else if actual_new_slab && !needs_new_slab {
                    if let Err(e) = QUOTAS.lock().charge(quota_id, L2_SLAB_BYTES as u64) {
                        let _ = self.domains[domain_idx].cspace.remove(slot);
                        let _ = self.cdt.close_node(cdt_node);
                        return Err(e);
                    }
                }
                if kind == CapKind::Doorbell && (rights & cap_rights::SIGNAL) != 0 {
                    self.domains[domain_idx]
                        .mem
                        .register_doorbell_cap(slot.raw(), object_id as usize);
                } else if kind == CapKind::Irq && (rights & cap_rights::WAIT) != 0 {
                    self.domains[domain_idx]
                        .mem
                        .register_irq_cap(slot.raw(), object_id as u32);
                }
                Ok(cdt_node)
            }
            Err(e) => {
                let _ = self.cdt.close_node(cdt_node);
                if needs_new_slab {
                    QUOTAS.lock().refund(quota_id, L2_SLAB_BYTES as u64);
                }
                Err(e)
            }
        }
    }

    pub(super) fn alloc_cap(
        &mut self,
        domain_idx: usize,
        kind: CapKind,
        object_id: u64,
        rights: u32,
        parent_cdt: Option<(CdtNodeId, Option<u64>)>,
    ) -> Result<(CapId, CdtNodeId), i64> {
        let domain_id = self.domains[domain_idx].id;
        let quota_id = self.domains[domain_idx].quota_id;
        // Reserve a free slot first, then stamp CDT node ID.
        let placeholder = CapEntry::new(kind, object_id, rights, NO_CDT_NODE);
        let (slot, new_slab) = self.domains[domain_idx].cspace.alloc(placeholder)?;
        if new_slab {
            if let Err(e) = QUOTAS.lock().charge(quota_id, L2_SLAB_BYTES as u64) {
                let _ = self.domains[domain_idx].cspace.remove(slot);
                return Err(e);
            }
        }
        let cdt_node = match parent_cdt {
            Some((parent, expected_gen)) => match self.cdt.derive_checked(
                parent,
                expected_gen,
                object_id,
                kind.tag(),
                domain_id,
                slot,
                rights,
            ) {
                Ok(n) => n,
                Err(e) => {
                    let _ = self.domains[domain_idx].cspace.remove(slot);
                    if new_slab {
                        QUOTAS.lock().refund(quota_id, L2_SLAB_BYTES as u64);
                    }
                    return Err(e);
                }
            },
            None => self
                .cdt
                .insert_root(domain_id, slot, object_id, kind.tag(), rights),
        };
        self.domains[domain_idx]
            .cspace
            .set_cdt_node(slot, cdt_node.0)?;
        if kind == CapKind::Doorbell && (rights & cap_rights::SIGNAL) != 0 {
            self.domains[domain_idx]
                .mem
                .register_doorbell_cap(slot.raw(), object_id as usize);
        } else if kind == CapKind::Irq && (rights & cap_rights::WAIT) != 0 {
            self.domains[domain_idx]
                .mem
                .register_irq_cap(slot.raw(), object_id as u32);
        }
        Ok((slot, cdt_node))
    }

    pub(super) fn op_cap_send(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let endpoint_cap = CapId(sqe.cap_or_grant);
        let src_cap = CapId(sqe.args[0] as u32);
        let attenuated_rights = sqe.args[1] as u32;
        let seq_token = sqe.args[2];

        let ep_id = match self.domains[domain_idx]
            .cspace
            .lookup(endpoint_cap, cap_rights::GRANT)
        {
            Ok(e) if e.kind == CapKind::CapEndpoint => e.object_id,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let (src_obj, src_kind_tag, src_rights, src_cdt) = match self.domains[domain_idx]
            .cspace
            .lookup(src_cap, cap_rights::GRANT)
        {
            Ok(e) => (e.object_id, e.kind.tag(), e.rights, e.cdt_node),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        if (attenuated_rights & !src_rights) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if src_cdt != NO_CDT_NODE && !self.cdt.is_live(CdtNodeId(src_cdt)) {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let src_cdt_gen = if src_cdt != NO_CDT_NODE {
            self.cdt.generation(CdtNodeId(src_cdt))
        } else {
            0
        };
        let sender_domain = self.domains[domain_idx].id;
        let now_ns = crate::arch::monotonic_ns();
        let ttl_ns = if sqe.args[3] > 0 {
            sqe.args[3]
        } else {
            DEFAULT_ESCROW_TTL_NS
        };
        let expires_at_ns = now_ns.saturating_add(ttl_ns);
        match self.escrow.send_with_gen(
            ep_id,
            sender_domain,
            seq_token,
            src_obj,
            src_kind_tag,
            attenuated_rights,
            src_cdt,
            src_cdt_gen,
            expires_at_ns,
        ) {
            Ok(gid) => {
                self.earliest_escrow_expiry_ns =
                    self.earliest_escrow_expiry_ns.min(expires_at_ns);
                sync_escrow_expiry_deadline(self.earliest_escrow_expiry_ns);
                self.poll_all_wait_any();
                Cqe::simple(sqe.user_data, gid.raw() as i64, 0)
            }
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    pub(super) fn op_cap_recv(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let endpoint_cap = CapId(sqe.cap_or_grant);
        let grant_id = GrantId(sqe.args[0] as u32);
        let dst_cap = CapId(sqe.args[1] as u32);
        let expected_seq_token = sqe.args[2];

        let ep_id = match self.domains[domain_idx]
            .cspace
            .lookup(endpoint_cap, cap_rights::READ)
        {
            Ok(e) if e.kind == CapKind::CapEndpoint => e.object_id,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let now_ns = crate::arch::monotonic_ns();
        let entry = match self
            .escrow
            .recv(ep_id, grant_id, expected_seq_token, now_ns)
        {
            Ok(e) => e,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        if self.escrow.is_empty() {
            self.earliest_escrow_expiry_ns = u64::MAX;
            sync_escrow_expiry_deadline(u64::MAX);
        }
        let Some(kind) = CapKind::from_tag(entry.kind_tag) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        let parent_cdt = if entry.sender_cdt_node != NO_CDT_NODE {
            Some((CdtNodeId(entry.sender_cdt_node), Some(entry.sender_cdt_gen)))
        } else {
            None
        };
        // `dst_cap == 0` (or `CapId::INVALID`) auto-allocates any free CSpace slot.
        let res = if dst_cap.raw() == 0 || dst_cap == CapId::INVALID {
            self.alloc_cap(domain_idx, kind, entry.object_id, entry.rights, parent_cdt)
                .map(|(slot, _)| slot)
        } else {
            self.insert_cap_at(
                domain_idx,
                dst_cap,
                kind,
                entry.object_id,
                entry.rights,
                parent_cdt,
            )
            .map(|_| dst_cap)
        };
        match res {
            Ok(slot) => Cqe::simple(sqe.user_data, slot.raw() as i64, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    pub(super) fn op_cap_cancel_grant(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let grant_id = GrantId(sqe.cap_or_grant);
        let sender_domain = self.domains[domain_idx].id;
        match self.escrow.cancel(sender_domain, grant_id) {
            Ok(_) => {
                if self.escrow.is_empty() {
                    self.earliest_escrow_expiry_ns = u64::MAX;
                    sync_escrow_expiry_deadline(u64::MAX);
                }
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    pub(super) fn op_ring_create(&mut self, domain_idx: usize, vcore_idx: usize, sqe: Sqe) -> Cqe {
        let endpoint_cap = CapId(sqe.cap_or_grant);
        let base_va = sqe.args[0];
        let is_producer = match sqe.args[1] {
            0 => false,
            1 => true,
            _ => return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        };
        let reset_ring = (sqe.flags & RING_CREATE_FLAG_RESET) != 0;
        let target_child = (sqe.flags & sqe_flags::RING_CREATE_TARGET_CHILD) != 0;
        let requested_slot_size = sqe.args[3] as u32;

        if target_child && !self.domains[domain_idx].has_priv(domain_priv::RING_CREATE) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }

        let req_ep_rights = cap_rights::READ
            | cap_rights::WRITE
            | cap_rights::MAP
            | if target_child { cap_rights::GRANT } else { 0 };
        let (ep_id, ep_cdt) = match self.domains[domain_idx]
            .cspace
            .lookup(endpoint_cap, req_ep_rights)
        {
            Ok(e) if e.kind == CapKind::CapEndpoint => (e.object_id, e.cdt_node),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        if ep_cdt != NO_CDT_NODE && !self.cdt.is_live(CdtNodeId(ep_cdt)) {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }

        // When `RING_CREATE_TARGET_CHILD` is set, `args[2]` names a child `Domain` cap
        // owned by the System supervisor; map the ring & peer doorbell directly into that
        // child domain so least-privilege User domains can connect directly to services.
        let target_idx = if target_child {
            let child_cap = CapId(sqe.args[2] as u32);
            let child_dom_id = match self.domains[domain_idx]
                .cspace
                .lookup(child_cap, cap_rights::GRANT)
            {
                Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
                Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            };
            match self
                .domains
                .iter()
                .position(|d| !d.is_dead() && d.id == child_dom_id)
            {
                Some(idx) => idx,
                None => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            }
        } else {
            domain_idx
        };

        let default_total_bytes =
            ((2 + SLAB_SLOT_COUNT as usize) as u64).saturating_mul(PAGE_SIZE as u64);
        if let Err(e) = validate_user_va_range(base_va, default_total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let can_alloc_ring = self.domains[domain_idx].has_priv(domain_priv::RING_CREATE);
        if reset_ring && !can_alloc_ring {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }

        let caller_qid = self.domains[domain_idx].quota_id;
        let ring_exists = IPC_STATE.lock().find_peer_ring(ep_id).is_some();
        if !ring_exists && !can_alloc_ring {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let ring_charge = if !ring_exists {
            let bytes = match super::state::IpcRegistry::peer_ring_alloc_bytes(requested_slot_size)
            {
                Ok(b) => b,
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            };
            if let Err(e) = QUOTAS.lock().charge(caller_qid, bytes) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
            bytes
        } else {
            0
        };

        let (
            ridx,
            created_new,
            peer_prod_pa,
            peer_cons_pa,
            slab_pa,
            slab_meta,
            tap,
            db_to_cons,
            db_to_prod,
        ) = {
            let mut ipc = IPC_STATE.lock();
            if ipc.find_peer_ring(ep_id).is_none() && !can_alloc_ring {
                drop(ipc);
                if ring_charge > 0 {
                    QUOTAS.lock().refund(caller_qid, ring_charge);
                }
                return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
            }
            let (ridx, created_new) = match ipc.get_or_create_peer_ring_sized(
                ep_id,
                requested_slot_size,
                caller_qid,
                ring_charge,
            ) {
                Ok(v) => v,
                Err(e) => {
                    drop(ipc);
                    if ring_charge > 0 {
                        QUOTAS.lock().refund(caller_qid, ring_charge);
                    }
                    return Cqe::simple(sqe.user_data, e, 0);
                }
            };
            let r = &ipc.peer_rings[ridx];
            if (is_producer && r.producer_domain_id.is_some())
                || (!is_producer && r.consumer_domain_id.is_some())
            {
                drop(ipc);
                if ring_charge > 0 && !created_new {
                    QUOTAS.lock().refund(caller_qid, ring_charge);
                }
                return Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0);
            }
            (
                ridx,
                created_new,
                r.peer_prod_pa,
                r.peer_cons_pa,
                r.slab_pa,
                r.slab_meta,
                r.tap,
                r.db_to_consumer,
                r.db_to_producer,
            )
        };
        if ring_charge > 0 && !created_new {
            QUOTAS.lock().refund(caller_qid, ring_charge);
        }

        let slab_pages = (slab_meta.total_bytes() as usize + PAGE_SIZE - 1) / PAGE_SIZE;
        let total_bytes = ((2 + slab_pages) as u64).saturating_mul(PAGE_SIZE as u64);
        if let Err(e) = validate_user_va_range(base_va, total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        if reset_ring {
            unsafe {
                core::ptr::write_bytes(frame::phys_to_virt(peer_prod_pa), 0, PAGE_SIZE);
                core::ptr::write_bytes(frame::phys_to_virt(peer_cons_pa), 0, PAGE_SIZE);
                if let Some(t) = tap {
                    core::ptr::write_bytes(frame::phys_to_virt(t.tap_dn_prod_pa), 0, PAGE_SIZE);
                    core::ptr::write_bytes(frame::phys_to_virt(t.tap_up_cons_pa), 0, PAGE_SIZE);
                }
            }
            core::sync::atomic::fence(Ordering::Release);
        }

        let (prod_flags, cons_flags) = if is_producer {
            (
                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
                MapFlags::USER | MapFlags::READ,
            )
        } else {
            (
                MapFlags::USER | MapFlags::READ,
                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
            )
        };
        let prod_pa_to_map = if !is_producer {
            tap.map(|t| t.tap_dn_prod_pa).unwrap_or(peer_prod_pa)
        } else {
            peer_prod_pa
        };
        let cons_pa_to_map = if is_producer {
            tap.map(|t| t.tap_up_cons_pa).unwrap_or(peer_cons_pa)
        } else {
            peer_cons_pa
        };

        let map_res: Result<(), i64> = {
            let mut mem = self.domains[target_idx].mem.lock();
            if mem.dead || mem.page_tables_freed {
                Err(errno::ERR_REVOKED)
            } else {
                let mut overlap = false;
                for p in 0..(2 + slab_pages) {
                    if mem
                        .vspace
                        .translate(base_va + (p * PAGE_SIZE) as u64)
                        .is_some()
                    {
                        overlap = true;
                        break;
                    }
                }
                if overlap {
                    Err(errno::ERR_BUSY)
                } else {
                    let total_ring_bytes = ((2 + slab_pages) * PAGE_SIZE) as u64;
                    if let Err(e) = mem.vma.reserve_fixed_va(base_va, total_ring_bytes) {
                        Err(e)
                    } else {
                        let r: Result<(), i64> = (|| {
                            mem.vspace.map_page(base_va, prod_pa_to_map, prod_flags)?;
                            mem.vspace.map_page(
                                base_va + PAGE_SIZE as u64,
                                cons_pa_to_map,
                                cons_flags,
                            )?;
                            for p in 0..slab_pages {
                                let va = base_va + ((2 + p) * PAGE_SIZE) as u64;
                                let pa = PhysAddr(slab_pa.0 + (p * PAGE_SIZE) as u64);
                                mem.vspace.map_page(
                                    va,
                                    pa,
                                    MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
                                )?;
                            }
                            Ok(())
                        })();
                        if r.is_err() {
                            for p in 0..(2 + slab_pages) {
                                let _ = mem.vspace.unmap_page(base_va + (p * PAGE_SIZE) as u64);
                            }
                            mem.vma.free_auto_va(base_va, total_ring_bytes);
                        }
                        r
                    }
                }
            }
        };
        if let Err(e) = map_res {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let peer_db_idx = if is_producer { db_to_cons } else { db_to_prod };
        let db_cap = match self.alloc_cap(
            target_idx,
            CapKind::Doorbell,
            peer_db_idx as u64,
            cap_rights::SIGNAL | cap_rights::GRANT | cap_rights::REVOKE,
            None,
        ) {
            Ok((cap, _)) => cap,
            Err(e) => {
                let mut mem = self.domains[target_idx].mem.lock();
                if !mem.page_tables_freed {
                    for p in 0..(2 + slab_pages) {
                        let _ = mem.vspace.unmap_page(base_va + (p * PAGE_SIZE) as u64);
                    }
                }
                return Cqe::simple(sqe.user_data, e, 0);
            }
        };

        let target_dom_id = self.domains[target_idx].id;
        let initial_target_vcore = if target_child { 0 } else { vcore_idx as u32 };
        let initial_target_fast = self.domains[target_idx]
            .vcores
            .get(initial_target_vcore as usize)
            .and_then(|v| v.sys_ring.clone());
        let initial_target_sched = self.domains[target_idx]
            .vcores
            .get(initial_target_vcore as usize)
            .map(|v| Arc::clone(&v.sched));
        if let Some(ref tf) = initial_target_fast {
            tf.record_watch_idx(WATCH_IDX_PEER);
        }
        let slab_va = base_va + (2 * PAGE_SIZE) as u64;
        {
            let mut ipc = IPC_STATE.lock();
            ipc.peer_rings[ridx].mappings.push(PeerRingMapping {
                domain_id: target_dom_id,
                ring_va: base_va,
                slab_va,
            });
            if is_producer {
                ipc.peer_rings[ridx].producer_domain_id = Some(target_dom_id);
                ipc.peer_rings[ridx].producer_ring_va = base_va;
                ipc.peer_rings[ridx].producer_slab_va = slab_va;
                ipc.doorbells[db_to_prod].target_domain_id = target_dom_id;
                ipc.doorbells[db_to_prod].target_vcore = initial_target_vcore;
                ipc.doorbells[db_to_prod].target_fast = initial_target_fast;
                ipc.doorbells[db_to_prod].target_sched = initial_target_sched;
            } else {
                ipc.peer_rings[ridx].consumer_domain_id = Some(target_dom_id);
                ipc.peer_rings[ridx].consumer_ring_va = base_va;
                ipc.peer_rings[ridx].consumer_slab_va = slab_va;
                ipc.doorbells[db_to_cons].target_domain_id = target_dom_id;
                ipc.doorbells[db_to_cons].target_vcore = initial_target_vcore;
                ipc.doorbells[db_to_cons].target_fast = initial_target_fast;
                ipc.doorbells[db_to_cons].target_sched = initial_target_sched;
            }
        }
        if tap.is_some() {
            self.domains[target_idx]
                .telemetry()
                .tap_active
                .store(1, Ordering::Release);
        }

        let asid = self.domains[target_idx].vspace_token.asid;
        self.shootdown_domain_tlb(target_dom_id, asid);

        Cqe {
            user_data: sqe.user_data,
            result: db_cap.raw() as i64,
            flags: 0,
            aux32: ((slab_meta.slab_gen as u32) << 16) | (slab_meta.slab_slot as u32),
            aux64: ((slab_meta.slot_size as u64) << 32) | (PEER_RING_LEN as u64),
        }
    }

    pub(super) fn op_doorbell_ring(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let cap_id = CapId(sqe.cap_or_grant);
        let db_id = match self.domains[domain_idx]
            .cspace
            .lookup(cap_id, cap_rights::SIGNAL)
        {
            Ok(e) if e.kind == CapKind::Doorbell => e.object_id as usize,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let (target_domain_id, target_vcore, watch_idx, watch_gen) = {
            let mut ipc = IPC_STATE.lock();
            let Some(target) = ipc.doorbells.get_mut(db_id) else {
                return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
            };
            target.pending_signals = target.pending_signals.saturating_add(1);
            (
                target.target_domain_id,
                target.target_vcore,
                target.watch_idx,
                target.watch_gen,
            )
        };

        if let Some(meta) = domain_meta(target_domain_id) {
            meta.doorbell_seq.fetch_add(1, Ordering::Release);
        }

        if let Some(target_idx) = self.find_domain_idx(target_domain_id) {
            if !self.domains[target_idx].is_dead() {
                let vidx = self.domains[target_idx].resolve_live_vcore(target_vcore as usize);
                let transitioned = self.domains[target_idx].vcores[vidx]
                    .active_bitmap()
                    .is_some_and(|bm| bm.mark_active(watch_idx as usize));
                if let Some(sr) = self.domains[target_idx].vcores[vidx].sys_ring.as_ref() {
                    sr.signal_wakeup(watch_idx);
                }
                let has_wait_any = self.domains[target_idx].vcores[vidx].has_pending_wait_any();
                let has_cq_room = self.domains[target_idx].vcores[vidx]
                    .sys_ring
                    .as_ref()
                    .is_some_and(|sr| sr.lock_ring().consumer.cq_free_slots() > RESERVED_CTRL_CQ_HEADROOM);

                if (transitioned || has_wait_any) && has_cq_room {
                    let watch_cqe = Cqe::watch(
                        watch_idx as u64,
                        errno::OK,
                        cqe_flags::MORE,
                        watch_idx / 64,
                        watch_gen,
                    );
                    self.push_system_cqe_vcore(target_idx, vidx, watch_cqe);
                } else {
                    if has_wait_any {
                        let _ = self.poll_vcore_wait_any(
                            target_idx,
                            vidx,
                            crate::arch::monotonic_ns(),
                        );
                    }
                    let _ = self.wake_vcore_if_parked(target_idx, vidx);
                }
            }
        }
        if GLOBAL_DOORBELL_WAIT_ANY_COUNT.load(Ordering::Acquire) > 0 {
            self.poll_all_wait_any();
        }
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    pub(super) fn op_doorbell_bind_vcore(
        &mut self,
        domain_idx: usize,
        vcore_idx: usize,
        sqe: Sqe,
    ) -> Cqe {
        let cap_id = CapId(sqe.cap_or_grant);
        let db_id = match self.domains[domain_idx]
            .cspace
            .lookup(cap_id, cap_rights::SIGNAL)
        {
            Ok(e) if e.kind == CapKind::Doorbell => e.object_id as usize,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let requested_vcore = if sqe.args[0] == u32::MAX as u64 || sqe.args[0] == u64::MAX {
            vcore_idx
        } else {
            sqe.args[0] as usize
        };
        if requested_vcore >= self.domains[domain_idx].vcores.len()
            || self.domains[domain_idx].vcores[requested_vcore].state() == super::VCoreState::Dead
            || self.domains[domain_idx].vcores[requested_vcore]
                .sys_ring
                .is_none()
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let dom_id = self.domains[domain_idx].id;
        let bound_fast = self.domains[domain_idx].vcores[requested_vcore]
            .sys_ring
            .clone();
        let bound_sched = Some(Arc::clone(
            &self.domains[domain_idx].vcores[requested_vcore].sched,
        ));
        let mut ipc = IPC_STATE.lock();
        let mut bound = false;
        if let Some(target) = ipc.doorbells.get_mut(db_id) {
            if target.target_domain_id == dom_id {
                if let Some(ref bf) = bound_fast {
                    bf.record_watch_idx(target.watch_idx);
                }
                target.target_vcore = requested_vcore as u32;
                target.target_fast = bound_fast.clone();
                target.target_sched = bound_sched.clone();
                bound = true;
            }
        }
        // For paired IPC rings, the caller holds the outgoing doorbell cap;
        // locate the peer ring's incoming doorbell targeting `dom_id` and bind it.
        if !bound {
            let incoming_db = ipc.peer_rings.iter().find_map(|r| {
                if r.db_to_consumer == db_id || r.db_to_producer == db_id {
                    if r.producer_domain_id == Some(dom_id) {
                        Some(r.db_to_producer)
                    } else if r.consumer_domain_id == Some(dom_id) {
                        Some(r.db_to_consumer)
                    } else {
                        None
                    }
                } else {
                    None
                }
            });
            if let Some(in_idx) = incoming_db {
                if let Some(target) = ipc.doorbells.get_mut(in_idx) {
                    if target.target_domain_id == dom_id {
                        if let Some(ref bf) = bound_fast {
                            bf.record_watch_idx(target.watch_idx);
                        }
                        target.target_vcore = requested_vcore as u32;
                        target.target_fast = bound_fast;
                        target.target_sched = bound_sched;
                        bound = true;
                    }
                }
            }
        }
        if !bound {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        Cqe::simple(sqe.user_data, requested_vcore as i64, 0)
    }

    pub(super) fn op_doorbell_create(
        &mut self,
        domain_idx: usize,
        vcore_idx: usize,
        sqe: Sqe,
    ) -> Cqe {
        let target_dom_cap = CapId(sqe.cap_or_grant);
        let watch_idx = sqe.args[0] as u32;
        if watch_idx >= (ACTIVE_BITMAP_WORDS as u32) * 64 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let req_rights = if target_dom_cap == CapId::SELF_DOMAIN {
            cap_rights::READ
        } else {
            cap_rights::GRANT
        };
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_dom_cap, req_rights)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if self.domains[tidx].is_dead() {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let target_vcore = if sqe.args[1] != 0 {
            sqe.args[1] as u32
        } else if tidx == domain_idx {
            vcore_idx as u32
        } else {
            0
        };

        let watch_gen = NEXT_WATCH_GEN.fetch_add(1, Ordering::Relaxed);
        let resolved_vidx = self.domains[tidx].resolve_live_vcore(target_vcore as usize);
        let target_fast = self.domains[tidx]
            .vcores
            .get(resolved_vidx)
            .and_then(|v| v.sys_ring.clone());
        let target_sched = self.domains[tidx]
            .vcores
            .get(resolved_vidx)
            .map(|v| Arc::clone(&v.sched));
        if let Some(ref tf) = target_fast {
            tf.record_watch_idx(watch_idx);
        }
        let db_idx = {
            let mut ipc = IPC_STATE.lock();
            let idx = ipc.doorbells.len();
            ipc.doorbells.push(DoorbellTarget {
                target_domain_id: target_id,
                target_vcore,
                watch_idx,
                watch_gen,
                pending_signals: 0,
                target_fast,
                target_sched,
            });
            idx
        };

        match self.alloc_cap(
            domain_idx,
            CapKind::Doorbell,
            db_idx as u64,
            cap_rights::SIGNAL | cap_rights::GRANT | cap_rights::REVOKE,
            None,
        ) {
            Ok((db_cap, _)) => Cqe {
                user_data: sqe.user_data,
                result: db_cap.raw() as i64,
                flags: 0,
                aux32: watch_idx,
                aux64: watch_gen,
            },
            Err(e) => {
                let mut ipc = IPC_STATE.lock();
                if ipc.doorbells.len() == db_idx + 1 {
                    ipc.doorbells.pop();
                }
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    pub(super) fn op_endpoint_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let ep_id = NEXT_ENDPOINT_ID.fetch_add(1, Ordering::Relaxed);
        match self.alloc_cap(
            domain_idx,
            CapKind::CapEndpoint,
            ep_id,
            cap_rights::READ
                | cap_rights::WRITE
                | cap_rights::MAP
                | cap_rights::GRANT
                | cap_rights::REVOKE
                | cap_rights::TAP,
            None,
        ) {
            Ok((ep_cap, _)) => Cqe {
                user_data: sqe.user_data,
                result: ep_cap.raw() as i64,
                flags: 0,
                aux32: 0,
                aux64: ep_id,
            },
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    pub(super) fn op_slab_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let quota_cap = CapId(sqe.cap_or_grant);
        let slot_size = sqe.args[0];
        let slot_count = sqe.args[1];

        if !slot_size.is_power_of_two()
            || !(PAGE_SIZE as u64..=64 * 1024).contains(&slot_size)
            || !(1..=64).contains(&slot_count)
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let pages_per_slot = (slot_size as usize) / PAGE_SIZE;
        let pages = match pages_per_slot.checked_mul(slot_count as usize) {
            Some(p) if p > 0 && p <= 256 => p,
            _ => return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        };
        let qid = match self.domains[domain_idx]
            .cspace
            .lookup(quota_cap, cap_rights::GRANT)
        {
            Ok(e) if e.kind == CapKind::MemoryQuota => QuotaId(e.object_id as u32),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let total_bytes = (pages * PAGE_SIZE) as u64;
        if let Err(e) = QUOTAS.lock().charge(qid, total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let Some(slab_pa) = frame::alloc_contiguous(pages) else {
            QUOTAS.lock().refund(qid, total_bytes);
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };

        let slab_slot = ((NEXT_SLAB_SLOT.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16).max(2);
        let slab_gen = 1u16;
        let meta = match BufferSlabMeta::new(
            slab_slot,
            slab_gen,
            slab_pa.0,
            slot_size as u32,
            slot_count as u32,
        ) {
            Ok(m) => m,
            Err(e) => {
                frame::free_contiguous(slab_pa, pages);
                QUOTAS.lock().refund(qid, total_bytes);
                return Cqe::simple(sqe.user_data, e, 0);
            }
        };

        let slab_id = NEXT_SLAB_ID.fetch_add(1, Ordering::Relaxed);
        {
            let mut ipc = IPC_STATE.lock();
            ipc.standalone_slabs.push(StandaloneSlab {
                id: slab_id,
                slab_pa,
                pages,
                meta,
                owner_quota: qid,
                mappings: Vec::new(),
            });
            ipc.sync_slab_pages();
        }

        let rights = cap_rights::READ
            | cap_rights::WRITE
            | cap_rights::MAP
            | cap_rights::GRANT
            | cap_rights::REVOKE;
        match self.alloc_cap(domain_idx, CapKind::BufferSlab, slab_id, rights, None) {
            Ok((slab_cap, _)) => Cqe {
                user_data: sqe.user_data,
                result: slab_cap.raw() as i64,
                flags: 0,
                aux32: ((meta.slab_gen as u32) << 16) | (meta.slab_slot as u32),
                aux64: total_bytes,
            },
            Err(e) => {
                if let Some(s) = IPC_STATE.lock().remove_slab_by_id(slab_id) {
                    frame::free_contiguous(s.slab_pa, s.pages);
                }
                QUOTAS.lock().refund(qid, total_bytes);
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    pub(super) fn op_slab_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let slab_cap = CapId(sqe.cap_or_grant);
        let target_dom_cap = CapId(sqe.args[0] as u32);
        let requested_va = sqe.args[1];
        let map_rights = sqe.args[2] as u32;

        let (slab_id, slab_rights) = match self.domains[domain_idx]
            .cspace
            .lookup(slab_cap, cap_rights::MAP)
        {
            Ok(e) if e.kind == CapKind::BufferSlab => (e.object_id, e.rights),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        if (map_rights & cap_rights::EXEC) != 0 || (map_rights & !slab_rights) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if (map_rights & (cap_rights::READ | cap_rights::WRITE)) == 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let req_dom_rights = if target_dom_cap == CapId::SELF_DOMAIN {
            cap_rights::READ
        } else {
            cap_rights::GRANT
        };
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_dom_cap, req_dom_rights)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if self.domains[tidx].is_dead() {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let Some((slab_pa, pages, meta)) = IPC_STATE
            .lock()
            .standalone_slabs
            .iter()
            .find(|s| s.id == slab_id)
            .map(|s| (s.slab_pa, s.pages, s.meta))
        else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        let total_bytes = (pages * PAGE_SIZE) as u64;
        let auto_allocated = requested_va == 0;
        if !auto_allocated {
            if let Err(e) = validate_user_va_range(requested_va, total_bytes) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }

        let mut flags = MapFlags::USER | MapFlags::READ;
        if (map_rights & cap_rights::WRITE) != 0 {
            flags |= MapFlags::WRITE;
        }

        let entropy = crate::arch::monotonic_ns()
            ^ (self.domains[tidx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ sqe.user_data;
        let asid = self.domains[tidx].vspace_token.asid;
        let dst_va = {
            let mut mem = self.domains[tidx].mem.lock();
            if mem.dead || mem.page_tables_freed {
                return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
            }
            let dst_va = if auto_allocated {
                match mem.vma.alloc_auto_va(total_bytes, entropy) {
                    Ok(va) => va,
                    Err(e) => return Cqe::simple(sqe.user_data, e, 0),
                }
            } else {
                for p in 0..pages {
                    if mem.vspace.translate(requested_va + (p * PAGE_SIZE) as u64).is_some() {
                        return Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0);
                    }
                }
                if let Err(e) = mem.vma.reserve_fixed_va(requested_va, total_bytes) {
                    return Cqe::simple(sqe.user_data, e, 0);
                }
                requested_va
            };
            for p in 0..pages {
                let va = dst_va + (p * PAGE_SIZE) as u64;
                let pa = PhysAddr(slab_pa.0 + (p * PAGE_SIZE) as u64);
                if let Err(e) = mem.vspace.map_page(va, pa, flags) {
                    for r in 0..p {
                        let _ = mem.vspace.unmap_page(dst_va + (r * PAGE_SIZE) as u64);
                    }
                    mem.vma.free_auto_va(dst_va, total_bytes);
                    return Cqe::simple(sqe.user_data, e, 0);
                }
            }
            dst_va
        };
        if let Some(slab) = IPC_STATE
            .lock()
            .standalone_slabs
            .iter_mut()
            .find(|s| s.id == slab_id)
        {
            slab.mappings.push(SlabMapping {
                domain_id: target_id,
                va: dst_va,
                pages,
            });
        }
        self.shootdown_domain_tlb(target_id, asid);
        Cqe {
            user_data: sqe.user_data,
            result: total_bytes as i64,
            flags: 0,
            aux32: ((meta.slab_gen as u32) << 16) | (meta.slab_slot as u32),
            aux64: dst_va,
        }
    }

    pub(super) fn op_slab_unmap(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let slab_cap = CapId(sqe.cap_or_grant);
        let target_dom_cap = CapId(sqe.args[0] as u32);
        let va = sqe.args[1];

        let slab_id = match self.domains[domain_idx]
            .cspace
            .lookup(slab_cap, cap_rights::MAP)
        {
            Ok(e) if e.kind == CapKind::BufferSlab => e.object_id,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let req_dom_rights = if target_dom_cap == CapId::SELF_DOMAIN {
            cap_rights::READ
        } else {
            cap_rights::GRANT
        };
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_dom_cap, req_dom_rights)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        let Some(pages) = IPC_STATE
            .lock()
            .standalone_slabs
            .iter()
            .find(|s| s.id == slab_id)
            .and_then(|s| {
                s.mappings
                    .iter()
                    .find(|m| m.domain_id == target_id && m.va == va)
                    .map(|m| m.pages)
            })
        else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        let total_bytes = (pages * PAGE_SIZE) as u64;
        if let Err(e) = validate_user_va_range(va, total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let asid = self.domains[tidx].vspace_token.asid;
        {
            let mut mem = self.domains[tidx].mem.lock();
            if !mem.page_tables_freed {
                for p in 0..pages {
                    let _ = mem.vspace.unmap_page(va + (p * PAGE_SIZE) as u64);
                }
                mem.vma.free_auto_va(va, total_bytes);
            }
        }
        if let Some(slab) = IPC_STATE
            .lock()
            .standalone_slabs
            .iter_mut()
            .find(|s| s.id == slab_id)
        {
            slab.mappings
                .retain(|m| !(m.domain_id == target_id && m.va == va));
        }
        self.shootdown_domain_tlb(target_id, asid);
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    pub(super) fn op_ring_tap_attach(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if !self.domains[domain_idx].has_priv(domain_priv::RING_CREATE) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let endpoint_cap = CapId(sqe.cap_or_grant);
        let tap_base_va = sqe.args[0];
        if tap_base_va == 0 || (tap_base_va & 0xFFF) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let (ep_id, ep_cdt) = match self.domains[domain_idx]
            .cspace
            .lookup(endpoint_cap, cap_rights::TAP)
        {
            Ok(e) if e.kind == CapKind::CapEndpoint => (e.object_id, e.cdt_node),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        if ep_cdt != NO_CDT_NODE && !self.cdt.is_live(CdtNodeId(ep_cdt)) {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let (
            ridx,
            peer_prod_pa,
            peer_cons_pa,
            slab_pa,
            slab_meta,
            prod_dom_id,
            cons_dom_id,
            prod_ring_va,
            cons_ring_va,
        ) = {
            let ipc = IPC_STATE.lock();
            let Some(ridx) = ipc.find_peer_ring(ep_id) else {
                return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
            };
            let r = &ipc.peer_rings[ridx];
            if r.tap.is_some() {
                return Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0);
            }
            (
                ridx,
                r.peer_prod_pa,
                r.peer_cons_pa,
                r.slab_pa,
                r.slab_meta,
                r.producer_domain_id,
                r.consumer_domain_id,
                r.producer_ring_va,
                r.consumer_ring_va,
            )
        };
        let slab_pages = (slab_meta.total_bytes() as usize + PAGE_SIZE - 1) / PAGE_SIZE;

        let total_tap_bytes = ((4 + slab_pages) as u64).saturating_mul(PAGE_SIZE as u64);
        if let Err(e) = validate_user_va_range(tap_base_va, total_tap_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let Some(tap_up_cons_pa) = frame::alloc_frame() else {
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };
        let Some(tap_dn_prod_pa) = frame::alloc_frame() else {
            frame::free_frame(tap_up_cons_pa);
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };

        // Preserve monotonic u32 counters across attach.
        unsafe {
            let src_cons = &*(frame::phys_to_virt(peer_cons_pa) as *const ConsumerControl);
            let dst_cons = &*(frame::phys_to_virt(tap_up_cons_pa) as *const ConsumerControl);
            dst_cons
                .sq_head
                .store(src_cons.sq_head.load(Ordering::Acquire), Ordering::Release);
            dst_cons
                .cq_tail
                .store(src_cons.cq_tail.load(Ordering::Acquire), Ordering::Release);
            dst_cons
                .flags
                .store(src_cons.flags.load(Ordering::Acquire), Ordering::Release);

            let src_prod = &*(frame::phys_to_virt(peer_prod_pa) as *const ProducerControl);
            let dst_prod = &*(frame::phys_to_virt(tap_dn_prod_pa) as *const ProducerControl);
            dst_prod
                .sq_tail
                .store(src_prod.sq_tail.load(Ordering::Acquire), Ordering::Release);
            dst_prod
                .cq_head
                .store(src_prod.cq_head.load(Ordering::Acquire), Ordering::Release);
            dst_prod
                .flags
                .store(src_prod.flags.load(Ordering::Acquire), Ordering::Release);
        }

        // Map ring pages + strictly RO BufferSlab view into tap domain.
        let map_res: Result<(), i64> = {
            let mut mem = self.domains[domain_idx].mem.lock();
            if mem.dead || mem.page_tables_freed {
                Err(errno::ERR_REVOKED)
            } else {
                let r: Result<(), i64> = (|| {
                    mem.vspace
                        .map_page(tap_base_va, peer_prod_pa, MapFlags::USER | MapFlags::READ)?;
                    mem.vspace.map_page(
                        tap_base_va + 0x1000,
                        tap_up_cons_pa,
                        MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
                    )?;
                    mem.vspace.map_page(
                        tap_base_va + 0x2000,
                        tap_dn_prod_pa,
                        MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
                    )?;
                    mem.vspace.map_page(
                        tap_base_va + 0x3000,
                        peer_cons_pa,
                        MapFlags::USER | MapFlags::READ,
                    )?;
                    for p in 0..slab_pages {
                        let va = tap_base_va + 0x4000 + (p * PAGE_SIZE) as u64;
                        let pa = PhysAddr(slab_pa.0 + (p * PAGE_SIZE) as u64);
                        mem.vspace.map_page(va, pa, MapFlags::USER | MapFlags::READ)?;
                    }
                    Ok(())
                })();
                if r.is_err() {
                    for p in 0..(4 + slab_pages) {
                        let _ = mem.vspace.unmap_page(tap_base_va + (p * PAGE_SIZE) as u64);
                    }
                }
                r
            }
        };

        if let Err(e) = map_res {
            frame::free_frame(tap_up_cons_pa);
            frame::free_frame(tap_dn_prod_pa);
            return Cqe::simple(sqe.user_data, e, 0);
        }

        if let Some(pid) = prod_dom_id {
            if let Some(pidx) = self.find_domain_idx(pid) {
                {
                    let mut pmem = self.domains[pidx].mem.lock();
                    if !pmem.page_tables_freed {
                        let _ = pmem.vspace.map_page(
                            prod_ring_va + PAGE_SIZE as u64,
                            tap_up_cons_pa,
                            MapFlags::USER | MapFlags::READ,
                        );
                    }
                }
                let asid = self.domains[pidx].vspace_token.asid;
                self.shootdown_domain_tlb(pid, asid);
                self.domains[pidx]
                    .telemetry()
                    .tap_active
                    .store(1, Ordering::Release);
            }
        }
        if let Some(cid) = cons_dom_id {
            if let Some(cidx) = self.find_domain_idx(cid) {
                {
                    let mut cmem = self.domains[cidx].mem.lock();
                    if !cmem.page_tables_freed {
                        let _ = cmem.vspace.map_page(
                            cons_ring_va,
                            tap_dn_prod_pa,
                            MapFlags::USER | MapFlags::READ,
                        );
                    }
                }
                let asid = self.domains[cidx].vspace_token.asid;
                self.shootdown_domain_tlb(cid, asid);
                self.domains[cidx]
                    .telemetry()
                    .tap_active
                    .store(1, Ordering::Release);
            }
        }

        let caller_id = self.domains[domain_idx].id;
        let caller_asid = self.domains[domain_idx].vspace_token.asid;
        self.shootdown_domain_tlb(caller_id, caller_asid);
        let resync_mode = (sqe.flags & sqe_flags::TAP_RESYNC_MODE) != 0;
        IPC_STATE.lock().peer_rings[ridx].tap = Some(RingTapState {
            tap_domain_id: caller_id,
            tap_base_va,
            tap_up_cons_pa,
            tap_dn_prod_pa,
            resync_mode,
        });

        let ts = self.domain_timestamp_ns(domain_idx);
        emit_flight(
            self.domains[domain_idx].flight_page(),
            ts,
            flight_event::RING_TAP,
            caller_id,
            ep_id as u32,
            1,
            tap_base_va,
        );

        Cqe {
            user_data: sqe.user_data,
            result: errno::OK,
            flags: 0,
            aux32: slab_meta.slot_count,
            aux64: slab_meta.slot_size as u64,
        }
    }

    pub(super) fn op_ring_tap_detach(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let endpoint_cap = CapId(sqe.cap_or_grant);
        let ep_id = match self.domains[domain_idx]
            .cspace
            .lookup(endpoint_cap, cap_rights::TAP)
        {
            Ok(e) if e.kind == CapKind::CapEndpoint => e.object_id,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let caller_id = self.domains[domain_idx].id;
        let (
            tap,
            peer_prod_pa,
            peer_cons_pa,
            slab_meta,
            prod_dom_id,
            cons_dom_id,
            prod_ring_va,
            cons_ring_va,
        ) = {
            let mut ipc = IPC_STATE.lock();
            let Some(ridx) = ipc.find_peer_ring(ep_id) else {
                return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
            };
            let Some(tap) = ipc.peer_rings[ridx].tap else {
                return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
            };
            if tap.tap_domain_id != caller_id {
                return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
            }
            ipc.peer_rings[ridx].tap = None;
            let r = &ipc.peer_rings[ridx];
            (
                tap,
                r.peer_prod_pa,
                r.peer_cons_pa,
                r.slab_meta,
                r.producer_domain_id,
                r.consumer_domain_id,
                r.producer_ring_va,
                r.consumer_ring_va,
            )
        };
        let slab_pages = (slab_meta.total_bytes() as usize + PAGE_SIZE - 1) / PAGE_SIZE;

        // Copy monotonic u32 counters back onto the direct peer headers.
        unsafe {
            let dn_prod = &*(frame::phys_to_virt(tap.tap_dn_prod_pa) as *const ProducerControl);
            let peer_prod = &*(frame::phys_to_virt(peer_prod_pa) as *const ProducerControl);
            peer_prod
                .sq_tail
                .store(dn_prod.sq_tail.load(Ordering::Acquire), Ordering::Release);
            peer_prod
                .cq_head
                .store(dn_prod.cq_head.load(Ordering::Acquire), Ordering::Release);

            let up_cons = &*(frame::phys_to_virt(tap.tap_up_cons_pa) as *const ConsumerControl);
            let peer_cons = &*(frame::phys_to_virt(peer_cons_pa) as *const ConsumerControl);
            peer_cons
                .sq_head
                .store(up_cons.sq_head.load(Ordering::Acquire), Ordering::Release);
            peer_cons
                .cq_tail
                .store(up_cons.cq_tail.load(Ordering::Acquire), Ordering::Release);

            if tap.resync_mode {
                peer_prod
                    .flags
                    .fetch_or(cairn_abi::ring::CTRL_FLAG_RESYNC_COUNTERS, Ordering::Release);
                peer_cons
                    .flags
                    .fetch_or(cairn_abi::ring::CTRL_FLAG_RESYNC_COUNTERS, Ordering::Release);
            }
        }

        if let Some(pid) = prod_dom_id {
            if let Some(pidx) = self.find_domain_idx(pid) {
                {
                    let mut pmem = self.domains[pidx].mem.lock();
                    if !pmem.page_tables_freed {
                        let _ = pmem.vspace.map_page(
                            prod_ring_va + PAGE_SIZE as u64,
                            peer_cons_pa,
                            MapFlags::USER | MapFlags::READ,
                        );
                    }
                }
                let asid = self.domains[pidx].vspace_token.asid;
                self.shootdown_domain_tlb(pid, asid);
                self.domains[pidx]
                    .telemetry()
                    .tap_active
                    .store(0, Ordering::Release);
            }
        }
        if let Some(cid) = cons_dom_id {
            if let Some(cidx) = self.find_domain_idx(cid) {
                {
                    let mut cmem = self.domains[cidx].mem.lock();
                    if !cmem.page_tables_freed {
                        let _ = cmem.vspace.map_page(
                            cons_ring_va,
                            peer_prod_pa,
                            MapFlags::USER | MapFlags::READ,
                        );
                    }
                }
                let asid = self.domains[cidx].vspace_token.asid;
                self.shootdown_domain_tlb(cid, asid);
                self.domains[cidx]
                    .telemetry()
                    .tap_active
                    .store(0, Ordering::Release);
            }
        }

        {
            let mut mem = self.domains[domain_idx].mem.lock();
            if !mem.page_tables_freed {
                for p in 0..(4 + slab_pages) {
                    let _ = mem.vspace.unmap_page(tap.tap_base_va + (p * PAGE_SIZE) as u64);
                }
            }
        }

        let caller_asid = self.domains[domain_idx].vspace_token.asid;
        self.shootdown_domain_tlb(caller_id, caller_asid);

        self.qsbr.retire(RetiredItem::QuarantinedFrame {
            phys: tap.tap_up_cons_pa.0,
            pages: 1,
        });
        self.qsbr.retire(RetiredItem::QuarantinedFrame {
            phys: tap.tap_dn_prod_pa.0,
            pages: 1,
        });
        self.advance_qsbr_epoch();
        self.sync_remote_quiescent_states();
        self.drain_qsbr_reclaimable();

        let ts = self.domain_timestamp_ns(domain_idx);
        emit_flight(
            self.domains[domain_idx].flight_page(),
            ts,
            flight_event::RING_TAP,
            caller_id,
            ep_id as u32,
            0,
            tap.tap_base_va,
        );

        Cqe::simple(sqe.user_data, errno::OK, 0)
    }
}
