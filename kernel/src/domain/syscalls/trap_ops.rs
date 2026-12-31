//! Syscall trap registration/reply and wait-DAG deadlock-watchdog handlers.

use core::sync::atomic::Ordering;

use cairn_abi::{
    CapId, Cqe, PAGE_SIZE, Sqe, SyscallTrapFrame, cap_rights, errno, flight_event, syscall_reply,
};
use cairn_core::cspace::CapKind;
use cairn_core::flight::emit_flight;
use cairn_rt::USER_BOOTSTRAP_VA;

use crate::arch::MapFlags;
use crate::arch::vspace::VSpace;
use crate::domain::state::{QUOTAS, domain_meta};
use crate::domain::{
    ACTIVE_BITMAP_VA, KernelRuntime, MAX_USER_VA_END, SLAB_VA, SYS_CONS_VA, SYS_PROD_VA,
    USER_STACK_PAGES, VCoreState, validate_user_va_range,
};
use crate::mm::frame::{self, PhysAddr};

impl KernelRuntime {
    pub(super) fn op_syscall_trap_register(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let requested_va = sqe.args[0];
        if requested_va != 0 {
            if let Err(e) = validate_user_va_range(requested_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        let req_rights = cap_rights::GRANT | cap_rights::REVOKE;
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_cap, req_rights)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if tidx == domain_idx {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        // Enforce trust-tier dominance: lower-trust domains may never trap higher-trust domains.
        if self.domains[domain_idx].trust_tier > self.domains[tidx].trust_tier {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if self.domains[tidx].is_dead() {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        if self.domains[tidx].syscall_trap_supervisor.is_some()
            || self.domains[tidx].vcores[0].state() != VCoreState::Created
        {
            return Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0);
        }

        let caller_qid = self.domains[domain_idx].quota_id;
        if let Err(e) = QUOTAS.lock().charge(caller_qid, PAGE_SIZE as u64) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let Some(frame_pa) = frame::alloc_frame() else {
            QUOTAS.lock().refund(caller_qid, PAGE_SIZE as u64);
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };

        let auto_allocated = requested_va == 0;
        let entropy = crate::arch::monotonic_ns()
            ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ sqe.user_data;
        let dst_va = {
            let mut mem = self.domains[domain_idx].mem.lock();
            if mem.dead || mem.page_tables_freed {
                frame::free_frame(frame_pa);
                drop(mem);
                QUOTAS.lock().refund(caller_qid, PAGE_SIZE as u64);
                return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
            }
            let dst_va = if auto_allocated {
                match mem.vma.alloc_auto_va(PAGE_SIZE as u64, entropy) {
                    Ok(va) => va,
                    Err(e) => {
                        frame::free_frame(frame_pa);
                        drop(mem);
                        QUOTAS.lock().refund(caller_qid, PAGE_SIZE as u64);
                        return Cqe::simple(sqe.user_data, e, 0);
                    }
                }
            } else {
                if let Err(e) = mem.vma.reserve_fixed_va(requested_va, PAGE_SIZE as u64) {
                    frame::free_frame(frame_pa);
                    drop(mem);
                    QUOTAS.lock().refund(caller_qid, PAGE_SIZE as u64);
                    return Cqe::simple(sqe.user_data, e, 0);
                }
                requested_va
            };

            if let Err(e) = mem.vspace.map_page(
                dst_va,
                frame_pa,
                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
            ) {
                frame::free_frame(frame_pa);
                mem.vma.free_auto_va(dst_va, PAGE_SIZE as u64);
                drop(mem);
                QUOTAS.lock().refund(caller_qid, PAGE_SIZE as u64);
                return Cqe::simple(sqe.user_data, e, 0);
            }

            // Owned by supervisor so the mapping remains valid until supervisor teardown.
            mem.owned_frames.push(frame_pa);
            dst_va
        };
        self.sync_domain_quota_telemetry(domain_idx);

        self.domains[tidx].syscall_trap_supervisor = Some(domain_idx);
        self.domains[tidx].syscall_trap_frame_pa = frame_pa.0;
        if let Some(meta) = domain_meta(target_id) {
            meta.syscall_trapped.store(true, Ordering::Release);
        }

        // A syscall-trapped foreign domain never accesses Cairn's native ring/bootstrap
        // mappings. Unmap them before start so unmodified foreign ELFs linked at low
        // addresses observe a clean, collision-free virtual address space.
        if self.domains[tidx].vcores[0].state() == VCoreState::Created {
            let child = &self.domains[tidx];
            let asid = child.vspace_token.asid;
            let stack_base = child
                .stack_top_va
                .saturating_sub((USER_STACK_PAGES * PAGE_SIZE) as u64);
            {
                let mut cmem = child.mem.lock();
                if !cmem.page_tables_freed {
                    let slab_pages =
                        (cmem.slab_meta.total_bytes() as usize + PAGE_SIZE - 1) / PAGE_SIZE;
                    let _ = cmem.vspace.unmap_page(SYS_PROD_VA);
                    let _ = cmem.vspace.unmap_page(SYS_CONS_VA);
                    let _ = cmem.vspace.unmap_page(ACTIVE_BITMAP_VA);
                    let _ = cmem.vspace.unmap_page(USER_BOOTSTRAP_VA as u64);
                    for p in 0..slab_pages {
                        let _ = cmem.vspace.unmap_page(SLAB_VA + (p * PAGE_SIZE) as u64);
                    }
                    for p in 0..USER_STACK_PAGES {
                        let _ = cmem.vspace.unmap_page(stack_base + (p * PAGE_SIZE) as u64);
                    }
                    cmem.anon_ranges.clear();
                }
            }
            VSpace::flush_asid(asid);
        }

        Cqe {
            user_data: sqe.user_data,
            result: dst_va as i64,
            flags: 0,
            aux32: target_id,
            aux64: dst_va,
        }
    }

    pub(super) fn op_syscall_reply(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let action = sqe.args[0];
        let req_rights = if action == syscall_reply::TERMINATE {
            cap_rights::REVOKE
        } else {
            cap_rights::GRANT
        };
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_cap, req_rights)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if self.domains[tidx].syscall_trap_supervisor != Some(domain_idx) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        // Optional explicit target VCore selection via `sqe.args[3]` (`vcore_id + 1` when
        // non-zero; `0` selects the first `SyscallTrapped` VCore).
        let trapped_vidx = if sqe.args[3] != 0 {
            let explicit = (sqe.args[3] - 1) as usize;
            if explicit < self.domains[tidx].vcores.len()
                && self.domains[tidx].vcores[explicit].state() == VCoreState::SyscallTrapped
            {
                explicit
            } else {
                return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
            }
        } else {
            match self.domains[tidx]
                .vcores
                .iter()
                .position(|vc| vc.state() == VCoreState::SyscallTrapped)
            {
                Some(vi) => vi,
                None => return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
            }
        };

        let ret_val = sqe.args[1] as i64;
        let new_tls_base = sqe.args[2];
        let frame_pa = self.domains[tidx].syscall_trap_frame_pa;

        match action {
            syscall_reply::RESUME | syscall_reply::RESUME_SET_TLS => {
                if action == syscall_reply::RESUME_SET_TLS && new_tls_base > MAX_USER_VA_END {
                    return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
                }
                let vc = &mut self.domains[tidx].vcores[trapped_vidx];
                {
                    let mut st = vc.lock_sched();
                    st.ctx.set_return(ret_val);
                    if action == syscall_reply::RESUME_SET_TLS {
                        st.ctx.set_tls(new_tls_base);
                    }
                }
                if frame_pa != 0 {
                    let slot_off = (trapped_vidx % cairn_abi::SYSCALL_TRAP_FRAME_SLOTS)
                        * cairn_abi::SYSCALL_TRAP_FRAME_STRIDE;
                    let frame_ptr = frame::phys_to_virt(PhysAddr(frame_pa))
                        .wrapping_add(slot_off)
                        as *mut SyscallTrapFrame;
                    unsafe {
                        (*frame_ptr).ret = ret_val;
                    }
                }
                vc.set_state(VCoreState::Runnable);
                self.sync_domain_meta(tidx);
                self.enqueue_and_wake(tidx, trapped_vidx);
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            syscall_reply::TERMINATE => {
                if frame_pa != 0 {
                    let slot_off = (trapped_vidx % cairn_abi::SYSCALL_TRAP_FRAME_SLOTS)
                        * cairn_abi::SYSCALL_TRAP_FRAME_STRIDE;
                    let frame_ptr = frame::phys_to_virt(PhysAddr(frame_pa))
                        .wrapping_add(slot_off)
                        as *mut SyscallTrapFrame;
                    unsafe {
                        (*frame_ptr).ret = ret_val;
                    }
                }
                self.teardown_domain(tidx);
                if let Some(meta) = domain_meta(target_id) {
                    meta.exit_marker.store(
                        (1u64 << 62) | ((ret_val as u64) & 0xFFFF_FFFF),
                        Ordering::Release,
                    );
                }
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            syscall_reply::CLONE_CONTEXT => {
                let dst_cap = CapId(sqe.args[1] as u32);
                let child_sp = sqe.args[2];
                if child_sp != 0 && (child_sp < PAGE_SIZE as u64 || child_sp > MAX_USER_VA_END) {
                    return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
                }
                let dst_id = match self.domains[domain_idx]
                    .cspace
                    .lookup(dst_cap, cap_rights::GRANT)
                {
                    Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
                    Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
                    Err(e) => return Cqe::simple(sqe.user_data, e, 0),
                };
                let Some(dst_idx) = self.find_domain_idx(dst_id) else {
                    return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
                };
                if dst_idx == tidx
                    || self.domains[dst_idx].is_dead()
                    || self.domains[dst_idx].syscall_trap_supervisor != Some(domain_idx)
                    || self.domains[dst_idx].vcores[0].state() != VCoreState::Created
                {
                    return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
                }
                let mut cloned_ctx = {
                    let st = self.domains[tidx].vcores[trapped_vidx].lock_sched();
                    st.ctx.clone()
                };
                cloned_ctx.set_return(0);
                if child_sp != 0 {
                    cloned_ctx.set_sp(child_sp);
                }
                self.domains[dst_idx].entry_va = self.domains[tidx].entry_va;
                {
                    let mut dst_st = self.domains[dst_idx].vcores[0].lock_sched();
                    dst_st.ctx = cloned_ctx;
                }
                self.domains[dst_idx].vcores[0].set_state(VCoreState::Runnable);
                self.sync_domain_meta(dst_idx);
                self.enqueue_and_wake(dst_idx, 0);
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        }
    }

    pub(super) fn op_park_wait_target(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let waiter_cap_raw = sqe.args[0] as u32;
        let waiter_idx = if waiter_cap_raw == 0 || waiter_cap_raw == CapId::SELF_DOMAIN.raw() {
            domain_idx
        } else {
            let waiter_id = match self.domains[domain_idx]
                .cspace
                .lookup(CapId(waiter_cap_raw), cap_rights::REVOKE)
            {
                Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
                Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            };
            match self.find_domain_idx(waiter_id) {
                Some(idx) => idx,
                None => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            }
        };

        let waiter_id = self.domains[waiter_idx].id;
        let waiter_tier = self.domains[waiter_idx].trust_tier;

        if sqe.cap_or_grant == u32::MAX {
            self.dag.clear_wait_intent(waiter_id);
            return Cqe::simple(sqe.user_data, errno::OK, 0);
        }

        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(CapId(sqe.cap_or_grant), cap_rights::READ)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(target_idx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        let target_tier = self.domains[target_idx].trust_tier;

        if let Err(e) =
            self.dag
                .set_wait_intent(waiter_id, waiter_tier, target_id, target_tier)
        {
            if e == errno::ERR_DEADLOCK {
                self.domains[waiter_idx]
                    .telemetry()
                    .deadlock_injections
                    .fetch_add(1, Ordering::Relaxed);
                let ts = self.domain_timestamp_ns(waiter_idx);
                emit_flight(
                    self.domains[waiter_idx].flight_page(),
                    ts,
                    flight_event::DEADLOCK,
                    waiter_id,
                    target_id,
                    e as u64,
                    0,
                );
            }
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let victims = self.dag.detect_and_break_cycles();
        if !victims.is_empty() {
            for &vid in &victims {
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
                        waiter_id,
                        errno::ERR_DEADLOCK as u64,
                        victims.len() as u64,
                    );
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
            return Cqe {
                user_data: sqe.user_data,
                result: errno::ERR_DEADLOCK,
                flags: 0,
                aux32: victims[0],
                aux64: victims.len() as u64,
            };
        }

        Cqe::simple(sqe.user_data, errno::OK, 0)
    }
}
