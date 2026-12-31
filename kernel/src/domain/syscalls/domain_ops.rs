//! Domain/VCore lifecycle, inspection, SQPOLL enablement, and telemetry/kmsg mapping handlers.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use cairn_abi::{CapId, Cqe, PAGE_SIZE, Sqe, TrustTier, cap_rights, domain_priv, errno};
use cairn_core::cdt::CdtNodeId;
use cairn_core::cspace::{CapKind, NO_CDT_NODE};
use cairn_core::quota::QuotaId;
use cairn_rt::USER_BOOTSTRAP_VA;

use crate::arch::user::UserContext;
use crate::arch::{MAX_CPUS, MapFlags};
use crate::domain::state::{
    CORE_STATES, IPC_STATE, QUOTAS, VCoreSchedHandle, domain_meta,
};
use crate::domain::{
    KernelRuntime, MAX_USER_VA_END, MAX_VCORES_PER_DOMAIN, RESERVED_CTRL_CQ_HEADROOM,
    SPAWN_ROLE_IPC_CONSUMER, SPAWN_ROLE_IPC_PRODUCER, SPAWN_ROLE_STANDALONE, VCORE_WAKE_WATCH_IDX,
    VCoreSlot, VCoreState, VCoreSysRing, decode_vcore_obj_id, encode_vcore_obj_id,
    validate_user_va_range,
};
use crate::mm::frame;

impl KernelRuntime {
    pub(super) fn op_domain_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let caller_tier = self.domains[domain_idx].trust_tier;
        if caller_tier > TrustTier::User {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let endpoint_cap = CapId(sqe.cap_or_grant);
        let quota_cap = CapId(sqe.args[0] as u32);
        let child_tier = match sqe.args[1] as u8 {
            0 => TrustTier::Kernel,
            1 => TrustTier::System,
            2 => TrustTier::User,
            3 => TrustTier::Untrusted,
            _ => return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        };
        let role = sqe.args[2];
        if !matches!(
            role,
            SPAWN_ROLE_STANDALONE | SPAWN_ROLE_IPC_PRODUCER | SPAWN_ROLE_IPC_CONSUMER
        ) {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let priv_arg = sqe.args[3];
        if priv_arg != 0 && (priv_arg & domain_priv::EXPLICIT_MASK) == 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        // Enforce one-way trust-tier narrowing.
        if !caller_tier.can_spawn(child_tier) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        // User-tier domains may only spawn strictly sandboxed standalone `Untrusted` children.
        if caller_tier == TrustTier::User
            && (child_tier != TrustTier::Untrusted || role != SPAWN_ROLE_STANDALONE)
        {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let child_priv_caps = domain_priv::derive_child(
            self.domains[domain_idx].priv_caps,
            child_tier,
            priv_arg,
        );
        let child_qid = match self.domains[domain_idx]
            .cspace
            .lookup(quota_cap, cap_rights::GRANT)
        {
            Ok(e) if e.kind == CapKind::MemoryQuota => QuotaId(e.object_id as u32),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let endpoint_binding = if role == SPAWN_ROLE_STANDALONE {
            None
        } else {
            let (ep_id, ep_rights, ep_cdt) = match self.domains[domain_idx]
                .cspace
                .lookup(endpoint_cap, cap_rights::GRANT)
            {
                Ok(e) if e.kind == CapKind::CapEndpoint => (e.object_id, e.rights, e.cdt_node),
                Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            };
            if ep_cdt != NO_CDT_NODE && !self.cdt.is_live(CdtNodeId(ep_cdt)) {
                return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
            }
            if IPC_STATE.lock().find_peer_ring(ep_id).is_none()
                && !self.domains[domain_idx].has_priv(domain_priv::RING_CREATE)
            {
                return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
            }
            Some((ep_id, ep_rights, ep_cdt))
        };

        let caller_qid = self.domains[domain_idx].quota_id;
        let child_idx = match self.create_empty_domain(
            child_tier,
            child_priv_caps,
            child_qid,
            caller_qid,
            endpoint_binding,
            role,
        ) {
            Ok(i) => i,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let child_id = self.domains[child_idx].id;

        match self.alloc_cap(
            domain_idx,
            CapKind::Domain,
            child_id as u64,
            cap_rights::READ | cap_rights::INSPECT | cap_rights::REVOKE | cap_rights::GRANT,
            None,
        ) {
            Ok((cap_id, _)) => Cqe {
                user_data: sqe.user_data,
                result: cap_id.raw() as i64,
                flags: 0,
                aux32: child_id,
                aux64: 0,
            },
            Err(e) => {
                self.teardown_domain(child_idx);
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    pub(super) fn op_vcore_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_dom_cap = CapId(sqe.cap_or_grant);
        let entry_va = sqe.args[0];
        let stack_top_va = sqe.args[1];
        let arg0 = sqe.args[2];
        let initial_tls = sqe.args[3];

        if entry_va == 0
            || stack_top_va < PAGE_SIZE as u64
            || stack_top_va > MAX_USER_VA_END
            || initial_tls > MAX_USER_VA_END
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if let Err(e) = validate_user_va_range(entry_va & !0xFFF, PAGE_SIZE as u64) {
            return Cqe::simple(sqe.user_data, e, 0);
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

        // Reuse a dead secondary slot whose VCore cap has been revoked and whose sys_ring
        // has been reclaimed, or append a new slot up to `MAX_VCORES_PER_DOMAIN`.
        let reuse_slot = self.domains[tidx]
            .vcores
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(i, vc)| {
                (vc.state() == VCoreState::Dead
                    && vc.cap_revoked
                    && vc.running_on().is_none()
                    && vc.sys_ring.is_none())
                .then_some(i)
            });
        let vcore_idx = match reuse_slot {
            Some(i) => i,
            None => {
                if self.domains[tidx].vcores.len() >= MAX_VCORES_PER_DOMAIN {
                    return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
                }
                self.domains[tidx].vcores.len()
            }
        };

        // Native Cairn domains receive a dedicated 3-page per-VCore region:
        //   Page 0: ProducerControl + SQEs (RW)
        //   Page 1: ConsumerControl + CQEs (RO)
        //   Page 2: per-VCore ActiveBitmap (RW)
        // Syscall-trapped foreign domains (e.g. Linux ABI children) never use Cairn rings.
        let is_trapped = self.domains[tidx].syscall_trap_supervisor.is_some();
        let qid = self.domains[tidx].quota_id;
        let ring_bytes = (3 * PAGE_SIZE) as u64;
        let (sys_ring, sysring_base_va) = if !is_trapped {
            if let Err(e) = QUOTAS.lock().charge(qid, ring_bytes) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
            let Some(prod_pa) = frame::alloc_frame() else {
                QUOTAS.lock().refund(qid, ring_bytes);
                return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
            };
            let Some(cons_pa) = frame::alloc_frame() else {
                frame::free_frame(prod_pa);
                QUOTAS.lock().refund(qid, ring_bytes);
                return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
            };
            let Some(bitmap_pa) = frame::alloc_frame() else {
                frame::free_frame(cons_pa);
                frame::free_frame(prod_pa);
                QUOTAS.lock().refund(qid, ring_bytes);
                return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
            };
            let entropy = crate::arch::monotonic_ns()
                ^ (target_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ ((vcore_idx as u64) << 12)
                ^ sqe.user_data;
            let map_res: Result<u64, i64> = {
                let mut mem = self.domains[tidx].mem.lock();
                if mem.dead || mem.page_tables_freed {
                    Err(errno::ERR_REVOKED)
                } else {
                    match mem.vma.alloc_auto_va(ring_bytes, entropy) {
                        Ok(base_va) => {
                            let r: Result<(), i64> = (|| {
                                mem.vspace.map_page(
                                    base_va,
                                    prod_pa,
                                    MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
                                )?;
                                mem.vspace.map_page(
                                    base_va + PAGE_SIZE as u64,
                                    cons_pa,
                                    MapFlags::USER | MapFlags::READ,
                                )?;
                                mem.vspace.map_page(
                                    base_va + (2 * PAGE_SIZE) as u64,
                                    bitmap_pa,
                                    MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
                                )?;
                                Ok(())
                            })();
                            if let Err(e) = r {
                                mem.vspace.unmap_range(base_va, 3);
                                mem.vma.free_auto_va(base_va, ring_bytes);
                                Err(e)
                            } else {
                                Ok(base_va)
                            }
                        }
                        Err(e) => Err(e),
                    }
                }
            };
            let base_va = match map_res {
                Ok(va) => va,
                Err(e) => {
                    frame::free_frame(bitmap_pa);
                    frame::free_frame(cons_pa);
                    frame::free_frame(prod_pa);
                    QUOTAS.lock().refund(qid, ring_bytes);
                    return Cqe::simple(sqe.user_data, e, 0);
                }
            };
            let asid = self.domains[tidx].vspace_token.asid;
            self.shootdown_domain_tlb(target_id, asid);
            (
                Some(alloc::sync::Arc::new(crate::domain::state::VCoreFastState::new(
                    VCoreSysRing::new(base_va, prod_pa, cons_pa, bitmap_pa),
                    crate::domain::state::VCORE_FAST_RUNNABLE,
                ))),
                base_va,
            )
        } else {
            (None, 0)
        };

        let mut ctx = UserContext::new(entry_va, stack_top_va, arg0);
        if sysring_base_va != 0 {
            ctx.set_extra_args(vcore_idx as u64, sysring_base_va);
        }
        if initial_tls != 0 {
            ctx.set_tls(initial_tls);
        }

        let next_gen = if let Some(i) = reuse_slot {
            let g = self.domains[tidx].vcores[i].generation.wrapping_add(1) & 0x00FF_FFFF;
            if g == 0 { 1 } else { g }
        } else {
            1
        };
        let obj_id = encode_vcore_obj_id(target_id, vcore_idx, next_gen);
        match self.alloc_cap(
            domain_idx,
            CapKind::VCore,
            obj_id,
            cap_rights::READ | cap_rights::GRANT | cap_rights::REVOKE,
            None,
        ) {
            Ok((vcore_cap, _)) => {
                let tier = self.domains[tidx].trust_tier;
                let vspace_token = self.domains[tidx].vspace_token;
                let dom_mem = Arc::clone(&self.domains[tidx].mem);
                let sched = Arc::new(VCoreSchedHandle::new(
                    tidx,
                    vcore_idx,
                    target_id,
                    tier,
                    vspace_token,
                    dom_mem,
                    sys_ring.clone(),
                    ctx,
                    VCoreState::Runnable,
                ));
                let slot = VCoreSlot {
                    sched: Arc::clone(&sched),
                    cap_revoked: false,
                    generation: next_gen,
                    sys_ring,
                };
                self.domains[tidx].mem.set_vcore_handle(vcore_idx, sched);
                crate::domain::state::ACTIVE_VCORES_COUNT.fetch_add(1, Ordering::AcqRel);
                if reuse_slot.is_some() {
                    self.domains[tidx].vcores[vcore_idx] = slot;
                } else {
                    self.domains[tidx].vcores.push(slot);
                }
                self.sync_domain_quota_telemetry(tidx);
                self.sync_domain_meta(tidx);
                self.enqueue_and_wake(tidx, vcore_idx);
                Cqe {
                    user_data: sqe.user_data,
                    result: vcore_cap.raw() as i64,
                    flags: 0,
                    aux32: vcore_idx as u32,
                    aux64: sysring_base_va,
                }
            }
            Err(e) => {
                if let Some(sr) = sys_ring {
                    let asid = self.domains[tidx].vspace_token.asid;
                    {
                        let mut mem = self.domains[tidx].mem.lock();
                        if !mem.page_tables_freed {
                            mem.vspace.unmap_range(sr.base_va, 3);
                            mem.vma.free_auto_va(sr.base_va, ring_bytes);
                        }
                    }
                    self.shootdown_domain_tlb(target_id, asid);
                    frame::free_frame(sr.bitmap_pa);
                    frame::free_frame(sr.cons_pa);
                    frame::free_frame(sr.prod_pa);
                    QUOTAS.lock().refund(qid, ring_bytes);
                }
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    pub(super) fn op_vcore_start(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_dom_cap = CapId(sqe.cap_or_grant);
        let entry_va = sqe.args[0];
        let stack_top = sqe.args[1];

        if entry_va == 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if let Err(e) = validate_user_va_range(entry_va & !0xFFF, PAGE_SIZE as u64) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_dom_cap, cap_rights::GRANT)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if self.domains[tidx].vcores[0].state() != VCoreState::Created {
            return Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0);
        }

        let sp = if stack_top != 0 {
            if stack_top < PAGE_SIZE as u64 || stack_top > MAX_USER_VA_END {
                return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
            }
            stack_top
        } else {
            self.domains[tidx].stack_top_va
        };
        let is_trapped = self.domains[tidx].syscall_trap_supervisor.is_some();
        let arg0 = if is_trapped {
            0
        } else {
            USER_BOOTSTRAP_VA as u64
        };
        #[allow(unused_mut)]
        let mut ctx = UserContext::new(entry_va, sp, arg0);
        #[cfg(target_arch = "x86_64")]
        if is_trapped && stack_top != 0 {
            // Foreign Linux x86_64 `_start` expects `RSP` to point directly at `argc`
            // on the 16-byte-aligned initial stack without a C-call `-8` return slot.
            ctx.rsp = sp;
        }
        self.domains[tidx].entry_va = entry_va;
        self.domains[tidx].vcores[0].lock_sched().ctx = ctx;
        self.domains[tidx].vcores[0].set_state(VCoreState::Runnable);
        self.sync_domain_meta(tidx);
        self.enqueue_and_wake(tidx, 0);
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    pub(super) fn op_vcore_stop(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let vcore_cap = CapId(sqe.cap_or_grant);
        let obj_id = match self.domains[domain_idx]
            .cspace
            .lookup(vcore_cap, cap_rights::REVOKE)
        {
            Ok(e) if e.kind == CapKind::VCore => e.object_id,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let (target_id, vcore_idx, cap_gen) = decode_vcore_obj_id(obj_id);
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if vcore_idx >= self.domains[tidx].vcores.len() {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if self.domains[tidx].vcores[vcore_idx].generation != cap_gen {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let target_sched = Arc::clone(&self.domains[tidx].vcores[vcore_idx].sched);
        let is_self_vcore = self.active_sq_drain == Some((tidx, vcore_idx));
        self.kill_vcore(tidx, vcore_idx, false);
        // Wait synchronously until the stopped VCore has exited userspace and switched off
        // its `VSpace` (cleared BEFORE `SCHED.lock()`, so waiting here is deadlock-free) so
        // callers like `cairn::std::thread` can safely unmap its stack immediately after.
        if !is_self_vcore {
            let start_ns = crate::arch::monotonic_ns();
            let mut last_ipi_ns = start_ns;
            loop {
                let cpu = target_sched.on_cpu.load(Ordering::Acquire);
                if cpu == u32::MAX {
                    break;
                }
                let now = crate::arch::monotonic_ns();
                if now.saturating_sub(start_ns) >= 50_000_000 {
                    break;
                }
                if now.saturating_sub(last_ipi_ns) >= 1_000_000 {
                    last_ipi_ns = now;
                    if cpu != crate::arch::current_cpu().cpu_id {
                        crate::arch::send_ipi(cpu);
                    }
                }
                core::hint::spin_loop();
            }
        }
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    /// Cleanly terminates the calling VCore, reclaims its secondary SystemRing/ActiveBitmap,
    /// clears its pending waits/futexes, and sets `need_resched` without returning to userspace.
    pub(super) fn op_vcore_exit(&mut self, domain_idx: usize, vcore_idx: usize) {
        let me_cpu = crate::arch::current_cpu().cpu_id as usize;
        self.kill_vcore(domain_idx, vcore_idx, false);
        if me_cpu < MAX_CPUS {
            CORE_STATES[me_cpu]
                .need_resched
                .store(true, Ordering::Release);
        }
        if self.domains[domain_idx].is_dead() {
            self.teardown_domain(domain_idx);
        } else {
            self.poll_all_wait_any();
        }
    }

    /// Updates the calling VCore's hardware TLS base register (`TPIDR_EL0`/`FS_BASE`/`tp`).
    pub(super) fn op_vcore_set_tls(
        &mut self,
        domain_idx: usize,
        vcore_idx: usize,
        sqe: Sqe,
    ) -> Cqe {
        let tls_base = sqe.args[0];
        if tls_base > MAX_USER_VA_END {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        self.domains[domain_idx].vcores[vcore_idx]
            .lock_sched()
            .ctx
            .set_tls(tls_base);
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    /// Wakes a sibling VCore within `CapId::SELF_DOMAIN` out of `ring_enter(WAIT)` or
    /// `OP_WAIT_ANY(SELF_SYSTEM_RING)` by setting bit 63 in its `ActiveBitmap` and pushing
    /// a targeted watch CQE onto its `SystemRing`.
    pub(super) fn op_vcore_wake(&mut self, domain_idx: usize, _vcore_idx: usize, sqe: Sqe) -> Cqe {
        let target_vcore = sqe.args[0] as usize;
        if target_vcore >= self.domains[domain_idx].vcores.len() {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if self.domains[domain_idx].vcores[target_vcore].state() == VCoreState::Dead
            || self.domains[domain_idx].vcores[target_vcore]
                .sys_ring
                .is_none()
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let transitioned = self.domains[domain_idx].vcores[target_vcore]
            .active_bitmap()
            .is_some_and(|bm| bm.mark_active(VCORE_WAKE_WATCH_IDX as usize));
        if let Some(sr) = self.domains[domain_idx].vcores[target_vcore]
            .sys_ring
            .as_ref()
        {
            sr.signal_wakeup(VCORE_WAKE_WATCH_IDX);
        }
        let has_wait_any = self.domains[domain_idx].vcores[target_vcore].has_pending_wait_any();
        let has_cq_room = self.domains[domain_idx].vcores[target_vcore]
            .sys_ring
            .as_ref()
            .is_some_and(|sr| sr.lock_ring().consumer.cq_free_slots() > RESERVED_CTRL_CQ_HEADROOM);
        if (transitioned || has_wait_any) && has_cq_room {
            let watch_cqe = Cqe::watch(VCORE_WAKE_WATCH_IDX as u64, errno::OK, 0, 0, 0);
            self.push_system_cqe_vcore(domain_idx, target_vcore, watch_cqe);
        } else {
            let _ = self.wake_vcore_if_parked(domain_idx, target_vcore);
        }
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    /// Sets a domain's 24-byte kernel debug name (packed inline across `args[0..3]`).
    ///
    /// - `cap_or_grant == CapId::SELF_DOMAIN`: requires `cap_rights::READ` (any live domain may name itself).
    /// - Other `Domain` cap: requires `cap_rights::GRANT` (owner/supervisor authority).
    pub(super) fn op_domain_set_name(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let req_rights = if target_cap == CapId::SELF_DOMAIN {
            cap_rights::READ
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
        if self.domains[tidx].is_dead() {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let explicit_len = if sqe.len != 0 {
            sqe.len.min(cairn_abi::DOMAIN_DEBUG_NAME_MAX_LEN as u32) as u8
        } else {
            sqe.args[3].min(cairn_abi::DOMAIN_DEBUG_NAME_MAX_LEN as u64) as u8
        };
        let (buf, actual_len) = cairn_abi::unpack_domain_debug_name(
            [sqe.args[0], sqe.args[1], sqe.args[2]],
            explicit_len,
        );
        self.domains[tidx].debug_name = buf;
        self.domains[tidx].debug_name_len = actual_len;
        Cqe {
            user_data: sqe.user_data,
            result: errno::OK,
            flags: 0,
            aux32: actual_len as u32,
            aux64: 0,
        }
    }

    pub(super) fn op_inspect(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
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
        let dom = &self.domains[tidx];
        let state = dom.inspect_state();
        let aux64 = match sqe.args[0] {
            1 => dom.last_fault_pc,
            2 => dom.last_fault_far,
            3 => dom.last_fault_esr,
            4 => dom.entry_va,
            5 => domain_meta(dom.id)
                .map(|m| m.ring_enters.load(Ordering::Acquire))
                .unwrap_or(0),
            6 => dom.last_fault_sp,
            7 => dom.last_fault_fp,
            8 => dom.last_fault_lr,
            q @ 16..=23 => {
                let idx = (q - 16) as usize;
                if idx < dom.last_fault_bt_len as usize {
                    dom.last_fault_bt[idx]
                } else {
                    0
                }
            }
            _ => domain_meta(dom.id)
                .map(|m| m.last_nop_user_data.load(Ordering::Acquire))
                .unwrap_or(dom.last_nop_user_data),
        };
        Cqe {
            user_data: sqe.user_data,
            result: state,
            flags: 0,
            aux32: dom.id,
            aux64,
        }
    }

    pub(super) fn op_sqpoll_enable(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let ring_cap = CapId(sqe.cap_or_grant);
        if let Err(e) = self.domains[domain_idx]
            .cspace
            .lookup(ring_cap, cap_rights::SQPOLL)
        {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        if crate::arch::online_cpu_count() < 2 {
            return Cqe::simple(sqe.user_data, errno::ERR_AGAIN, 0);
        }
        if !self.domains[domain_idx].sqpoll_enabled {
            self.domains[domain_idx].sqpoll_enabled = true;
            if let Some(meta) = domain_meta(self.domains[domain_idx].id) {
                meta.sqpoll_enabled.store(true, Ordering::SeqCst);
                // Dekker barrier paired with `Ring0WriterGuard::try_enter`: wait until every
                // in-flight lock-free VCore 0 CQE writer (timer/futex/IRQ/wait_any) finishes
                // pushing its CQEs before Core 1 SQPOLL starts polling VCore 0's SystemRing.
                while meta.sqpoll_ring0_writers.load(Ordering::SeqCst) != 0 {
                    core::hint::spin_loop();
                }
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            // Synchronize with any concurrent zero-`SCHED` fast-path on VCore 0 or remote
            // `OP_DOORBELL_RING` targeting VCore 0 BEFORE SQPOLL activates on Core 1.
            let me_cpu = crate::arch::current_cpu().cpu_id;
            if let Some(v0_cpu) = self.domains[domain_idx].vcores[0].running_on() {
                if v0_cpu != me_cpu {
                    if (v0_cpu as usize) < MAX_CPUS {
                        CORE_STATES[v0_cpu as usize]
                            .need_resched
                            .store(true, Ordering::Release);
                    }
                    crate::arch::send_ipi(v0_cpu);
                }
            }
            // Wait for any concurrent zero-`SCHED` fast-path on any VCore of this domain
            // (e.g. sibling `OP_FUTEX(WAKE)` targeting VCore 0) before SQPOLL activates on Core 1.
            for vc in &self.domains[domain_idx].vcores {
                if let Some(sr) = vc.sys_ring.as_ref() {
                    while sr.in_fast_ring_enter.load(Ordering::Acquire) {
                        core::hint::spin_loop();
                    }
                }
            }
            if let Some(sr) = self.domains[domain_idx].vcores[0].sys_ring.as_ref() {
                let _ring_barrier = sr.lock_ring();
            }
            crate::domain::scheduler::on_sqpoll_domain_enabled();
            self.migrate_sqpoll_cpu_runqueue();
        }
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    pub(super) fn op_telemetry_or_flight_map(
        &mut self,
        domain_idx: usize,
        sqe: Sqe,
        is_flight: bool,
    ) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let requested_va = sqe.args[0];
        if requested_va != 0 {
            if let Err(e) = validate_user_va_range(requested_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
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
        if self.domains[tidx].is_dead() {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        if !is_flight {
            self.sync_domain_quota_telemetry(tidx);
        }
        let pa = if is_flight {
            self.domains[tidx].flight_pa
        } else {
            self.domains[tidx].telemetry_pa
        };
        let auto_allocated = requested_va == 0;
        let entropy = crate::arch::monotonic_ns()
            ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ sqe.user_data;
        let map_res: Result<u64, i64> = {
            let mut mem = self.domains[domain_idx].mem.lock();
            if mem.dead || mem.page_tables_freed {
                Err(errno::ERR_REVOKED)
            } else {
                let dst_va = if auto_allocated {
                    match mem.vma.alloc_auto_va(PAGE_SIZE as u64, entropy) {
                        Ok(va) => va,
                        Err(e) => return Cqe::simple(sqe.user_data, e, 0),
                    }
                } else {
                    if let Err(e) = mem.vma.reserve_fixed_va(requested_va, PAGE_SIZE as u64) {
                        return Cqe::simple(sqe.user_data, e, 0);
                    }
                    requested_va
                };
                match mem.vspace.map_page(dst_va, pa, MapFlags::USER | MapFlags::READ) {
                    Ok(()) => Ok(dst_va),
                    Err(e) => {
                        mem.vma.free_auto_va(dst_va, PAGE_SIZE as u64);
                        Err(e)
                    }
                }
            }
        };
        match map_res {
            Ok(dst_va) => {
                if tidx != domain_idx {
                    let obs_id = self.domains[domain_idx].id;
                    self.domains[tidx].observer_maps.push((obs_id, dst_va));
                }
                Cqe {
                    user_data: sqe.user_data,
                    result: dst_va as i64,
                    flags: 0,
                    aux32: 0,
                    aux64: dst_va,
                }
            }
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    pub(super) fn op_kmsg_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let requested_va = sqe.args[0];
        if requested_va != 0 {
            if let Err(e) = validate_user_va_range(requested_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        let Some(pa) = crate::kmsg::log_page_pa() else {
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };
        let auto_allocated = requested_va == 0;
        let entropy = crate::arch::monotonic_ns()
            ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ sqe.user_data;
        let mut mem = self.domains[domain_idx].mem.lock();
        if mem.dead || mem.page_tables_freed {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let dst_va = if auto_allocated {
            match mem.vma.alloc_auto_va(PAGE_SIZE as u64, entropy) {
                Ok(va) => va,
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            }
        } else {
            if let Err(e) = mem.vma.reserve_fixed_va(requested_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
            requested_va
        };
        match mem.vspace.map_page(dst_va, pa, MapFlags::USER | MapFlags::READ) {
            Ok(()) => Cqe {
                user_data: sqe.user_data,
                result: dst_va as i64,
                flags: 0,
                aux32: 0,
                aux64: dst_va,
            },
            Err(e) => {
                mem.vma.free_auto_va(dst_va, PAGE_SIZE as u64);
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    pub(super) fn op_sys_telemetry_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier >= TrustTier::Untrusted {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let requested_va = sqe.args[0];
        if requested_va != 0 {
            if let Err(e) = validate_user_va_range(requested_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        let Some(pa) = crate::kmsg::sys_telemetry_pa() else {
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };
        self.refresh_system_telemetry();
        let auto_allocated = requested_va == 0;
        let entropy = crate::arch::monotonic_ns()
            ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ sqe.user_data;
        let mut mem = self.domains[domain_idx].mem.lock();
        if mem.dead || mem.page_tables_freed {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let dst_va = if auto_allocated {
            match mem.vma.alloc_auto_va(PAGE_SIZE as u64, entropy) {
                Ok(va) => va,
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            }
        } else {
            if let Err(e) = mem.vma.reserve_fixed_va(requested_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
            requested_va
        };
        match mem.vspace.map_page(dst_va, pa, MapFlags::USER | MapFlags::READ) {
            Ok(()) => Cqe {
                user_data: sqe.user_data,
                result: dst_va as i64,
                flags: 0,
                aux32: 0,
                aux64: dst_va,
            },
            Err(e) => {
                mem.vma.free_auto_va(dst_va, PAGE_SIZE as u64);
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    pub(super) fn op_clock_vdso_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier >= TrustTier::Untrusted {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let requested_va = sqe.args[0];
        if requested_va != 0 {
            if let Err(e) = validate_user_va_range(requested_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        let Some(pa) = crate::vdso::page_pa() else {
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };
        crate::vdso::update_fallback_mono(crate::arch::monotonic_ns());
        let auto_allocated = requested_va == 0;
        let entropy = crate::arch::monotonic_ns()
            ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ sqe.user_data;
        let mut mem = self.domains[domain_idx].mem.lock();
        if mem.dead || mem.page_tables_freed {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        let dst_va = if auto_allocated {
            match mem.vma.alloc_auto_va(PAGE_SIZE as u64, entropy) {
                Ok(va) => va,
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            }
        } else {
            if let Err(e) = mem.vma.reserve_fixed_va(requested_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
            requested_va
        };
        match mem.vspace.map_page(dst_va, pa, MapFlags::USER | MapFlags::READ) {
            Ok(()) => Cqe {
                user_data: sqe.user_data,
                result: dst_va as i64,
                flags: 0,
                aux32: 0,
                aux64: dst_va,
            },
            Err(e) => {
                mem.vma.free_auto_va(dst_va, PAGE_SIZE as u64);
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }
}
