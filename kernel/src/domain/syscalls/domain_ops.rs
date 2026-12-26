//! Domain/VCore lifecycle, inspection, SQPOLL enablement, and telemetry/kmsg mapping handlers.

use core::sync::atomic::Ordering;

use cairn_abi::{CapId, Cqe, PAGE_SIZE, Sqe, TrustTier, cap_rights, errno};
use cairn_core::cspace::CapKind;
use cairn_core::quota::QuotaId;
use cairn_rt::USER_BOOTSTRAP_VA;

use crate::arch::user::UserContext;
use crate::arch::{MAX_CPUS, MapFlags};
use crate::domain::scheduler::wake_idle_scheduler_core;
use crate::domain::state::{CORE_STATES, DOMAIN_META_STATE_NONE, domain_meta};
use crate::domain::{
    KernelRuntime, MAX_USER_VA_END, MAX_VCORES_PER_DOMAIN, SPAWN_ROLE_STANDALONE, VCoreSlot,
    VCoreState, validate_user_va_range,
};

impl KernelRuntime {
    pub(super) fn op_domain_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let caller_tier = self.domains[domain_idx].trust_tier;
        if caller_tier > TrustTier::User {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let ipc_group = sqe.cap_or_grant;
        let quota_cap = CapId(sqe.args[0] as u32);
        let child_tier = match sqe.args[1] as u8 {
            0 => TrustTier::Kernel,
            1 => TrustTier::System,
            2 => TrustTier::User,
            3 => TrustTier::Untrusted,
            _ => return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        };
        let role = sqe.args[2];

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
        let child_qid = match self.domains[domain_idx]
            .cspace
            .lookup(quota_cap, cap_rights::GRANT)
        {
            Ok(e) if e.kind == CapKind::MemoryQuota => QuotaId(e.object_id as u32),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let group_opt = if role == SPAWN_ROLE_STANDALONE || ipc_group == 0 {
            None
        } else {
            Some(ipc_group)
        };

        let child_idx = match self.create_empty_domain(child_tier, child_qid, group_opt, role) {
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

        if entry_va == 0
            || stack_top_va < PAGE_SIZE as u64
            || stack_top_va > MAX_USER_VA_END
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
        if self.domains[tidx].vcores.len() >= MAX_VCORES_PER_DOMAIN {
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        }

        let vcore_idx = self.domains[tidx].vcores.len() as u32;
        self.domains[tidx].vcores.push(VCoreSlot {
            ctx: UserContext::new(entry_va, stack_top_va, arg0),
            state: VCoreState::Runnable,
            running_on: None,
            last_cpu: None,
        });

        let obj_id = ((target_id as u64) << 32) | (vcore_idx as u64);
        match self.alloc_cap(
            domain_idx,
            CapKind::VCore,
            obj_id,
            cap_rights::READ | cap_rights::GRANT | cap_rights::REVOKE,
            None,
        ) {
            Ok((vcore_cap, _)) => {
                self.sync_domain_meta(tidx);
                wake_idle_scheduler_core(crate::arch::current_cpu().cpu_id);
                Cqe {
                    user_data: sqe.user_data,
                    result: vcore_cap.raw() as i64,
                    flags: 0,
                    aux32: vcore_idx,
                    aux64: 0,
                }
            }
            Err(e) => {
                self.domains[tidx].vcores.pop();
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
        if self.domains[tidx].vcores[0].state != VCoreState::Created {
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
        self.domains[tidx].vcores[0].ctx = ctx;
        self.domains[tidx].vcores[0].state = VCoreState::Runnable;
        self.sync_domain_meta(tidx);
        wake_idle_scheduler_core(crate::arch::current_cpu().cpu_id);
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
        let target_id = (obj_id >> 32) as u32;
        let vcore_idx = (obj_id & 0xFFFF_FFFF) as usize;
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if vcore_idx >= self.domains[tidx].vcores.len() {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let me_cpu = crate::arch::current_cpu().cpu_id;
        let vc = &mut self.domains[tidx].vcores[vcore_idx];
        vc.state = VCoreState::Dead;
        if let Some(cpu) = vc.running_on {
            if (cpu as usize) < MAX_CPUS {
                CORE_STATES[cpu as usize]
                    .need_resched
                    .store(true, Ordering::Release);
            }
            if cpu != me_cpu {
                crate::arch::send_ipi(cpu);
            }
        }
        self.sync_domain_meta(tidx);
        Cqe::simple(sqe.user_data, errno::OK, 0)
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
        let state = domain_meta(dom.id)
            .map(|m| m.state.load(Ordering::Acquire))
            .filter(|&s| s != DOMAIN_META_STATE_NONE)
            .map(|s| s as i64)
            .unwrap_or_else(|| dom.inspect_state());
        let aux64 = match sqe.args[0] {
            1 => dom.last_fault_pc,
            2 => dom.last_fault_far,
            3 => dom.last_fault_esr,
            4 => dom.entry_va,
            _ => dom.last_nop_user_data,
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
            crate::domain::scheduler::on_sqpoll_domain_enabled();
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
        let dst_va = if auto_allocated {
            let entropy = crate::arch::monotonic_ns()
                ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ sqe.user_data;
            match self.domains[domain_idx].alloc_auto_va(PAGE_SIZE as u64, entropy) {
                Ok(va) => va,
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            }
        } else {
            requested_va
        };
        match self.domains[domain_idx]
            .vspace
            .map_page(dst_va, pa, MapFlags::USER | MapFlags::READ)
        {
            Ok(()) => {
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
            Err(e) => {
                if auto_allocated {
                    self.domains[domain_idx].free_auto_va(dst_va, PAGE_SIZE as u64);
                }
                Cqe::simple(sqe.user_data, e, 0)
            }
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
        let dst_va = if auto_allocated {
            let entropy = crate::arch::monotonic_ns()
                ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ sqe.user_data;
            match self.domains[domain_idx].alloc_auto_va(PAGE_SIZE as u64, entropy) {
                Ok(va) => va,
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            }
        } else {
            requested_va
        };
        match self.domains[domain_idx]
            .vspace
            .map_page(dst_va, pa, MapFlags::USER | MapFlags::READ)
        {
            Ok(()) => Cqe {
                user_data: sqe.user_data,
                result: dst_va as i64,
                flags: 0,
                aux32: 0,
                aux64: dst_va,
            },
            Err(e) => {
                if auto_allocated {
                    self.domains[domain_idx].free_auto_va(dst_va, PAGE_SIZE as u64);
                }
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
        let auto_allocated = requested_va == 0;
        let dst_va = if auto_allocated {
            let entropy = crate::arch::monotonic_ns()
                ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ sqe.user_data;
            match self.domains[domain_idx].alloc_auto_va(PAGE_SIZE as u64, entropy) {
                Ok(va) => va,
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            }
        } else {
            requested_va
        };
        self.refresh_system_telemetry();
        match self.domains[domain_idx]
            .vspace
            .map_page(dst_va, pa, MapFlags::USER | MapFlags::READ)
        {
            Ok(()) => Cqe {
                user_data: sqe.user_data,
                result: dst_va as i64,
                flags: 0,
                aux32: 0,
                aux64: dst_va,
            },
            Err(e) => {
                if auto_allocated {
                    self.domains[domain_idx].free_auto_va(dst_va, PAGE_SIZE as u64);
                }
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
        let auto_allocated = requested_va == 0;
        let dst_va = if auto_allocated {
            let entropy = crate::arch::monotonic_ns()
                ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ sqe.user_data;
            match self.domains[domain_idx].alloc_auto_va(PAGE_SIZE as u64, entropy) {
                Ok(va) => va,
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            }
        } else {
            requested_va
        };
        crate::vdso::update_fallback_mono(crate::arch::monotonic_ns());
        match self.domains[domain_idx]
            .vspace
            .map_page(dst_va, pa, MapFlags::USER | MapFlags::READ)
        {
            Ok(()) => Cqe {
                user_data: sqe.user_data,
                result: dst_va as i64,
                flags: 0,
                aux32: 0,
                aux64: dst_va,
            },
            Err(e) => {
                if auto_allocated {
                    self.domains[domain_idx].free_auto_va(dst_va, PAGE_SIZE as u64);
                }
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }
}
