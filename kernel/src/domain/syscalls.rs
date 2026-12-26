//! System Submission Queue drain loop, opcode dispatch table, and core capability,
//! console, domain/VCore lifecycle, IRQ/timer, observability, and deadlock-watchdog
//! syscall handlers.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, Sqe, SyscallTrapFrame, TrustTier,
    cap_rights, cqe_flags, errno, flight_event, opcode, sqe_flags, syscall_reply,
};
use cairn_core::cdt::{Cdt, CdtNodeId, DEFAULT_REVOKE_QUANTUM, RevokeProgress};
use cairn_core::cspace::{CapKind, NO_CDT_NODE};
use cairn_core::dma_drain::DEFAULT_DMA_DRAIN_WINDOW_NS;
use cairn_core::flight::emit_flight;
use cairn_core::qsbr::RetiredItem;
use cairn_core::quota::QuotaId;
use cairn_rt::{ACTIVE_BITMAP_WORDS, USER_BOOTSTRAP_VA};

use crate::arch::{MAX_CPUS, MapFlags};
use crate::arch::user::UserContext;
use crate::arch::vspace::VSpace;
use crate::boot;
use crate::hw;
use crate::mm::frame::{self, PhysAddr};
use crate::sqpoll;

use super::scheduler::{
    wake_idle_scheduler_core, wake_idle_scheduler_core_prefer, wake_sqpoll_core,
};
use super::state::{
    CORE_STATES, DOMAIN_META_STATE_NONE, IPC_STATE, NEXT_WATCH_GEN, domain_meta,
};
use super::{
    ACTIVE_BITMAP_VA, CONSOLE_WRITE_FLAG_INLINE, DOMAIN_STATE_EXITED, DOMAIN_STATE_FAULTED,
    DOMAIN_STATE_PARKED, DOMAIN_STATE_RUNNING, IrqWatch, KernelRuntime, MAX_CONSOLE_RX_BUF,
    MAX_PENDING_WAIT_ANY, MAX_USER_VA_END, MAX_VCORES_PER_DOMAIN, PendingWaitAny, SLAB_VA,
    SPAWN_ROLE_STANDALONE, SYS_CONS_VA, SYS_CQ_LEN, SYS_PROD_VA, SYS_SQ_LEN, USER_STACK_PAGES,
    VCoreSlot, VCoreState, WaitSource, validate_user_va_range,
};

impl KernelRuntime {
    pub(super) fn drain_system_sq(&mut self, domain_idx: usize) {
        let was_sqpoll = self.domains[domain_idx].sqpoll_enabled;
        let dom_id = self.domains[domain_idx].id;
        if was_sqpoll {
            // Pause secondary SQPOLL core and resync shadow counters before BSP drains.
            sqpoll::unregister_domain(dom_id);
            self.domains[domain_idx].rebuild_sys_consumer();
        }

        let mut drained = false;
        loop {
            let sqe = match self.domains[domain_idx].sys_consumer.pop_sqe() {
                Some(s) => s,
                None => break,
            };
            drained = true;
            let op = sqe.opcode;
            let ud = sqe.user_data;
            let maybe_cqe = if op == opcode::OP_WAIT_ANY {
                self.op_wait_any(domain_idx, sqe)
            } else {
                Some(self.execute_sqe(domain_idx, sqe))
            };
            self.domains[domain_idx]
                .telemetry()
                .sqes_processed
                .fetch_add(1, Ordering::Relaxed);
            if let Some(meta) = domain_meta(dom_id) {
                meta.sqes_processed.fetch_add(1, Ordering::Relaxed);
            }
            let ts = self.domain_timestamp_ns(domain_idx);
            emit_flight(
                self.domains[domain_idx].flight_page(),
                ts,
                flight_event::SQE_EXEC,
                dom_id,
                op as u32,
                ud,
                maybe_cqe.map_or(0, |c| c.result as u64),
            );
            if let Some(cqe) = maybe_cqe {
                let _ = self.domains[domain_idx].sys_consumer.push_cqe(cqe);
            }
        }
        if drained {
            self.sync_domain_quota_telemetry(domain_idx);
            self.domains[domain_idx].sys_consumer.commit_sq();
            self.domains[domain_idx].sys_consumer.flush_cq();
        }

        // Re-register with SQPOLL if still enabled and domain is alive.
        if self.domains[domain_idx].sqpoll_enabled && !self.domains[domain_idx].is_dead() {
            let prod_pa = self.domains[domain_idx].sys_prod_pa;
            let cons_pa = self.domains[domain_idx].sys_cons_pa;
            let prod_ptr = frame::phys_to_virt(prod_pa) as *const ProducerControl;
            let cons_ptr = frame::phys_to_virt(cons_pa) as *mut ConsumerControl;
            let sq_ptr = unsafe { frame::phys_to_virt(prod_pa).add(64) } as *const Sqe;
            let cq_ptr = unsafe { frame::phys_to_virt(cons_pa).add(64) } as *mut Cqe;
            let _ = unsafe {
                sqpoll::register_ring(
                    dom_id, prod_ptr, cons_ptr, sq_ptr, SYS_SQ_LEN, cq_ptr, SYS_CQ_LEN,
                )
            };
            wake_sqpoll_core();
        }
    }

    fn execute_sqe(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        match sqe.opcode {
            opcode::OP_NOP => {
                self.domains[domain_idx].last_nop_user_data = sqe.user_data;
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            opcode::OP_CONSOLE_WRITE => self.op_console_write(domain_idx, sqe),
            opcode::OP_CONSOLE_READ => self.op_console_read(domain_idx, sqe),
            opcode::OP_SYSTEM_SHUTDOWN => {
                if self.domains[domain_idx].trust_tier > TrustTier::System {
                    return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                }
                let exit_code = sqe.args[0] as u32;
                crate::arch::shutdown_with_code(exit_code);
            }
            opcode::OP_SYS_INFO => self.op_sys_info(domain_idx, sqe),
            opcode::OP_BOOT_MODULE_INFO => self.op_boot_module_info(domain_idx, sqe),
            opcode::OP_BOOT_MODULE_MAP => self.op_boot_module_map(domain_idx, sqe),
            opcode::OP_MEM_ALLOC => self.op_mem_alloc(domain_idx, sqe),
            opcode::OP_MEM_MAP => self.op_mem_map(domain_idx, sqe),
            opcode::OP_MEM_UNMAP => self.op_mem_unmap(domain_idx, sqe),
            opcode::OP_SLAB_CREATE => self.op_slab_create(domain_idx, sqe),
            opcode::OP_SLAB_MAP => self.op_slab_map(domain_idx, sqe),
            opcode::OP_SLAB_UNMAP => self.op_slab_unmap(domain_idx, sqe),
            opcode::OP_QUOTA_SPLIT => self.op_quota_split(domain_idx, sqe),
            opcode::OP_CAP_MINT => self.op_cap_mint(domain_idx, sqe),
            opcode::OP_CAP_REVOKE => self.op_cap_revoke(domain_idx, sqe),
            opcode::OP_CAP_CLOSE => self.op_cap_close(domain_idx, sqe),
            opcode::OP_CAP_SEND => self.op_cap_send(domain_idx, sqe),
            opcode::OP_CAP_RECV => self.op_cap_recv(domain_idx, sqe),
            opcode::OP_CAP_CANCEL_GRANT => self.op_cap_cancel_grant(domain_idx, sqe),
            opcode::OP_RING_CREATE => self.op_ring_create(domain_idx, sqe),
            opcode::OP_DOORBELL_RING => self.op_doorbell_ring(domain_idx, sqe),
            opcode::OP_DOORBELL_CREATE => self.op_doorbell_create(domain_idx, sqe),
            opcode::OP_ENDPOINT_CREATE => self.op_endpoint_create(domain_idx, sqe),
            opcode::OP_WATCH_ADD => self.op_watch_add(domain_idx, sqe),
            opcode::OP_WATCH_DEL => self.op_watch_del(domain_idx, sqe),
            opcode::OP_TIMER_ARM => self.op_timer_arm(domain_idx, sqe),
            opcode::OP_DOMAIN_CREATE => self.op_domain_create(domain_idx, sqe),
            opcode::OP_VCORE_CREATE => self.op_vcore_create(domain_idx, sqe),
            opcode::OP_VCORE_START => self.op_vcore_start(domain_idx, sqe),
            opcode::OP_VCORE_STOP => self.op_vcore_stop(domain_idx, sqe),
            opcode::OP_INSPECT => self.op_inspect(domain_idx, sqe),
            opcode::OP_CAP_INSPECT => self.op_cap_inspect(domain_idx, sqe),
            opcode::OP_SQPOLL_ENABLE => self.op_sqpoll_enable(domain_idx, sqe),
            opcode::OP_TELEMETRY_MAP => self.op_telemetry_or_flight_map(domain_idx, sqe, false),
            opcode::OP_FLIGHT_RECORDER_MAP => {
                self.op_telemetry_or_flight_map(domain_idx, sqe, true)
            }
            opcode::OP_KMSG_MAP => self.op_kmsg_map(domain_idx, sqe),
            opcode::OP_SYS_TELEMETRY_MAP => self.op_sys_telemetry_map(domain_idx, sqe),
            opcode::OP_SYSCALL_TRAP_REGISTER => self.op_syscall_trap_register(domain_idx, sqe),
            opcode::OP_SYSCALL_REPLY => self.op_syscall_reply(domain_idx, sqe),
            opcode::OP_PAGER_REGISTER => self.op_pager_register(domain_idx, sqe),
            opcode::OP_ANON_RANGE_ADD => self.op_anon_range_add(domain_idx, sqe),
            opcode::OP_FAULT_REPLY => self.op_fault_reply(domain_idx, sqe),
            opcode::OP_PARK_WAIT_TARGET => self.op_park_wait_target(domain_idx, sqe),
            opcode::OP_RING_TAP_ATTACH => self.op_ring_tap_attach(domain_idx, sqe),
            opcode::OP_RING_TAP_DETACH => self.op_ring_tap_detach(domain_idx, sqe),
            opcode::OP_PCI_ENUM_INFO => self.op_pci_enum_info(domain_idx, sqe),
            opcode::OP_PCI_BAR_MAP => self.op_pci_bar_map(domain_idx, sqe),
            opcode::OP_IOMMU_DOMAIN_CREATE => self.op_iommu_domain_create(domain_idx, sqe),
            opcode::OP_IOMMU_MAP => self.op_iommu_map(domain_idx, sqe),
            opcode::OP_IOMMU_UNMAP => self.op_iommu_unmap(domain_idx, sqe),
            opcode::OP_DMA_DRAIN_CONFIRM => self.op_dma_drain_confirm(domain_idx, sqe),
            opcode::OP_IRQ_CLAIM => self.op_irq_claim(domain_idx, sqe),
            opcode::OP_PLATFORM_MMIO_MAP => self.op_platform_mmio_map(domain_idx, sqe),
            opcode::OP_IRQ_ACK => self.op_irq_ack(domain_idx, sqe),
            _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
        }
    }

    fn op_console_write(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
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
            return Cqe::simple(sqe.user_data, len as i64, 0);
        }

        let dom = &self.domains[domain_idx];
        let offset = match dom
            .slab_meta
            .validate_range(sqe.slab_gen, sqe.slot_idx, sqe.slab_offset, sqe.len)
        {
            Ok(off) => off,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let ptr = unsafe { frame::phys_to_virt(dom.slab_pa).add(offset) };
        let bytes = unsafe { core::slice::from_raw_parts(ptr, sqe.len as usize) };
        for &b in bytes {
            if b == b'\n' {
                crate::arch::console_write_byte(b'\r');
            }
            crate::arch::console_write_byte(b);
        }
        Cqe::simple(sqe.user_data, sqe.len as i64, 0)
    }

    fn poll_console_rx(&mut self) -> bool {
        while self.console_rx_buf.len() < MAX_CONSOLE_RX_BUF {
            match crate::arch::console_read_byte() {
                Some(b) => self.console_rx_buf.push_back(b),
                None => break,
            }
        }
        !self.console_rx_buf.is_empty()
    }

    fn pop_console_rx(&mut self) -> Option<u8> {
        if let Some(b) = self.console_rx_buf.pop_front() {
            Some(b)
        } else {
            crate::arch::console_read_byte()
        }
    }

    fn op_console_read(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if sqe.flags == CONSOLE_WRITE_FLAG_INLINE {
            let mut buf = [0u8; 8];
            let mut count = 0usize;
            while count < 8 {
                match self.pop_console_rx() {
                    Some(b) => {
                        buf[count] = b;
                        count += 1;
                    }
                    None => break,
                }
            }
            return Cqe {
                user_data: sqe.user_data,
                result: count as i64,
                flags: 0,
                aux32: 0,
                aux64: u64::from_le_bytes(buf),
            };
        }

        let (slab_pa, offset) = {
            let dom = &self.domains[domain_idx];
            match dom
                .slab_meta
                .validate_range(sqe.slab_gen, sqe.slot_idx, sqe.slab_offset, sqe.len)
            {
                Ok(off) => (dom.slab_pa, off),
                Err(e) => return Cqe::simple(sqe.user_data, e, 0),
            }
        };
        let ptr = unsafe { frame::phys_to_virt(slab_pa).add(offset) };
        let dst = unsafe { core::slice::from_raw_parts_mut(ptr, sqe.len as usize) };
        let mut count = 0usize;
        while count < dst.len() {
            match self.pop_console_rx() {
                Some(b) => {
                    dst[count] = b;
                    count += 1;
                }
                None => break,
            }
        }
        Cqe::simple(sqe.user_data, count as i64, 0)
    }

    fn op_sys_info(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let (total_frames, free_frames) = frame::stats();
        match sqe.args[0] {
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
                result: self.domain_timestamp_ns(domain_idx) as i64,
                flags: 0,
                aux32: self.domains[domain_idx].trust_tier as u32,
                aux64: hw::iommu::active_kind() as u64,
            },
            3 => {
                let cmdline = boot::init_cmdline();
                let boot_mode = if cmdline.contains("shell") {
                    1
                } else if cmdline.contains("bench") {
                    2
                } else {
                    0
                };
                let now = self.domain_timestamp_ns(domain_idx);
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
                Cqe {
                    user_data: sqe.user_data,
                    result: errno::OK,
                    flags: 0,
                    aux32: 0,
                    aux64: unix_secs,
                }
            }
            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        }
    }

    fn op_quota_split(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
        let child_qid = match self.quotas.split(parent_qid, child_limit) {
            Ok(q) => q,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        // A split quota is a distinct kernel object (`child_qid`); `MemoryQuotaTable`
        // tracks the parent->child budget hierarchy while its CDT root owns `child_qid`.
        match self.insert_cap_at(
            domain_idx,
            dst_slot,
            CapKind::MemoryQuota,
            child_qid.raw() as u64,
            cap_rights::READ | cap_rights::GRANT | cap_rights::REVOKE,
            None,
        ) {
            Ok(_) => Cqe::simple(sqe.user_data, dst_slot.raw() as i64, 0),
            Err(e) => {
                let _ = self.quotas.revoke(child_qid, true);
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    fn op_cap_mint(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
            Some(CdtNodeId(src_cdt))
        } else {
            None
        };
        match self.insert_cap_at(domain_idx, dst_slot, kind, obj_id, new_rights, parent) {
            Ok(_) => Cqe::simple(sqe.user_data, dst_slot.raw() as i64, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_cap_revoke(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let root_cap = CapId(sqe.cap_or_grant);
        let force_cascade = (sqe.flags & sqe_flags::FORCE_CASCADE) != 0;

        let (kind, obj_id, root_cdt) = match self.domains[domain_idx]
            .cspace
            .lookup(root_cap, cap_rights::REVOKE)
        {
            Ok(e) => (e.kind, e.object_id, e.cdt_node),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        if root_cdt == NO_CDT_NODE {
            let _ = self.domains[domain_idx].cspace.remove(root_cap);
            return Cqe::simple(sqe.user_data, 1, 0);
        }

        // Determine whether a CDT node is the owning capability of its underlying kernel object
        // (distinct object_id from its CDT parent, rather than a minted alias of the same object).
        let is_object_owner = |cdt: &Cdt, node_id: CdtNodeId| -> bool {
            let Some(n) = cdt.get(node_id) else {
                return false;
            };
            if n.parent == CdtNodeId::NONE {
                return true;
            }
            match cdt.get(n.parent) {
                Some(p) => p.object_id != n.object_id || p.kind_tag != n.kind_tag,
                None => true,
            }
        };

        let root_owns_object = is_object_owner(&self.cdt, CdtNodeId(root_cdt));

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
                    }
                    escrow.purge_cdt_node(target.node.0);
                    qsbr.retire(RetiredItem::CdtNode(target.node.0));
                    if target.object_id != obj_id || root_owns_object {
                        if let Some(k) = CapKind::from_tag(target.kind_tag) {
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
                                CapKind::Irq => {
                                    revoked_irqs.push((target.domain_id, target.object_id as u32));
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

        // Tear down any revoked owned child domains, VCores, memory objects, slabs, endpoints,
        // IRQs, and freeze revoked owned quotas.
        if root_owns_object {
            match kind {
                CapKind::Domain => revoked_domains.push(obj_id as u32),
                CapKind::VCore => revoked_vcores.push(obj_id),
                CapKind::MemoryQuota => revoked_quotas.push(QuotaId(obj_id as u32)),
                CapKind::IommuDomain => revoked_iommu_domains.push(obj_id as u32),
                CapKind::Memory => revoked_memories.push(obj_id),
                CapKind::BufferSlab => revoked_slabs.push(obj_id),
                CapKind::CapEndpoint => revoked_endpoints.push(obj_id),
                CapKind::Irq => revoked_irqs.push((self.domains[domain_idx].id, obj_id as u32)),
                _ => {}
            }
        }

        let caller_id = self.domains[domain_idx].id;
        let me_cpu = crate::arch::current_cpu().cpu_id;
        for did in revoked_domains {
            if let Some(didx) = self.find_domain_idx(did) {
                if did != caller_id {
                    self.teardown_domain(didx);
                }
            }
        }
        for vc_obj in revoked_vcores {
            let target_did = (vc_obj >> 32) as u32;
            let vidx = (vc_obj & 0xFFFF_FFFF) as usize;
            if let Some(didx) = self.find_domain_idx(target_did) {
                if vidx < self.domains[didx].vcores.len() {
                    self.domains[didx].vcores[vidx].state = VCoreState::Dead;
                    if let Some(cpu) = self.domains[didx].vcores[vidx].running_on {
                        if (cpu as usize) < MAX_CPUS {
                            CORE_STATES[cpu as usize]
                                .need_resched
                                .store(true, Ordering::Release);
                        }
                        if cpu != me_cpu {
                            crate::arch::send_ipi(cpu);
                        }
                    }
                    self.sync_domain_meta(didx);
                }
            }
        }
        if !revoked_memories.is_empty() {
            crate::arch::tlb_shootdown_all();
        }
        for mem_id in revoked_memories {
            if let Some(pos) = self.memory_objects.iter().position(|m| m.id == mem_id) {
                let mem = self.memory_objects.swap_remove(pos);
                let refund_bytes = (mem.pages.len() * PAGE_SIZE) as u64;
                for pa in mem.pages {
                    self.qsbr
                        .retire(RetiredItem::QuarantinedFrame { phys: pa.0, pages: 1 });
                }
                self.quotas.refund(mem.owner_quota, refund_bytes);
            }
        }
        for slab_id in revoked_slabs {
            if let Some(slab) = IPC_STATE.lock().remove_slab_by_id(slab_id) {
                let refund_bytes = (slab.pages * PAGE_SIZE) as u64;
                self.qsbr.retire(RetiredItem::QuarantinedFrame {
                    phys: slab.slab_pa.0,
                    pages: slab.pages as u32,
                });
                self.quotas.refund(slab.owner_quota, refund_bytes);
            }
        }
        for ep_id in revoked_endpoints {
            let _ = self.escrow.purge_endpoint(ep_id);
        }
        if self.escrow.is_empty() {
            self.earliest_escrow_expiry_ns = u64::MAX;
        }
        for (dom_id, hw_irq) in revoked_irqs {
            self.irq_watches
                .retain(|w| !(w.domain_id == dom_id && w.hw_irq == hw_irq));
            if !self.irq_watches.iter().any(|w| w.hw_irq == hw_irq) {
                crate::arch::mask_external_irq(hw_irq);
            }
        }
        for qid in revoked_quotas {
            let res = self.quotas.revoke(qid, force_cascade);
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
                        if let Some(used) = self.quotas.get(aqid).map(|q| q.used_bytes()) {
                            if used > 0 {
                                self.quotas.refund(aqid, used);
                            }
                        }
                    }
                }
            }
        }

        // Initiate bounded graceful DMA drain for any revoked IOMMU domain with active mappings.
        if !revoked_iommu_domains.is_empty() {
            let now_ns = crate::arch::monotonic_ns();
            for iommu_dom in revoked_iommu_domains {
                let mut matching: Vec<(u64, u64, u32)> = self
                    .iommu_mappings
                    .iter()
                    .filter(|&&(d, _, _, _)| d == iommu_dom)
                    .map(|&(_, iova, phys, owner)| (iova, phys, owner))
                    .collect();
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

    fn op_cap_close(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let cap_id = CapId(sqe.cap_or_grant);
        match self.domains[domain_idx].cspace.remove(cap_id) {
            Ok(removed) => {
                if removed.cdt_node != NO_CDT_NODE {
                    let _ = self.cdt.close_node(CdtNodeId(removed.cdt_node));
                    self.qsbr.retire(RetiredItem::CdtNode(removed.cdt_node));
                }
                if !self.domains[domain_idx].pending_wait_any.is_empty() {
                    let _ = self.poll_domain_wait_any(domain_idx, crate::arch::monotonic_ns());
                }
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_irq_claim(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

    fn op_watch_add(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

    fn op_watch_del(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

    fn op_irq_ack(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

    pub(super) fn poll_domain_wait_any(&mut self, domain_idx: usize, now_ns: u64) -> bool {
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

    pub(super) fn poll_all_wait_any(&mut self) -> bool {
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

    fn op_wait_any(&mut self, domain_idx: usize, sqe: Sqe) -> Option<Cqe> {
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

    fn op_timer_arm(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let deadline = if sqe.flags == 1 {
            crate::arch::monotonic_ns().saturating_add(sqe.args[0])
        } else {
            sqe.args[0]
        };
        self.domains[domain_idx].timer_deadline_ns = Some((deadline, sqe.user_data));
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn op_domain_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

    fn op_vcore_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

    fn op_vcore_start(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
        self.domains[tidx].vcores[0].ctx = ctx;
        self.domains[tidx].vcores[0].state = VCoreState::Runnable;
        self.sync_domain_meta(tidx);
        wake_idle_scheduler_core(crate::arch::current_cpu().cpu_id);
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn op_vcore_stop(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

    fn op_cap_inspect(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

    fn op_inspect(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
        Cqe {
            user_data: sqe.user_data,
            result: state,
            flags: 0,
            aux32: dom.id,
            aux64: dom.last_nop_user_data,
        }
    }

    fn op_sqpoll_enable(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
        self.domains[domain_idx].sqpoll_enabled = true;
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn op_telemetry_or_flight_map(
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

    fn op_kmsg_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

    fn op_sys_telemetry_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

    fn op_syscall_trap_register(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let requested_va = sqe.args[0];
        if requested_va != 0 {
            if let Err(e) = validate_user_va_range(requested_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        let target_id = match self.domains[domain_idx].cspace.lookup(target_cap, 0) {
            Ok(e)
                if e.kind == CapKind::Domain
                    && (e.rights & (cap_rights::REVOKE | cap_rights::INSPECT)) != 0 =>
            {
                e.object_id as u32
            }
            Ok(e) if e.kind == CapKind::Domain => {
                return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
            }
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if tidx == domain_idx {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if self.domains[tidx].is_dead() {
            return Cqe::simple(sqe.user_data, errno::ERR_REVOKED, 0);
        }
        if self.domains[tidx].syscall_trap_supervisor.is_some() {
            return Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0);
        }

        let Some(frame_pa) = frame::alloc_frame() else {
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };

        let auto_allocated = requested_va == 0;
        let dst_va = if auto_allocated {
            let entropy = crate::arch::monotonic_ns()
                ^ (self.domains[domain_idx].id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ sqe.user_data;
            match self.domains[domain_idx].alloc_auto_va(PAGE_SIZE as u64, entropy) {
                Ok(va) => va,
                Err(e) => {
                    frame::free_frame(frame_pa);
                    return Cqe::simple(sqe.user_data, e, 0);
                }
            }
        } else {
            requested_va
        };

        if let Err(e) = self.domains[domain_idx].vspace.map_page(
            dst_va,
            frame_pa,
            MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
        ) {
            frame::free_frame(frame_pa);
            if auto_allocated {
                self.domains[domain_idx].free_auto_va(dst_va, PAGE_SIZE as u64);
            }
            return Cqe::simple(sqe.user_data, e, 0);
        }

        // Owned by supervisor so the mapping remains valid until supervisor teardown.
        self.domains[domain_idx].owned_frames.push(frame_pa);
        self.domains[tidx].syscall_trap_supervisor = Some(domain_idx);
        self.domains[tidx].syscall_trap_frame_pa = frame_pa.0;

        // A syscall-trapped foreign domain never accesses Cairn's native ring/bootstrap
        // mappings. Unmap them before start so unmodified foreign ELFs (e.g. static musl
        // linked at 0x0100_0000) observe a clean, collision-free virtual address space.
        if self.domains[tidx].vcores[0].state == VCoreState::Created {
            let child = &mut self.domains[tidx];
            let asid = child.vspace.asid();
            let _ = child.vspace.unmap_page(SYS_PROD_VA);
            let _ = child.vspace.unmap_page(SYS_CONS_VA);
            let _ = child.vspace.unmap_page(ACTIVE_BITMAP_VA);
            let _ = child.vspace.unmap_page(USER_BOOTSTRAP_VA as u64);
            let slab_pages = (child.slab_meta.total_bytes() as usize + PAGE_SIZE - 1) / PAGE_SIZE;
            for p in 0..slab_pages {
                let _ = child.vspace.unmap_page(SLAB_VA + (p * PAGE_SIZE) as u64);
            }
            let stack_base = child
                .stack_top_va
                .saturating_sub((USER_STACK_PAGES * PAGE_SIZE) as u64);
            for p in 0..USER_STACK_PAGES {
                let _ = child.vspace.unmap_page(stack_base + (p * PAGE_SIZE) as u64);
            }
            child.anon_ranges.clear();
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

    fn op_syscall_reply(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let target_id = match self.domains[domain_idx].cspace.lookup(target_cap, 0) {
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
        let Some(trapped_vidx) = self.domains[tidx]
            .vcores
            .iter()
            .position(|vc| vc.state == VCoreState::SyscallTrapped)
        else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };

        let action = sqe.args[0];
        let ret_val = sqe.args[1] as i64;
        let new_tls_base = sqe.args[2];
        let frame_pa = self.domains[tidx].syscall_trap_frame_pa;

        match action {
            syscall_reply::RESUME | syscall_reply::RESUME_SET_TLS => {
                let vc = &mut self.domains[tidx].vcores[trapped_vidx];
                vc.ctx.set_return(ret_val);
                if action == syscall_reply::RESUME_SET_TLS {
                    #[cfg(target_arch = "aarch64")]
                    {
                        vc.ctx.tpidr_el0 = new_tls_base;
                    }
                    #[cfg(target_arch = "x86_64")]
                    {
                        vc.ctx.fs_base = new_tls_base;
                    }
                    #[cfg(target_arch = "riscv64")]
                    {
                        vc.ctx.x[3] = new_tls_base;
                    }
                }
                if frame_pa != 0 {
                    let frame_ptr = frame::phys_to_virt(PhysAddr(frame_pa)) as *mut SyscallTrapFrame;
                    unsafe {
                        (*frame_ptr).ret = ret_val;
                    }
                }
                let pref = vc.last_cpu;
                vc.state = VCoreState::Runnable;
                self.sync_domain_meta(tidx);
                wake_idle_scheduler_core_prefer(crate::arch::current_cpu().cpu_id, pref);
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            syscall_reply::TERMINATE => {
                if frame_pa != 0 {
                    let frame_ptr = frame::phys_to_virt(PhysAddr(frame_pa)) as *mut SyscallTrapFrame;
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
            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        }
    }

    fn op_park_wait_target(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
            let me = crate::arch::current_cpu().cpu_id;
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
                    let mut pref_cpu = None;
                    for vc in &mut self.domains[vidx].vcores {
                        if matches!(vc.state, VCoreState::Parked { .. }) {
                            vc.state = VCoreState::Runnable;
                            vc.ctx.set_return(errno::ERR_DEADLOCK);
                            if pref_cpu.is_none() {
                                pref_cpu = vc.last_cpu;
                            }
                            woke = true;
                        }
                    }
                    if woke {
                        self.sync_domain_meta(vidx);
                        wake_idle_scheduler_core_prefer(me, pref_cpu);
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
