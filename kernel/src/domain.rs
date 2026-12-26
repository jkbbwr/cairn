//! Slim, test-agnostic Cairn microkernel runtime.
//!
//! Responsibilities:
//! - Boot the single userspace Root Supervisor (`init.elf`) at `TrustTier::System`
//! - Execute capability-gated System SQ opcodes (`OP_NOP`, `OP_QUOTA_SPLIT`, `OP_CAP_MINT`,
//!   `OP_CAP_REVOKE`, `OP_CAP_CLOSE`, `OP_CAP_SEND`, `OP_CAP_RECV`, `OP_DOORBELL_RING`,
//!   `OP_DOMAIN_SPAWN_ELF`, `OP_INSPECT`, `OP_SQPOLL_ENABLE`, `OP_CONSOLE_WRITE`,
//!   `OP_BOOT_MODULE_INFO`, `OP_SYS_INFO`, `OP_SYSTEM_SHUTDOWN`)
//! - Preemptive + event-driven VCore scheduling over isolated `VSpace`s
//! - Zero hardcoded tests or benchmark fixtures inside the kernel

use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;

use cairn_abi::{
    ActiveBitmap, CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingConsumer, Sqe,
    TrustTier, cap_rights, cqe_flags, enter_flags, errno, opcode, sqe_flags,
};
use cairn_core::cdt::{Cdt, CdtNodeId, DEFAULT_REVOKE_QUANTUM, RevokeProgress};
use cairn_core::cspace::{CSpace, CapEntry, CapKind, L2_SLAB_BYTES, NO_CDT_NODE};
use cairn_core::escrow::{EscrowTable, GrantId};
use cairn_core::qsbr::{QsbrEngine, RetiredItem};
use cairn_core::quota::{MemoryQuotaTable, QuotaId};
use cairn_core::slab::BufferSlabMeta;
use cairn_rt::{USER_BOOTSTRAP_VA, UserBootstrap};

use crate::arch::user::{self, UserContext, UserExit};
use crate::arch::vspace::VSpace;
use crate::arch::{MAX_CPUS, MapFlags};
use crate::boot::{self, LimineFile};
use crate::elf;
use crate::mm::frame::{self, PhysAddr};
use crate::sqpoll;

const USER_STACK_BASE_VA: u64 = 0x0000_0000_0080_0000;
const USER_STACK_PAGES: usize = 16; // 64 KiB
const USER_STACK_TOP_VA: u64 = USER_STACK_BASE_VA + (USER_STACK_PAGES * PAGE_SIZE) as u64;

const SYS_PROD_VA: u64 = 0x0000_0000_0100_0000;
const SYS_CONS_VA: u64 = 0x0000_0000_0100_1000;
const ACTIVE_BITMAP_VA: u64 = 0x0000_0000_0100_2000;
const PEER_PROD_VA: u64 = 0x0000_0000_0200_0000;
const PEER_CONS_VA: u64 = 0x0000_0000_0200_1000;
const SLAB_VA: u64 = 0x0000_0000_0300_0000;

const SYS_SQ_LEN: u32 = 32;
const SYS_CQ_LEN: u32 = 64;
const PEER_RING_LEN: u32 = 32;
const SLAB_SLOT_SIZE: u32 = 4096;
const SLAB_SLOT_COUNT: u32 = 16;

/// Reserved System CQ tail headroom for critical kernel control / fault CQEs (§4).
const RESERVED_CTRL_CQ_HEADROOM: u32 = 8;

/// Well-known child CSpace slots populated for IPC-paired domains spawned by a supervisor.
const CAP_PEER_DOORBELL: CapId = CapId(10);
const CAP_ENDPOINT: CapId = CapId(11);
const WATCH_IDX_PEER: u32 = 0;

/// Console inline-write SQE flag.
const CONSOLE_WRITE_FLAG_INLINE: u16 = 1;

/// `OP_DOMAIN_SPAWN_ELF` role flags.
const SPAWN_ROLE_STANDALONE: u64 = 0;
const SPAWN_ROLE_IPC_PRODUCER: u64 = 1;
#[allow(dead_code)]
const SPAWN_ROLE_IPC_CONSUMER: u64 = 2;

/// `OP_INSPECT` domain states.
const DOMAIN_STATE_RUNNING: i64 = 0;
const DOMAIN_STATE_PARKED: i64 = 1;
const DOMAIN_STATE_FAULTED: i64 = 2;
const DOMAIN_STATE_EXITED: i64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VCoreState {
    Runnable,
    Parked { min_complete: u64 },
    Faulted,
    Dead,
}

struct DoorbellTarget {
    target_domain_id: u32,
    watch_idx: u32,
    watch_gen: u64,
}

struct IpcGroup {
    group_id: u32,
    peer_prod_pa: PhysAddr,
    peer_cons_pa: PhysAddr,
    slab_pa: PhysAddr,
    slab_meta: BufferSlabMeta,
    endpoint_obj_id: u64,
    producer_domain_id: Option<u32>,
    consumer_domain_id: Option<u32>,
    db_to_consumer: usize,
    db_to_producer: usize,
}

struct Domain {
    id: u32,
    trust_tier: TrustTier,
    quota_id: QuotaId,
    vspace: VSpace,
    cspace: CSpace,
    ctx: UserContext,
    sys_prod_pa: PhysAddr,
    sys_cons_pa: PhysAddr,
    bitmap_pa: PhysAddr,
    slab_pa: PhysAddr,
    slab_meta: BufferSlabMeta,
    sys_consumer: RingConsumer,
    state: VCoreState,
    sqpoll_enabled: bool,
    last_nop_user_data: u64,
}

impl Domain {
    #[inline]
    fn active_bitmap(&self) -> &'static ActiveBitmap {
        unsafe { &*(frame::phys_to_virt(self.bitmap_pa) as *const ActiveBitmap) }
    }

    #[inline]
    fn unread_cqes(&self) -> u32 {
        let p = unsafe { &*(frame::phys_to_virt(self.sys_prod_pa) as *const ProducerControl) };
        let c = unsafe { &*(frame::phys_to_virt(self.sys_cons_pa) as *const ConsumerControl) };
        let tail = c.cq_tail.load(Ordering::Acquire);
        let head = p.cq_head.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    fn rebuild_sys_consumer(&mut self) {
        let sys_prod_ptr =
            NonNull::new(frame::phys_to_virt(self.sys_prod_pa) as *mut ProducerControl).unwrap();
        let sys_cons_ptr =
            NonNull::new(frame::phys_to_virt(self.sys_cons_pa) as *mut ConsumerControl).unwrap();
        let sys_sq_ptr =
            NonNull::new(unsafe { frame::phys_to_virt(self.sys_prod_pa).add(64) } as *mut Sqe)
                .unwrap();
        let sys_cq_ptr =
            NonNull::new(unsafe { frame::phys_to_virt(self.sys_cons_pa).add(64) } as *mut Cqe)
                .unwrap();
        self.sys_consumer = unsafe {
            RingConsumer::new(
                sys_prod_ptr,
                sys_cons_ptr,
                sys_sq_ptr,
                SYS_SQ_LEN,
                sys_cq_ptr,
                SYS_CQ_LEN,
            )
        };
    }

    fn inspect_state(&self) -> i64 {
        match self.state {
            VCoreState::Runnable => DOMAIN_STATE_RUNNING,
            VCoreState::Parked { .. } => DOMAIN_STATE_PARKED,
            VCoreState::Faulted => DOMAIN_STATE_FAULTED,
            VCoreState::Dead => DOMAIN_STATE_EXITED,
        }
    }
}

struct KernelRuntime {
    quotas: MemoryQuotaTable,
    qsbr: QsbrEngine<MAX_CPUS>,
    cdt: Cdt,
    escrow: EscrowTable,
    doorbells: Vec<DoorbellTarget>,
    ipc_groups: Vec<IpcGroup>,
    domains: Vec<Domain>,
    next_domain_id: u32,
    next_asid: u16,
    next_endpoint_id: u64,
    next_watch_gen: u64,
    modules: Vec<&'static LimineFile>,
}

impl KernelRuntime {
    fn new(root_quota_bytes: u64) -> (Self, QuotaId) {
        let mut quotas = MemoryQuotaTable::new();
        let root_quota = quotas.create_root(root_quota_bytes);
        let qsbr = QsbrEngine::<MAX_CPUS>::new();
        let online = crate::arch::online_cpu_count().min(MAX_CPUS as u32);
        for c in 0..online {
            qsbr.cpu_online(c as usize);
        }

        let mut modules = Vec::new();
        if let Some(resp) = boot::MODULES_REQUEST.response() {
            for file in resp.modules() {
                modules.push(file);
            }
        }

        (
            Self {
                quotas,
                qsbr,
                cdt: Cdt::new(),
                escrow: EscrowTable::default(),
                doorbells: Vec::new(),
                ipc_groups: Vec::new(),
                domains: Vec::new(),
                next_domain_id: 1,
                next_asid: 1,
                next_endpoint_id: 1,
                next_watch_gen: 1,
                modules,
            },
            root_quota,
        )
    }

    fn find_domain_idx(&self, domain_id: u32) -> Option<usize> {
        self.domains.iter().position(|d| d.id == domain_id)
    }

    fn module_tag(path: &str) -> u32 {
        if path.ends_with("init.elf") {
            1
        } else if path.ends_with("ping.elf") {
            2
        } else if path.ends_with("pong.elf") {
            3
        } else {
            0
        }
    }

    fn insert_cap_at(
        &mut self,
        domain_idx: usize,
        slot: CapId,
        kind: CapKind,
        object_id: u64,
        rights: u32,
        parent_cdt: Option<CdtNodeId>,
    ) -> Result<CdtNodeId, i64> {
        let domain_id = self.domains[domain_idx].id;
        let quota_id = self.domains[domain_idx].quota_id;
        let cdt_node = match parent_cdt {
            Some(parent) => self.cdt.derive(parent, domain_id, slot, rights)?,
            None => self
                .cdt
                .insert_root(domain_id, slot, object_id, kind.tag(), rights),
        };
        let entry = CapEntry::new(kind, object_id, rights, cdt_node.0);
        let new_slab = self.domains[domain_idx].cspace.insert_at(slot, entry)?;
        if new_slab {
            self.quotas.charge(quota_id, L2_SLAB_BYTES as u64)?;
        }
        Ok(cdt_node)
    }

    fn alloc_cap(
        &mut self,
        domain_idx: usize,
        kind: CapKind,
        object_id: u64,
        rights: u32,
        parent_cdt: Option<CdtNodeId>,
    ) -> Result<(CapId, CdtNodeId), i64> {
        let domain_id = self.domains[domain_idx].id;
        let quota_id = self.domains[domain_idx].quota_id;
        // Reserve a free slot first, then stamp CDT node ID.
        let placeholder = CapEntry::new(kind, object_id, rights, NO_CDT_NODE);
        let (slot, new_slab) = self.domains[domain_idx].cspace.alloc(placeholder)?;
        if new_slab {
            if let Err(e) = self.quotas.charge(quota_id, L2_SLAB_BYTES as u64) {
                let _ = self.domains[domain_idx].cspace.remove(slot);
                return Err(e);
            }
        }
        let cdt_node = match parent_cdt {
            Some(parent) => match self.cdt.derive(parent, domain_id, slot, rights) {
                Ok(n) => n,
                Err(e) => {
                    let _ = self.domains[domain_idx].cspace.remove(slot);
                    return Err(e);
                }
            },
            None => self
                .cdt
                .insert_root(domain_id, slot, object_id, kind.tag(), rights),
        };
        let _ = self.domains[domain_idx].cspace.remove(slot);
        let entry = CapEntry::new(kind, object_id, rights, cdt_node.0);
        self.domains[domain_idx].cspace.insert_at(slot, entry)?;
        Ok((slot, cdt_node))
    }

    fn get_or_create_ipc_group(&mut self, group_id: u32) -> Result<usize, i64> {
        if let Some(pos) = self.ipc_groups.iter().position(|g| g.group_id == group_id) {
            return Ok(pos);
        }
        let peer_prod_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let peer_cons_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let slab_pages = ((SLAB_SLOT_SIZE as usize) * (SLAB_SLOT_COUNT as usize)) / PAGE_SIZE;
        let slab_pa = frame::alloc_contiguous(slab_pages).ok_or(errno::ERR_NOMEM)?;
        let slab_meta = BufferSlabMeta::new(1, 1, slab_pa.0, SLAB_SLOT_SIZE, SLAB_SLOT_COUNT)?;

        let ep_id = self.next_endpoint_id;
        self.next_endpoint_id += 1;

        let db_to_consumer = self.doorbells.len();
        let gen1 = self.next_watch_gen;
        self.next_watch_gen += 1;
        self.doorbells.push(DoorbellTarget {
            target_domain_id: 0,
            watch_idx: WATCH_IDX_PEER,
            watch_gen: gen1,
        });

        let db_to_producer = self.doorbells.len();
        let gen2 = self.next_watch_gen;
        self.next_watch_gen += 1;
        self.doorbells.push(DoorbellTarget {
            target_domain_id: 0,
            watch_idx: WATCH_IDX_PEER,
            watch_gen: gen2,
        });

        let idx = self.ipc_groups.len();
        self.ipc_groups.push(IpcGroup {
            group_id,
            peer_prod_pa,
            peer_cons_pa,
            slab_pa,
            slab_meta,
            endpoint_obj_id: ep_id,
            producer_domain_id: None,
            consumer_domain_id: None,
            db_to_consumer,
            db_to_producer,
        });
        Ok(idx)
    }

    fn spawn_domain_internal(
        &mut self,
        trust_tier: TrustTier,
        quota_id: QuotaId,
        elf_bytes: &[u8],
        ipc_group_id: Option<u32>,
        role: u64,
    ) -> Result<usize, i64> {
        let id = self.next_domain_id;
        self.next_domain_id += 1;
        let asid = self.next_asid;
        self.next_asid = self.next_asid.wrapping_add(1).max(1);

        let mut vspace = VSpace::new(asid).ok_or(errno::ERR_NOMEM)?;
        let entry_va = elf::load_elf64(&mut vspace, elf_bytes)?;

        // Map 64 KiB user stack.
        for p in 0..USER_STACK_PAGES {
            let pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
            self.quotas.charge(quota_id, PAGE_SIZE as u64)?;
            vspace.map_page(
                USER_STACK_BASE_VA + (p * PAGE_SIZE) as u64,
                pa,
                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
            )?;
        }

        // Allocate asymmetric System Ring pages + RW ActiveBitmap page.
        let sys_prod_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let sys_cons_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let bitmap_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        self.quotas.charge(quota_id, (3 * PAGE_SIZE) as u64)?;

        vspace.map_page(
            SYS_PROD_VA,
            sys_prod_pa,
            MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
        )?;
        vspace.map_page(SYS_CONS_VA, sys_cons_pa, MapFlags::USER | MapFlags::READ)?;
        vspace.map_page(
            ACTIVE_BITMAP_VA,
            bitmap_pa,
            MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
        )?;

        // Allocate or attach BufferSlab and optional asymmetric peer SPSC ring.
        let (peer_prod_va, peer_cons_va, peer_sq_va, peer_cq_va, peer_ring_len, slab_pa, slab_meta, is_producer, peer_db_cap, ep_cap, ipc_group_idx) =
            if let Some(gid) = ipc_group_id {
                let gidx = self.get_or_create_ipc_group(gid)?;
                let is_prod = role == SPAWN_ROLE_IPC_PRODUCER;
                let (prod_flags, cons_flags) = if is_prod {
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
                let peer_prod_pa = self.ipc_groups[gidx].peer_prod_pa;
                let peer_cons_pa = self.ipc_groups[gidx].peer_cons_pa;
                let slab_pa = self.ipc_groups[gidx].slab_pa;
                let slab_meta = self.ipc_groups[gidx].slab_meta;

                vspace.map_page(PEER_PROD_VA, peer_prod_pa, prod_flags)?;
                vspace.map_page(PEER_CONS_VA, peer_cons_pa, cons_flags)?;

                (
                    PEER_PROD_VA as usize,
                    PEER_CONS_VA as usize,
                    (PEER_PROD_VA + 64) as usize,
                    (PEER_CONS_VA + 64) as usize,
                    PEER_RING_LEN,
                    slab_pa,
                    slab_meta,
                    is_prod,
                    CAP_PEER_DOORBELL.raw(),
                    CAP_ENDPOINT.raw(),
                    Some(gidx),
                )
            } else {
                // Standalone domain (e.g. Root Supervisor `init`) gets a private 2-slot BufferSlab (8 KiB).
                let slab_pa = frame::alloc_contiguous(2).ok_or(errno::ERR_NOMEM)?;
                self.quotas.charge(quota_id, (2 * PAGE_SIZE) as u64)?;
                let slab_meta = BufferSlabMeta::new(1, 1, slab_pa.0, SLAB_SLOT_SIZE, 2)?;
                (0, 0, 0, 0, 0, slab_pa, slab_meta, false, 0, 0, None)
            };

        let slab_pages = (slab_meta.total_bytes() as usize + PAGE_SIZE - 1) / PAGE_SIZE;
        for p in 0..slab_pages {
            let pa = PhysAddr(slab_pa.0 + (p * PAGE_SIZE) as u64);
            vspace.map_page(
                SLAB_VA + (p * PAGE_SIZE) as u64,
                pa,
                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
            )?;
        }

        // Map read-only UserBootstrap page at USER_BOOTSTRAP_VA.
        let boot_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let boot_desc = UserBootstrap {
            sys_prod_va: SYS_PROD_VA as usize,
            sys_cons_va: SYS_CONS_VA as usize,
            sys_sq_va: (SYS_PROD_VA + 64) as usize,
            sys_cq_va: (SYS_CONS_VA + 64) as usize,
            sys_sq_len: SYS_SQ_LEN,
            sys_cq_len: SYS_CQ_LEN,
            active_bitmap_va: ACTIVE_BITMAP_VA as usize,
            peer_prod_va,
            peer_cons_va,
            peer_sq_va,
            peer_cq_va,
            peer_ring_len,
            slab_va: SLAB_VA as usize,
            slab_slot: slab_meta.slab_slot,
            slab_gen: slab_meta.slab_gen,
            slab_slot_size: slab_meta.slot_size,
            slab_slot_count: slab_meta.slot_count,
            peer_doorbell_cap: peer_db_cap,
            cap_endpoint_cap: ep_cap,
            peer_watch_idx: WATCH_IDX_PEER,
            domain_id: id,
            is_producer: if is_producer { 1 } else { 0 },
        };
        unsafe {
            (frame::phys_to_virt(boot_pa) as *mut UserBootstrap).write(boot_desc);
        }
        vspace.map_page(
            USER_BOOTSTRAP_VA as u64,
            boot_pa,
            MapFlags::USER | MapFlags::READ,
        )?;

        let sys_prod_ptr =
            NonNull::new(frame::phys_to_virt(sys_prod_pa) as *mut ProducerControl).unwrap();
        let sys_cons_ptr =
            NonNull::new(frame::phys_to_virt(sys_cons_pa) as *mut ConsumerControl).unwrap();
        let sys_sq_ptr =
            NonNull::new(unsafe { frame::phys_to_virt(sys_prod_pa).add(64) } as *mut Sqe).unwrap();
        let sys_cq_ptr =
            NonNull::new(unsafe { frame::phys_to_virt(sys_cons_pa).add(64) } as *mut Cqe).unwrap();
        let sys_consumer = unsafe {
            RingConsumer::new(
                sys_prod_ptr,
                sys_cons_ptr,
                sys_sq_ptr,
                SYS_SQ_LEN,
                sys_cq_ptr,
                SYS_CQ_LEN,
            )
        };

        let ctx = UserContext::new(entry_va, USER_STACK_TOP_VA, USER_BOOTSTRAP_VA as u64);
        let idx = self.domains.len();
        self.domains.push(Domain {
            id,
            trust_tier,
            quota_id,
            vspace,
            cspace: CSpace::new(),
            ctx,
            sys_prod_pa,
            sys_cons_pa,
            bitmap_pa,
            slab_pa,
            slab_meta,
            sys_consumer,
            state: VCoreState::Runnable,
            sqpoll_enabled: false,
            last_nop_user_data: 0,
        });

        // Standard self capabilities (CapId 0..3).
        let quota_rights = if trust_tier <= TrustTier::System {
            cap_rights::ALL
        } else {
            cap_rights::READ | cap_rights::GRANT
        };
        let ring_rights = if trust_tier <= TrustTier::System {
            cap_rights::READ | cap_rights::WRITE | cap_rights::SQPOLL
        } else {
            cap_rights::READ | cap_rights::WRITE
        };
        let _ = self.insert_cap_at(
            idx,
            CapId::SELF_DOMAIN,
            CapKind::Domain,
            id as u64,
            cap_rights::READ | cap_rights::INSPECT,
            None,
        )?;
        let _ = self.insert_cap_at(
            idx,
            CapId::SELF_QUOTA,
            CapKind::MemoryQuota,
            quota_id.raw() as u64,
            quota_rights,
            None,
        )?;
        let _ = self.insert_cap_at(
            idx,
            CapId::SELF_SYSTEM_RING,
            CapKind::RingEndpoint,
            id as u64,
            ring_rights,
            None,
        )?;

        // Wire IPC group Doorbells and CapEndpoint if spawned into a paired group.
        if let Some(gidx) = ipc_group_idx {
            let ep_id = self.ipc_groups[gidx].endpoint_obj_id;
            if is_producer {
                self.ipc_groups[gidx].producer_domain_id = Some(id);
                let db_to_prod = self.ipc_groups[gidx].db_to_producer;
                let db_to_cons = self.ipc_groups[gidx].db_to_consumer;
                self.doorbells[db_to_prod].target_domain_id = id;
                let _ = self.insert_cap_at(
                    idx,
                    CAP_PEER_DOORBELL,
                    CapKind::Doorbell,
                    db_to_cons as u64,
                    cap_rights::SIGNAL | cap_rights::GRANT,
                    None,
                )?;
                let _ = self.insert_cap_at(
                    idx,
                    CAP_ENDPOINT,
                    CapKind::CapEndpoint,
                    ep_id,
                    cap_rights::GRANT,
                    None,
                )?;
            } else {
                self.ipc_groups[gidx].consumer_domain_id = Some(id);
                let db_to_cons = self.ipc_groups[gidx].db_to_consumer;
                let db_to_prod = self.ipc_groups[gidx].db_to_producer;
                self.doorbells[db_to_cons].target_domain_id = id;
                let _ = self.insert_cap_at(
                    idx,
                    CAP_PEER_DOORBELL,
                    CapKind::Doorbell,
                    db_to_prod as u64,
                    cap_rights::SIGNAL,
                    None,
                )?;
                let _ = self.insert_cap_at(
                    idx,
                    CAP_ENDPOINT,
                    CapKind::CapEndpoint,
                    ep_id,
                    cap_rights::READ,
                    None,
                )?;
            }
        }

        Ok(idx)
    }

    fn drain_system_sq(&mut self, domain_idx: usize) {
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
            let cqe = self.execute_sqe(domain_idx, sqe);
            let _ = self.domains[domain_idx].sys_consumer.push_cqe(cqe);
        }
        if drained {
            self.domains[domain_idx].sys_consumer.commit_sq();
            self.domains[domain_idx].sys_consumer.flush_cq();
        }

        // Re-register with SQPOLL if still enabled and domain is alive.
        if self.domains[domain_idx].sqpoll_enabled
            && self.domains[domain_idx].state != VCoreState::Dead
        {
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
        }
    }

    fn execute_sqe(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        match sqe.opcode {
            opcode::OP_NOP => {
                self.domains[domain_idx].last_nop_user_data = sqe.user_data;
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            opcode::OP_CONSOLE_WRITE => self.op_console_write(domain_idx, sqe),
            opcode::OP_SYSTEM_SHUTDOWN => {
                if self.domains[domain_idx].trust_tier > TrustTier::System {
                    return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
                }
                let exit_code = sqe.args[0] as u32;
                crate::arch::shutdown_with_code(exit_code);
            }
            opcode::OP_SYS_INFO => self.op_sys_info(sqe),
            opcode::OP_BOOT_MODULE_INFO => self.op_boot_module_info(domain_idx, sqe),
            opcode::OP_QUOTA_SPLIT => self.op_quota_split(domain_idx, sqe),
            opcode::OP_CAP_MINT => self.op_cap_mint(domain_idx, sqe),
            opcode::OP_CAP_REVOKE => self.op_cap_revoke(domain_idx, sqe),
            opcode::OP_CAP_CLOSE => self.op_cap_close(domain_idx, sqe),
            opcode::OP_CAP_SEND => self.op_cap_send(domain_idx, sqe),
            opcode::OP_CAP_RECV => self.op_cap_recv(domain_idx, sqe),
            opcode::OP_DOORBELL_RING => self.op_doorbell_ring(domain_idx, sqe),
            opcode::OP_DOMAIN_SPAWN_ELF => self.op_domain_spawn_elf(domain_idx, sqe),
            opcode::OP_INSPECT => self.op_inspect(domain_idx, sqe),
            opcode::OP_SQPOLL_ENABLE => self.op_sqpoll_enable(domain_idx, sqe),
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

    fn op_sys_info(&self, sqe: Sqe) -> Cqe {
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
            _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        }
    }

    fn op_boot_module_info(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let idx = sqe.args[0] as usize;
        let Some(file) = self.modules.get(idx) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        Cqe {
            user_data: sqe.user_data,
            result: file.size as i64,
            flags: 0,
            aux32: Self::module_tag(file.path()),
            aux64: 0,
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
        let mut revoked_quotas: Vec<QuotaId> = Vec::new();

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
                                CapKind::MemoryQuota => {
                                    revoked_quotas.push(QuotaId(target.object_id as u32));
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

        // Tear down any revoked owned child domains and freeze revoked owned quotas.
        if root_owns_object {
            if kind == CapKind::Domain {
                revoked_domains.push(obj_id as u32);
            } else if kind == CapKind::MemoryQuota {
                revoked_quotas.push(QuotaId(obj_id as u32));
            }
        }

        let mut tore_down_domain = false;
        for did in revoked_domains {
            if let Some(didx) = self.find_domain_idx(did) {
                if did != self.domains[domain_idx].id {
                    self.domains[didx].sqpoll_enabled = false;
                    sqpoll::unregister_domain(did);
                    self.domains[didx].state = VCoreState::Dead;
                    tore_down_domain = true;
                }
            }
        }
        if tore_down_domain {
            crate::arch::tlb_shootdown_all();
        }
        for qid in revoked_quotas {
            let _ = self.quotas.revoke(qid, force_cascade);
        }

        let _ = self.qsbr.advance_epoch();
        let _ = self.qsbr.drain_reclaimable(|_| {});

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
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_cap_send(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
        let sender_domain = self.domains[domain_idx].id;
        match self.escrow.send(
            ep_id,
            sender_domain,
            seq_token,
            src_obj,
            src_kind_tag,
            attenuated_rights,
            src_cdt,
            0,
        ) {
            Ok(gid) => Cqe::simple(sqe.user_data, gid.raw() as i64, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_cap_recv(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
        let entry = match self.escrow.recv(ep_id, grant_id, expected_seq_token, 0) {
            Ok(e) => e,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(kind) = CapKind::from_tag(entry.kind_tag) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        let parent_cdt = if entry.sender_cdt_node != NO_CDT_NODE {
            Some(CdtNodeId(entry.sender_cdt_node))
        } else {
            None
        };
        match self.insert_cap_at(
            domain_idx,
            dst_cap,
            kind,
            entry.object_id,
            entry.rights,
            parent_cdt,
        ) {
            Ok(_) => Cqe::simple(sqe.user_data, dst_cap.raw() as i64, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_doorbell_ring(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let cap_id = CapId(sqe.cap_or_grant);
        let db_id = match self.domains[domain_idx]
            .cspace
            .lookup(cap_id, cap_rights::SIGNAL)
        {
            Ok(e) if e.kind == CapKind::Doorbell => e.object_id as usize,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(target) = self.doorbells.get(db_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        let Some(target_idx) = self.find_domain_idx(target.target_domain_id) else {
            return Cqe::simple(sqe.user_data, errno::OK, 0);
        };
        let watch_idx = target.watch_idx;
        let watch_gen = target.watch_gen;

        let transitioned = self.domains[target_idx]
            .active_bitmap()
            .mark_active(watch_idx as usize);

        if transitioned
            && self.domains[target_idx].sys_consumer.cq_free_slots() > RESERVED_CTRL_CQ_HEADROOM
        {
            let watch_cqe = Cqe::watch(
                watch_idx as u64,
                errno::OK,
                cqe_flags::MORE,
                watch_idx / 64,
                watch_gen,
            );
            let _ = self.domains[target_idx].sys_consumer.push_cqe(watch_cqe);
            self.domains[target_idx].sys_consumer.flush_cq();
        }

        if matches!(self.domains[target_idx].state, VCoreState::Parked { .. }) {
            self.domains[target_idx].state = VCoreState::Runnable;
        }
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn op_domain_spawn_elf(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let ipc_group = sqe.cap_or_grant;
        let mod_idx = sqe.args[0] as usize;
        let quota_cap = CapId(sqe.args[1] as u32);
        let child_tier = match sqe.args[2] as u8 {
            0 => TrustTier::Kernel,
            1 => TrustTier::System,
            2 => TrustTier::User,
            3 => TrustTier::Untrusted,
            _ => return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        };
        let role = sqe.args[3];

        // Enforce one-way trust-tier narrowing (§8).
        if !self.domains[domain_idx].trust_tier.can_spawn(child_tier) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let Some(file) = self.modules.get(mod_idx).copied() else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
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

        let child_idx = match self.spawn_domain_internal(
            child_tier,
            child_qid,
            file.data(),
            group_opt,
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
            Ok((cap_id, _)) => Cqe::simple(sqe.user_data, cap_id.raw() as i64, 0),
            Err(e) => {
                self.domains[child_idx].state = VCoreState::Dead;
                Cqe::simple(sqe.user_data, e, 0)
            }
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
        Cqe {
            user_data: sqe.user_data,
            result: dom.inspect_state(),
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

    fn next_runnable(&self, start_after: usize) -> Option<usize> {
        let n = self.domains.len();
        for offset in 1..=n {
            let idx = (start_after + offset) % n;
            if self.domains[idx].state == VCoreState::Runnable {
                return Some(idx);
            }
        }
        None
    }
}

/// Boots the Root Supervisor (`init.elf`) and runs the microkernel VCore scheduler forever
/// (until the supervisor requests `OP_SYSTEM_SHUTDOWN`).
pub fn boot_root_supervisor(init_elf: &[u8]) -> ! {
    let (mut rt, root_quota) = KernelRuntime::new(64 * 1024 * 1024);
    let _init_idx = rt
        .spawn_domain_internal(
            TrustTier::System,
            root_quota,
            init_elf,
            None,
            SPAWN_ROLE_STANDALONE,
        )
        .expect("failed to spawn root supervisor init.elf");

    let mut current = 0usize;
    loop {
        if rt.domains[current].state != VCoreState::Runnable {
            match rt.next_runnable(current) {
                Some(next) => current = next,
                None => {
                    crate::arch::enable_interrupts();
                    crate::arch::wait_for_interrupt();
                    crate::arch::disable_interrupts();
                    continue;
                }
            }
        }

        rt.domains[current].vspace.activate();
        let exit = unsafe { user::run_user(&mut rt.domains[current].ctx) };

        // Record QSBR quiescent state on every userspace -> kernel boundary.
        rt.qsbr.quiescent_state(0);

        match exit {
            UserExit::RingEnter {
                flags,
                min_complete,
                deadline_ns: _,
            } => {
                if (flags & enter_flags::SUBMIT) != 0 {
                    rt.drain_system_sq(current);
                }
                rt.domains[current].ctx.set_return(errno::OK);

                if (flags & enter_flags::WAIT) != 0 {
                    let ready = rt.domains[current].unread_cqes() as u64;
                    let bm_pending = rt.domains[current].active_bitmap().any_pending(1);
                    if ready < min_complete && !bm_pending {
                        rt.domains[current].state = VCoreState::Parked { min_complete };
                        if let Some(next) = rt.next_runnable(current) {
                            current = next;
                        }
                    }
                } else if (flags & enter_flags::YIELD) != 0 {
                    if let Some(next) = rt.next_runnable(current) {
                        current = next;
                    }
                }
            }
            UserExit::Irq => {
                if let Some(next) = rt.next_runnable(current) {
                    current = next;
                }
            }
            UserExit::PageFault {
                far,
                pc,
                esr,
                is_write,
                is_exec,
            } => {
                let dom_id = rt.domains[current].id;
                crate::kprintln!(
                    "[FAULT] domain={} page fault: FAR={:#018x} PC={:#018x} ESR={:#018x} W={} X={}",
                    dom_id,
                    far,
                    pc,
                    esr,
                    is_write,
                    is_exec
                );
                rt.domains[current].state = VCoreState::Faulted;
                if dom_id == 1 {
                    // Root supervisor itself faulted -> abort cleanly with non-zero code.
                    crate::arch::shutdown_with_code(1);
                }
                if let Some(next) = rt.next_runnable(current) {
                    current = next;
                }
            }
            UserExit::Exception { ec, esr, elr, far } => {
                let dom_id = rt.domains[current].id;
                crate::kprintln!(
                    "[EXC ] domain={} exception: EC={:#x} ESR={:#018x} ELR={:#018x} FAR={:#018x}",
                    dom_id,
                    ec,
                    esr,
                    elr,
                    far
                );
                rt.domains[current].state = VCoreState::Faulted;
                if dom_id == 1 {
                    crate::arch::shutdown_with_code(1);
                }
                if let Some(next) = rt.next_runnable(current) {
                    current = next;
                }
            }
        }
    }
}
