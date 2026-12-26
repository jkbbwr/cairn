//! Milestone 1 Core Microkernel Runtime: Domains, VCores, System SQ/CQ executor,
//! asymmetric SPSC ring wiring, `ActiveBitmap` doorbells, `CAP_SEND`/`CAP_RECV`,
//! CDT bounded-quantum revocation, and QSBR epoch reclamation.

use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;

use cairn_abi::{
    ActiveBitmap, CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingConsumer, Sqe,
    TrustTier, cap_rights, cqe_flags, enter_flags, errno, opcode,
};
use cairn_core::cdt::{Cdt, CdtNodeId, DEFAULT_REVOKE_QUANTUM, RevokeProgress};
use cairn_core::cspace::{CSpace, CapEntry, CapKind, L2_SLAB_BYTES, NO_CDT_NODE};
use cairn_core::escrow::{EscrowTable, GrantId};
use cairn_core::qsbr::{QsbrEngine, RetiredItem};
use cairn_core::quota::{MemoryQuotaTable, QuotaId};
use cairn_core::slab::BufferSlabMeta;
use cairn_rt::{USER_BOOTSTRAP_VA, UserBootstrap};

use crate::arch::aarch64::user::{self, UserContext, UserExit};
use crate::arch::aarch64::vspace::{MapFlags, VSpace};
use crate::elf;
use crate::mm::frame::{self, PhysAddr};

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

const PING_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0001;
const PONG_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0002;
const FAIL_MARKER_MASK: u64 = 0xFFFF_FFFF_0000_0000;
const FAIL_MARKER_PREFIX: u64 = 0xDEAD_BEEF_0000_0000;

/// Reserved System CQ tail headroom for critical kernel control / fault CQEs (§4).
const RESERVED_CTRL_CQ_HEADROOM: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VCoreState {
    Runnable,
    Parked { min_complete: u64 },
}

struct DoorbellTarget {
    target_domain: usize,
    watch_idx: u32,
    watch_gen: u64,
}

struct Domain {
    id: u32,
    name: &'static str,
    trust_tier: TrustTier,
    quota_id: QuotaId,
    vspace: VSpace,
    cspace: CSpace,
    ctx: UserContext,
    sys_prod_pa: PhysAddr,
    sys_cons_pa: PhysAddr,
    bitmap_pa: PhysAddr,
    sys_consumer: RingConsumer,
    state: VCoreState,
    ring_enter_count: u64,
    sqes_processed: u64,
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
}

struct SharedIpcFixture {
    peer_prod_pa: PhysAddr,
    peer_cons_pa: PhysAddr,
    slab_pa: PhysAddr,
    slab_meta: BufferSlabMeta,
}

struct KernelRuntime {
    quotas: MemoryQuotaTable,
    qsbr: QsbrEngine<16>,
    cdt: Cdt,
    escrow: EscrowTable,
    doorbells: Vec<DoorbellTarget>,
    domains: Vec<Domain>,
    ping_passed: bool,
    pong_passed: bool,
    caps_sent: u32,
    caps_recvd: u32,
    doorbells_rung: u32,
}

impl KernelRuntime {
    fn new(root_quota_bytes: u64) -> (Self, QuotaId) {
        let mut quotas = MemoryQuotaTable::new();
        let root_quota = quotas.create_root(root_quota_bytes);
        let qsbr = QsbrEngine::<16>::new();
        qsbr.cpu_online(0);
        (
            Self {
                quotas,
                qsbr,
                cdt: Cdt::new(),
                escrow: EscrowTable::default(),
                doorbells: Vec::new(),
                domains: Vec::new(),
                ping_passed: false,
                pong_passed: false,
                caps_sent: 0,
                caps_recvd: 0,
                doorbells_rung: 0,
            },
            root_quota,
        )
    }

    fn insert_cap(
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

    fn spawn_domain(
        &mut self,
        id: u32,
        name: &'static str,
        asid: u16,
        trust_tier: TrustTier,
        parent_quota: QuotaId,
        quota_bytes: u64,
        elf_bytes: &[u8],
        fixture: &SharedIpcFixture,
        is_producer: bool,
        peer_doorbell_cap: CapId,
        cap_endpoint_cap: CapId,
        peer_watch_idx: u32,
    ) -> Result<usize, i64> {
        let quota_id = self.quotas.split(parent_quota, quota_bytes)?;
        let mut vspace = VSpace::new(asid).ok_or(errno::ERR_NOMEM)?;

        // Load ELF64 segments with strict W^X permissions.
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

        // Allocate asymmetric System Ring pages + ActiveBitmap page.
        let sys_prod_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let sys_cons_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let bitmap_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        self.quotas.charge(quota_id, (3 * PAGE_SIZE) as u64)?;

        // System Ring asymmetric mapping: ProducerControl+SQ is User RW; ConsumerControl+CQ is User RO!
        vspace.map_page(
            SYS_PROD_VA,
            sys_prod_pa,
            MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
        )?;
        vspace.map_page(SYS_CONS_VA, sys_cons_pa, MapFlags::USER | MapFlags::READ)?;
        // RW ActiveBitmap page (Kernel RW / Consumer RW).
        vspace.map_page(
            ACTIVE_BITMAP_VA,
            bitmap_pa,
            MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
        )?;

        // Direct User-to-User SPSC Peer Ring asymmetric mapping:
        // Producer (`ping`): peer_prod RW, peer_cons RO.
        // Consumer (`pong`): peer_prod RO, peer_cons RW.
        let (peer_prod_flags, peer_cons_flags) = if is_producer {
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
        vspace.map_page(PEER_PROD_VA, fixture.peer_prod_pa, peer_prod_flags)?;
        vspace.map_page(PEER_CONS_VA, fixture.peer_cons_pa, peer_cons_flags)?;

        // Map shared zero-copy BufferSlab pages.
        let slab_pages = (fixture.slab_meta.total_bytes() as usize + PAGE_SIZE - 1) / PAGE_SIZE;
        for p in 0..slab_pages {
            let pa = PhysAddr(fixture.slab_pa.0 + (p * PAGE_SIZE) as u64);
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
            peer_prod_va: PEER_PROD_VA as usize,
            peer_cons_va: PEER_CONS_VA as usize,
            peer_sq_va: (PEER_PROD_VA + 64) as usize,
            peer_cq_va: (PEER_CONS_VA + 64) as usize,
            peer_ring_len: PEER_RING_LEN,
            slab_va: SLAB_VA as usize,
            slab_slot: fixture.slab_meta.slab_slot,
            slab_gen: fixture.slab_meta.slab_gen,
            slab_slot_size: fixture.slab_meta.slot_size,
            slab_slot_count: fixture.slab_meta.slot_count,
            peer_doorbell_cap: peer_doorbell_cap.raw(),
            cap_endpoint_cap: cap_endpoint_cap.raw(),
            peer_watch_idx,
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

        // Kernel-side consumer handle over the Domain's System Ring (via HHDM).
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
            name,
            trust_tier,
            quota_id,
            vspace,
            cspace: CSpace::new(),
            ctx,
            sys_prod_pa,
            sys_cons_pa,
            bitmap_pa,
            sys_consumer,
            state: VCoreState::Runnable,
            ring_enter_count: 0,
            sqes_processed: 0,
        });

        // Install standard self capabilities (CapId 0..3).
        let _ = self.insert_cap(
            idx,
            CapId::SELF_DOMAIN,
            CapKind::Domain,
            id as u64,
            cap_rights::READ | cap_rights::INSPECT,
            None,
        )?;
        let _ = self.insert_cap(
            idx,
            CapId::SELF_QUOTA,
            CapKind::MemoryQuota,
            quota_id.raw() as u64,
            cap_rights::READ | cap_rights::GRANT,
            None,
        )?;
        Ok(idx)
    }

    /// Drains all staged SQEs from `domain_idx`'s System SQ (anti-TOCTOU copy-by-value).
    fn drain_system_sq(&mut self, domain_idx: usize) {
        let mut drained = false;
        loop {
            let sqe = match self.domains[domain_idx].sys_consumer.pop_sqe() {
                Some(s) => s,
                None => break,
            };
            drained = true;
            self.domains[domain_idx].sqes_processed += 1;

            let cqe = self.execute_sqe(domain_idx, sqe);
            let _ = self.domains[domain_idx].sys_consumer.push_cqe(cqe);
        }
        if drained {
            self.domains[domain_idx].sys_consumer.commit_sq();
            self.domains[domain_idx].sys_consumer.flush_cq();
        }
    }

    fn execute_sqe(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        match sqe.opcode {
            opcode::OP_NOP => {
                if sqe.user_data == PING_SUCCESS_MARKER {
                    self.ping_passed = true;
                    crate::kprintln!("[ipc ] ping reported SUCCESS (8/8 zero-copy msgs + CAP_SEND/RECV verified)");
                } else if sqe.user_data == PONG_SUCCESS_MARKER {
                    self.pong_passed = true;
                    crate::kprintln!("[ipc ] pong reported SUCCESS (8/8 zero-copy transforms + ActiveBitmap + CAP_RECV verified)");
                } else if (sqe.user_data & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                    crate::kprintln!(
                        "[FAIL] domain '{}' reported failure marker {:#018x}!",
                        self.domains[domain_idx].name,
                        sqe.user_data
                    );
                    crate::arch::shutdown();
                }
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            opcode::OP_DOORBELL_RING => {
                let cap_id = CapId(sqe.cap_or_grant);
                let db_id = match self.domains[domain_idx]
                    .cspace
                    .lookup(cap_id, cap_rights::SIGNAL)
                {
                    Ok(entry) if entry.kind == CapKind::Doorbell => entry.object_id as usize,
                    Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
                    Err(e) => return Cqe::simple(sqe.user_data, e, 0),
                };
                if db_id >= self.doorbells.len() {
                    return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
                }
                let target_idx = self.doorbells[db_id].target_domain;
                let watch_idx = self.doorbells[db_id].watch_idx;
                let watch_gen = self.doorbells[db_id].watch_gen;
                self.doorbells_rung += 1;

                // Flip bit in target VCore's RW ActiveBitmap (coalesced wakeup!).
                let transitioned = self.domains[target_idx]
                    .active_bitmap()
                    .mark_active(watch_idx as usize);

                // Post at most one coalesced watch CQE while preserving reserved kernel control headroom.
                if transitioned
                    && self.domains[target_idx].sys_consumer.cq_free_slots()
                        > RESERVED_CTRL_CQ_HEADROOM
                {
                    let word_hint = watch_idx / 64;
                    let watch_cqe = Cqe::watch(
                        watch_idx as u64,
                        errno::OK,
                        cqe_flags::MORE,
                        word_hint,
                        watch_gen,
                    );
                    let _ = self.domains[target_idx].sys_consumer.push_cqe(watch_cqe);
                    self.domains[target_idx].sys_consumer.flush_cq();
                }

                // Wake target VCore if parked.
                if matches!(self.domains[target_idx].state, VCoreState::Parked { .. }) {
                    self.domains[target_idx].state = VCoreState::Runnable;
                }

                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            opcode::OP_CAP_SEND => {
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

                // Enforce monotonic rights attenuation and CDT liveness.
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
                    0, // non-expiring fallback TTL for M1
                ) {
                    Ok(gid) => {
                        self.caps_sent += 1;
                        Cqe::simple(sqe.user_data, gid.raw() as i64, 0)
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                }
            }
            opcode::OP_CAP_RECV => {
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

                match self.insert_cap(
                    domain_idx,
                    dst_cap,
                    kind,
                    entry.object_id,
                    entry.rights,
                    parent_cdt,
                ) {
                    Ok(_) => {
                        self.caps_recvd += 1;
                        Cqe::simple(sqe.user_data, dst_cap.raw() as i64, 0)
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                }
            }
            opcode::OP_CAP_CLOSE => {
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
            _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
        }
    }

    /// Post-IPC kernel self-test verifying CDT atomic tombstone + bounded-quantum cascade
    /// revocation clears `pong`'s received `CapId(64)` when `ping`'s parent cap is revoked,
    /// and that QSBR reclaims retired nodes after CPU 0 passes a quiescent state.
    fn verify_cdt_revoke_and_qsbr(&mut self, ping_doorbell_cdt: CdtNodeId) {
        let pong_cap = CapId(64);
        assert!(
            self.domains[1]
                .cspace
                .lookup(pong_cap, cap_rights::SIGNAL)
                .is_ok(),
            "pong CapId(64) must be live before parent revocation"
        );

        let mut job = self
            .cdt
            .begin_revoke(ping_doorbell_cdt)
            .expect("begin_revoke on ping parent doorbell cap");

        // Instant denial check BEFORE step_revoke runs!
        let pong_cdt = CdtNodeId(self.domains[1].cspace.get_raw(pong_cap).unwrap().cdt_node);
        assert!(
            !self.cdt.is_live(pong_cdt),
            "atomic tombstone must deny descendant immediately"
        );

        let revoked_total = loop {
            let progress = self
                .cdt
                .step_revoke(&mut job, DEFAULT_REVOKE_QUANTUM, |target| {
                    if let Some(dom) = self.domains.iter_mut().find(|d| d.id == target.domain_id) {
                        let _ = dom.cspace.remove(target.cap_id);
                    }
                    self.qsbr.retire(RetiredItem::CdtNode(target.node.0));
                });
            match progress {
                RevokeProgress::More { .. } => {}
                RevokeProgress::Done { total_revoked } => break total_revoked,
            }
        };

        // Descendant CapId(64) in pong must now be revoked & removed from pong's CSpace.
        assert_eq!(
            self.domains[1]
                .cspace
                .lookup(pong_cap, cap_rights::SIGNAL)
                .err(),
            Some(errno::ERR_BADCAP)
        );

        // Advance QSBR epoch + CPU 0 quiescent state -> verify retired CDT nodes reclaim.
        let _ = self.qsbr.advance_epoch();
        self.qsbr.quiescent_state(0);
        let _ = self.qsbr.advance_epoch();
        self.qsbr.quiescent_state(0);
        let reclaimed = self.qsbr.drain_reclaimable(|_| {});

        crate::kprintln!(
            "[cdt ] Cascade revoked {} nodes (ping parent -> pong CapId(64) tombstoned & removed); QSBR reclaimed {} items",
            revoked_total,
            reclaimed
        );
    }
}

/// Runs the Milestone 1 end-to-end showcase: two isolated EL0 domains (`ping` and `pong`)
/// exchanging 8 zero-copy `BufferSlab` messages over asymmetric SPSC rings + `ActiveBitmap`
/// + `CAP_SEND`/`CAP_RECV`, followed by CDT cascade revocation + QSBR reclamation verification.
pub fn run_m1_demo(ping_elf: &[u8], pong_elf: &[u8]) {
    let (mut rt, root_quota) = KernelRuntime::new(16 * 1024 * 1024);

    // Allocate shared asymmetric peer SPSC ring pages + 64 KiB BufferSlab (16 x 4 KiB).
    let peer_prod_pa = frame::alloc_frame().expect("alloc peer_prod");
    let peer_cons_pa = frame::alloc_frame().expect("alloc peer_cons");
    let slab_pages = ((SLAB_SLOT_SIZE as usize) * (SLAB_SLOT_COUNT as usize)) / PAGE_SIZE;
    let slab_pa = frame::alloc_contiguous(slab_pages).expect("alloc BufferSlab");
    let slab_meta = BufferSlabMeta::new(1, 1, slab_pa.0, SLAB_SLOT_SIZE, SLAB_SLOT_COUNT)
        .expect("valid BufferSlabMeta");

    let fixture = SharedIpcFixture {
        peer_prod_pa,
        peer_cons_pa,
        slab_pa,
        slab_meta,
    };

    const CAP_PEER_DOORBELL: CapId = CapId(10);
    const CAP_ENDPOINT: CapId = CapId(11);
    const WATCH_IDX_PEER: u32 = 0;

    let ping_idx = rt
        .spawn_domain(
            1,
            "ping",
            1,
            TrustTier::User,
            root_quota,
            2 * 1024 * 1024,
            ping_elf,
            &fixture,
            true,
            CAP_PEER_DOORBELL,
            CAP_ENDPOINT,
            WATCH_IDX_PEER,
        )
        .expect("spawn ping domain");

    let pong_idx = rt
        .spawn_domain(
            2,
            "pong",
            2,
            TrustTier::User,
            root_quota,
            2 * 1024 * 1024,
            pong_elf,
            &fixture,
            false,
            CAP_PEER_DOORBELL,
            CAP_ENDPOINT,
            WATCH_IDX_PEER,
        )
        .expect("spawn pong domain");

    // Wire cross-domain Doorbells (doorbell 0 wakes pong; doorbell 1 wakes ping).
    rt.doorbells.push(DoorbellTarget {
        target_domain: pong_idx,
        watch_idx: WATCH_IDX_PEER,
        watch_gen: 1,
    });
    rt.doorbells.push(DoorbellTarget {
        target_domain: ping_idx,
        watch_idx: WATCH_IDX_PEER,
        watch_gen: 2,
    });

    // Grant ping doorbell 0 with SIGNAL | GRANT so it can attenuate & CAP_SEND SIGNAL to pong.
    let ping_db_cdt = rt
        .insert_cap(
            ping_idx,
            CAP_PEER_DOORBELL,
            CapKind::Doorbell,
            0,
            cap_rights::SIGNAL | cap_rights::GRANT,
            None,
        )
        .expect("grant ping doorbell");
    rt.insert_cap(
        pong_idx,
        CAP_PEER_DOORBELL,
        CapKind::Doorbell,
        1,
        cap_rights::SIGNAL,
        None,
    )
    .expect("grant pong doorbell");

    // Grant shared CapEndpoint (object_id = 1): ping has GRANT (send), pong has READ (recv).
    rt.insert_cap(
        ping_idx,
        CAP_ENDPOINT,
        CapKind::CapEndpoint,
        1,
        cap_rights::GRANT,
        None,
    )
    .expect("grant ping cap endpoint");
    rt.insert_cap(
        pong_idx,
        CAP_ENDPOINT,
        CapKind::CapEndpoint,
        1,
        cap_rights::READ,
        None,
    )
    .expect("grant pong cap endpoint");

    crate::kprintln!(
        "[m1  ] Spawned EL0 domains 'ping' (ASID=1, tier={:?}) & 'pong' (ASID=2, tier={:?})",
        rt.domains[ping_idx].trust_tier,
        rt.domains[pong_idx].trust_tier
    );

    // Preemptive + event-driven VCore scheduler loop.
    let mut current = ping_idx;
    let mut steps = 0u64;
    while !(rt.ping_passed && rt.pong_passed) {
        steps += 1;
        if steps > 10_000 {
            crate::kprintln!("[FAIL] M1 scheduler exceeded step budget!");
            crate::arch::shutdown();
        }

        // Pick a runnable VCore (round-robin).
        if rt.domains[current].state != VCoreState::Runnable {
            let other = 1 - current;
            if rt.domains[other].state == VCoreState::Runnable {
                current = other;
            } else {
                // Both parked: wait for next timer IRQ or wakeup.
                crate::arch::enable_interrupts();
                crate::arch::wait_for_interrupt();
                crate::arch::disable_interrupts();
                continue;
            }
        }

        // Activate target Domain's isolated TTBR0_EL1 + ASID and enter EL0!
        rt.domains[current].vspace.activate();
        let exit = unsafe { user::run_user(&mut rt.domains[current].ctx) };

        // Record QSBR quiescent state on every EL0 -> EL1 boundary.
        rt.qsbr.quiescent_state(0);

        match exit {
            UserExit::RingEnter {
                flags,
                min_complete,
                deadline_ns: _,
            } => {
                rt.domains[current].ring_enter_count += 1;
                if (flags & enter_flags::SUBMIT) != 0 {
                    rt.drain_system_sq(current);
                }
                rt.domains[current].ctx.set_return(errno::OK);

                if (flags & enter_flags::WAIT) != 0 {
                    let ready = rt.domains[current].unread_cqes() as u64;
                    let bm_pending = rt.domains[current].active_bitmap().any_pending(1);
                    if ready < min_complete && !bm_pending {
                        rt.domains[current].state = VCoreState::Parked { min_complete };
                        current = 1 - current;
                    }
                } else if (flags & enter_flags::YIELD) != 0 {
                    current = 1 - current;
                }
            }
            UserExit::Irq => {
                // Preempted by GICv3 Generic Timer IRQ -> rotate to sibling VCore.
                current = 1 - current;
            }
            UserExit::PageFault {
                far,
                pc,
                esr,
                is_write,
                is_exec,
            } => {
                crate::kprintln!(
                    "[FAULT] domain '{}' EL0 page fault: FAR={:#018x} PC={:#018x} ESR={:#018x} W={} X={}",
                    rt.domains[current].name,
                    far,
                    pc,
                    esr,
                    is_write,
                    is_exec
                );
                crate::arch::shutdown();
            }
            UserExit::Exception { ec, esr, elr, far } => {
                crate::kprintln!(
                    "[EXC ] domain '{}' EL0 exception: EC={:#x} ESR={:#018x} ELR={:#018x} FAR={:#018x}",
                    rt.domains[current].name,
                    ec,
                    esr,
                    elr,
                    far
                );
                crate::arch::shutdown();
            }
        }
    }

    crate::kprintln!(
        "[m1  ] Stats: ping(traps={}, sqes={}), pong(traps={}, sqes={}), doorbells={}, cap_send={}, cap_recv={}",
        rt.domains[ping_idx].ring_enter_count,
        rt.domains[ping_idx].sqes_processed,
        rt.domains[pong_idx].ring_enter_count,
        rt.domains[pong_idx].sqes_processed,
        rt.doorbells_rung,
        rt.caps_sent,
        rt.caps_recvd,
    );

    // Run live CDT atomic-tombstone + bounded-quantum cascade revocation & QSBR test.
    rt.verify_cdt_revoke_and_qsbr(ping_db_cdt);
}
