//! Slim, test-agnostic Cairn microkernel runtime.
//!
//! Responsibilities:
//! - Boot the single userspace Root Supervisor (`init.elf`) at `TrustTier::System`
//! - Execute capability-gated System SQ opcodes across memory, IPC, capability,
//!   observability, pager, ring tap, PCI, and IOMMU subsystems
//! - Preemptive + event-driven VCore scheduling over isolated `VSpace`s
//! - Fault handling, domain lifecycle management, and QSBR frame reclamation

mod ipc;
mod mem;
mod scheduler;
mod state;
mod syscalls;

pub use scheduler::ap_main;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::{Ordering, fence};

use cairn_abi::{
    ActiveBitmap, CapId, ConsumerControl, Cqe, DomainTelemetry, FLIGHT_RECORDER_SLOTS,
    FlightRecorderPage, PAGE_SIZE, ProducerControl, RingConsumer, Sqe, TrustTier, cap_rights,
    cqe_flags, domain_priv, errno, flight_event,
};
use cairn_core::cdt::{Cdt, CdtNodeId};
use cairn_core::cspace::{CSpace, CapKind, NO_CDT_NODE};
use cairn_core::dag::DagWatchdog;
use cairn_core::dma_drain::DmaDrainManager;
use cairn_core::escrow::EscrowTable;
use cairn_core::flight::emit_flight;
use cairn_core::qsbr::{QsbrEngine, RetiredItem};
use cairn_core::quota::QuotaId;
use cairn_core::slab::BufferSlabMeta;
use cairn_rt::{USER_BOOTSTRAP_VA, UserBootstrap};

use crate::arch::user::UserContext;
use crate::arch::vspace::VSpace;
use crate::arch::{MAX_CPUS, MapFlags};
use crate::boot::{self, LimineFile};
use crate::elf;
use crate::hw;
use crate::mm::frame::{self, PhysAddr};
use crate::sqpoll;

use scheduler::{
    nudge_idle_scheduler_core_if_sleeping, nudge_idle_scheduler_core_prefer_if_sleeping,
    smp_vcore_scheduler_loop,
};
use state::{
    CONSOLE_OWNED_BY_USER, CORE_IDLE_DOMAIN, CORE_STATES, CPU_RUNQUEUES, DomainMemLock,
    DomainMemState, GLOBAL_DOORBELL_WAIT_ANY_COUNT, GLOBAL_PENDING_WAIT_ANY_COUNT,
    GLOBAL_QSBR_EPOCH, GLOBAL_RUNNABLE_COUNT, HAS_CONSOLE_WAITERS, IDLE_SCHED_CORES, IPC_STATE,
    IrqSpinLockGuard, PEER_RING_COUNT, PENDING_QSBR_RECLAIM, PENDING_WAIT_DEADLINES, QUOTAS,
    SCHED, SCHED_READY, SCHED_WAKE_SEQ, SQPOLL_SLEEPING, STANDALONE_SLAB_PAGES, VCORE_FAST_DEAD,
    VCORE_FAST_OTHER, VCORE_FAST_PARKED, VCORE_FAST_RUNNABLE, VCoreFastState, VCoreSchedHandle,
    VCoreSchedMutable, decrement_global_runnable, domain_meta,
};

/// Strictly lower canonical user VA ceiling valid across Sv39, Sv48, x86_64, and AArch64.
/// Guarantees no user domain can ever map into higher-half kernel or HHDM address space.
const MAX_USER_VA_END: u64 = 0x0000_003F_FFFF_F000;

/// Dedicated per-domain kernel-chosen auto-allocation VA window (`[4 GiB .. 32 GiB)`, 28 GiB).
/// Completely disjoint from legacy low-VA fixed slots (`< 2 GiB`), PIE window, stacks, and heaps.
pub(super) const AUTO_VA_BASE: u64 = 0x0000_0001_0000_0000;
pub(super) const AUTO_VA_LIMIT: u64 = 0x0000_0010_0000_0000;
/// Upper bound on tracked auto-allocated VMA intervals per domain.
const MAX_AUTO_VMAS: usize = 16384;
/// Upper bound on concurrent pending `OP_WAIT_ANY` operations per VCore.
const MAX_PENDING_WAIT_ANY: usize = 32;
/// Upper bound on registered demand-zero anonymous VA ranges per domain.
pub(super) const MAX_ANON_RANGES: usize = 256;
/// Upper bound on concurrent domain-local `OP_FUTEX` waiters per domain.
pub(super) const MAX_FUTEX_WAITERS: usize = 256;
/// Upper bound on buffered console RX bytes for lossless `OP_WAIT_ANY` readiness polling.
const MAX_CONSOLE_RX_BUF: usize = 1024;

/// Maximum VCores permitted per Domain (`vcores[0]` primary + up to 31 secondary VCores).
const MAX_VCORES_PER_DOMAIN: usize = 32;

/// Reserved `ActiveBitmap` watch index used by `OP_VCORE_WAKE` for cross-VCore wakeups.
pub(super) const VCORE_WAKE_WATCH_IDX: u32 = 63;

/// Default escrow grant TTL (30 seconds) when caller passes `args[3] == 0` to `OP_CAP_SEND`.
const DEFAULT_ESCROW_TTL_NS: u64 = 30_000_000_000;

/// Adaptive `SQPOLL` active-spin grace window (5 ms) before Core 1 parks in `WFI`/`HLT`.
const SQPOLL_IDLE_TIMEOUT_NS: u64 = 5_000_000;

/// Validates that `[va, va + len)` is page-aligned, non-empty, non-zero, does not overflow,
/// and stays strictly within lower-half canonical user address space (`<= MAX_USER_VA_END`).
#[inline]
fn validate_user_va_range(va: u64, len: u64) -> Result<(), i64> {
    if va < PAGE_SIZE as u64 || (va & 0xFFF) != 0 || len == 0 {
        return Err(errno::ERR_INVAL);
    }
    let end = va.checked_add(len).ok_or(errno::ERR_INVAL)?;
    if end > MAX_USER_VA_END {
        return Err(errno::ERR_INVAL);
    }
    Ok(())
}

/// Lightweight `Copy` activation token for a `VSpace` (safe to activate outside `SCHED`
/// because page tables are never freed while any VCore in the domain has `running_on.is_some()`).
#[derive(Clone, Copy)]
struct VSpaceToken {
    root_phys: PhysAddr,
    asid: u16,
}

impl VSpaceToken {
    #[inline]
    fn from_vspace(vs: &VSpace) -> Self {
        Self {
            root_phys: vs.root_phys(),
            asid: vs.asid(),
        }
    }

    #[inline]
    fn activate(self) {
        let tmp = VSpace {
            root_phys: self.root_phys,
            asid: self.asid,
        };
        tmp.activate();
    }
}

const INIT_PIE_BASE_VA: u64 = 0x0000_0000_5000_0000;
const INIT_PIE_ASLR_SLOTS: u64 = 65_536; // 256 MiB page-aligned PIE window: [0x5000_0000 .. 0x6000_0000)

#[inline]
fn init_pie_base_va() -> u64 {
    // Mix kernel CSPRNG + monotonic clock for per-boot page-aligned PIE load-base ASLR.
    let mut z = crate::rng::next_u64() ^ crate::arch::monotonic_ns() ^ 0xA076_1D64_78BD_642F;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    INIT_PIE_BASE_VA + (z % INIT_PIE_ASLR_SLOTS) * (PAGE_SIZE as u64)
}

const USER_STACK_BASE_VA: u64 = 0x0000_0000_00A0_0000;
const USER_STACK_PAGES: usize = 16; // 64 KiB eager initial stack
/// Total per-domain user stack ceiling (4 MiB = 64 KiB eager + ~3.94 MiB demand-zero growth).
/// The 4 KiB page below `stack_top_va - USER_STACK_MAX_BYTES` stays unmapped as a guard page.
const USER_STACK_MAX_BYTES: u64 = 4 * 1024 * 1024;
const USER_STACK_GROW_BYTES: u64 = USER_STACK_MAX_BYTES - (USER_STACK_PAGES * PAGE_SIZE) as u64; // 960 KiB
const USER_STACK_ASLR_SLOTS: u64 = 256; // 1 MiB page-aligned ASLR slide window

#[inline]
fn domain_stack_base_va(domain_id: u32) -> u64 {
    // Mix kernel CSPRNG + monotonic clock + domain ID for per-domain page-aligned stack ASLR.
    let mut z = crate::rng::next_u64()
        ^ crate::arch::monotonic_ns()
        ^ (domain_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    USER_STACK_BASE_VA + (z % USER_STACK_ASLR_SLOTS) * (PAGE_SIZE as u64)
}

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

/// Reserved System CQ tail headroom for critical kernel control / fault CQEs.
const RESERVED_CTRL_CQ_HEADROOM: u32 = 8;

/// Well-known child CSpace slots populated for IPC-paired domains spawned with an `Endpoint` cap.
const CAP_PEER_DOORBELL: CapId = CapId::BOOTSTRAP_DOORBELL;
const CAP_ENDPOINT: CapId = CapId::BOOTSTRAP_ENDPOINT;
const WATCH_IDX_PEER: u32 = 0;

/// Console inline-write SQE flag.
const CONSOLE_WRITE_FLAG_INLINE: u16 = 1;
/// `OP_RING_CREATE` flag: zero `ProducerControl` and `ConsumerControl` pages on attach.
const RING_CREATE_FLAG_RESET: u16 = 1;

/// `OP_DOMAIN_CREATE` role flags.
const SPAWN_ROLE_STANDALONE: u64 = 0;
const SPAWN_ROLE_IPC_PRODUCER: u64 = 1;
const SPAWN_ROLE_IPC_CONSUMER: u64 = 2;

/// `OP_INSPECT` domain states.
const DOMAIN_STATE_RUNNING: i64 = 0;
const DOMAIN_STATE_PARKED: i64 = 1;
const DOMAIN_STATE_FAULTED: i64 = 2;
const DOMAIN_STATE_EXITED: i64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VCoreState {
    Created,
    Runnable,
    Parked {
        min_complete: u64,
        deadline_ns: u64,
    },
    FrozenFault {
        far: u64,
        pc: u64,
        is_write: bool,
        is_exec: bool,
    },
    SyscallTrapped,
    Faulted,
    Dead,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct MemMapping {
    pub(super) domain_id: u32,
    pub(super) va: u64,
    pub(super) pages: usize,
    pub(super) rights: u32,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct SlabMapping {
    pub(super) domain_id: u32,
    pub(super) va: u64,
    pub(super) pages: usize,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct IommuMapping {
    pub(super) iommu_dom_id: u32,
    pub(super) iova: u64,
    pub(super) phys: u64,
    pub(super) owner_domain_id: u32,
    pub(super) mem_obj_id: u64,
}

#[derive(Clone)]
struct FutexWaiter {
    vcore_idx: usize,
    uaddr: u64,
    user_data: u64,
    deadline_ns: u64,
    sched: Arc<VCoreSchedHandle>,
}

struct MemoryObject {
    id: u64,
    pages: Vec<PhysAddr>,
    owner_quota: QuotaId,
    mappings: Vec<MemMapping>,
    dma_pin_count: u32,
    revoked: bool,
}

struct StandaloneSlab {
    id: u64,
    slab_pa: PhysAddr,
    pages: usize,
    meta: BufferSlabMeta,
    owner_quota: QuotaId,
    mappings: Vec<SlabMapping>,
}

#[derive(Clone, Copy)]
struct IrqWatch {
    hw_irq: u32,
    domain_id: u32,
    vcore_idx: u32,
    watch_idx: u32,
    watch_gen: u64,
    user_data: u64,
}

/// Dedicated 3-page System SQ/CQ + ActiveBitmap region owned by a single VCore.
pub(super) struct VCoreSysRing {
    pub(super) base_va: u64,
    pub(super) prod_pa: PhysAddr,
    pub(super) cons_pa: PhysAddr,
    pub(super) bitmap_pa: PhysAddr,
    pub(super) consumer: RingConsumer,
}

impl VCoreSysRing {
    pub(super) fn new(
        base_va: u64,
        prod_pa: PhysAddr,
        cons_pa: PhysAddr,
        bitmap_pa: PhysAddr,
    ) -> Self {
        let consumer = Self::build_consumer(prod_pa, cons_pa);
        Self {
            base_va,
            prod_pa,
            cons_pa,
            bitmap_pa,
            consumer,
        }
    }

    fn build_consumer(prod_pa: PhysAddr, cons_pa: PhysAddr) -> RingConsumer {
        let sys_prod_ptr =
            NonNull::new(frame::phys_to_virt(prod_pa) as *mut ProducerControl).unwrap();
        let sys_cons_ptr =
            NonNull::new(frame::phys_to_virt(cons_pa) as *mut ConsumerControl).unwrap();
        let sys_sq_ptr =
            NonNull::new(unsafe { frame::phys_to_virt(prod_pa).add(64) } as *mut Sqe).unwrap();
        let sys_cq_ptr =
            NonNull::new(unsafe { frame::phys_to_virt(cons_pa).add(64) } as *mut Cqe).unwrap();
        unsafe {
            RingConsumer::new(
                sys_prod_ptr,
                sys_cons_ptr,
                sys_sq_ptr,
                SYS_SQ_LEN,
                sys_cq_ptr,
                SYS_CQ_LEN,
            )
        }
    }

    #[inline]
    pub(super) fn rebuild_consumer(&mut self) {
        self.consumer = Self::build_consumer(self.prod_pa, self.cons_pa);
    }
}

/// Encodes `(domain_id, vcore_idx, generation)` into a `CapKind::VCore` `object_id` so
/// recycling a secondary VCore slot can never alias stale derived `VCore` capabilities.
#[inline]
pub(super) const fn encode_vcore_obj_id(domain_id: u32, vcore_idx: usize, generation: u32) -> u64 {
    ((domain_id as u64) << 32)
        | (((generation & 0x00FF_FFFF) as u64) << 8)
        | ((vcore_idx as u64) & 0xFF)
}

/// Decodes a `CapKind::VCore` `object_id` into `(domain_id, vcore_idx, generation)`.
#[inline]
pub(super) const fn decode_vcore_obj_id(obj_id: u64) -> (u32, usize, u32) {
    (
        (obj_id >> 32) as u32,
        (obj_id & 0xFF) as usize,
        ((obj_id >> 8) & 0x00FF_FFFF) as u32,
    )
}

struct VCoreSlot {
    sched: Arc<VCoreSchedHandle>,
    cap_revoked: bool,
    generation: u32,
    sys_ring: Option<Arc<VCoreFastState>>,
}

#[inline]
fn vcore_fast_state_code(state: VCoreState) -> u8 {
    match state {
        VCoreState::Runnable => VCORE_FAST_RUNNABLE,
        VCoreState::Parked { .. } => VCORE_FAST_PARKED,
        VCoreState::Dead => VCORE_FAST_DEAD,
        VCoreState::Created | VCoreState::FrozenFault { .. } | VCoreState::Faulted | VCoreState::SyscallTrapped => {
            VCORE_FAST_OTHER
        }
    }
}

impl VCoreSlot {
    #[inline]
    pub(super) fn lock_sched(&self) -> IrqSpinLockGuard<'_, VCoreSchedMutable> {
        self.sched.lock()
    }

    #[inline]
    pub(super) fn state(&self) -> VCoreState {
        self.sched.lock().state
    }

    #[inline]
    pub(super) fn running_on(&self) -> Option<u32> {
        self.sched.lock().running_on
    }

    #[inline]
    pub(super) fn set_state(&mut self, next: VCoreState) {
        {
            let mut st = self.sched.lock();
            st.state = next;
            if next == VCoreState::Dead {
                st.dead = true;
            }
        }
        if let Some(ref fast) = self.sys_ring {
            fast.state.store(vcore_fast_state_code(next), Ordering::SeqCst);
        }
    }

    #[inline]
    pub(super) fn has_pending_wait_any(&self) -> bool {
        if let Some(ref fast) = self.sys_ring {
            fast.pending_wait_any_count.load(Ordering::Acquire) > 0
        } else {
            !self.sched.lock().pending_wait_any.is_empty()
        }
    }

    #[inline]
    pub(super) fn wait_any_len(&self) -> usize {
        self.sched.lock().pending_wait_any.len()
    }

    #[inline]
    pub(super) fn wait_any_get(&self, idx: usize) -> Option<PendingWaitAny> {
        self.sched.lock().pending_wait_any.get(idx).copied()
    }

    #[inline]
    pub(super) fn push_wait_any(&mut self, wait: PendingWaitAny) {
        let has_db = wait
            .sources
            .iter()
            .any(|s| matches!(s, WaitSource::Doorbell(_) | WaitSource::CapEndpoint(_)));
        let new_len = {
            let mut st = self.sched.lock();
            st.pending_wait_any.push(wait);
            st.pending_wait_any.len() as u32
        };
        GLOBAL_PENDING_WAIT_ANY_COUNT.fetch_add(1, Ordering::SeqCst);
        if has_db {
            GLOBAL_DOORBELL_WAIT_ANY_COUNT.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(ref fast) = self.sys_ring {
            fast.pending_wait_any_count.store(new_len, Ordering::SeqCst);
        }
    }

    #[inline]
    pub(super) fn remove_wait_any(&mut self, idx: usize) -> PendingWaitAny {
        let (removed, new_len) = {
            let mut st = self.sched.lock();
            let r = st.pending_wait_any.remove(idx);
            (r, st.pending_wait_any.len() as u32)
        };
        let has_db = removed
            .sources
            .iter()
            .any(|s| matches!(s, WaitSource::Doorbell(_) | WaitSource::CapEndpoint(_)));
        GLOBAL_PENDING_WAIT_ANY_COUNT.fetch_sub(1, Ordering::AcqRel);
        if has_db {
            GLOBAL_DOORBELL_WAIT_ANY_COUNT.fetch_sub(1, Ordering::AcqRel);
        }
        if let Some(ref fast) = self.sys_ring {
            fast.pending_wait_any_count
                .store(new_len, Ordering::Release);
        }
        removed
    }

    #[inline]
    pub(super) fn timer_deadline(&self) -> Option<(u64, u64)> {
        if let Some(ref fast) = self.sys_ring {
            if !fast.pending_timer.load(Ordering::Acquire) {
                return None;
            }
        }
        self.sched.lock().timer_deadline_ns
    }

    #[inline]
    pub(super) fn set_timer_deadline(&mut self, val: Option<(u64, u64)>) {
        self.sched.lock().timer_deadline_ns = val;
        if let Some(ref fast) = self.sys_ring {
            fast.pending_timer
                .store(val.is_some(), Ordering::SeqCst);
        }
    }

    #[inline]
    pub(super) fn clear_wait_any(&mut self) {
        let (total, db_count) = {
            let mut st = self.sched.lock();
            if st.pending_wait_any.is_empty() {
                return;
            }
            let total = st.pending_wait_any.len() as u32;
            let db_count = st
                .pending_wait_any
                .iter()
                .filter(|w| {
                    w.sources
                        .iter()
                        .any(|s| matches!(s, WaitSource::Doorbell(_) | WaitSource::CapEndpoint(_)))
                })
                .count() as u32;
            st.pending_wait_any.clear();
            (total, db_count)
        };
        GLOBAL_PENDING_WAIT_ANY_COUNT.fetch_sub(total, Ordering::AcqRel);
        if db_count > 0 {
            GLOBAL_DOORBELL_WAIT_ANY_COUNT.fetch_sub(db_count, Ordering::AcqRel);
        }
        if let Some(ref fast) = self.sys_ring {
            fast.pending_wait_any_count.store(0, Ordering::Release);
        }
    }

    #[inline]
    pub(super) fn active_bitmap(&self) -> Option<&'static ActiveBitmap> {
        self.sys_ring.as_ref().map(|sr| sr.active_bitmap())
    }

    #[inline]
    pub(super) fn unread_cqes(&self) -> u32 {
        self.sys_ring.as_ref().map_or(0, |sr| sr.unread_cqes())
    }

    #[inline]
    pub(super) fn owns_frame(&self, pa: PhysAddr) -> bool {
        self.sys_ring.as_ref().is_some_and(|sr| sr.owns_frame(pa))
    }
}

struct DoorbellTarget {
    target_domain_id: u32,
    target_vcore: u32,
    watch_idx: u32,
    watch_gen: u64,
    pending_signals: u64,
    /// Cached per-VCore fast-path handle for zero-`SCHED` `OP_DOORBELL_RING` delivery.
    target_fast: Option<Arc<VCoreFastState>>,
    /// Cached per-VCore scheduling handle for zero-`SCHED` wakeup of parked targets.
    target_sched: Option<Arc<VCoreSchedHandle>>,
}

#[inline]
fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Lightweight, bounded `#![no_std]` per-domain VMA allocator managing
/// `[AUTO_VA_BASE .. AUTO_VA_LIMIT)` with SplitMix64 ASLR guard-page spacing.
pub(super) struct VmaAllocator {
    /// Sorted, non-overlapping `(base, len)` page-aligned intervals.
    ranges: Vec<(u64, u64)>,
    cursor: u64,
    nonce: u64,
}

impl VmaAllocator {
    pub(super) fn new() -> Self {
        Self {
            ranges: Vec::new(),
            cursor: AUTO_VA_BASE,
            nonce: 0,
        }
    }

    fn find_gap(&self, start: u64, limit: u64, aligned_len: u64, align: u64) -> Option<u64> {
        let align_mask = align.saturating_sub(1);
        let align_up = |v: u64| -> Option<u64> {
            if align <= PAGE_SIZE as u64 {
                Some(v)
            } else {
                Some(v.checked_add(align_mask)? & !align_mask)
            }
        };
        let mut cand = align_up(start.max(AUTO_VA_BASE))?;
        for &(base, len) in &self.ranges {
            let end = base.saturating_add(len);
            if end <= cand {
                continue;
            }
            if let Some(cand_end) = cand.checked_add(aligned_len) {
                if cand_end <= base && cand_end <= limit {
                    return Some(cand);
                }
            } else {
                return None;
            }
            cand = align_up(end.max(cand))?;
            if cand >= limit {
                return None;
            }
        }
        let cand_end = cand.checked_add(aligned_len)?;
        if cand_end <= limit {
            Some(cand)
        } else {
            None
        }
    }

    pub(super) fn alloc_auto_va(&mut self, len: u64, entropy: u64) -> Result<u64, i64> {
        self.alloc_auto_va_aligned(len, PAGE_SIZE as u64, entropy)
    }

    pub(super) fn alloc_auto_va_aligned(
        &mut self,
        len: u64,
        align: u64,
        entropy: u64,
    ) -> Result<u64, i64> {
        if len == 0 || !align.is_power_of_two() || align < PAGE_SIZE as u64 {
            return Err(errno::ERR_INVAL);
        }
        let page_mask = (PAGE_SIZE - 1) as u64;
        let aligned_len = len
            .checked_add(page_mask)
            .ok_or(errno::ERR_INVAL)?
            & !page_mask;
        if aligned_len == 0 || aligned_len > (AUTO_VA_LIMIT - AUTO_VA_BASE) {
            return Err(errno::ERR_NOMEM);
        }
        if self.ranges.len() >= MAX_AUTO_VMAS {
            return Err(errno::ERR_NOMEM);
        }

        self.nonce = self.nonce.wrapping_add(1);
        let mix = splitmix64(
            entropy ^ crate::rng::next_u64() ^ self.nonce.wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        let gap_pages = (mix % 64) + 1; // 1..=64 guard pages
        let gap_bytes = gap_pages * (PAGE_SIZE as u64);

        let start_hint = self.cursor.saturating_add(gap_bytes);
        let chosen = if start_hint < AUTO_VA_LIMIT {
            self.find_gap(start_hint, AUTO_VA_LIMIT, aligned_len, align)
        } else {
            None
        }
        .or_else(|| {
            let wrap_hint = AUTO_VA_BASE.saturating_add(gap_bytes);
            if wrap_hint < AUTO_VA_LIMIT {
                self.find_gap(wrap_hint, AUTO_VA_LIMIT, aligned_len, align)
            } else {
                None
            }
        })
        .or_else(|| self.find_gap(AUTO_VA_BASE, AUTO_VA_LIMIT, aligned_len, align))
        .ok_or(errno::ERR_NOMEM)?;

        validate_user_va_range(chosen, aligned_len)?;
        let idx = self.ranges.partition_point(|&(b, _)| b < chosen);
        self.ranges.insert(idx, (chosen, aligned_len));
        let next = chosen.saturating_add(aligned_len);
        self.cursor = if next >= AUTO_VA_LIMIT {
            AUTO_VA_BASE
        } else {
            next
        };
        Ok(chosen)
    }

    /// Reserves any portion of a fixed-VA mapping `[va, va + len)` that intersects
    /// `[AUTO_VA_BASE, AUTO_VA_LIMIT)` so future `alloc_auto_va` calls never collide with it.
    pub(super) fn reserve_fixed_va(&mut self, va: u64, len: u64) -> Result<(), i64> {
        if len == 0 {
            return Ok(());
        }
        let page_mask = (PAGE_SIZE - 1) as u64;
        let va_start = va & !page_mask;
        let aligned_len = len.checked_add(page_mask).ok_or(errno::ERR_INVAL)? & !page_mask;
        let va_end = va_start.checked_add(aligned_len).ok_or(errno::ERR_INVAL)?;
        if va_end <= AUTO_VA_BASE || va_start >= AUTO_VA_LIMIT {
            return Ok(());
        }
        let clamped_start = va_start.max(AUTO_VA_BASE);
        let clamped_end = va_end.min(AUTO_VA_LIMIT);
        let clamped_len = clamped_end - clamped_start;
        for &(b, l) in &self.ranges {
            let e = b.saturating_add(l);
            if e <= clamped_start {
                continue;
            }
            if b >= clamped_end {
                break;
            }
            return Err(errno::ERR_BUSY);
        }
        if self.ranges.len() >= MAX_AUTO_VMAS {
            return Err(errno::ERR_NOMEM);
        }
        let idx = self.ranges.partition_point(|&(b, _)| b < clamped_start);
        self.ranges.insert(idx, (clamped_start, clamped_len));
        Ok(())
    }

    pub(super) fn free_auto_va(&mut self, va: u64, len: u64) {
        if len == 0 {
            return;
        }
        let page_mask = (PAGE_SIZE - 1) as u64;
        let va_start = va & !page_mask;
        let aligned_len = len.saturating_add(page_mask) & !page_mask;
        let va_end = va_start.saturating_add(aligned_len);
        if va_end <= AUTO_VA_BASE || va_start >= AUTO_VA_LIMIT {
            return;
        }

        let mut i = 0usize;
        while i < self.ranges.len() {
            let (b, l) = self.ranges[i];
            let e = b.saturating_add(l);
            if e <= va_start {
                i += 1;
                continue;
            }
            if b >= va_end {
                break;
            }
            if va_start <= b && va_end >= e {
                // Full removal.
                self.ranges.remove(i);
            } else if va_start <= b && va_end < e {
                // Trim left.
                self.ranges[i] = (va_end, e - va_end);
                i += 1;
            } else if va_start > b && va_end >= e {
                // Trim right.
                self.ranges[i] = (b, va_start - b);
                i += 1;
            } else {
                // Split middle into left and right intervals.
                self.ranges[i] = (b, va_start - b);
                if self.ranges.len() < MAX_AUTO_VMAS {
                    self.ranges.insert(i + 1, (va_end, e - va_end));
                }
                break;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WaitSource {
    None,
    Doorbell(usize),
    Irq(u32),
    CapEndpoint(u64),
    SystemRing,
    SelfConsole,
    OtherDomain(u32),
}

#[derive(Clone, Copy)]
pub(super) struct PendingWaitAny {
    pub(super) user_data: u64,
    pub(super) caps: [CapId; 3],
    pub(super) sources: [WaitSource; 3],
    pub(super) deadline_ns: u64,
}

#[derive(Clone, Copy)]
struct RingTapState {
    tap_domain_id: u32,
    tap_base_va: u64,
    tap_up_cons_pa: PhysAddr,
    tap_dn_prod_pa: PhysAddr,
    resync_mode: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct PeerRingMapping {
    pub(super) domain_id: u32,
    pub(super) ring_va: u64,
    pub(super) slab_va: u64,
}

struct PeerRingPair {
    endpoint_id: u64,
    peer_prod_pa: PhysAddr,
    peer_cons_pa: PhysAddr,
    slab_pa: PhysAddr,
    slab_meta: BufferSlabMeta,
    owner_quota: QuotaId,
    charged_bytes: u64,
    producer_domain_id: Option<u32>,
    consumer_domain_id: Option<u32>,
    producer_ring_va: u64,
    producer_slab_va: u64,
    consumer_ring_va: u64,
    consumer_slab_va: u64,
    mappings: Vec<PeerRingMapping>,
    db_to_consumer: usize,
    db_to_producer: usize,
    tap: Option<RingTapState>,
}

struct Domain {
    id: u32,
    trust_tier: TrustTier,
    pub(super) priv_caps: u64,
    quota_id: QuotaId,
    /// Immutable hardware activation token (`root_phys` + `asid`) for lock-free scheduling & shootdowns.
    vspace_token: VSpaceToken,
    /// Level 2 per-domain lock protecting `VSpace`, `anon_ranges`, `vma`, `owned_frames`, and `futex_waiters`.
    mem: Arc<DomainMemLock>,
    cspace: CSpace,
    vcores: Vec<VCoreSlot>,
    boot_module_frames: Vec<PhysAddr>,
    boot_pa: PhysAddr,
    page_tables_freed: bool,
    telemetry_pa: PhysAddr,
    flight_pa: PhysAddr,
    observer_maps: Vec<(u32, u64)>,
    /// Page count of the domain's bootstrap slab for system telemetry (zeroed on revocation).
    slab_pages_for_telem: u64,
    sqpoll_enabled: bool,
    last_nop_user_data: u64,
    entry_va: u64,
    last_fault_pc: u64,
    last_fault_far: u64,
    last_fault_esr: u64,
    /// Pending un-paged page fault `(vcore_idx, far, pc, is_write, is_exec)` captured if a
    /// freshly started child faults before its supervisor finishes `OP_PAGER_REGISTER`.
    last_page_fault: Option<(usize, u64, u64, bool, bool)>,
    pager_domain_id: Option<u32>,
    pager_cookie: u64,
    syscall_trap_supervisor: Option<usize>,
    syscall_trap_frame_pa: u64,
    stack_top_va: u64,
}

impl Domain {
    #[inline]
    pub(super) fn has_priv(&self, cap_bit: u64) -> bool {
        self.trust_tier <= TrustTier::System && (self.priv_caps & cap_bit) == cap_bit
    }

    #[inline]
    pub(super) fn futex_waiter_count(&self) -> u32 {
        self.mem.futex_waiter_count()
    }

    #[inline]
    fn is_dead(&self) -> bool {
        self.vcores.iter().all(|v| v.state() == VCoreState::Dead)
    }

    #[inline]
    fn any_vcore_running(&self) -> bool {
        self.vcores.iter().any(|v| v.running_on().is_some())
    }

    /// Resolves a target `vcore_idx` to a live VCore with a `VCoreSysRing`, falling back to `0`.
    #[inline]
    pub(super) fn resolve_live_vcore(&self, target_vcore: usize) -> usize {
        if target_vcore < self.vcores.len()
            && self.vcores[target_vcore].state() != VCoreState::Dead
            && self.vcores[target_vcore].sys_ring.is_some()
        {
            target_vcore
        } else {
            0
        }
    }

    #[inline]
    pub(super) fn has_any_pending_wait_any(&self) -> bool {
        self.vcores.iter().any(|vc| vc.has_pending_wait_any())
    }

    #[inline]
    fn telemetry(&self) -> &'static DomainTelemetry {
        unsafe { &*(frame::phys_to_virt(self.telemetry_pa) as *const DomainTelemetry) }
    }

    #[inline]
    fn flight_page(&self) -> &'static FlightRecorderPage {
        unsafe { &*(frame::phys_to_virt(self.flight_pa) as *const FlightRecorderPage) }
    }

    fn inspect_state(&self) -> i64 {
        let mut any_runnable = false;
        let mut any_parked = false;
        let mut any_faulted = false;
        for v in &self.vcores {
            match v.state() {
                VCoreState::Runnable => any_runnable = true,
                VCoreState::Created | VCoreState::Parked { .. } | VCoreState::SyscallTrapped => {
                    any_parked = true
                }
                VCoreState::Faulted | VCoreState::FrozenFault { .. } => any_faulted = true,
                VCoreState::Dead => {}
            }
        }
        if any_runnable {
            DOMAIN_STATE_RUNNING
        } else if any_parked {
            DOMAIN_STATE_PARKED
        } else if any_faulted {
            DOMAIN_STATE_FAULTED
        } else {
            DOMAIN_STATE_EXITED
        }
    }
}

/// Zero-`SCHED` idle-first SMP runqueue placement for an unowned runnable [`VCoreSchedHandle`].
///
/// Lock order: Level 2 (`handle.lock()`) -> Level 3 (`CPU_RUNQUEUES[target_cpu].lock()`).
/// 1. Prefer `st.last_cpu` ONLY when that core is currently idle (warm L1/L2 cache hit).
/// 2. Otherwise pick any other idle online non-SQPOLL CPU via round-robin spread so waking
///    services never pile onto a busy CPU 0 while sibling cores sit idle.
/// 3. If all CPUs are busy, prefer a core running a lower-priority tier (so `System` can
///    preempt noisy `User`/`Untrusted` VCores immediately), breaking ties by lowest load.
fn enqueue_slot_runnable(handle: &Arc<VCoreSchedHandle>) -> Option<u32> {
    static NEXT_PLACE_CPU: core::sync::atomic::AtomicU32 =
        core::sync::atomic::AtomicU32::new(0);

    let mut st = handle.lock();
    if st.dead
        || st.state != VCoreState::Runnable
        || st.running_on.is_some()
        || st.queued_on.is_some()
        || handle.dom_mem.is_dead()
    {
        return None;
    }
    let wake_tier = handle.tier;
    let last_cpu = st.last_cpu;
    let online = (crate::arch::online_cpu_count() as usize).clamp(1, MAX_CPUS);
    let sqpoll_active = scheduler::sqpoll_mode_active();
    let me = (crate::arch::current_cpu().cpu_id as usize).min(MAX_CPUS - 1);

    let is_eligible_cpu = |c: usize| -> bool { !(sqpoll_active && c == 1 && online > 1) };
    let is_idle_cpu = |c: usize| -> bool {
        is_eligible_cpu(c)
            && CORE_STATES[c].running_domain.load(Ordering::Acquire) == CORE_IDLE_DOMAIN
            && CORE_STATES[c].local_runnable_hint.load(Ordering::Acquire) == 0
    };

    let target_cpu = if let Some(pref) = last_cpu
        && (pref as usize) < online
        && is_idle_cpu(pref as usize)
        && !(online > 1 && pref as usize == me)
    {
        pref as usize
    } else {
        // Round-robin search for an idle CPU (preferring a remote core over `me`).
        let start = (NEXT_PLACE_CPU.fetch_add(1, Ordering::Relaxed) as usize) % online;
        let mut idle_pick: Option<usize> = None;
        let mut self_idle: Option<usize> = None;
        for step in 0..online {
            let c = (start + step) % online;
            if is_idle_cpu(c) {
                if online > 1 && c == me {
                    self_idle = Some(c);
                } else {
                    idle_pick = Some(c);
                    break;
                }
            }
        }
        if let Some(c) = idle_pick.or(self_idle) {
            c
        } else {
            // All CPUs busy: pick least-loaded core, preferring a core currently executing
            // a lower-priority tier when a higher-priority VCore (`Kernel`/`System`) wakes.
            let mut best_c = 0usize;
            let mut best_score = usize::MAX;
            for step in 0..online {
                let c = (start + step) % online;
                if !is_eligible_cpu(c) {
                    continue;
                }
                let qlen = CORE_STATES[c].local_runnable_hint.load(Ordering::Acquire) as usize;
                let run_tier = CORE_STATES[c].running_tier_opt();
                let tier_pen = match run_tier {
                    Some(rt) if (wake_tier as u8) < (rt as u8) => 0usize,
                    Some(_) => 2usize,
                    None => 0usize,
                };
                let self_pen = usize::from(online > 1 && c == me);
                let score = (qlen << 2) + (tier_pen << 1) + self_pen;
                if score < best_score {
                    best_score = score;
                    best_c = c;
                }
            }
            best_c
        }
    };

    {
        let mut q = CPU_RUNQUEUES[target_cpu].lock();
        q.entries.push_back(Arc::clone(handle));
        CORE_STATES[target_cpu]
            .local_runnable_hint
            .store(q.entries.len() as u32, Ordering::Release);
        GLOBAL_RUNNABLE_COUNT.fetch_add(1, Ordering::AcqRel);
    }
    st.queued_on = Some(target_cpu);
    drop(st);
    SCHED_WAKE_SEQ.fetch_add(1, Ordering::Release);
    Some(target_cpu as u32)
}

/// Zero-`SCHED` enqueue + idle-core wakeup + priority-tier preemption IPI for a [`VCoreSchedHandle`].
#[inline]
fn enqueue_and_wake_slot(handle: &Arc<VCoreSchedHandle>) {
    let wake_tier = handle.tier;
    if let Some(target_cpu) = enqueue_slot_runnable(handle) {
        fence(Ordering::SeqCst);
        let me = crate::arch::current_cpu().cpu_id;
        let woke_idle = nudge_idle_scheduler_core_prefer_if_sleeping(me, Some(target_cpu));
        if !woke_idle && wake_tier <= TrustTier::System {
            // All cores busy: preempt a core running a lower-priority tier immediately so
            // noisy User/Untrusted loops cannot add latency to System services.
            let online = (crate::arch::online_cpu_count() as usize).clamp(1, MAX_CPUS);
            let sqpoll_active = scheduler::sqpoll_mode_active();
            let mut victim: Option<usize> = None;
            let t = target_cpu as usize;
            if t < online
                && t != me as usize
                && !(sqpoll_active && t == 1 && online > 1)
                && CORE_STATES[t]
                    .running_tier_opt()
                    .is_some_and(|rt| (wake_tier as u8) < (rt as u8))
            {
                victim = Some(t);
            } else {
                for c in 0..online {
                    if c == me as usize || (sqpoll_active && c == 1 && online > 1) {
                        continue;
                    }
                    if CORE_STATES[c]
                        .running_tier_opt()
                        .is_some_and(|rt| (wake_tier as u8) < (rt as u8))
                    {
                        victim = Some(c);
                        break;
                    }
                }
            }
            if let Some(vcpu) = victim {
                CORE_STATES[vcpu].need_resched.store(true, Ordering::Release);
                fence(Ordering::SeqCst);
                crate::arch::send_ipi(vcpu as u32);
            } else if (me as usize) < MAX_CPUS
                && CORE_STATES[me as usize]
                    .running_tier_opt()
                    .is_some_and(|rt| (wake_tier as u8) < (rt as u8))
            {
                CORE_STATES[me as usize]
                    .need_resched
                    .store(true, Ordering::Release);
            }
        }
    }
}

/// Zero-`SCHED` removal of `handle` from whichever CPU runqueue currently holds it (if any).
///
/// Lock order: Level 2 (`handle.lock()`) -> Level 3 (`CPU_RUNQUEUES[c].lock()`).
fn remove_slot_from_runqueue(handle: &Arc<VCoreSchedHandle>) {
    let mut st = handle.lock();
    let Some(c) = st.queued_on.take() else {
        return;
    };
    let mut q = CPU_RUNQUEUES[c].lock();
    if let Some(pos) = q.entries.iter().position(|e| Arc::ptr_eq(e, handle)) {
        q.entries.remove(pos);
        CORE_STATES[c]
            .local_runnable_hint
            .store(q.entries.len() as u32, Ordering::Release);
        decrement_global_runnable(1);
    }
}

/// Zero-`SCHED` migration of runnable VCores off Core 1 when Core 1 switches to `SQPOLL`.
fn migrate_sqpoll_cpu_runqueue_lockfree() {
    if MAX_CPUS <= 1 || CORE_STATES[1].local_runnable_hint.load(Ordering::Acquire) == 0 {
        return;
    }
    let drained: Vec<Arc<VCoreSchedHandle>> = {
        let mut q = CPU_RUNQUEUES[1].lock();
        if q.entries.is_empty() {
            return;
        }
        let count = q.entries.len() as u32;
        let items: Vec<Arc<VCoreSchedHandle>> = q.entries.drain(..).collect();
        CORE_STATES[1]
            .local_runnable_hint
            .store(0, Ordering::Release);
        decrement_global_runnable(count);
        items
    };
    for h in drained {
        {
            let mut st = h.lock();
            if st.queued_on == Some(1) {
                st.queued_on = None;
            }
        }
        enqueue_and_wake_slot(&h);
    }
}

/// Zero-`SCHED` wakeup of a `Parked` [`VCoreSchedHandle`].
///
/// Lock order: Level 2 (`handle.lock()`) -> drop -> `enqueue_and_wake_slot` (L2 -> L3).
/// Safe to invoke concurrently from `OP_DOORBELL_RING`, `OP_FUTEX(WAKE)`, or `SCHED`-held paths.
#[inline]
fn wake_vcore_sched_if_parked(handle: &Arc<VCoreSchedHandle>) -> bool {
    let (woke, need_enqueue) = {
        let mut st = handle.lock();
        if !st.dead && !handle.dom_mem.is_dead() && matches!(st.state, VCoreState::Parked { .. }) {
            st.state = VCoreState::Runnable;
            if let Some(ref vf) = handle.vcore_fast {
                vf.state.store(VCORE_FAST_RUNNABLE, Ordering::SeqCst);
            }
            (true, st.running_on.is_none() && st.queued_on.is_none())
        } else {
            (false, false)
        }
    };
    if woke {
        if let Some(meta) = domain_meta(handle.dom_id) {
            meta.state
                .store(DOMAIN_STATE_RUNNING as u8, Ordering::Release);
        }
        if need_enqueue {
            enqueue_and_wake_slot(handle);
        }
    }
    woke
}

/// Zero-`SCHED` completion of pure `WaitSource::SystemRing` `OP_WAIT_ANY` registrations on
/// `handle` after a CQE (e.g. doorbell watch CQE) has been flushed to its `SystemRing`.
///
/// Returns `true` if all pending `OP_WAIT_ANY` registrations on `handle` were satisfied (or none
/// remained); returns `false` if a complex wait (e.g. `Irq`, `Doorbell`, `OtherDomain`) remains
/// and requires Level 1 `SCHED` evaluation.
fn complete_system_ring_wait_any_lockfree(handle: &Arc<VCoreSchedHandle>) -> bool {
    let Some(ref vf) = handle.vcore_fast else {
        return true;
    };
    let mut completed: [Cqe; MAX_PENDING_WAIT_ANY] = [Cqe::default(); MAX_PENDING_WAIT_ANY];
    let mut comp_count = 0usize;
    let remaining: usize;
    {
        let mut st = handle.lock();
        if st.dead || st.pending_wait_any.is_empty() {
            return true;
        }
        if vf.unread_cqes() == 0 {
            return false;
        }
        let mut i = 0usize;
        while i < st.pending_wait_any.len() {
            let w = st.pending_wait_any[i];
            let pure_sysring = w
                .sources
                .iter()
                .all(|s| matches!(s, WaitSource::None | WaitSource::SystemRing));
            if pure_sysring {
                let mut mask = 0u32;
                for (si, &src) in w.sources.iter().enumerate() {
                    if src == WaitSource::SystemRing {
                        mask |= 1u32 << si;
                    }
                }
                if mask != 0 && comp_count < MAX_PENDING_WAIT_ANY {
                    st.pending_wait_any.remove(i);
                    completed[comp_count] = Cqe::simple(w.user_data, mask as i64, 0);
                    comp_count += 1;
                    continue;
                }
            }
            i += 1;
        }
        remaining = st.pending_wait_any.len();
        if comp_count > 0 {
            GLOBAL_PENDING_WAIT_ANY_COUNT.fetch_sub(comp_count as u32, Ordering::AcqRel);
            vf.pending_wait_any_count
                .store(remaining as u32, Ordering::Release);
        }
    }
    if comp_count > 0 {
        let mut ring = vf.lock_ring();
        for cqe in &completed[..comp_count] {
            let _ = ring.consumer.push_cqe(*cqe);
        }
        ring.consumer.flush_cq();
    }
    remaining == 0
}

struct KernelRuntime {
    qsbr: QsbrEngine<MAX_CPUS>,
    cdt: Cdt,
    escrow: EscrowTable,
    dag: DagWatchdog,
    dma_drain: DmaDrainManager,
    /// Earliest pending DMA drain expiration deadline (`u64::MAX` when `dma_drain` is empty).
    earliest_dma_drain_deadline_ns: u64,
    /// Earliest pending escrow grant TTL deadline (`u64::MAX` when `escrow` is empty).
    earliest_escrow_expiry_ns: u64,
    /// Set whenever a timer/waiter/domain is removed or expired so `sync_sched_fastpath_state`
    /// only rescans `domains` when hints actually need recomputation (O(1) on syscall hot paths).
    sched_hints_dirty: bool,
    /// Last monotonic timestamp when `refresh_system_telemetry` scanned domain stats.
    last_telemetry_ns: u64,
    /// Active IOMMU page mappings (tracked with backing `MemoryObject` ID for DMA pinning).
    iommu_mappings: Vec<IommuMapping>,
    /// Mapping from `iommu_dom_id` -> enumerated PCIe `dev_idx` (for forced FLR on drain timeout).
    iommu_devices: Vec<(u32, usize)>,
    /// Revoked IOMMU domains awaiting final hardware reclamation once all active DMA drains unmap.
    revoked_iommu_domains: Vec<u32>,
    memory_objects: Vec<MemoryObject>,
    next_mem_id: u64,
    irq_watches: Vec<IrqWatch>,
    pending_irqs: Vec<u32>,
    console_rx_buf: VecDeque<u8>,
    /// Domain ID that currently owns direct EL0/U-mode MMIO access to the console UART
    /// via `OP_PLATFORM_MMIO_MAP` (e.g. `tty-svc` on AArch64 PL011 / RISC-V NS16550A).
    /// While `Some`, the kernel must never drain hardware UART RX behind userspace's back.
    console_uart_mmio_owner: Option<u32>,
    domains: Vec<Domain>,
    next_domain_id: u32,
    next_asid: u16,
    modules: Vec<&'static LimineFile>,
    /// Tracks `(domain_idx, vcore_idx)` currently inside `drain_system_sq` so self-targeted
    /// `push_system_cqe_vcore_inner` never rewinds ring cursors or re-registers SQPOLL mid-batch.
    active_sq_drain: Option<(usize, usize)>,
}

// All raw HHDM ring pointers and static Limine module refs inside `KernelRuntime` refer
// to globally mapped kernel memory synchronized exclusively by the `SCHED` `IrqSpinLock`.
unsafe impl Send for KernelRuntime {}

impl KernelRuntime {
    fn new(root_quota_bytes: u64) -> (Self, QuotaId) {
        let root_quota = QUOTAS.lock().create_root(root_quota_bytes);
        let qsbr = QsbrEngine::<MAX_CPUS>::new();
        let online = crate::arch::online_cpu_count().min(MAX_CPUS as u32);
        for c in 0..online {
            qsbr.cpu_online(c as usize);
        }
        GLOBAL_QSBR_EPOCH.store(qsbr.global_epoch(), Ordering::Release);

        let mut modules = Vec::new();
        if let Some(resp) = boot::MODULES_REQUEST.response() {
            for file in resp.modules() {
                modules.push(file);
            }
        }

        (
            Self {
                qsbr,
                cdt: Cdt::new(),
                escrow: EscrowTable::default(),
                dag: DagWatchdog::new(),
                dma_drain: DmaDrainManager::new(),
                earliest_dma_drain_deadline_ns: u64::MAX,
                earliest_escrow_expiry_ns: u64::MAX,
                sched_hints_dirty: true,
                last_telemetry_ns: 0,
                iommu_mappings: Vec::new(),
                iommu_devices: Vec::new(),
                revoked_iommu_domains: Vec::new(),
                memory_objects: Vec::new(),
                next_mem_id: 1,
                irq_watches: Vec::new(),
                pending_irqs: Vec::new(),
                console_rx_buf: VecDeque::new(),
                console_uart_mmio_owner: None,
                domains: Vec::new(),
                next_domain_id: 1,
                next_asid: 1,
                modules,
                active_sq_drain: None,
            },
            root_quota,
        )
    }

    /// Issues a domain-targeted TLB shootdown for `(dom_id, asid)`:
    /// - Always invalidates the local CPU's TLB for `asid`.
    /// - Computes `target_mask` by scanning `0..online_cpus` and setting bit `c` ONLY if
    ///   `c != me_cpu && CORE_STATES[c].running_domain.load(Ordering::Acquire) == dom_id`.
    /// - Sends ZERO cross-CPU shootdown IPIs when `target_mask == 0`.
    #[inline]
    pub(super) fn shootdown_domain_tlb(&self, dom_id: u32, asid: u16) {
        let me_cpu = crate::arch::current_cpu().cpu_id as usize;
        let online = (crate::arch::online_cpu_count() as usize).min(MAX_CPUS);
        let mut target_mask = 0u64;
        for c in 0..online {
            if c != me_cpu && CORE_STATES[c].running_domain.load(Ordering::Acquire) == dom_id {
                target_mask |= 1u64 << c;
            }
        }
        crate::arch::tlb_shootdown_asid_mask(asid, target_mask);
    }

    /// Enqueues an unowned runnable `(dom_idx, vcore_idx)` using idle-first SMP placement.
    pub(super) fn enqueue_runnable(&mut self, dom_idx: usize, vcore_idx: usize) -> Option<u32> {
        if dom_idx >= self.domains.len()
            || self.domains[dom_idx].is_dead()
            || vcore_idx >= self.domains[dom_idx].vcores.len()
        {
            return None;
        }
        let handle = Arc::clone(&self.domains[dom_idx].vcores[vcore_idx].sched);
        enqueue_slot_runnable(&handle)
    }

    /// Enqueues `(dom_idx, vcore_idx)` onto an idle or least-loaded CPU runqueue, wakes an
    /// idle scheduler core if available, and immediately preempts a lower-priority running
    /// VCore (`User`/`Untrusted`) via IPI when a higher-priority (`Kernel`/`System`) VCore
    /// wakes while all cores are busy.
    #[inline]
    pub(super) fn enqueue_and_wake(&mut self, dom_idx: usize, vcore_idx: usize) {
        if dom_idx >= self.domains.len()
            || self.domains[dom_idx].is_dead()
            || vcore_idx >= self.domains[dom_idx].vcores.len()
        {
            return;
        }
        let handle = Arc::clone(&self.domains[dom_idx].vcores[vcore_idx].sched);
        enqueue_and_wake_slot(&handle);
    }

    /// Removes `(dom_idx, vcore_idx)` from whichever CPU runqueue currently holds it (if any)
    /// and updates `local_runnable_hint` / `GLOBAL_RUNNABLE_COUNT` atomically.
    pub(super) fn remove_from_runqueue(&mut self, dom_idx: usize, vcore_idx: usize) {
        if dom_idx >= self.domains.len() || vcore_idx >= self.domains[dom_idx].vcores.len() {
            return;
        }
        let handle = Arc::clone(&self.domains[dom_idx].vcores[vcore_idx].sched);
        remove_slot_from_runqueue(&handle);
    }

    /// Migrates any runnable VCores queued on Core 1 to non-SQPOLL CPUs when Core 1
    /// transitions into dedicated `SQPOLL` mode.
    pub(super) fn migrate_sqpoll_cpu_runqueue(&mut self) {
        migrate_sqpoll_cpu_runqueue_lockfree();
    }

    #[inline]
    pub(super) fn sync_domain_meta(&self, dom_idx: usize) {
        let dom = &self.domains[dom_idx];
        if let Some(meta) = domain_meta(dom.id) {
            meta.state
                .store(dom.inspect_state() as u8, Ordering::Release);
        }
    }

    /// Wakes ONLY `vcores[vcore_idx]` if it is currently `Parked`, preferring its `last_cpu`.
    #[inline]
    pub(super) fn wake_vcore_if_parked(&mut self, target_idx: usize, vcore_idx: usize) -> bool {
        let (handle, had_deadline) = match self.domains[target_idx].vcores.get(vcore_idx) {
            Some(vc) => {
                let st = vc.lock_sched();
                match st.state {
                    VCoreState::Parked { deadline_ns, .. } => {
                        (Arc::clone(&vc.sched), deadline_ns > 0)
                    }
                    _ => return false,
                }
            }
            None => return false,
        };
        if !wake_vcore_sched_if_parked(&handle) {
            return false;
        }
        if had_deadline {
            self.sched_hints_dirty = true;
        }
        self.sync_domain_meta(target_idx);
        true
    }

    /// Reclaims a secondary VCore's dedicated 3-page `SystemRing` + `ActiveBitmap` region
    /// (unmapping from `VSpace`, freeing auto-VA, shooting down TLB, retiring frames via QSBR,
    /// and refunding its 3-page quota charge). Safe to call multiple times (idempotent).
    pub(super) fn reclaim_vcore_sysring(&mut self, dom_idx: usize, vcore_idx: usize) {
        if vcore_idx == 0 || vcore_idx >= self.domains[dom_idx].vcores.len() {
            return;
        }
        let Some(sr) = self.domains[dom_idx].vcores[vcore_idx].sys_ring.take() else {
            return;
        };
        sr.state.store(VCORE_FAST_DEAD, Ordering::SeqCst);
        let qid = self.domains[dom_idx].quota_id;
        let dom_id = self.domains[dom_idx].id;
        let asid = self.domains[dom_idx].vspace_token.asid;
        let did_unmap = {
            let mut mem = self.domains[dom_idx].mem.lock();
            if !mem.page_tables_freed {
                mem.vspace.unmap_range(sr.base_va, 3);
                mem.vma.free_auto_va(sr.base_va, (3 * PAGE_SIZE) as u64);
                true
            } else {
                false
            }
        };
        if did_unmap {
            self.shootdown_domain_tlb(dom_id, asid);
        }
        self.qsbr.retire(RetiredItem::QuarantinedFrame {
            phys: sr.prod_pa.0,
            pages: 1,
        });
        self.qsbr.retire(RetiredItem::QuarantinedFrame {
            phys: sr.cons_pa.0,
            pages: 1,
        });
        self.qsbr.retire(RetiredItem::QuarantinedFrame {
            phys: sr.bitmap_pa.0,
            pages: 1,
        });
        QUOTAS.lock().refund(qid, (3 * PAGE_SIZE) as u64);
        self.sync_domain_quota_telemetry(dom_idx);
        self.advance_qsbr_epoch();
        self.sync_remote_quiescent_states();
        self.drain_qsbr_reclaimable();
    }

    /// Marks `vcores[vcore_idx]` dead, clears its pending waits/timers/futexes, IPIs any
    /// running CPU, and immediately reclaims its secondary `sys_ring` if not currently running.
    pub(super) fn kill_vcore(&mut self, tidx: usize, vidx: usize, cap_revoked: bool) {
        if vidx >= self.domains[tidx].vcores.len() {
            return;
        }
        let me_cpu = crate::arch::current_cpu().cpu_id;
        let had_other_domain_wait = self.domains[tidx].vcores[vidx]
            .lock_sched()
            .pending_wait_any
            .iter()
            .any(|w| w.sources.iter().any(|s| matches!(s, WaitSource::OtherDomain(_))));
        // Mark `Dead` BEFORE removing from `CPU_RUNQUEUES` and inspecting `running_on` so no
        // lock-free `pick_next_vcore_lockfree` on another CPU can claim this VCore concurrently.
        let running_on = {
            let vc = &mut self.domains[tidx].vcores[vidx];
            vc.set_state(VCoreState::Dead);
            if cap_revoked {
                vc.cap_revoked = true;
            }
            vc.clear_wait_any();
            vc.set_timer_deadline(None);
            vc.running_on()
        };
        self.remove_from_runqueue(tidx, vidx);
        self.sched_hints_dirty = true;
        if self.domains[tidx].futex_waiter_count() > 0 {
            let mut mem = self.domains[tidx].mem.lock();
            mem.futex_waiters.retain(|w| w.vcore_idx != vidx);
            let rem = mem.futex_waiters.len();
            drop(mem);
            self.domains[tidx].mem.sync_futex_waiter_count(rem);
        }
        if had_other_domain_wait {
            self.refresh_domain_wait_any_dag(tidx);
        }
        if let Some(cpu) = running_on {
            if (cpu as usize) < MAX_CPUS {
                CORE_STATES[cpu as usize]
                    .need_resched
                    .store(true, Ordering::Release);
            }
            if cpu != me_cpu {
                crate::arch::send_ipi(cpu);
            }
        } else if vidx >= 1 {
            self.reclaim_vcore_sysring(tidx, vidx);
        }
        self.sync_domain_meta(tidx);
    }

    /// Publishes lock-free scheduling hints (`PENDING_WAIT_DEADLINES`,
    /// `HAS_CONSOLE_WAITERS`, `PENDING_QSBR_RECLAIM`) from authoritative `SCHED`-protected
    /// state. Only rescans `self.domains` when `self.sched_hints_dirty` is set (deadline/waiter
    /// expired or removed), keeping normal syscall traps strictly O(1).
    pub(super) fn sync_sched_fastpath_state(&mut self, allow_wake_idle: bool) {
        if self.sched_hints_dirty {
            self.sched_hints_dirty = false;
            let mut earliest_deadline: u64 = u64::MAX;
            let mut has_console_waiters = false;

            if !self.dma_drain.is_empty() {
                earliest_deadline = earliest_deadline.min(self.earliest_dma_drain_deadline_ns);
            }
            if !self.escrow.is_empty() {
                earliest_deadline = earliest_deadline.min(self.earliest_escrow_expiry_ns);
            }

            let console_owned_by_user = self.console_uart_mmio_owner.is_some();
            for dom in &self.domains {
                if dom.is_dead() {
                    continue;
                }
                if dom.futex_waiter_count() > 0 {
                    let mem = dom.mem.lock();
                    for fw in &mem.futex_waiters {
                        if fw.deadline_ns > 0 {
                            earliest_deadline = earliest_deadline.min(fw.deadline_ns);
                        }
                    }
                }
                for (vidx, vc) in dom.vcores.iter().enumerate() {
                    let st = vc.lock_sched();
                    if let Some((dl, _)) = st.timer_deadline_ns {
                        earliest_deadline = earliest_deadline.min(dl);
                    }
                    for w in &st.pending_wait_any {
                        if w.deadline_ns > 0 {
                            earliest_deadline = earliest_deadline.min(w.deadline_ns);
                        }
                        if !console_owned_by_user
                            && dom.trust_tier <= TrustTier::System
                            && w.sources.iter().any(|s| {
                                matches!(s, WaitSource::SelfConsole)
                                    || (vidx == 0 && matches!(s, WaitSource::SystemRing))
                            })
                        {
                            has_console_waiters = true;
                        }
                    }
                    if let VCoreState::Parked { deadline_ns, .. } = st.state {
                        if deadline_ns > 0 {
                            earliest_deadline = earliest_deadline.min(deadline_ns);
                        }
                    }
                }
            }

            if PENDING_WAIT_DEADLINES.load(Ordering::Relaxed) != earliest_deadline {
                PENDING_WAIT_DEADLINES.store(earliest_deadline, Ordering::Release);
            }
            if HAS_CONSOLE_WAITERS.load(Ordering::Relaxed) != has_console_waiters {
                HAS_CONSOLE_WAITERS.store(has_console_waiters, Ordering::Release);
            }
        }

        let global_runnable = GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire);
        let pending_qsbr = self.qsbr.pending_count() > 0;
        if PENDING_QSBR_RECLAIM.load(Ordering::Relaxed) != pending_qsbr {
            PENDING_QSBR_RECLAIM.store(pending_qsbr, Ordering::Release);
        }

        if allow_wake_idle && global_runnable > 0 {
            fence(Ordering::SeqCst);
            let _ = nudge_idle_scheduler_core_if_sleeping(crate::arch::current_cpu().cpu_id);
        }
    }

    #[inline]
    fn advance_qsbr_epoch(&self) {
        let _ = self.qsbr.advance_epoch();
        GLOBAL_QSBR_EPOCH.store(self.qsbr.global_epoch(), Ordering::Release);
    }

    fn sync_remote_quiescent_states(&self) {
        let cur_epoch = self.qsbr.global_epoch();
        let mask = self.qsbr.online_cpu_mask();
        let idle_mask = IDLE_SCHED_CORES.load(Ordering::Acquire);
        let me = crate::arch::current_cpu().cpu_id as usize;
        for c in 0..MAX_CPUS {
            if (mask & (1u64 << c)) != 0
                && (c == me
                    || (idle_mask & (1u64 << c)) != 0
                    || (c == 1 && SQPOLL_SLEEPING.load(Ordering::Acquire))
                    || CORE_STATES[c].quiescent_epoch.load(Ordering::Acquire) >= cur_epoch)
            {
                self.qsbr.quiescent_state(c);
            }
        }
    }

    fn is_frame_still_owned(&self, pa: PhysAddr) -> bool {
        if self.iommu_mappings.iter().any(|m| m.phys == pa.0) {
            return true;
        }
        if self.memory_objects.iter().any(|m| m.pages.contains(&pa)) {
            return true;
        }
        if STANDALONE_SLAB_PAGES.load(Ordering::Acquire) > 0 && IPC_STATE.lock().owns_slab_frame(pa)
        {
            return true;
        }
        if PEER_RING_COUNT.load(Ordering::Acquire) > 0 && IPC_STATE.lock().owns_peer_ring_frame(pa)
        {
            return true;
        }
        if self.domains.iter().any(|d| {
            !d.is_dead()
                && (d.boot_module_frames.contains(&pa)
                    || d.vcores.iter().skip(1).any(|vc| vc.owns_frame(pa))
                    || d.mem.lock().owned_frames.contains(&pa))
        }) {
            return true;
        }
        false
    }

    pub(super) fn unmap_memory_object_mappings(&mut self, mappings: &[MemMapping]) -> bool {
        let mut unmapped_any = false;
        let mut affected: Vec<(u32, u16)> = Vec::new();
        for m in mappings {
            if let Some(didx) = self.find_domain_idx(m.domain_id) {
                if self.domains[didx].is_dead() && !self.domains[didx].any_vcore_running() {
                    continue;
                }
                let asid = self.domains[didx].vspace_token.asid;
                {
                    let mut mem = self.domains[didx].mem.lock();
                    if !mem.page_tables_freed {
                        mem.vspace.unmap_range(m.va, m.pages);
                        mem.vma.free_auto_va(m.va, (m.pages * PAGE_SIZE) as u64);
                    }
                }
                if !affected.contains(&(m.domain_id, asid)) {
                    affected.push((m.domain_id, asid));
                }
                unmapped_any = true;
            }
        }
        for (dom_id, asid) in affected {
            self.shootdown_domain_tlb(dom_id, asid);
        }
        unmapped_any
    }

    /// Safely unmaps any pages of a revoked [`PeerRingPair`] that are still mapped across all
    /// tracked mappings, invalidates any domain's guarded `DomainMemState::slab_pa` referencing
    /// this ring's slab, shoots down TLBs, retires physical frames to QSBR, and refunds quota.
    pub(super) fn teardown_peer_ring_by_endpoint(&mut self, ep_id: u64) {
        let Some(ring) = IPC_STATE.lock().remove_peer_ring_by_endpoint(ep_id) else {
            return;
        };
        let slab_pages = (ring.slab_meta.total_bytes() as usize + PAGE_SIZE - 1) / PAGE_SIZE;

        // Immediately invalidate any DomainMemState.slab_pa referencing this peer ring's slab
        // under Level 2 DomainMemLock BEFORE retiring ring.slab_pa to QSBR.
        for dom in &mut self.domains {
            let mut invalidated = false;
            {
                let mut mem = dom.mem.lock();
                if mem.slab_endpoint_id == Some(ep_id)
                    || (!ring.slab_pa.is_null() && mem.slab_pa == ring.slab_pa)
                {
                    mem.slab_pa = PhysAddr::ZERO;
                    mem.slab_endpoint_id = None;
                    invalidated = true;
                }
            }
            if invalidated {
                dom.slab_pages_for_telem = 0;
            }
        }

        let unmap_endpoint_side =
            |domains: &[Domain],
             dom_id: u32,
             ring_va: u64,
             slab_va: u64,
             clear_tap: bool,
             tap: Option<RingTapState>|
             -> Option<(u32, u16)> {
                let didx = domains.iter().position(|d| {
                    d.id == dom_id && !(d.is_dead() && !d.any_vcore_running())
                })?;
                let asid = domains[didx].vspace_token.asid;
                let mut unmapped = false;
                {
                    let mut mem = domains[didx].mem.lock();
                    if !mem.page_tables_freed {
                        if ring_va != 0 {
                            let prod_alt = tap.map(|t| t.tap_dn_prod_pa);
                            if mem.vspace.translate(ring_va).is_some_and(|pa| {
                                pa == ring.peer_prod_pa || prod_alt == Some(pa)
                            }) {
                                let _ = mem.vspace.unmap_page(ring_va);
                                unmapped = true;
                            }
                            let cons_va = ring_va + PAGE_SIZE as u64;
                            let cons_alt = tap.map(|t| t.tap_up_cons_pa);
                            if mem.vspace.translate(cons_va).is_some_and(|pa| {
                                pa == ring.peer_cons_pa || cons_alt == Some(pa)
                            }) {
                                let _ = mem.vspace.unmap_page(cons_va);
                                unmapped = true;
                            }
                        }
                        if slab_va != 0 {
                            for p in 0..slab_pages {
                                let va = slab_va + (p * PAGE_SIZE) as u64;
                                let expected_pa = PhysAddr(ring.slab_pa.0 + (p * PAGE_SIZE) as u64);
                                if mem.vspace.translate(va) == Some(expected_pa) {
                                    let _ = mem.vspace.unmap_page(va);
                                    unmapped = true;
                                }
                            }
                        }
                    }
                }
                if clear_tap && !domains[didx].is_dead() {
                    domains[didx].telemetry().tap_active.store(0, Ordering::Release);
                }
                unmapped.then_some((dom_id, asid))
            };

        let mut shootdowns: Vec<(u32, u16)> = Vec::new();
        for m in &ring.mappings {
            if let Some(sd) = unmap_endpoint_side(
                &self.domains,
                m.domain_id,
                m.ring_va,
                m.slab_va,
                ring.tap.is_some(),
                ring.tap,
            ) {
                if !shootdowns.contains(&sd) {
                    shootdowns.push(sd);
                }
            }
        }
        if let Some(pid) = ring.producer_domain_id {
            if let Some(sd) = unmap_endpoint_side(
                &self.domains,
                pid,
                ring.producer_ring_va,
                ring.producer_slab_va,
                ring.tap.is_some(),
                ring.tap,
            ) {
                if !shootdowns.contains(&sd) {
                    shootdowns.push(sd);
                }
            }
        }
        if let Some(cid) = ring.consumer_domain_id {
            if let Some(sd) = unmap_endpoint_side(
                &self.domains,
                cid,
                ring.consumer_ring_va,
                ring.consumer_slab_va,
                ring.tap.is_some(),
                ring.tap,
            ) {
                if !shootdowns.contains(&sd) {
                    shootdowns.push(sd);
                }
            }
        }
        if let Some(tap) = ring.tap {
            if let Some(tidx) = self.find_domain_idx(tap.tap_domain_id) {
                if !(self.domains[tidx].is_dead() && !self.domains[tidx].any_vcore_running()) {
                    let asid = self.domains[tidx].vspace_token.asid;
                    let mut unmapped = false;
                    {
                        let mut mem = self.domains[tidx].mem.lock();
                        if !mem.page_tables_freed {
                            let expected_tap_pages = [
                                (0usize, ring.peer_prod_pa),
                                (1usize, tap.tap_up_cons_pa),
                                (2usize, tap.tap_dn_prod_pa),
                                (3usize, ring.peer_cons_pa),
                            ];
                            for (p, expected_pa) in expected_tap_pages {
                                let va = tap.tap_base_va + (p * PAGE_SIZE) as u64;
                                if mem.vspace.translate(va) == Some(expected_pa) {
                                    let _ = mem.vspace.unmap_page(va);
                                    unmapped = true;
                                }
                            }
                            for p in 0..slab_pages {
                                let va = tap.tap_base_va + ((4 + p) * PAGE_SIZE) as u64;
                                let expected_pa = PhysAddr(ring.slab_pa.0 + (p * PAGE_SIZE) as u64);
                                if mem.vspace.translate(va) == Some(expected_pa) {
                                    let _ = mem.vspace.unmap_page(va);
                                    unmapped = true;
                                }
                            }
                        }
                    }
                    if unmapped && !shootdowns.contains(&(tap.tap_domain_id, asid)) {
                        shootdowns.push((tap.tap_domain_id, asid));
                    }
                }
            }
            self.qsbr.retire(RetiredItem::QuarantinedFrame {
                phys: tap.tap_up_cons_pa.0,
                pages: 1,
            });
            self.qsbr.retire(RetiredItem::QuarantinedFrame {
                phys: tap.tap_dn_prod_pa.0,
                pages: 1,
            });
        }
        for (dom_id, asid) in shootdowns {
            self.shootdown_domain_tlb(dom_id, asid);
        }
        self.qsbr.retire(RetiredItem::QuarantinedFrame {
            phys: ring.peer_prod_pa.0,
            pages: 1,
        });
        self.qsbr.retire(RetiredItem::QuarantinedFrame {
            phys: ring.peer_cons_pa.0,
            pages: 1,
        });
        self.qsbr.retire(RetiredItem::QuarantinedFrame {
            phys: ring.slab_pa.0,
            pages: slab_pages as u32,
        });
        if ring.charged_bytes > 0 {
            QUOTAS.lock().refund(ring.owner_quota, ring.charged_bytes);
        }
    }

    pub(super) fn unmap_slab_mappings(&mut self, mappings: &[SlabMapping]) -> bool {
        let mut unmapped_any = false;
        let mut affected: Vec<(u32, u16)> = Vec::new();
        for m in mappings {
            if let Some(didx) = self.find_domain_idx(m.domain_id) {
                if self.domains[didx].is_dead() && !self.domains[didx].any_vcore_running() {
                    continue;
                }
                let asid = self.domains[didx].vspace_token.asid;
                {
                    let mut mem = self.domains[didx].mem.lock();
                    if !mem.page_tables_freed {
                        mem.vspace.unmap_range(m.va, m.pages);
                        mem.vma.free_auto_va(m.va, (m.pages * PAGE_SIZE) as u64);
                    }
                }
                if !affected.contains(&(m.domain_id, asid)) {
                    affected.push((m.domain_id, asid));
                }
                unmapped_any = true;
            }
        }
        for (dom_id, asid) in affected {
            self.shootdown_domain_tlb(dom_id, asid);
        }
        unmapped_any
    }

    /// Decrements a `MemoryObject`'s DMA pin count and retires its frames if it was already
    /// revoked and this was the last active DMA pin.
    pub(super) fn unpin_memory_object_dma(&mut self, mem_id: u64) -> bool {
        self.unpin_memory_object_dma_count(mem_id, 1)
    }

    pub(super) fn unpin_memory_object_dma_count(&mut self, mem_id: u64, count: u32) -> bool {
        if mem_id == 0 || count == 0 {
            return false;
        }
        let Some(pos) = self.memory_objects.iter().position(|m| m.id == mem_id) else {
            return false;
        };
        self.memory_objects[pos].dma_pin_count =
            self.memory_objects[pos].dma_pin_count.saturating_sub(count);
        if self.memory_objects[pos].dma_pin_count == 0 && self.memory_objects[pos].revoked {
            let mem = self.memory_objects.swap_remove(pos);
            let _ = self.unmap_memory_object_mappings(&mem.mappings);
            let refund_bytes = (mem.pages.len() * PAGE_SIZE) as u64;
            for pa in mem.pages {
                self.qsbr
                    .retire(RetiredItem::QuarantinedFrame { phys: pa.0, pages: 1 });
            }
            QUOTAS.lock().refund(mem.owner_quota, refund_bytes);
            return true;
        }
        false
    }

    fn drain_qsbr_reclaimable(&mut self) {
        let mut to_free: Vec<PhysAddr> = Vec::new();
        let _ = self.qsbr.drain_reclaimable(|item| {
            if let RetiredItem::QuarantinedFrame { phys, pages } = item {
                for i in 0..(pages as usize) {
                    to_free.push(PhysAddr(phys + (i * PAGE_SIZE) as u64));
                }
            }
        });
        for pa in to_free {
            if !self.is_frame_still_owned(pa) {
                frame::free_frame(pa);
            }
        }
        if let Some(telem) = crate::kmsg::sys_telemetry() {
            telem
                .qsbr_epoch
                .store(self.qsbr.global_epoch(), Ordering::Relaxed);
            telem
                .qsbr_quarantined
                .store(self.qsbr.pending_count() as u64, Ordering::Relaxed);
        }
    }

    fn reclaim_quota_backed_objects(&mut self, qid: QuotaId) {
        let mut i = 0usize;
        let mut retire_frames: Vec<(u64, u32)> = Vec::new();
        while i < self.memory_objects.len() {
            if self.memory_objects[i].owner_quota == qid {
                let mappings = core::mem::take(&mut self.memory_objects[i].mappings);
                let _ = self.unmap_memory_object_mappings(&mappings);
                if self.memory_objects[i].dma_pin_count > 0 {
                    // Defer physical frame reclamation until all active DMA pins release.
                    self.memory_objects[i].revoked = true;
                    i += 1;
                } else {
                    let mem = self.memory_objects.swap_remove(i);
                    let refund_bytes = (mem.pages.len() * PAGE_SIZE) as u64;
                    for pa in mem.pages {
                        retire_frames.push((pa.0, 1));
                    }
                    QUOTAS.lock().refund(qid, refund_bytes);
                }
            } else {
                i += 1;
            }
        }

        if STANDALONE_SLAB_PAGES.load(Ordering::Acquire) > 0 {
            let removed_slabs = IPC_STATE.lock().take_slabs_for_quota(qid);
            for slab in removed_slabs {
                let _ = self.unmap_slab_mappings(&slab.mappings);
                let refund_bytes = (slab.pages * PAGE_SIZE) as u64;
                retire_frames.push((slab.slab_pa.0, slab.pages as u32));
                QUOTAS.lock().refund(qid, refund_bytes);
            }
        }

        if PEER_RING_COUNT.load(Ordering::Acquire) > 0 {
            let quota_endpoints = IPC_STATE.lock().peer_ring_endpoints_for_quota(qid);
            for ep_id in quota_endpoints {
                self.teardown_peer_ring_by_endpoint(ep_id);
            }
        }

        for (phys, pages) in retire_frames {
            self.qsbr
                .retire(RetiredItem::QuarantinedFrame { phys, pages });
        }
    }

    fn finalize_dead_domain_resources(&mut self, didx: usize) {
        if self.domains[didx].page_tables_freed {
            return;
        }
        self.domains[didx].page_tables_freed = true;
        let qid = self.domains[didx].quota_id;
        let dead_dom_id = self.domains[didx].id;

        // Now that no VCore of this dead domain is running on any CPU, strip it from shared
        // MemoryObject and StandaloneSlab mapping trackers.
        for mem in &mut self.memory_objects {
            mem.mappings.retain(|m| m.domain_id != dead_dom_id);
        }
        IPC_STATE.lock().detach_domain_slabs(dead_dom_id);

        // Unmap any observer mappings of this dead domain's telemetry/flight pages BEFORE
        // issuing domain-targeted TLB shootdowns and retiring `owned_frames`.
        let obs_maps: Vec<(u32, u64)> = self.domains[didx].observer_maps.drain(..).collect();
        let mut affected_obs: Vec<(u32, u16)> = Vec::new();
        for (obs_dom_id, obs_va) in obs_maps {
            if let Some(obs_idx) = self.find_domain_idx(obs_dom_id) {
                if !self.domains[obs_idx].is_dead() {
                    let asid = self.domains[obs_idx].vspace_token.asid;
                    {
                        let mut obs_mem = self.domains[obs_idx].mem.lock();
                        if !obs_mem.page_tables_freed {
                            let _ = obs_mem.vspace.unmap_page(obs_va);
                            obs_mem.vma.free_auto_va(obs_va, PAGE_SIZE as u64);
                        }
                    }
                    if !affected_obs.contains(&(obs_dom_id, asid)) {
                        affected_obs.push((obs_dom_id, asid));
                    }
                }
            }
        }
        for (obs_dom_id, asid) in affected_obs {
            self.shootdown_domain_tlb(obs_dom_id, asid);
        }

        if self.console_uart_mmio_owner == Some(dead_dom_id) {
            self.console_uart_mmio_owner = None;
            CONSOLE_OWNED_BY_USER.store(false, Ordering::Release);
        }
        let dead_asid = self.domains[didx].vspace_token.asid;
        self.shootdown_domain_tlb(dead_dom_id, dead_asid);
        self.domains[didx].mem.mark_dead();
        let frames: Vec<PhysAddr> = {
            let mut mem = self.domains[didx].mem.lock();
            mem.dead = true;
            mem.slab_pa = PhysAddr::ZERO;
            mem.slab_endpoint_id = None;
            if !mem.page_tables_freed {
                mem.page_tables_freed = true;
                mem.vspace.free_page_tables();
            }
            mem.owned_frames.drain(..).collect()
        };
        let mut secondary_ring_pages: usize = 0;
        for vc in self.domains[didx].vcores.iter_mut().skip(1) {
            if let Some(sr) = vc.sys_ring.take() {
                sr.state.store(VCORE_FAST_DEAD, Ordering::SeqCst);
                self.qsbr.retire(RetiredItem::QuarantinedFrame {
                    phys: sr.prod_pa.0,
                    pages: 1,
                });
                self.qsbr.retire(RetiredItem::QuarantinedFrame {
                    phys: sr.cons_pa.0,
                    pages: 1,
                });
                self.qsbr.retire(RetiredItem::QuarantinedFrame {
                    phys: sr.bitmap_pa.0,
                    pages: 1,
                });
                secondary_ring_pages += 3;
            }
        }
        for pa in frames {
            self.qsbr
                .retire(RetiredItem::QuarantinedFrame { phys: pa.0, pages: 1 });
        }
        let mod_frames: Vec<PhysAddr> = self.domains[didx].boot_module_frames.drain(..).collect();
        for pa in mod_frames {
            self.qsbr
                .retire(RetiredItem::QuarantinedFrame { phys: pa.0, pages: 1 });
        }

        // If no other live domain shares this child quota, reclaim any orphaned ELF
        // MemoryObjects / slabs billed to it and refund all remaining domain-owned
        // charges so revoking the quota drains its full budget back to the parent.
        let other_live_shares_quota = self
            .domains
            .iter()
            .enumerate()
            .any(|(i, d)| i != didx && !d.is_dead() && d.quota_id == qid);
        if qid != QuotaId(0) && !other_live_shares_quota {
            self.reclaim_quota_backed_objects(qid);
            let mut quotas = QUOTAS.lock();
            if let Some(used) = quotas.get(qid).map(|q| q.used_bytes()) {
                if used > 0 {
                    quotas.refund(qid, used);
                }
            }
        } else if secondary_ring_pages > 0 {
            QUOTAS
                .lock()
                .refund(qid, (secondary_ring_pages * PAGE_SIZE) as u64);
        }

        self.advance_qsbr_epoch();
        self.sync_remote_quiescent_states();
        self.drain_qsbr_reclaimable();
    }

    fn teardown_domain(&mut self, didx: usize) {
        let did = self.domains[didx].id;
        let me = crate::arch::current_cpu().cpu_id;
        let was_sqpoll = self.domains[didx].sqpoll_enabled;
        self.domains[didx].sqpoll_enabled = false;
        if let Some(meta) = domain_meta(did) {
            meta.sqpoll_enabled.store(false, Ordering::Release);
        }
        // Mark dead and clear futex waiters & doorbell cap mirrors under Level 2 lock BEFORE
        // tearing down page tables so any concurrent standalone fast path immediately aborts.
        self.domains[didx].mem.mark_dead();
        {
            let mut mem = self.domains[didx].mem.lock();
            mem.dead = true;
            mem.futex_waiters.clear();
            mem.doorbell_caps.clear();
        }
        self.domains[didx].mem.sync_futex_waiter_count(0);
        for vc in &mut self.domains[didx].vcores {
            vc.clear_wait_any();
            vc.set_timer_deadline(None);
        }
        self.sched_hints_dirty = true;
        sqpoll::unregister_domain(did);
        if was_sqpoll {
            scheduler::on_sqpoll_domain_disabled();
        }
        for dom in &mut self.domains {
            if dom.id != did {
                dom.observer_maps.retain(|&(obs_id, _)| obs_id != did);
            }
        }
        // Forcibly finish any pending graceful DMA drains owned by this dying driver before
        // tearing down its remaining IOMMU mappings so IOMMU domain slots are never freed early.
        let dying_drains = self.dma_drain.take_for_driver(did);
        for drain_entry in dying_drains {
            self.finish_dma_drain_unmap(drain_entry, true);
        }
        if self.dma_drain.is_empty() {
            self.earliest_dma_drain_deadline_ns = u64::MAX;
        }
        // Unmap and unpin any IOMMU mappings owned by this dying domain so pinned
        // `MemoryObject`s can drain cleanly once the driver exits.
        let mut owned_iommu: Vec<IommuMapping> = Vec::new();
        self.iommu_mappings.retain(|m| {
            if m.owner_domain_id == did {
                owned_iommu.push(*m);
                false
            } else {
                true
            }
        });
        if !owned_iommu.is_empty() {
            let mut synced_doms: Vec<u32> = Vec::new();
            hw::iommu::with_backend(|be| {
                for m in &owned_iommu {
                    let _ = be.unmap_page(m.iommu_dom_id, m.iova);
                    if !synced_doms.contains(&m.iommu_dom_id) {
                        synced_doms.push(m.iommu_dom_id);
                    }
                }
                for &dom_id in &synced_doms {
                    be.sync_iotlb(dom_id);
                }
            });
            for dom_id in synced_doms {
                if self.revoked_iommu_domains.contains(&dom_id)
                    && !self.iommu_mappings.iter().any(|m| m.iommu_dom_id == dom_id)
                    && !self.dma_drain.has_pending_for_iommu_domain(dom_id)
                {
                    hw::iommu::with_backend(|be| be.free_domain(dom_id));
                    self.iommu_devices.retain(|&(dom, _)| dom != dom_id);
                    self.revoked_iommu_domains.retain(|&dom| dom != dom_id);
                }
            }
            for m in owned_iommu {
                let _ = self.unpin_memory_object_dma(m.mem_obj_id);
            }
        }
        // Release any `IommuDomain` capabilities owned by this dying domain so its attached
        // PCIe devices can be cleanly re-attached by a respawned or subsequent driver.
        let mut owned_iommu_caps: Vec<CapId> = Vec::new();
        for slot in 0..4096u32 {
            let cap_id = CapId(slot);
            if let Some(entry) = self.domains[didx].cspace.get_raw(cap_id) {
                if entry.kind == CapKind::IommuDomain {
                    owned_iommu_caps.push(cap_id);
                }
            }
        }
        if !owned_iommu_caps.is_empty() {
            let mut doms_to_teardown: Vec<u32> = Vec::new();
            for cap_id in owned_iommu_caps {
                if let Ok(removed) = self.domains[didx].cspace.remove(cap_id) {
                    if removed.cdt_node != NO_CDT_NODE {
                        let _ = self.escrow.purge_cdt_node(removed.cdt_node);
                        if let Ok(closed) = self.cdt.close_node(CdtNodeId(removed.cdt_node)) {
                            if closed.is_owner {
                                doms_to_teardown.push(removed.object_id as u32);
                            }
                        }
                        self.qsbr.retire(RetiredItem::CdtNode(removed.cdt_node));
                    }
                }
            }
            self.teardown_iommu_domains(doms_to_teardown);
        }
        let vcount = self.domains[didx].vcores.len();
        for vi in 0..vcount {
            let running_on = {
                let vc = &mut self.domains[didx].vcores[vi];
                vc.set_state(VCoreState::Dead);
                vc.running_on()
            };
            self.remove_from_runqueue(didx, vi);
            if let Some(cpu) = running_on {
                if (cpu as usize) < MAX_CPUS {
                    CORE_STATES[cpu as usize]
                        .need_resched
                        .store(true, Ordering::Release);
                }
                if cpu != me {
                    crate::arch::send_ipi(cpu);
                }
            }
        }
        if let Some(meta) = domain_meta(did) {
            meta.exit_marker
                .store(crate::arch::monotonic_ns().max(1), Ordering::Release);
            meta.state
                .store(DOMAIN_STATE_EXITED as u8, Ordering::Release);
        }
        self.dag.remove_domain(did);
        IPC_STATE.lock().detach_domain_rings(did);
        let _ = self.escrow.purge_sender(did);
        if self.escrow.is_empty() {
            self.earliest_escrow_expiry_ns = u64::MAX;
        }

        let mut removed_irqs: Vec<u32> = Vec::new();
        self.irq_watches.retain(|w| {
            if w.domain_id == did {
                removed_irqs.push(w.hw_irq);
                false
            } else {
                true
            }
        });
        for hw_irq in removed_irqs {
            if !self.irq_watches.iter().any(|w| w.hw_irq == hw_irq) {
                crate::arch::mask_external_irq(hw_irq);
            }
        }

        if !self.domains[didx].any_vcore_running() {
            self.finalize_dead_domain_resources(didx);
        }
        self.poll_all_wait_any();
    }

    fn find_domain_idx(&self, domain_id: u32) -> Option<usize> {
        self.domains.iter().position(|d| d.id == domain_id)
    }

    #[inline]
    fn domain_timestamp_ns(&self, domain_idx: usize) -> u64 {
        let ns = crate::arch::monotonic_ns();
        if self.domains[domain_idx].trust_tier >= TrustTier::Untrusted {
            ns & !0xF_FFFF
        } else {
            ns
        }
    }

    #[inline]
    fn sync_domain_quota_telemetry(&self, domain_idx: usize) {
        if self.domains[domain_idx].is_dead() {
            return;
        }
        let qid = self.domains[domain_idx].quota_id;
        let snapshot = QUOTAS
            .lock()
            .get(qid)
            .map(|q| (q.used_bytes(), q.limit_bytes()));
        if let Some((used, limit)) = snapshot {
            let tel = self.domains[domain_idx].telemetry();
            tel.quota_used_bytes.store(used, Ordering::Relaxed);
            tel.quota_limit_bytes.store(limit, Ordering::Relaxed);
        }
    }

    fn refresh_system_telemetry_if_due(&mut self, now_ns: u64) {
        const TELEMETRY_CADENCE_NS: u64 = 25_000_000; // 40 Hz (instead of 2,000 Hz under SCHED)
        if now_ns.saturating_sub(self.last_telemetry_ns) >= TELEMETRY_CADENCE_NS {
            self.last_telemetry_ns = now_ns;
            self.refresh_system_telemetry();
        }
    }

    fn refresh_system_telemetry(&self) {
        let Some(telem) = crate::kmsg::sys_telemetry() else {
            return;
        };
        let (total_frames, free_frames) = frame::stats();
        let mut active_domains = 0u32;
        let mut active_vcores = 0u32;
        let mut running_vcores = 0u32;
        let mut slab_frames = 0u64;

        for d in &self.domains {
            if !d.is_dead() {
                active_domains += 1;
                slab_frames += d.slab_pages_for_telem;
                for vc in &d.vcores {
                    let st = vc.lock_sched();
                    if st.state != VCoreState::Dead {
                        active_vcores += 1;
                    }
                    if st.running_on.is_some() {
                        running_vcores += 1;
                    }
                }
            }
        }
        slab_frames += STANDALONE_SLAB_PAGES.load(Ordering::Relaxed);

        telem
            .online_cpus
            .store(crate::arch::online_cpu_count(), Ordering::Relaxed);
        telem
            .iommu_kind
            .store(hw::iommu::active_kind(), Ordering::Relaxed);
        telem
            .iommu_domains
            .store(self.iommu_devices.len() as u32, Ordering::Relaxed);
        telem.active_rings.store(
            active_domains + PEER_RING_COUNT.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        telem
            .active_domains
            .store(active_domains, Ordering::Relaxed);
        telem.active_vcores.store(active_vcores, Ordering::Relaxed);
        telem
            .running_vcores
            .store(running_vcores, Ordering::Relaxed);
        telem
            .total_frames
            .store(total_frames as u64, Ordering::Relaxed);
        telem
            .free_frames
            .store(free_frames as u64, Ordering::Relaxed);
        telem.slab_frames.store(slab_frames, Ordering::Relaxed);
        telem
            .qsbr_epoch
            .store(self.qsbr.global_epoch(), Ordering::Relaxed);
        telem
            .qsbr_quarantined
            .store(self.qsbr.pending_count() as u64, Ordering::Relaxed);
        telem
            .sqpoll_total_ops
            .store(sqpoll::total_serviced(), Ordering::Relaxed);
        let now_ns = crate::arch::monotonic_ns();
        telem.uptime_ns.store(now_ns, Ordering::Relaxed);
        crate::vdso::update_fallback_mono(now_ns);
    }

    fn module_tag(path: &str) -> u32 {
        if path.ends_with("init.elf") {
            1
        } else if path.ends_with("ping.elf") {
            2
        } else if path.ends_with("pong.elf") {
            3
        } else if path.ends_with("fault-probe.elf") {
            4
        } else if path.ends_with("virtio-blk.elf") {
            5
        } else if path.ends_with("initrd.tar") {
            6
        } else {
            0
        }
    }

    fn create_empty_domain(
        &mut self,
        trust_tier: TrustTier,
        priv_caps: u64,
        quota_id: QuotaId,
        peer_ring_quota_id: QuotaId,
        endpoint_binding: Option<(u64, u32, u32)>,
        role: u64,
    ) -> Result<usize, i64> {
        let id = self.next_domain_id;
        self.next_domain_id += 1;
        let asid = crate::arch::vspace::alloc_asid(&mut self.next_asid);

        let mut vspace = VSpace::new(asid).ok_or(errno::ERR_NOMEM)?;
        let mut owned_frames: Vec<PhysAddr> = Vec::with_capacity(USER_STACK_PAGES + 8);
        let mut charged_bytes: u64 = 0;

        // Rollback helper invoked on any pre-push allocation/quota/map failure so
        // page tables, physical frames, and quota charges are never leaked.
        let rollback = |mut vs: VSpace, frames: Vec<PhysAddr>, charged: u64| {
            vs.free_page_tables();
            for pa in frames {
                frame::free_frame(pa);
            }
            if charged > 0 {
                QUOTAS.lock().refund(quota_id, charged);
            }
        };

        // Charge upfront quota for initial stack + System Ring/bitmap + optional standalone slab
        // BEFORE allocating physical frames.
        let upfront_pages = USER_STACK_PAGES + 3 + if endpoint_binding.is_none() { 2 } else { 0 };
        let upfront_bytes = (upfront_pages * PAGE_SIZE) as u64;
        if let Err(e) = QUOTAS.lock().charge(quota_id, upfront_bytes) {
            rollback(vspace, owned_frames, charged_bytes);
            return Err(e);
        }
        charged_bytes += upfront_bytes;

        // Map 64 KiB user stack with per-domain page-aligned ASLR slide (leaving guard page below).
        let stack_base_va = domain_stack_base_va(id);
        let stack_top_va = stack_base_va + (USER_STACK_PAGES * PAGE_SIZE) as u64;
        for p in 0..USER_STACK_PAGES {
            let Some(pa) = frame::alloc_frame() else {
                rollback(vspace, owned_frames, charged_bytes);
                return Err(errno::ERR_NOMEM);
            };
            owned_frames.push(pa);
            if let Err(e) = vspace.map_page(
                stack_base_va + (p * PAGE_SIZE) as u64,
                pa,
                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
            ) {
                rollback(vspace, owned_frames, charged_bytes);
                return Err(e);
            }
        }

        // Allocate asymmetric System Ring pages + RW ActiveBitmap page + telemetry/flight pages.
        let alloc_or_err = |owned: &mut Vec<PhysAddr>| -> Result<PhysAddr, i64> {
            let pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
            owned.push(pa);
            Ok(pa)
        };
        let (sys_prod_pa, sys_cons_pa, bitmap_pa, telemetry_pa, flight_pa) =
            match (|| -> Result<_, i64> {
                Ok((
                    alloc_or_err(&mut owned_frames)?,
                    alloc_or_err(&mut owned_frames)?,
                    alloc_or_err(&mut owned_frames)?,
                    alloc_or_err(&mut owned_frames)?,
                    alloc_or_err(&mut owned_frames)?,
                ))
            })() {
                Ok(v) => v,
                Err(e) => {
                    rollback(vspace, owned_frames, charged_bytes);
                    return Err(e);
                }
            };

        // Initialize DomainTelemetry and FlightRecorderPage in-place on the zeroed frames
        // (matching `DomainTelemetry::new(id, trust_tier as u32)` and `FlightRecorderPage::new()`
        // without placing 4 KiB structs on the kernel stack).
        unsafe {
            let tel = &*(frame::phys_to_virt(telemetry_pa) as *const DomainTelemetry);
            tel.domain_id.store(id, Ordering::Release);
            tel.trust_tier.store(trust_tier as u32, Ordering::Release);
            let fl = &mut *(frame::phys_to_virt(flight_pa) as *mut FlightRecorderPage);
            fl.capacity = FLIGHT_RECORDER_SLOTS as u32;
        }

        let sys_map_res = (|| -> Result<(), i64> {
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
            Ok(())
        })();
        if let Err(e) = sys_map_res {
            rollback(vspace, owned_frames, charged_bytes);
            return Err(e);
        }

        // Allocate or attach BufferSlab and optional capability-backed asymmetric peer SPSC ring.
        let ipc_setup_res = (|| -> Result<_, i64> {
            if let Some((ep_id, parent_rights, parent_cdt)) = endpoint_binding {
                let is_prod = role == SPAWN_ROLE_IPC_PRODUCER;
                let ring_exists = IPC_STATE.lock().find_peer_ring(ep_id).is_some();
                let ring_charge = if !ring_exists {
                    let bytes = state::IpcRegistry::peer_ring_alloc_bytes(0)?;
                    QUOTAS.lock().charge(peer_ring_quota_id, bytes)?;
                    bytes
                } else {
                    0
                };
                let (ridx, created_new, peer_prod_pa, peer_cons_pa, slab_pa, slab_meta) = {
                    let mut ipc = IPC_STATE.lock();
                    let (ridx, created_new) = match ipc.get_or_create_peer_ring(
                        ep_id,
                        peer_ring_quota_id,
                        ring_charge,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            drop(ipc);
                            if ring_charge > 0 {
                                QUOTAS.lock().refund(peer_ring_quota_id, ring_charge);
                            }
                            return Err(e);
                        }
                    };
                    let r = &ipc.peer_rings[ridx];
                    if (is_prod && r.producer_domain_id.is_some())
                        || (!is_prod && r.consumer_domain_id.is_some())
                    {
                        drop(ipc);
                        if created_new && ring_charge > 0 {
                            QUOTAS.lock().refund(peer_ring_quota_id, ring_charge);
                        }
                        return Err(errno::ERR_BUSY);
                    }
                    let tap = r.tap;
                    let prod_pa = if !is_prod {
                        tap.map(|t| t.tap_dn_prod_pa).unwrap_or(r.peer_prod_pa)
                    } else {
                        r.peer_prod_pa
                    };
                    let cons_pa = if is_prod {
                        tap.map(|t| t.tap_up_cons_pa).unwrap_or(r.peer_cons_pa)
                    } else {
                        r.peer_cons_pa
                    };
                    (ridx, created_new, prod_pa, cons_pa, r.slab_pa, r.slab_meta)
                };
                if ring_charge > 0 && !created_new {
                    QUOTAS.lock().refund(peer_ring_quota_id, ring_charge);
                }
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

                vspace.map_page(PEER_PROD_VA, peer_prod_pa, prod_flags)?;
                vspace.map_page(PEER_CONS_VA, peer_cons_pa, cons_flags)?;

                Ok((
                    PEER_PROD_VA as usize,
                    PEER_CONS_VA as usize,
                    (PEER_PROD_VA + 64) as usize,
                    (PEER_CONS_VA + 64) as usize,
                    PEER_RING_LEN,
                    slab_pa,
                    slab_meta,
                    Some(ep_id),
                    is_prod,
                    CAP_PEER_DOORBELL.raw(),
                    CAP_ENDPOINT.raw(),
                    Some((ridx, ep_id, parent_rights, parent_cdt)),
                ))
            } else {
                // Standalone domain (e.g. Root Supervisor `init`) gets a private 2-slot BufferSlab (8 KiB).
                let slab_pa = frame::alloc_contiguous(2).ok_or(errno::ERR_NOMEM)?;
                owned_frames.push(slab_pa);
                owned_frames.push(PhysAddr(slab_pa.0 + PAGE_SIZE as u64));
                let slab_meta = BufferSlabMeta::new(1, 1, slab_pa.0, SLAB_SLOT_SIZE, 2)?;
                Ok((0, 0, 0, 0, 0, slab_pa, slab_meta, None, false, 0, 0, None))
            }
        })();
        let (
            peer_prod_va,
            peer_cons_va,
            peer_sq_va,
            peer_cq_va,
            peer_ring_len,
            slab_pa,
            slab_meta,
            slab_endpoint_id,
            is_producer,
            peer_db_cap,
            ep_cap,
            peer_ring_binding,
        ) = match ipc_setup_res {
            Ok(v) => v,
            Err(e) => {
                rollback(vspace, owned_frames, charged_bytes);
                return Err(e);
            }
        };

        let slab_pages = (slab_meta.total_bytes() as usize + PAGE_SIZE - 1) / PAGE_SIZE;
        for p in 0..slab_pages {
            let pa = PhysAddr(slab_pa.0 + (p * PAGE_SIZE) as u64);
            if let Err(e) = vspace.map_page(
                SLAB_VA + (p * PAGE_SIZE) as u64,
                pa,
                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
            ) {
                rollback(vspace, owned_frames, charged_bytes);
                return Err(e);
            }
        }

        // Map read-only UserBootstrap page at USER_BOOTSTRAP_VA.
        let Some(boot_pa) = frame::alloc_frame() else {
            rollback(vspace, owned_frames, charged_bytes);
            return Err(errno::ERR_NOMEM);
        };
        owned_frames.push(boot_pa);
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
        if let Err(e) = vspace.map_page(
            USER_BOOTSTRAP_VA as u64,
            boot_pa,
            MapFlags::USER | MapFlags::READ,
        ) {
            rollback(vspace, owned_frames, charged_bytes);
            return Err(e);
        }

        let vspace_token = VSpaceToken::from_vspace(&vspace);
        let mem_lock = Arc::new(DomainMemLock::new(
            id,
            trust_tier,
            quota_id,
            telemetry_pa,
            flight_pa,
            DomainMemState {
                vspace,
                anon_ranges: vec![(stack_base_va - USER_STACK_GROW_BYTES, stack_base_va)],
                vma: VmaAllocator::new(),
                owned_frames,
                futex_waiters: Vec::new(),
                doorbell_caps: Vec::new(),
                slab_pa,
                slab_meta,
                slab_endpoint_id,
                dead: false,
                page_tables_freed: false,
            },
        ));

        let vcore0_sys_ring = Arc::new(VCoreFastState::new(
            VCoreSysRing::new(SYS_PROD_VA, sys_prod_pa, sys_cons_pa, bitmap_pa),
            VCORE_FAST_OTHER,
        ));
        let ctx = UserContext::new(0, stack_top_va, USER_BOOTSTRAP_VA as u64);
        let idx = self.domains.len();
        let vcore0_sched = Arc::new(VCoreSchedHandle::new(
            idx,
            0,
            id,
            trust_tier,
            vspace_token,
            Arc::clone(&mem_lock),
            Some(Arc::clone(&vcore0_sys_ring)),
            ctx,
            VCoreState::Created,
        ));
        self.domains.push(Domain {
            id,
            trust_tier,
            priv_caps,
            quota_id,
            vspace_token,
            mem: mem_lock,
            cspace: CSpace::new(),
            vcores: vec![VCoreSlot {
                sched: Arc::clone(&vcore0_sched),
                cap_revoked: false,
                generation: 0,
                sys_ring: Some(Arc::clone(&vcore0_sys_ring)),
            }],
            boot_module_frames: Vec::new(),
            boot_pa,
            page_tables_freed: false,
            telemetry_pa,
            flight_pa,
            observer_maps: Vec::new(),
            slab_pages_for_telem: slab_pages as u64,
            sqpoll_enabled: false,
            last_nop_user_data: 0,
            entry_va: 0,
            last_fault_pc: 0,
            last_fault_far: 0,
            last_fault_esr: 0,
            last_page_fault: None,
            pager_domain_id: None,
            pager_cookie: 0,
            syscall_trap_supervisor: None,
            syscall_trap_frame_pa: 0,
            stack_top_va,
        });
        self.sync_domain_quota_telemetry(idx);
        if let Some(meta) = domain_meta(id) {
            meta.reset(DOMAIN_STATE_PARKED as u8);
        }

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
        let cap_init_res: Result<(), i64> = (|| {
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

            // Wire capability-backed PeerRingPair Doorbells and CDT-derived CapEndpoint.
            if let Some((ridx, ep_id, parent_rights, parent_cdt)) = peer_ring_binding {
                vcore0_sys_ring.record_watch_idx(WATCH_IDX_PEER);
                let (peer_db_idx, tap_active) = {
                    let mut ipc = IPC_STATE.lock();
                    let tap_active = ipc.peer_rings[ridx].tap.is_some();
                    let db_to_prod = ipc.peer_rings[ridx].db_to_producer;
                    let db_to_cons = ipc.peer_rings[ridx].db_to_consumer;
                    ipc.peer_rings[ridx].mappings.push(PeerRingMapping {
                        domain_id: id,
                        ring_va: PEER_PROD_VA,
                        slab_va: SLAB_VA,
                    });
                    if is_producer {
                        ipc.peer_rings[ridx].producer_domain_id = Some(id);
                        ipc.peer_rings[ridx].producer_ring_va = PEER_PROD_VA;
                        ipc.peer_rings[ridx].producer_slab_va = SLAB_VA;
                        ipc.doorbells[db_to_prod].target_domain_id = id;
                        ipc.doorbells[db_to_prod].target_vcore = 0;
                        ipc.doorbells[db_to_prod].target_fast = Some(Arc::clone(&vcore0_sys_ring));
                        ipc.doorbells[db_to_prod].target_sched = Some(Arc::clone(&vcore0_sched));
                        (db_to_cons, tap_active)
                    } else {
                        ipc.peer_rings[ridx].consumer_domain_id = Some(id);
                        ipc.peer_rings[ridx].consumer_ring_va = PEER_PROD_VA;
                        ipc.peer_rings[ridx].consumer_slab_va = SLAB_VA;
                        ipc.doorbells[db_to_cons].target_domain_id = id;
                        ipc.doorbells[db_to_cons].target_vcore = 0;
                        ipc.doorbells[db_to_cons].target_fast = Some(Arc::clone(&vcore0_sys_ring));
                        ipc.doorbells[db_to_cons].target_sched = Some(Arc::clone(&vcore0_sched));
                        (db_to_prod, tap_active)
                    }
                };
                let db_rights = if is_producer {
                    cap_rights::SIGNAL | cap_rights::GRANT
                } else {
                    cap_rights::SIGNAL
                };
                let _ = self.insert_cap_at(
                    idx,
                    CAP_PEER_DOORBELL,
                    CapKind::Doorbell,
                    peer_db_idx as u64,
                    db_rights,
                    None,
                )?;
                let child_ep_rights = parent_rights
                    & (cap_rights::READ
                        | cap_rights::WRITE
                        | cap_rights::MAP
                        | cap_rights::GRANT);
                let ep_parent = if parent_cdt != NO_CDT_NODE {
                    Some((CdtNodeId(parent_cdt), None))
                } else {
                    None
                };
                let _ = self.insert_cap_at(
                    idx,
                    CAP_ENDPOINT,
                    CapKind::CapEndpoint,
                    ep_id,
                    child_ep_rights,
                    ep_parent,
                )?;
                if tap_active {
                    self.domains[idx]
                        .telemetry()
                        .tap_active
                        .store(1, Ordering::Release);
                }
            }
            Ok(())
        })();
        if let Err(e) = cap_init_res {
            let other_live_shares_quota = self
                .domains
                .iter()
                .enumerate()
                .any(|(i, d)| i != idx && !d.is_dead() && d.quota_id == quota_id);
            self.teardown_domain(idx);
            if quota_id == QuotaId(0) || other_live_shares_quota {
                QUOTAS.lock().refund(quota_id, charged_bytes);
            }
            return Err(e);
        }

        Ok(idx)
    }

    /// Handles a userspace page fault via inline demand-zero allocation, registered pager
    /// notification, or fatal fault isolation.
    #[allow(clippy::too_many_arguments)]
    fn handle_page_fault(
        &mut self,
        dom_idx: usize,
        vcore_idx: usize,
        dom_id: u32,
        far: u64,
        pc: u64,
        esr: u64,
        is_write: bool,
        is_exec: bool,
    ) {
        // 1. Inline demand-zero anon page fault fallback (normally already handled on the
        //    zero-`SCHED` Level 2 + Level 3 fast path before entering `SCHED`).
        if !is_exec && try_handle_demand_zero_fault(&self.domains[dom_idx].mem, far, pc, is_write) {
            return;
        }

        // 2. Registered userspace pager ring notification.
        if let Some(pager_id) = self.domains[dom_idx].pager_domain_id {
            if let Some(pager_idx) = self.find_domain_idx(pager_id) {
                if !self.domains[pager_idx].is_dead() {
                    let pager_cookie = self.domains[dom_idx].pager_cookie;
                    self.domains[dom_idx].vcores[vcore_idx].set_state(VCoreState::FrozenFault {
                        far,
                        pc,
                        is_write,
                        is_exec,
                    });
                    self.sync_domain_meta(dom_idx);
                    self.domains[dom_idx]
                        .telemetry()
                        .page_faults_pager
                        .fetch_add(1, Ordering::Relaxed);
                    let access_flags = if is_write {
                        cqe_flags::FAULT_WRITE
                    } else if is_exec {
                        cqe_flags::FAULT_EXEC
                    } else {
                        cqe_flags::FAULT_READ
                    };
                    let ts = self.domain_timestamp_ns(dom_idx);
                    emit_flight(
                        self.domains[dom_idx].flight_page(),
                        ts,
                        flight_event::FAULT_PAGER,
                        dom_id,
                        access_flags,
                        far,
                        pc,
                    );
                    let fault_cqe = Cqe::fault(
                        pager_cookie,
                        far,
                        access_flags,
                        dom_id as u16,
                        vcore_idx as u16,
                        pc,
                    );
                    self.push_system_cqe(pager_idx, fault_cqe);
                    return;
                }
            }
        }

        // 3. Unhandled page fault.
        self.domains[dom_idx].last_fault_pc = pc;
        self.domains[dom_idx].last_fault_far = far;
        self.domains[dom_idx].last_fault_esr = esr;
        self.domains[dom_idx].last_page_fault = Some((vcore_idx, far, pc, is_write, is_exec));
        crate::kprintln!(
            "[FAULT] domain={} vcore={} page fault: FAR={:#018x} PC={:#018x} ESR={:#018x} W={} X={}",
            dom_id,
            vcore_idx,
            far,
            pc,
            esr,
            is_write,
            is_exec
        );
        self.dump_user_fault_state(dom_idx, vcore_idx, pc);
        self.domains[dom_idx].vcores[vcore_idx].set_state(VCoreState::Faulted);
        self.sync_domain_meta(dom_idx);
        if let Some(meta) = domain_meta(dom_id) {
            meta.exit_marker.store(
                (1u64 << 63) | (esr & 0x7FFF_FFFF_FFFF_FFFF),
                Ordering::Release,
            );
        }
        self.poll_all_wait_any();
        if dom_id == 1 && vcore_idx == 0 {
            // Root supervisor primary VCore faulted -> abort cleanly with non-zero code.
            crate::arch::shutdown_with_code(1);
        }
    }

    /// Safely reads an 8-byte aligned canonical lower-half user virtual word via
    /// `vspace.translate(va)` + `frame::is_usable_ram(pa)` so corrupted user pointers
    /// can never fault the kernel or touch MMIO.
    fn read_user_u64_safe(vspace: &VSpace, va: u64) -> Option<u64> {
        if va == 0 || (va & 7) != 0 {
            return None;
        }
        let end = va.checked_add(8)?;
        if end > MAX_USER_VA_END {
            return None;
        }
        let pa = vspace.translate(va)?;
        if !frame::is_usable_ram(pa.align_down()) {
            return None;
        }
        let ptr = frame::phys_to_virt(pa) as *const u64;
        Some(unsafe { core::ptr::read_volatile(ptr) })
    }

    /// Dumps `SP`, `FP`, and `LR` plus a safely-bounded frame-pointer stack backtrace
    /// (up to 8 walked frames) to both serial console and `kmsg`.
    fn dump_user_fault_state(&self, dom_idx: usize, vcore_idx: usize, pc: u64) {
        const MAX_WALK_FRAMES: usize = 8;

        let dom = &self.domains[dom_idx];
        let (sp, fp, lr) = {
            let st = dom.vcores[vcore_idx].lock_sched();
            (st.ctx.sp(), st.ctx.fp(), st.ctx.lr())
        };

        crate::kprintln!("[FAULT] SP={:#x} FP={:#x} LR={:#x}", sp, fp, lr);

        let mut frames = [0u64; MAX_WALK_FRAMES + 1];
        frames[0] = pc;
        let mut count = 1usize;

        let mut cur_fp = fp;
        let mut walked = 0usize;
        {
            let mem = dom.mem.lock();
            if !mem.page_tables_freed {
                while walked < MAX_WALK_FRAMES {
                    if cur_fp == 0 || (cur_fp & 7) != 0 || cur_fp > MAX_USER_VA_END {
                        break;
                    }
                    #[cfg(target_arch = "riscv64")]
                    let (Some(prev_fp_va), Some(ret_va)) =
                        (cur_fp.checked_sub(16), cur_fp.checked_sub(8))
                    else {
                        break;
                    };
                    #[cfg(not(target_arch = "riscv64"))]
                    let (prev_fp_va, Some(ret_va)) = (cur_fp, cur_fp.checked_add(8)) else {
                        break;
                    };

                    let (Some(prev_fp), Some(ret_addr)) = (
                        Self::read_user_u64_safe(&mem.vspace, prev_fp_va),
                        Self::read_user_u64_safe(&mem.vspace, ret_va),
                    ) else {
                        break;
                    };

                    if ret_addr == 0 || ret_addr > MAX_USER_VA_END {
                        break;
                    }
                    frames[count] = ret_addr;
                    count += 1;
                    walked += 1;

                    // Enforce strict upward stack progression so cycles/corrupted frames cannot loop.
                    if prev_fp <= cur_fp {
                        break;
                    }
                    cur_fp = prev_fp;
                }
            }
        }

        // Leaf-function fallback: if FP chain produced no frames, record non-zero LR.
        if walked == 0 && lr != 0 && lr != pc && lr <= MAX_USER_VA_END && count < frames.len() {
            frames[count] = lr;
            count += 1;
        }

        // Emit up to 3 frames per `[FAULT] bt:` line so every frame fits cleanly inside
        // both serial output and `kmsg`'s 64-byte `KernelLogEntry.text` buffer.
        let mut i = 0usize;
        while i < count {
            let rem = count - i;
            match rem {
                1 => crate::kprintln!("[FAULT] bt: #{} {:#x}", i, frames[i]),
                2 => crate::kprintln!(
                    "[FAULT] bt: #{} {:#x} #{} {:#x}",
                    i,
                    frames[i],
                    i + 1,
                    frames[i + 1]
                ),
                _ => crate::kprintln!(
                    "[FAULT] bt: #{} {:#x} #{} {:#x} #{} {:#x}",
                    i,
                    frames[i],
                    i + 1,
                    frames[i + 1],
                    i + 2,
                    frames[i + 2]
                ),
            }
            i += 3;
        }
    }

    /// Handles a fatal non-page-fault synchronous exception from userspace.
    #[allow(clippy::too_many_arguments)]
    fn handle_exception(
        &mut self,
        dom_idx: usize,
        vcore_idx: usize,
        dom_id: u32,
        ec: u64,
        esr: u64,
        elr: u64,
        far: u64,
    ) {
        self.domains[dom_idx].last_fault_pc = elr;
        self.domains[dom_idx].last_fault_far = far;
        self.domains[dom_idx].last_fault_esr = esr;
        crate::kprintln!(
            "[EXC ] domain={} vcore={} exception: EC={:#x} ESR={:#018x} ELR={:#018x} FAR={:#018x}",
            dom_id,
            vcore_idx,
            ec,
            esr,
            elr,
            far
        );
        self.dump_user_fault_state(dom_idx, vcore_idx, elr);
        self.domains[dom_idx].vcores[vcore_idx].set_state(VCoreState::Faulted);
        self.sync_domain_meta(dom_idx);
        if let Some(meta) = domain_meta(dom_id) {
            meta.exit_marker.store(
                (1u64 << 63) | (esr & 0x7FFF_FFFF_FFFF_FFFF),
                Ordering::Release,
            );
        }
        self.poll_all_wait_any();
        if dom_id == 1 && vcore_idx == 0 {
            crate::arch::shutdown_with_code(1);
        }
    }
}

/// Standalone Level 2 + Level 3 demand-zero page fault fast path.
///
/// Acquires ONLY this domain's [`DomainMemLock`] (Level 2) and [`QUOTAS`] (Level 3)
/// — **ZERO Level 1 [`SCHED`] lock acquisition!**
///
/// Returns `true` if the data fault on a registered `anon_range` was resolved (either
/// mapped now or already mapped by a concurrent sibling VCore), or `false` to fall back
/// to the full [`SCHED`] page-fault handler (pager notification or fatal fault isolation).
fn try_handle_demand_zero_fault(
    dom_mem: &DomainMemLock,
    far: u64,
    pc: u64,
    is_write: bool,
) -> bool {
    let page_va = far & !0xFFF;
    if validate_user_va_range(page_va, PAGE_SIZE as u64).is_err() {
        return false;
    }

    let mut mem = dom_mem.lock();
    if mem.dead || mem.page_tables_freed {
        return false;
    }
    let in_anon = mem.anon_ranges.iter().any(|&(s, e)| far >= s && far < e);
    if !in_anon {
        return false;
    }
    let asid = mem.vspace.asid();
    // SMP race check: another VCore in this domain may have faulted and mapped `page_va`
    // while we waited on `dom_mem`. Never overwrite an existing mapping with a fresh zero
    // frame (would wipe sibling VCore writes!), and never swallow write-permission faults
    // on read-only pages inside an `anon_range`.
    if let Some((_, existing_flags)) = mem.vspace.translate_with_flags(page_va) {
        if is_write && !existing_flags.contains(MapFlags::WRITE) {
            return false;
        }
        VSpace::flush_asid(asid);
        return true;
    }

    let qid = dom_mem.quota_id;
    let quota_snapshot = {
        let mut quotas = QUOTAS.lock();
        if quotas.charge(qid, PAGE_SIZE as u64).is_err() {
            return false;
        }
        quotas.get(qid).map(|q| (q.used_bytes(), q.limit_bytes()))
    };

    let Some(pa) = frame::alloc_frame() else {
        QUOTAS.lock().refund(qid, PAGE_SIZE as u64);
        return false;
    };

    if mem
        .vspace
        .map_page(
            page_va,
            pa,
            MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
        )
        .is_err()
    {
        frame::free_frame(pa);
        QUOTAS.lock().refund(qid, PAGE_SIZE as u64);
        return false;
    }

    VSpace::flush_asid(asid);
    mem.owned_frames.push(pa);
    drop(mem);

    let tel = dom_mem.telemetry();
    tel.page_faults_inline.fetch_add(1, Ordering::Relaxed);
    if let Some((used, limit)) = quota_snapshot {
        tel.quota_used_bytes.store(used, Ordering::Relaxed);
        tel.quota_limit_bytes.store(limit, Ordering::Relaxed);
    }
    let ts = dom_mem.domain_timestamp_ns();
    emit_flight(
        dom_mem.flight_page(),
        ts,
        flight_event::FAULT_INLINE,
        dom_mem.domain_id,
        is_write as u32,
        far,
        pc,
    );
    true
}

/// Boots the Root Supervisor (`init.elf`), publishes the global `SCHED` runtime, and runs
/// the SMP VCore scheduler loop on Core 0 forever (until `OP_SYSTEM_SHUTDOWN`).
pub fn boot_root_supervisor(init_elf: &[u8]) -> ! {
    // Size the Root Supervisor's quota dynamically to 75% of available physical RAM
    // (minimum 64 MiB) so multi-GiB guests can delegate large domain quotas cleanly.
    let (_, free_frames) = frame::stats();
    let dynamic_quota = ((free_frames as u64).saturating_mul(PAGE_SIZE as u64) * 3 / 4)
        .max(64 * 1024 * 1024);
    let (mut rt, root_quota) = KernelRuntime::new(dynamic_quota);
    let init_idx = rt
        .create_empty_domain(
            TrustTier::System,
            domain_priv::ALL_SYSTEM,
            root_quota,
            root_quota,
            None,
            SPAWN_ROLE_STANDALONE,
        )
        .expect("failed to create root supervisor domain");
    let init_pie_base = init_pie_base_va();
    let entry_va = {
        let mut mem = rt.domains[init_idx].mem.lock();
        let mem_ref = &mut *mem;
        elf::load_elf64(
            &mut mem_ref.vspace,
            init_elf,
            init_pie_base,
            &mut mem_ref.owned_frames,
        )
        .expect("failed to load init.elf")
    };
    let init_sp = rt.domains[init_idx].stack_top_va;
    rt.domains[init_idx].entry_va = entry_va;
    rt.domains[init_idx].vcores[0].lock_sched().ctx =
        UserContext::new(entry_va, init_sp, USER_BOOTSTRAP_VA as u64);
    rt.domains[init_idx].vcores[0].set_state(VCoreState::Runnable);
    rt.enqueue_runnable(init_idx, 0);
    rt.sync_domain_meta(init_idx);
    rt.refresh_system_telemetry();
    rt.sync_sched_fastpath_state(false);

    {
        let mut guard = SCHED.lock();
        *guard = Some(rt);
    }
    SCHED_READY.store(true, Ordering::Release);

    // Enable interrupts on Core 0 outside `SCHED.lock()` so `IrqSpinLock` cleanly masks IRQs
    // only during critical sections and allows cross-core TLB shootdowns / IPIs while spinning.
    crate::arch::enable_interrupts();
    smp_vcore_scheduler_loop(0);
}

/// Signals all other online CPUs to halt immediately during `CAIRN TOPPLED` so no secondary
/// core continues executing userspace or modifying memory while the panic screen is displayed.
pub fn broadcast_shutdown_halt() {
    let me = crate::arch::current_cpu().cpu_id;
    state::SYSTEM_SHUTTING_DOWN.store(true, Ordering::SeqCst);
    for cpu in 0..(MAX_CPUS as u32) {
        if cpu != me {
            state::CORE_STATES[cpu as usize]
                .wake_pending
                .store(true, Ordering::Release);
            state::CORE_STATES[cpu as usize]
                .need_resched
                .store(true, Ordering::Release);
            crate::arch::send_ipi(cpu);
        }
    }
}
