//! Slim, test-agnostic Cairn microkernel runtime.
//!
//! Responsibilities:
//! - Boot the single userspace Root Supervisor (`init.elf`) at `TrustTier::System`
//! - Execute capability-gated System SQ opcodes (`OP_NOP`, `OP_MEM_ALLOC`, `OP_MEM_MAP`,
//!   `OP_MEM_UNMAP`, `OP_QUOTA_SPLIT`, `OP_CAP_MINT`, `OP_CAP_REVOKE`, `OP_CAP_CLOSE`,
//!   `OP_CAP_SEND`, `OP_CAP_RECV`, `OP_RING_CREATE`, `OP_DOORBELL_RING`, `OP_TIMER_ARM`,
//!   `OP_DOMAIN_CREATE`, `OP_VCORE_START`, `OP_INSPECT`, `OP_CAP_INSPECT`, `OP_SQPOLL_ENABLE`,
//!   `OP_CONSOLE_READ`, `OP_BOOT_MODULE_INFO`, `OP_BOOT_MODULE_MAP`, `OP_SYS_INFO`,
//!   `OP_SYSTEM_SHUTDOWN`, pager/tap/PCI/IOMMU ops)
//! - Preemptive + event-driven VCore scheduling over isolated `VSpace`s
//! - Zero hardcoded tests or benchmark fixtures inside the kernel

use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};

use cairn_abi::kmsg::cpu_role;
use cairn_abi::{
    ActiveBitmap, CapId, ConsumerControl, Cqe, DomainTelemetry, FLIGHT_RECORDER_SLOTS,
    FlightRecorderPage, PAGE_SIZE, ProducerControl, RingConsumer, Sqe, TrustTier, cap_rights,
    cqe_flags, enter_flags, errno, fault_reply, flight_event, opcode, pci_query, sqe_flags,
};
use cairn_core::cdt::{Cdt, CdtNodeId, DEFAULT_REVOKE_QUANTUM, RevokeProgress};
use cairn_core::cspace::{CSpace, CapEntry, CapKind, L2_SLAB_BYTES, NO_CDT_NODE};
use cairn_core::dag::DagWatchdog;
use cairn_core::dma_drain::{DEFAULT_DMA_DRAIN_WINDOW_NS, DmaDrainEntry, DmaDrainManager};
use cairn_core::escrow::{EscrowTable, GrantId};
use cairn_core::flight::emit_flight;
use cairn_core::qsbr::{QsbrEngine, RetiredItem};
use cairn_core::quota::{MemoryQuotaTable, QuotaId};
use cairn_core::slab::BufferSlabMeta;
use cairn_rt::{ACTIVE_BITMAP_WORDS, USER_BOOTSTRAP_VA, UserBootstrap};

use crate::arch::user::{self, UserContext, UserExit};
use crate::arch::vspace::VSpace;
use crate::arch::{MAX_CPUS, MapFlags};
use crate::boot::{self, LimineFile};
use crate::elf;
use crate::hw;
use crate::mm::frame::{self, PhysAddr};
use crate::sqpoll;

/// Strictly lower canonical user VA ceiling valid across Sv39, Sv48, x86_64, and AArch64.
/// Guarantees no user domain can ever map into higher-half kernel or HHDM address space.
const MAX_USER_VA_END: u64 = 0x0000_003F_FFFF_F000;

/// Maximum VCores permitted per Domain (`vcores[0]` primary + up to 7 secondary VCores).
const MAX_VCORES_PER_DOMAIN: usize = 8;

/// Default escrow grant TTL (30 seconds) when caller passes `args[3] == 0` to `OP_CAP_SEND`.
const DEFAULT_ESCROW_TTL_NS: u64 = 30_000_000_000;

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

/// IRQ-safe spinlock protecting the global SMP scheduler runtime (`SCHED`).
///
/// Re-enables interrupts while spinning under contention so cross-core TLB shootdown
/// and timer IPIs are serviced promptly without stalling the lock holder.
struct IrqSpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

impl<T> IrqSpinLock<T> {
    const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    fn lock(&self) -> IrqSpinLockGuard<'_, T> {
        loop {
            let saved_irq = crate::arch::irq_save_disable();
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return IrqSpinLockGuard {
                    lock: self,
                    saved_irq,
                };
            }
            crate::arch::irq_restore(saved_irq);
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }
}

struct IrqSpinLockGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    saved_irq: u64,
}

impl<T> Deref for IrqSpinLockGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqSpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqSpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        crate::arch::irq_restore(self.saved_irq);
    }
}

/// Global SMP microkernel runtime protected by [`IrqSpinLock`].
static SCHED: IrqSpinLock<Option<KernelRuntime>> = IrqSpinLock::new(None);
/// Published once Core 0 has loaded `init.elf` into `SCHED` so AP scheduler cores can start.
static SCHED_READY: AtomicBool = AtomicBool::new(false);
/// Lock-free mirror of `KernelRuntime.qsbr.global_epoch()` for AP SQPOLL & idle cores.
static GLOBAL_QSBR_EPOCH: AtomicU64 = AtomicU64::new(1);
/// Per-CPU lock-free observed quiescent epoch published by SQPOLL / idle cores.
static CPU_QUIESCENT_EPOCH: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Bitmask of scheduler cores currently sleeping in `wait_for_interrupt` (for instant IPI wakeup).
static IDLE_SCHED_CORES: AtomicU64 = AtomicU64::new(0);

/// True while the dedicated `SQPOLL` core (Core 1) is parked in adaptive idle `wait_for_interrupt`.
static SQPOLL_SLEEPING: AtomicBool = AtomicBool::new(false);

/// Adaptive `SQPOLL` active-spin grace window (5 ms) before Core 1 parks in `WFI`/`HLT`.
const SQPOLL_IDLE_TIMEOUT_NS: u64 = 5_000_000;

/// Wakes the dedicated `SQPOLL` core (Core 1) via IPI if it is currently parked in adaptive sleep.
#[inline]
fn wake_sqpoll_core() {
    if SQPOLL_SLEEPING.swap(false, Ordering::AcqRel) {
        crate::arch::send_ipi(1);
    }
}

/// Sends a wake IPI to one idle scheduler core (excluding `exclude_cpu`), if any core is idle.
#[inline]
fn wake_idle_scheduler_core(exclude_cpu: u32) {
    let exclude_bit = if (exclude_cpu as usize) < MAX_CPUS {
        1u64 << exclude_cpu
    } else {
        0
    };
    let mask = IDLE_SCHED_CORES.load(Ordering::Acquire) & !exclude_bit;
    if mask != 0 {
        let target = mask.trailing_zeros();
        IDLE_SCHED_CORES.fetch_and(!(1u64 << target), Ordering::AcqRel);
        crate::arch::send_ipi(target);
    }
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

const USER_STACK_BASE_VA: u64 = 0x0000_0000_00A0_0000;
const USER_STACK_PAGES: usize = 16; // 64 KiB eager initial stack
const USER_STACK_GROW_BYTES: u64 = 1024 * 1024; // 1 MiB demand-zero stack growth zone below initial stack
const USER_STACK_ASLR_SLOTS: u64 = 256; // 1 MiB page-aligned ASLR slide window

#[inline]
fn domain_stack_base_va(domain_id: u32) -> u64 {
    // SplitMix64 mixing monotonic clock + domain ID for per-domain page-aligned stack ASLR.
    let mut z = crate::arch::monotonic_ns()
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

/// Reserved System CQ tail headroom for critical kernel control / fault CQEs (§4).
const RESERVED_CTRL_CQ_HEADROOM: u32 = 8;

/// Well-known child CSpace slots populated for IPC-paired domains spawned by a supervisor.
const CAP_PEER_DOORBELL: CapId = CapId(10);
const CAP_ENDPOINT: CapId = CapId(11);
const WATCH_IDX_PEER: u32 = 0;

/// Console inline-write SQE flag.
const CONSOLE_WRITE_FLAG_INLINE: u16 = 1;
/// `OP_RING_CREATE` flag: zero `ProducerControl` and `ConsumerControl` pages on attach.
const RING_CREATE_FLAG_RESET: u16 = 1;

/// `OP_DOMAIN_CREATE` role flags.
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
    Faulted,
    Dead,
}

struct MemoryObject {
    id: u64,
    pages: Vec<PhysAddr>,
    owner_quota: QuotaId,
}

struct StandaloneSlab {
    id: u64,
    slab_pa: PhysAddr,
    pages: usize,
    meta: BufferSlabMeta,
    owner_quota: QuotaId,
}

#[derive(Clone, Copy)]
struct IrqWatch {
    hw_irq: u32,
    domain_id: u32,
    watch_idx: u32,
    watch_gen: u64,
    user_data: u64,
}

struct VCoreSlot {
    ctx: UserContext,
    state: VCoreState,
    running_on: Option<u32>,
    last_cpu: Option<u32>,
}

struct DoorbellTarget {
    target_domain_id: u32,
    watch_idx: u32,
    watch_gen: u64,
}

#[derive(Clone, Copy)]
struct RingTapState {
    tap_domain_id: u32,
    tap_base_va: u64,
    tap_up_cons_pa: PhysAddr,
    tap_dn_prod_pa: PhysAddr,
    resync_mode: bool,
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
    producer_ring_va: u64,
    consumer_ring_va: u64,
    db_to_consumer: usize,
    db_to_producer: usize,
    tap: Option<RingTapState>,
}

struct Domain {
    id: u32,
    trust_tier: TrustTier,
    quota_id: QuotaId,
    vspace: VSpace,
    cspace: CSpace,
    vcores: Vec<VCoreSlot>,
    owned_frames: Vec<PhysAddr>,
    page_tables_freed: bool,
    sys_prod_pa: PhysAddr,
    sys_cons_pa: PhysAddr,
    bitmap_pa: PhysAddr,
    telemetry_pa: PhysAddr,
    flight_pa: PhysAddr,
    slab_pa: PhysAddr,
    slab_meta: BufferSlabMeta,
    sys_consumer: RingConsumer,
    sqpoll_enabled: bool,
    last_nop_user_data: u64,
    anon_ranges: Vec<(u64, u64)>,
    pager_domain_id: Option<u32>,
    pager_cookie: u64,
    timer_deadline_ns: Option<(u64, u64)>,
    stack_top_va: u64,
}

impl Domain {
    #[inline]
    fn is_dead(&self) -> bool {
        self.vcores.iter().all(|v| v.state == VCoreState::Dead)
    }

    #[inline]
    fn any_vcore_running(&self) -> bool {
        self.vcores.iter().any(|v| v.running_on.is_some())
    }

    #[inline]
    fn wake_parked_vcores(&mut self) -> bool {
        let mut woke = false;
        for vc in &mut self.vcores {
            if matches!(vc.state, VCoreState::Parked { .. }) {
                vc.state = VCoreState::Runnable;
                woke = true;
            }
        }
        woke
    }

    #[inline]
    fn active_bitmap(&self) -> &'static ActiveBitmap {
        unsafe { &*(frame::phys_to_virt(self.bitmap_pa) as *const ActiveBitmap) }
    }

    #[inline]
    fn telemetry(&self) -> &'static DomainTelemetry {
        unsafe { &*(frame::phys_to_virt(self.telemetry_pa) as *const DomainTelemetry) }
    }

    #[inline]
    fn flight_page(&self) -> &'static FlightRecorderPage {
        unsafe { &*(frame::phys_to_virt(self.flight_pa) as *const FlightRecorderPage) }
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
        if self.vcores.iter().any(|v| v.state == VCoreState::Runnable) {
            DOMAIN_STATE_RUNNING
        } else if self
            .vcores
            .iter()
            .any(|v| matches!(v.state, VCoreState::Created | VCoreState::Parked { .. }))
        {
            DOMAIN_STATE_PARKED
        } else if self
            .vcores
            .iter()
            .any(|v| matches!(v.state, VCoreState::Faulted | VCoreState::FrozenFault { .. }))
        {
            DOMAIN_STATE_FAULTED
        } else {
            DOMAIN_STATE_EXITED
        }
    }
}

struct KernelRuntime {
    quotas: MemoryQuotaTable,
    qsbr: QsbrEngine<MAX_CPUS>,
    cdt: Cdt,
    escrow: EscrowTable,
    dag: DagWatchdog,
    dma_drain: DmaDrainManager,
    /// Active IOMMU page mappings: `(iommu_dom_id, iova, phys, owner_domain_id)`.
    iommu_mappings: Vec<(u32, u64, u64, u32)>,
    /// Mapping from `iommu_dom_id` -> enumerated PCIe `dev_idx` (for forced FLR on drain timeout).
    iommu_devices: Vec<(u32, usize)>,
    memory_objects: Vec<MemoryObject>,
    next_mem_id: u64,
    standalone_slabs: Vec<StandaloneSlab>,
    next_slab_id: u64,
    next_slab_slot: u16,
    irq_watches: Vec<IrqWatch>,
    doorbells: Vec<DoorbellTarget>,
    ipc_groups: Vec<IpcGroup>,
    domains: Vec<Domain>,
    next_domain_id: u32,
    next_asid: u16,
    next_endpoint_id: u64,
    next_watch_gen: u64,
    modules: Vec<&'static LimineFile>,
    core_running_tier: [Option<TrustTier>; MAX_CPUS],
    sched_cursor: usize,
}

// All raw HHDM ring pointers and static Limine module refs inside `KernelRuntime` refer
// to globally mapped kernel memory synchronized exclusively by the `SCHED` `IrqSpinLock`.
unsafe impl Send for KernelRuntime {}

impl KernelRuntime {
    fn new(root_quota_bytes: u64) -> (Self, QuotaId) {
        let mut quotas = MemoryQuotaTable::new();
        let root_quota = quotas.create_root(root_quota_bytes);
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
                quotas,
                qsbr,
                cdt: Cdt::new(),
                escrow: EscrowTable::default(),
                dag: DagWatchdog::new(),
                dma_drain: DmaDrainManager::new(),
                iommu_mappings: Vec::new(),
                iommu_devices: Vec::new(),
                memory_objects: Vec::new(),
                next_mem_id: 1,
                standalone_slabs: Vec::new(),
                next_slab_id: 2,
                next_slab_slot: 2,
                irq_watches: Vec::new(),
                doorbells: Vec::new(),
                ipc_groups: Vec::new(),
                domains: Vec::new(),
                next_domain_id: 1,
                next_asid: 1,
                next_endpoint_id: 1,
                next_watch_gen: 1,
                modules,
                core_running_tier: [None; MAX_CPUS],
                sched_cursor: 0,
            },
            root_quota,
        )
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
                    || CPU_QUIESCENT_EPOCH[c].load(Ordering::Acquire) >= cur_epoch)
            {
                self.qsbr.quiescent_state(c);
            }
        }
    }

    fn is_frame_still_owned(&self, pa: PhysAddr) -> bool {
        if self.memory_objects.iter().any(|m| m.pages.contains(&pa)) {
            return true;
        }
        if self.standalone_slabs.iter().any(|s| {
            let start = s.slab_pa.0;
            let end = start + (s.pages * PAGE_SIZE) as u64;
            pa.0 >= start && pa.0 < end
        }) {
            return true;
        }
        if self
            .domains
            .iter()
            .any(|d| !d.is_dead() && d.owned_frames.contains(&pa))
        {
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
        let mut retired_any = false;
        while i < self.memory_objects.len() {
            if self.memory_objects[i].owner_quota == qid {
                let mem = self.memory_objects.swap_remove(i);
                let refund_bytes = (mem.pages.len() * PAGE_SIZE) as u64;
                for pa in mem.pages {
                    self.qsbr
                        .retire(RetiredItem::QuarantinedFrame { phys: pa.0, pages: 1 });
                }
                self.quotas.refund(qid, refund_bytes);
                retired_any = true;
            } else {
                i += 1;
            }
        }

        let mut j = 0usize;
        while j < self.standalone_slabs.len() {
            if self.standalone_slabs[j].owner_quota == qid {
                let slab = self.standalone_slabs.swap_remove(j);
                let refund_bytes = (slab.pages * PAGE_SIZE) as u64;
                self.qsbr.retire(RetiredItem::QuarantinedFrame {
                    phys: slab.slab_pa.0,
                    pages: slab.pages as u32,
                });
                self.quotas.refund(qid, refund_bytes);
                retired_any = true;
            } else {
                j += 1;
            }
        }

        if retired_any {
            crate::arch::tlb_shootdown_all();
        }
    }

    fn finalize_dead_domain_resources(&mut self, didx: usize) {
        if self.domains[didx].page_tables_freed {
            return;
        }
        self.domains[didx].page_tables_freed = true;
        let qid = self.domains[didx].quota_id;
        crate::arch::tlb_shootdown_all();
        self.domains[didx].vspace.free_page_tables();
        let frames: Vec<PhysAddr> = self.domains[didx].owned_frames.drain(..).collect();
        for pa in frames {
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
            if let Some(used) = self.quotas.get(qid).map(|q| q.used_bytes()) {
                if used > 0 {
                    self.quotas.refund(qid, used);
                }
            }
        }

        self.advance_qsbr_epoch();
        self.sync_remote_quiescent_states();
        self.drain_qsbr_reclaimable();
    }

    fn teardown_domain(&mut self, didx: usize) {
        let did = self.domains[didx].id;
        let me = crate::arch::current_cpu().cpu_id;
        self.domains[didx].sqpoll_enabled = false;
        sqpoll::unregister_domain(did);
        for vc in &mut self.domains[didx].vcores {
            vc.state = VCoreState::Dead;
            if let Some(cpu) = vc.running_on {
                if cpu != me {
                    crate::arch::send_ipi(cpu);
                }
            }
        }
        self.dag.remove_domain(did);
        self.detach_domain_from_ipc_groups(did);
        let _ = self.escrow.purge_sender(did);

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
        if let Some(q) = self.quotas.get(qid) {
            let tel = self.domains[domain_idx].telemetry();
            tel.quota_used_bytes.store(q.used_bytes(), Ordering::Relaxed);
            tel.quota_limit_bytes
                .store(q.limit_bytes(), Ordering::Relaxed);
        }
    }

    fn push_system_cqe(&mut self, target_idx: usize, cqe: Cqe) {
        if self.domains[target_idx].is_dead() {
            return;
        }
        let was_sqpoll = self.domains[target_idx].sqpoll_enabled;
        let dom_id = self.domains[target_idx].id;
        if was_sqpoll {
            sqpoll::unregister_domain(dom_id);
            self.domains[target_idx].rebuild_sys_consumer();
        }
        let _ = self.domains[target_idx].sys_consumer.push_cqe(cqe);
        self.domains[target_idx].sys_consumer.flush_cq();
        if was_sqpoll && !self.domains[target_idx].is_dead() {
            let prod_pa = self.domains[target_idx].sys_prod_pa;
            let cons_pa = self.domains[target_idx].sys_cons_pa;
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
        if self.domains[target_idx].wake_parked_vcores() {
            wake_idle_scheduler_core(crate::arch::current_cpu().cpu_id);
        }
    }

    fn finish_dma_drain_unmap(&mut self, entry: DmaDrainEntry, force_flr: bool) {
        let page_count = entry.phys_pages.len();
        hw::iommu::with_backend(|be| {
            for i in 0..page_count {
                let page_iova = entry.iova.wrapping_add((i * PAGE_SIZE) as u64);
                let _ = be.unmap_page(entry.iommu_domain_id, page_iova);
            }
            be.sync_iotlb(entry.iommu_domain_id);
        });
        if force_flr {
            if let Some(&(_, dev_idx)) = self
                .iommu_devices
                .iter()
                .find(|&&(dom, _)| dom == entry.iommu_domain_id)
            {
                hw::iommu::with_hardware_state(|st| {
                    if !st.ecam_virt.is_null() {
                        if let Some(dev) = st.device(dev_idx) {
                            let _ = hw::pci::trigger_flr(st.ecam_virt, dev);
                        }
                    }
                });
            }
        }
        let end_iova = entry.iova.saturating_add((page_count * PAGE_SIZE) as u64);
        self.iommu_mappings.retain(|&(dom, iova, _, _)| {
            !(dom == entry.iommu_domain_id && iova >= entry.iova && iova < end_iova)
        });
        for phys in entry.phys_pages {
            self.qsbr
                .retire(RetiredItem::QuarantinedFrame { phys, pages: 1 });
        }
        self.advance_qsbr_epoch();
        self.sync_remote_quiescent_states();
        self.drain_qsbr_reclaimable();
    }

    fn poll_expired_dma_drains(&mut self) {
        if self.dma_drain.is_empty() {
            return;
        }
        let expired = self.dma_drain.poll_expired(crate::arch::monotonic_ns());
        for entry in expired {
            self.finish_dma_drain_unmap(entry, true);
        }
    }

    fn poll_external_irqs(&mut self) -> bool {
        let mut woke_any = false;
        while let Some(hw_irq) = crate::arch::pop_pending_external_irq() {
            let watchers: Vec<IrqWatch> = self
                .irq_watches
                .iter()
                .copied()
                .filter(|w| w.hw_irq == hw_irq)
                .collect();
            for w in watchers {
                if let Some(tidx) = self.find_domain_idx(w.domain_id) {
                    if self.domains[tidx].is_dead() {
                        continue;
                    }
                    self.domains[tidx]
                        .active_bitmap()
                        .mark_active(w.watch_idx as usize);
                    let cqe = Cqe::watch(
                        w.user_data,
                        hw_irq as i64,
                        cqe_flags::MORE,
                        w.watch_idx / 64,
                        w.watch_gen,
                    );
                    self.push_system_cqe(tidx, cqe);
                    woke_any = true;
                }
            }
        }
        woke_any
    }

    fn poll_timers_and_deadlines(&mut self) {
        let now = crate::arch::monotonic_ns();
        let _ = self.escrow.purge_expired(now);
        let me = crate::arch::current_cpu().cpu_id;
        for idx in 0..self.domains.len() {
            if self.domains[idx].is_dead() {
                continue;
            }
            if let Some((dl, ud)) = self.domains[idx].timer_deadline_ns {
                if now >= dl {
                    self.domains[idx].timer_deadline_ns = None;
                    let ts = self.domain_timestamp_ns(idx);
                    let cqe = Cqe::watch(ud, errno::OK, 0, 0, ts);
                    self.push_system_cqe(idx, cqe);
                }
            }
            let mut woke_timeout = false;
            for vc in &mut self.domains[idx].vcores {
                if let VCoreState::Parked { deadline_ns, .. } = vc.state {
                    if deadline_ns > 0 && now >= deadline_ns {
                        vc.state = VCoreState::Runnable;
                        vc.ctx.set_return(errno::ERR_TIMEOUT);
                        woke_timeout = true;
                    }
                }
            }
            if woke_timeout {
                wake_idle_scheduler_core(me);
            }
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
                slab_frames += (d.slab_meta.total_bytes() as u64 + PAGE_SIZE as u64 - 1)
                    / PAGE_SIZE as u64;
                for vc in &d.vcores {
                    if vc.state != VCoreState::Dead {
                        active_vcores += 1;
                    }
                    if vc.running_on.is_some() {
                        running_vcores += 1;
                    }
                }
            }
        }
        for s in &self.standalone_slabs {
            slab_frames += s.pages as u64;
        }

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
            active_domains + (self.ipc_groups.len() as u32),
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
        telem
            .uptime_ns
            .store(crate::arch::monotonic_ns(), Ordering::Relaxed);
    }

    /// Selects the next runnable, unowned `(dom_idx, vcore_idx)` for `cpu_id`, respecting
    /// trust-tier SMT isolation (avoiding co-scheduling `Untrusted` alongside `System`/`User`
    /// on an SMT sibling core when isolated cores or same-tier work exist), and marks it
    /// `running_on = Some(cpu_id)`.
    fn pick_next_vcore(
        &mut self,
        cpu_id: u32,
    ) -> Option<(usize, usize, u32, TrustTier, VSpaceToken, UserContext)> {
        let mut candidates: Vec<(usize, usize)> = Vec::new();
        for (didx, dom) in self.domains.iter().enumerate() {
            if dom.is_dead() {
                continue;
            }
            for (vidx, vc) in dom.vcores.iter().enumerate() {
                if vc.state == VCoreState::Runnable && vc.running_on.is_none() {
                    candidates.push((didx, vidx));
                }
            }
        }
        if candidates.is_empty() {
            return None;
        }

        let n = candidates.len();
        let start = self.sched_cursor % n;
        let sibling = (cpu_id as usize) ^ 1;
        let sibling_tier = self.core_running_tier.get(sibling).copied().flatten();

        let is_smt_isolated = |tier: TrustTier| -> bool {
            if tier == TrustTier::Untrusted {
                sibling_tier.is_none_or(|t| t == TrustTier::Untrusted)
            } else {
                sibling_tier != Some(TrustTier::Untrusted)
            }
        };

        let mut chosen_pos = None;
        // Pass 1: cache-warm affinity — when a single VCore is runnable (e.g. `init` in
        // interactive shell), keep it glued to its last physical CPU instead of bouncing cores.
        // Under contention (n > 1), fall through to round-robin Pass 2 so a yielding VCore can
        // never re-pick itself and starve newly spawned VCores (`last_cpu == None`).
        if n == 1 {
            let (didx, vidx) = candidates[0];
            if self.domains[didx].vcores[vidx].last_cpu == Some(cpu_id)
                && is_smt_isolated(self.domains[didx].trust_tier)
            {
                chosen_pos = Some(0);
            }
        }
        // Pass 2: work-stealing — pick an SMT-isolated runnable VCore whose preferred core is
        // not currently idle (or if we're Core 0 / multiple candidates exist). If the only
        // runnable VCore belongs to another idle core, nudge that preferred core instead of
        // bouncing the VCore cold onto our core.
        if chosen_pos.is_none() {
            let idle_mask = IDLE_SCHED_CORES.load(Ordering::Acquire);
            for off in 0..n {
                let pos = (start + off) % n;
                let (didx, vidx) = candidates[pos];
                if !is_smt_isolated(self.domains[didx].trust_tier) {
                    continue;
                }
                if n == 1
                    && let Some(pref) = self.domains[didx].vcores[vidx].last_cpu
                    && pref != cpu_id
                    && (pref as usize) < MAX_CPUS
                    && (idle_mask & (1u64 << pref)) != 0
                {
                    IDLE_SCHED_CORES.fetch_and(!(1u64 << pref), Ordering::AcqRel);
                    crate::arch::send_ipi(pref);
                    return None;
                }
                chosen_pos = Some(pos);
                break;
            }
        }
        // Starvation-free fallback: if no SMT-isolated candidate exists, still pick the next
        // runnable VCore (cross_tier_barrier() always runs on tier transitions).
        let pos = chosen_pos.unwrap_or(start);
        self.sched_cursor = (pos + 1) % n;

        let (didx, vidx) = candidates[pos];
        let dom = &mut self.domains[didx];
        let dom_id = dom.id;
        let tier = dom.trust_tier;
        let vspace_token = VSpaceToken::from_vspace(&dom.vspace);
        let vc = &mut dom.vcores[vidx];
        vc.running_on = Some(cpu_id);
        vc.last_cpu = Some(cpu_id);
        let local_ctx = vc.ctx.clone();
        if (cpu_id as usize) < MAX_CPUS {
            self.core_running_tier[cpu_id as usize] = Some(tier);
        }
        Some((didx, vidx, dom_id, tier, vspace_token, local_ctx))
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
            producer_ring_va: PEER_PROD_VA,
            consumer_ring_va: PEER_PROD_VA,
            db_to_consumer,
            db_to_producer,
            tap: None,
        });
        Ok(idx)
    }

    fn detach_domain_from_ipc_groups(&mut self, domain_id: u32) {
        for group in &mut self.ipc_groups {
            if group.producer_domain_id == Some(domain_id) {
                group.producer_domain_id = None;
                group.producer_ring_va = PEER_PROD_VA;
                if let Some(db) = self.doorbells.get_mut(group.db_to_producer) {
                    db.target_domain_id = 0;
                }
            }
            if group.consumer_domain_id == Some(domain_id) {
                group.consumer_domain_id = None;
                group.consumer_ring_va = PEER_PROD_VA;
                if let Some(db) = self.doorbells.get_mut(group.db_to_consumer) {
                    db.target_domain_id = 0;
                }
            }
        }
    }

    fn create_empty_domain(
        &mut self,
        trust_tier: TrustTier,
        quota_id: QuotaId,
        ipc_group_id: Option<u32>,
        role: u64,
    ) -> Result<usize, i64> {
        let id = self.next_domain_id;
        self.next_domain_id += 1;
        let asid = self.next_asid;
        self.next_asid = self.next_asid.wrapping_add(1).max(1);

        let mut vspace = VSpace::new(asid).ok_or(errno::ERR_NOMEM)?;
        let mut owned_frames: Vec<PhysAddr> = Vec::with_capacity(USER_STACK_PAGES + 8);

        // Map 64 KiB user stack with per-domain page-aligned ASLR slide (leaving guard page below).
        let stack_base_va = domain_stack_base_va(id);
        let stack_top_va = stack_base_va + (USER_STACK_PAGES * PAGE_SIZE) as u64;
        for p in 0..USER_STACK_PAGES {
            let pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
            owned_frames.push(pa);
            self.quotas.charge(quota_id, PAGE_SIZE as u64)?;
            vspace.map_page(
                stack_base_va + (p * PAGE_SIZE) as u64,
                pa,
                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
            )?;
        }

        // Allocate asymmetric System Ring pages + RW ActiveBitmap page + telemetry/flight pages.
        let sys_prod_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let sys_cons_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let bitmap_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let telemetry_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let flight_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        owned_frames.push(sys_prod_pa);
        owned_frames.push(sys_cons_pa);
        owned_frames.push(bitmap_pa);
        owned_frames.push(telemetry_pa);
        owned_frames.push(flight_pa);
        self.quotas.charge(quota_id, (3 * PAGE_SIZE) as u64)?;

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
                let tap = self.ipc_groups[gidx].tap;
                let peer_prod_pa = if !is_prod {
                    tap.map(|t| t.tap_dn_prod_pa)
                        .unwrap_or(self.ipc_groups[gidx].peer_prod_pa)
                } else {
                    self.ipc_groups[gidx].peer_prod_pa
                };
                let peer_cons_pa = if is_prod {
                    tap.map(|t| t.tap_up_cons_pa)
                        .unwrap_or(self.ipc_groups[gidx].peer_cons_pa)
                } else {
                    self.ipc_groups[gidx].peer_cons_pa
                };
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
                owned_frames.push(slab_pa);
                owned_frames.push(PhysAddr(slab_pa.0 + PAGE_SIZE as u64));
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

        let ctx = UserContext::new(0, stack_top_va, USER_BOOTSTRAP_VA as u64);
        let idx = self.domains.len();
        self.domains.push(Domain {
            id,
            trust_tier,
            quota_id,
            vspace,
            cspace: CSpace::new(),
            vcores: vec![VCoreSlot {
                ctx,
                state: VCoreState::Created,
                running_on: None,
                last_cpu: None,
            }],
            owned_frames,
            page_tables_freed: false,
            sys_prod_pa,
            sys_cons_pa,
            bitmap_pa,
            telemetry_pa,
            flight_pa,
            slab_pa,
            slab_meta,
            sys_consumer,
            sqpoll_enabled: false,
            last_nop_user_data: 0,
            anon_ranges: vec![(stack_base_va - USER_STACK_GROW_BYTES, stack_base_va)],
            pager_domain_id: None,
            pager_cookie: 0,
            timer_deadline_ns: None,
            stack_top_va,
        });
        self.sync_domain_quota_telemetry(idx);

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
                self.ipc_groups[gidx].producer_ring_va = PEER_PROD_VA;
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
                    cap_rights::READ | cap_rights::GRANT,
                    None,
                )?;
            } else {
                self.ipc_groups[gidx].consumer_domain_id = Some(id);
                self.ipc_groups[gidx].consumer_ring_va = PEER_PROD_VA;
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
                    cap_rights::READ | cap_rights::GRANT,
                    None,
                )?;
            }
            if self.ipc_groups[gidx].tap.is_some() {
                self.domains[idx]
                    .telemetry()
                    .tap_active
                    .store(1, Ordering::Release);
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
            let op = sqe.opcode;
            let ud = sqe.user_data;
            let cqe = self.execute_sqe(domain_idx, sqe);
            self.domains[domain_idx]
                .telemetry()
                .sqes_processed
                .fetch_add(1, Ordering::Relaxed);
            let ts = self.domain_timestamp_ns(domain_idx);
            emit_flight(
                self.domains[domain_idx].flight_page(),
                ts,
                flight_event::SQE_EXEC,
                dom_id,
                op as u32,
                ud,
                cqe.result as u64,
            );
            let _ = self.domains[domain_idx].sys_consumer.push_cqe(cqe);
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

    fn op_console_read(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if sqe.flags == CONSOLE_WRITE_FLAG_INLINE {
            let mut buf = [0u8; 8];
            let mut count = 0usize;
            while count < 8 {
                match crate::arch::console_read_byte() {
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

        let dom = &self.domains[domain_idx];
        let offset = match dom
            .slab_meta
            .validate_range(sqe.slab_gen, sqe.slot_idx, sqe.slab_offset, sqe.len)
        {
            Ok(off) => off,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let ptr = unsafe { frame::phys_to_virt(dom.slab_pa).add(offset) };
        let dst = unsafe { core::slice::from_raw_parts_mut(ptr, sqe.len as usize) };
        let mut count = 0usize;
        while count < dst.len() {
            match crate::arch::console_read_byte() {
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
                let boot_mode = if boot::init_cmdline().contains("shell") {
                    1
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

    fn op_boot_module_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let mod_idx = sqe.args[0] as usize;
        let dst_va = sqe.args[1];
        let Some(&file) = self.modules.get(mod_idx) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        let size = file.size as usize;
        if size == 0 {
            if let Err(e) = validate_user_va_range(dst_va, PAGE_SIZE as u64) {
                return Cqe::simple(sqe.user_data, e, 0);
            }
            return Cqe::simple(sqe.user_data, 0, 0);
        }
        let pages = size.saturating_add(PAGE_SIZE - 1) / PAGE_SIZE;
        let Some(total_map_bytes) = (pages as u64).checked_mul(PAGE_SIZE as u64) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        if let Err(e) = validate_user_va_range(dst_va, total_map_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let ro_flags = MapFlags::USER | MapFlags::READ;
        if (file.address as usize & 0xFFF) == 0 {
            let base_pa = (file.address as u64).wrapping_sub(frame::hhdm_offset());
            for p in 0..pages {
                let va = dst_va + (p * PAGE_SIZE) as u64;
                let pa = PhysAddr(base_pa + (p * PAGE_SIZE) as u64);
                if let Err(e) = self.domains[domain_idx].vspace.map_page(va, pa, ro_flags) {
                    for r in 0..p {
                        let _ = self.domains[domain_idx]
                            .vspace
                            .unmap_page(dst_va + (r * PAGE_SIZE) as u64);
                    }
                    return Cqe::simple(sqe.user_data, e, 0);
                }
            }
        } else {
            let data = file.data();
            let mut allocated = Vec::with_capacity(pages);
            for p in 0..pages {
                let Some(pa) = frame::alloc_frame() else {
                    for (r, prev_pa) in allocated.into_iter().enumerate() {
                        let _ = self.domains[domain_idx]
                            .vspace
                            .unmap_page(dst_va + (r * PAGE_SIZE) as u64);
                        frame::free_frame(prev_pa);
                    }
                    return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
                };
                let src_off = p * PAGE_SIZE;
                let copy_len = (size - src_off).min(PAGE_SIZE);
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        data.as_ptr().add(src_off),
                        frame::phys_to_virt(pa),
                        copy_len,
                    );
                }
                let va = dst_va + (p * PAGE_SIZE) as u64;
                if let Err(e) = self.domains[domain_idx].vspace.map_page(va, pa, ro_flags) {
                    frame::free_frame(pa);
                    for (r, prev_pa) in allocated.into_iter().enumerate() {
                        let _ = self.domains[domain_idx]
                            .vspace
                            .unmap_page(dst_va + (r * PAGE_SIZE) as u64);
                        frame::free_frame(prev_pa);
                    }
                    return Cqe::simple(sqe.user_data, e, 0);
                }
                allocated.push(pa);
            }
            self.domains[domain_idx].owned_frames.extend(allocated);
        }

        Cqe::simple(sqe.user_data, file.size as i64, 0)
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
                        if cpu != me_cpu {
                            crate::arch::send_ipi(cpu);
                        }
                    }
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
            if let Some(pos) = self.standalone_slabs.iter().position(|s| s.id == slab_id) {
                let slab = self.standalone_slabs.swap_remove(pos);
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
        let now_ns = crate::arch::monotonic_ns();
        let ttl_ns = if sqe.args[3] > 0 {
            sqe.args[3]
        } else {
            DEFAULT_ESCROW_TTL_NS
        };
        let expires_at_ns = now_ns.saturating_add(ttl_ns);
        match self.escrow.send(
            ep_id,
            sender_domain,
            seq_token,
            src_obj,
            src_kind_tag,
            attenuated_rights,
            src_cdt,
            expires_at_ns,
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
        let now_ns = crate::arch::monotonic_ns();
        let entry = match self
            .escrow
            .recv(ep_id, grant_id, expected_seq_token, now_ns)
        {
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

    fn op_cap_cancel_grant(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let grant_id = GrantId(sqe.cap_or_grant);
        let sender_domain = self.domains[domain_idx].id;
        match self.escrow.cancel(sender_domain, grant_id) {
            Ok(_) => Cqe::simple(sqe.user_data, errno::OK, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_ring_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let group_id = sqe.cap_or_grant;
        let base_va = sqe.args[0];
        let is_producer = match sqe.args[1] {
            0 => false,
            1 => true,
            _ => return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        };
        let reset_ring = (sqe.flags & RING_CREATE_FLAG_RESET) != 0;

        if group_id == 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let default_total_bytes =
            ((2 + SLAB_SLOT_COUNT as usize) as u64).saturating_mul(PAGE_SIZE as u64);
        if let Err(e) = validate_user_va_range(base_va, default_total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let gidx = match self.get_or_create_ipc_group(group_id) {
            Ok(i) => i,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let peer_prod_pa = self.ipc_groups[gidx].peer_prod_pa;
        let peer_cons_pa = self.ipc_groups[gidx].peer_cons_pa;
        let slab_pa = self.ipc_groups[gidx].slab_pa;
        let slab_meta = self.ipc_groups[gidx].slab_meta;
        let slab_pages = (slab_meta.total_bytes() as usize + PAGE_SIZE - 1) / PAGE_SIZE;
        let total_bytes = ((2 + slab_pages) as u64).saturating_mul(PAGE_SIZE as u64);
        if let Err(e) = validate_user_va_range(base_va, total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let tap = self.ipc_groups[gidx].tap;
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

        let map_res: Result<(), i64> = (|| {
            let vs = &mut self.domains[domain_idx].vspace;
            vs.map_page(base_va, prod_pa_to_map, prod_flags)?;
            vs.map_page(base_va + PAGE_SIZE as u64, cons_pa_to_map, cons_flags)?;
            for p in 0..slab_pages {
                let va = base_va + ((2 + p) * PAGE_SIZE) as u64;
                let pa = PhysAddr(slab_pa.0 + (p * PAGE_SIZE) as u64);
                vs.map_page(va, pa, MapFlags::USER | MapFlags::READ | MapFlags::WRITE)?;
            }
            Ok(())
        })();
        if let Err(e) = map_res {
            let vs = &mut self.domains[domain_idx].vspace;
            for p in 0..(2 + slab_pages) {
                let _ = vs.unmap_page(base_va + (p * PAGE_SIZE) as u64);
            }
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let db_to_cons = self.ipc_groups[gidx].db_to_consumer;
        let db_to_prod = self.ipc_groups[gidx].db_to_producer;
        let peer_db_idx = if is_producer { db_to_cons } else { db_to_prod };
        let db_cap = match self.alloc_cap(
            domain_idx,
            CapKind::Doorbell,
            peer_db_idx as u64,
            cap_rights::SIGNAL | cap_rights::GRANT | cap_rights::REVOKE,
            None,
        ) {
            Ok((cap, _)) => cap,
            Err(e) => {
                let vs = &mut self.domains[domain_idx].vspace;
                for p in 0..(2 + slab_pages) {
                    let _ = vs.unmap_page(base_va + (p * PAGE_SIZE) as u64);
                }
                return Cqe::simple(sqe.user_data, e, 0);
            }
        };

        // Optional: if args[2] != 0, also bind the IPC group's shared CapEndpoint into that slot
        // so the supervisor can transfer capabilities via OP_CAP_SEND/OP_CAP_RECV.
        let ep_slot_raw = sqe.args[2] as u32;
        if ep_slot_raw != 0 {
            let ep_id = self.ipc_groups[gidx].endpoint_obj_id;
            let ep_slot = CapId(ep_slot_raw);
            let _ = self.domains[domain_idx].cspace.remove(ep_slot);
            if let Err(e) = self.insert_cap_at(
                domain_idx,
                ep_slot,
                CapKind::CapEndpoint,
                ep_id,
                cap_rights::READ | cap_rights::GRANT | cap_rights::REVOKE,
                None,
            ) {
                let _ = self.domains[domain_idx].cspace.remove(db_cap);
                let vs = &mut self.domains[domain_idx].vspace;
                for p in 0..(2 + slab_pages) {
                    let _ = vs.unmap_page(base_va + (p * PAGE_SIZE) as u64);
                }
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }

        let caller_id = self.domains[domain_idx].id;
        if is_producer {
            self.ipc_groups[gidx].producer_domain_id = Some(caller_id);
            self.ipc_groups[gidx].producer_ring_va = base_va;
            self.doorbells[db_to_prod].target_domain_id = caller_id;
        } else {
            self.ipc_groups[gidx].consumer_domain_id = Some(caller_id);
            self.ipc_groups[gidx].consumer_ring_va = base_va;
            self.doorbells[db_to_cons].target_domain_id = caller_id;
        }
        if tap.is_some() {
            self.domains[domain_idx]
                .telemetry()
                .tap_active
                .store(1, Ordering::Release);
        }

        let asid = self.domains[domain_idx].vspace.asid();
        VSpace::flush_asid(asid);

        Cqe {
            user_data: sqe.user_data,
            result: db_cap.raw() as i64,
            flags: 0,
            aux32: ((slab_meta.slab_gen as u32) << 16) | (slab_meta.slab_slot as u32),
            aux64: ((SLAB_SLOT_SIZE as u64) << 32) | (PEER_RING_LEN as u64),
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
        if self.domains[target_idx].is_dead() {
            return Cqe::simple(sqe.user_data, errno::OK, 0);
        }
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
            self.push_system_cqe(target_idx, watch_cqe);
        } else if self.domains[target_idx].wake_parked_vcores() {
            wake_idle_scheduler_core(crate::arch::current_cpu().cpu_id);
        }
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn op_doorbell_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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

        let watch_gen = self.next_watch_gen;
        self.next_watch_gen += 1;
        let db_idx = self.doorbells.len();
        self.doorbells.push(DoorbellTarget {
            target_domain_id: target_id,
            watch_idx,
            watch_gen,
        });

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
                self.doorbells.pop();
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    fn op_endpoint_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let ep_id = self.next_endpoint_id;
        self.next_endpoint_id += 1;
        match self.alloc_cap(
            domain_idx,
            CapKind::CapEndpoint,
            ep_id,
            cap_rights::READ | cap_rights::GRANT | cap_rights::REVOKE,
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
        let watch_gen = self.next_watch_gen;
        self.next_watch_gen += 1;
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

    fn op_irq_ack(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let irq_cap = CapId(sqe.cap_or_grant);
        let hw_irq = match self.domains[domain_idx]
            .cspace
            .lookup(irq_cap, cap_rights::WAIT)
        {
            Ok(e) if e.kind == CapKind::Irq => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        crate::arch::unmask_external_irq(hw_irq);
        Cqe::simple(sqe.user_data, errno::OK, 0)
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
        if self.domains[domain_idx].trust_tier > TrustTier::System {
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

        // Enforce one-way trust-tier narrowing (§8).
        if !self.domains[domain_idx].trust_tier.can_spawn(child_tier) {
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

    fn op_mem_alloc(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let quota_cap = CapId(sqe.cap_or_grant);
        let num_pages = sqe.args[0] as usize;
        if !(1..=512).contains(&num_pages) {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let qid = match self.domains[domain_idx]
            .cspace
            .lookup(quota_cap, cap_rights::GRANT)
        {
            Ok(e) if e.kind == CapKind::MemoryQuota => QuotaId(e.object_id as u32),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let total_bytes = (num_pages * PAGE_SIZE) as u64;
        if let Err(e) = self.quotas.charge(qid, total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let mut pages = Vec::with_capacity(num_pages);
        for _ in 0..num_pages {
            match frame::alloc_frame() {
                Some(pa) => pages.push(pa),
                None => {
                    for pa in pages {
                        frame::free_frame(pa);
                    }
                    self.quotas.refund(qid, total_bytes);
                    return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
                }
            }
        }

        let mem_id = self.next_mem_id;
        self.next_mem_id += 1;
        self.memory_objects.push(MemoryObject {
            id: mem_id,
            pages,
            owner_quota: qid,
        });

        let rights = cap_rights::READ
            | cap_rights::WRITE
            | cap_rights::EXEC
            | cap_rights::MAP
            | cap_rights::GRANT
            | cap_rights::REVOKE;
        match self.alloc_cap(domain_idx, CapKind::Memory, mem_id, rights, None) {
            Ok((mem_cap, _)) => Cqe {
                user_data: sqe.user_data,
                result: mem_cap.raw() as i64,
                flags: 0,
                aux32: num_pages as u32,
                aux64: total_bytes,
            },
            Err(e) => {
                if let Some(pos) = self.memory_objects.iter().position(|m| m.id == mem_id) {
                    let mem = self.memory_objects.swap_remove(pos);
                    for pa in mem.pages {
                        frame::free_frame(pa);
                    }
                }
                self.quotas.refund(qid, total_bytes);
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    fn op_mem_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let mem_cap = CapId(sqe.cap_or_grant);
        let target_dom_cap = CapId(sqe.args[0] as u32);
        let dst_va = sqe.args[1];
        let map_rights = sqe.args[2] as u32;
        let page_offset = (sqe.args[3] & 0xFFFF_FFFF) as usize;
        let page_count_raw = (sqe.args[3] >> 32) as usize;

        if dst_va == 0 || (dst_va & 0xFFF) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let (mem_id, mem_rights) = match self.domains[domain_idx]
            .cspace
            .lookup(mem_cap, cap_rights::MAP)
        {
            Ok(e) if e.kind == CapKind::Memory => (e.object_id, e.rights),
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        if (map_rights & !mem_rights) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        // Strict W^X enforcement.
        if (map_rights & cap_rights::WRITE) != 0 && (map_rights & cap_rights::EXEC) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if (map_rights & (cap_rights::READ | cap_rights::WRITE | cap_rights::EXEC)) == 0 {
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
        let Some(mem_idx) = self.memory_objects.iter().position(|m| m.id == mem_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };

        let total_pages = self.memory_objects[mem_idx].pages.len();
        if page_offset >= total_pages {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let count = if page_count_raw == 0 {
            total_pages - page_offset
        } else {
            page_count_raw
        };
        if count == 0 || page_offset.checked_add(count).is_none_or(|end| end > total_pages) {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let map_bytes = (count * PAGE_SIZE) as u64;
        if let Err(e) = validate_user_va_range(dst_va, map_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let mut flags = MapFlags::USER;
        if (map_rights & cap_rights::READ) != 0 {
            flags |= MapFlags::READ;
        }
        if (map_rights & cap_rights::WRITE) != 0 {
            flags |= MapFlags::WRITE;
        }
        if (map_rights & cap_rights::EXEC) != 0 {
            flags |= MapFlags::EXEC;
        }

        let pages = &self.memory_objects[mem_idx].pages;
        let vspace = &mut self.domains[tidx].vspace;
        for i in 0..count {
            let va = dst_va + (i * PAGE_SIZE) as u64;
            let pa = pages[page_offset + i];
            if let Err(e) = vspace.map_page(va, pa, flags) {
                for r in 0..i {
                    let _ = vspace.unmap_page(dst_va + (r * PAGE_SIZE) as u64);
                }
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }

        if tidx != domain_idx {
            crate::arch::tlb_shootdown_all();
        }
        Cqe::simple(sqe.user_data, map_bytes as i64, 0)
    }

    fn op_mem_unmap(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_dom_cap = CapId(sqe.cap_or_grant);
        let va = sqe.args[0];
        let len = sqe.args[1];

        if (len & 0xFFF) != 0 || len > 64 * 1024 * 1024 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if let Err(e) = validate_user_va_range(va, len) {
            return Cqe::simple(sqe.user_data, e, 0);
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

        let pages = (len as usize) / PAGE_SIZE;
        let asid = self.domains[tidx].vspace.asid();
        for p in 0..pages {
            let _ = self.domains[tidx]
                .vspace
                .unmap_page(va + (p * PAGE_SIZE) as u64);
        }
        VSpace::flush_asid(asid);
        crate::arch::tlb_shootdown_all();
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn op_slab_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
        if let Err(e) = self.quotas.charge(qid, total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let Some(slab_pa) = frame::alloc_contiguous(pages) else {
            self.quotas.refund(qid, total_bytes);
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };

        let slab_slot = self.next_slab_slot;
        self.next_slab_slot = self.next_slab_slot.wrapping_add(1).max(2);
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
                self.quotas.refund(qid, total_bytes);
                return Cqe::simple(sqe.user_data, e, 0);
            }
        };

        let slab_id = self.next_slab_id;
        self.next_slab_id += 1;
        self.standalone_slabs.push(StandaloneSlab {
            id: slab_id,
            slab_pa,
            pages,
            meta,
            owner_quota: qid,
        });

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
                if let Some(pos) = self.standalone_slabs.iter().position(|s| s.id == slab_id) {
                    let s = self.standalone_slabs.swap_remove(pos);
                    frame::free_contiguous(s.slab_pa, s.pages);
                }
                self.quotas.refund(qid, total_bytes);
                Cqe::simple(sqe.user_data, e, 0)
            }
        }
    }

    fn op_slab_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let slab_cap = CapId(sqe.cap_or_grant);
        let target_dom_cap = CapId(sqe.args[0] as u32);
        let dst_va = sqe.args[1];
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
        let Some(sidx) = self.standalone_slabs.iter().position(|s| s.id == slab_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        let slab_pa = self.standalone_slabs[sidx].slab_pa;
        let pages = self.standalone_slabs[sidx].pages;
        let meta = self.standalone_slabs[sidx].meta;
        let total_bytes = (pages * PAGE_SIZE) as u64;
        if let Err(e) = validate_user_va_range(dst_va, total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let mut flags = MapFlags::USER | MapFlags::READ;
        if (map_rights & cap_rights::WRITE) != 0 {
            flags |= MapFlags::WRITE;
        }

        let vs = &mut self.domains[tidx].vspace;
        for p in 0..pages {
            let va = dst_va + (p * PAGE_SIZE) as u64;
            let pa = PhysAddr(slab_pa.0 + (p * PAGE_SIZE) as u64);
            if let Err(e) = vs.map_page(va, pa, flags) {
                for r in 0..p {
                    let _ = vs.unmap_page(dst_va + (r * PAGE_SIZE) as u64);
                }
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        let asid = vs.asid();
        VSpace::flush_asid(asid);
        if tidx != domain_idx {
            crate::arch::tlb_shootdown_all();
        }
        Cqe {
            user_data: sqe.user_data,
            result: total_bytes as i64,
            flags: 0,
            aux32: ((meta.slab_gen as u32) << 16) | (meta.slab_slot as u32),
            aux64: meta.total_bytes(),
        }
    }

    fn op_slab_unmap(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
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
        let Some(sidx) = self.standalone_slabs.iter().position(|s| s.id == slab_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        let pages = self.standalone_slabs[sidx].pages;
        let total_bytes = (pages * PAGE_SIZE) as u64;
        if let Err(e) = validate_user_va_range(va, total_bytes) {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let asid = self.domains[tidx].vspace.asid();
        for p in 0..pages {
            let _ = self.domains[tidx]
                .vspace
                .unmap_page(va + (p * PAGE_SIZE) as u64);
        }
        VSpace::flush_asid(asid);
        crate::arch::tlb_shootdown_all();
        Cqe::simple(sqe.user_data, errno::OK, 0)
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
        self.domains[tidx].vcores[0].ctx =
            UserContext::new(entry_va, sp, USER_BOOTSTRAP_VA as u64);
        self.domains[tidx].vcores[0].state = VCoreState::Runnable;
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
            if cpu != me_cpu {
                crate::arch::send_ipi(cpu);
            }
        }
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

    fn op_telemetry_or_flight_map(
        &mut self,
        domain_idx: usize,
        sqe: Sqe,
        is_flight: bool,
    ) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let dst_va = sqe.args[0];
        if let Err(e) = validate_user_va_range(dst_va, PAGE_SIZE as u64) {
            return Cqe::simple(sqe.user_data, e, 0);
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
        match self.domains[domain_idx]
            .vspace
            .map_page(dst_va, pa, MapFlags::USER | MapFlags::READ)
        {
            Ok(()) => Cqe::simple(sqe.user_data, dst_va as i64, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_kmsg_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let dst_va = sqe.args[0];
        if let Err(e) = validate_user_va_range(dst_va, PAGE_SIZE as u64) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let Some(pa) = crate::kmsg::log_page_pa() else {
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };
        match self.domains[domain_idx]
            .vspace
            .map_page(dst_va, pa, MapFlags::USER | MapFlags::READ)
        {
            Ok(()) => Cqe::simple(sqe.user_data, dst_va as i64, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_sys_telemetry_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let dst_va = sqe.args[0];
        if let Err(e) = validate_user_va_range(dst_va, PAGE_SIZE as u64) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let Some(pa) = crate::kmsg::sys_telemetry_pa() else {
            return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
        };
        self.refresh_system_telemetry();
        match self.domains[domain_idx]
            .vspace
            .map_page(dst_va, pa, MapFlags::USER | MapFlags::READ)
        {
            Ok(()) => Cqe::simple(sqe.user_data, dst_va as i64, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_pager_register(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let target_id = match self.domains[domain_idx].cspace.lookup(target_cap, 0) {
            Ok(e)
                if e.kind == CapKind::Domain
                    && (e.rights & (cap_rights::GRANT | cap_rights::REVOKE)) != 0 =>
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
        let caller_id = self.domains[domain_idx].id;
        self.domains[tidx].pager_domain_id = Some(caller_id);
        self.domains[tidx].pager_cookie = sqe.args[0];
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn op_anon_range_add(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let start_va = sqe.args[0];
        let len = sqe.args[1];
        let target_id = match self.domains[domain_idx]
            .cspace
            .lookup(target_cap, cap_rights::READ)
        {
            Ok(e) if e.kind == CapKind::Domain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };
        let Some(tidx) = self.find_domain_idx(target_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0);
        };
        if (len & 0xFFF) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if let Err(e) = validate_user_va_range(start_va, len) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let end_va = start_va + len;
        self.domains[tidx].anon_ranges.push((start_va, end_va));
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn op_fault_reply(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let target_cap = CapId(sqe.cap_or_grant);
        let target_id = match self.domains[domain_idx].cspace.lookup(target_cap, 0) {
            Ok(e)
                if e.kind == CapKind::Domain
                    && (e.rights & (cap_rights::REVOKE | cap_rights::GRANT | cap_rights::READ))
                        != 0 =>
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
        let caller_id = self.domains[domain_idx].id;
        if self.domains[tidx].pager_domain_id != Some(caller_id) {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let Some((frozen_vidx, far, pc, is_write, is_exec)) =
            self.domains[tidx]
                .vcores
                .iter()
                .enumerate()
                .find_map(|(vi, vc)| match vc.state {
                    VCoreState::FrozenFault {
                        far,
                        pc,
                        is_write,
                        is_exec,
                    } => Some((vi, far, pc, is_write, is_exec)),
                    _ => None,
                })
        else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };

        let action = sqe.args[0];
        match action {
            fault_reply::RESUME => {
                self.domains[tidx].vcores[frozen_vidx].state = VCoreState::Runnable;
                wake_idle_scheduler_core(crate::arch::current_cpu().cpu_id);
            }
            fault_reply::RESUME_MAP_ZERO => {
                let page_va = far & !0xFFF;
                if let Err(e) = validate_user_va_range(page_va, PAGE_SIZE as u64) {
                    return Cqe::simple(sqe.user_data, e, 0);
                }
                let qid = self.domains[tidx].quota_id;
                if let Err(e) = self.quotas.charge(qid, PAGE_SIZE as u64) {
                    return Cqe::simple(sqe.user_data, e, 0);
                }
                let Some(pa) = frame::alloc_frame() else {
                    self.quotas.refund(qid, PAGE_SIZE as u64);
                    return Cqe::simple(sqe.user_data, errno::ERR_NOMEM, 0);
                };
                if let Err(e) = self.domains[tidx].vspace.map_page(
                    page_va,
                    pa,
                    MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
                ) {
                    frame::free_frame(pa);
                    self.quotas.refund(qid, PAGE_SIZE as u64);
                    return Cqe::simple(sqe.user_data, e, 0);
                }
                self.domains[tidx].owned_frames.push(pa);
                self.sync_domain_quota_telemetry(tidx);
                self.domains[tidx].vcores[frozen_vidx].state = VCoreState::Runnable;
                wake_idle_scheduler_core(crate::arch::current_cpu().cpu_id);
            }
            fault_reply::TERMINATE => {
                let ts = self.domain_timestamp_ns(tidx);
                let aux = (action as u32) | ((is_write as u32) << 8) | ((is_exec as u32) << 9);
                emit_flight(
                    self.domains[tidx].flight_page(),
                    ts,
                    flight_event::FAULT_PAGER,
                    target_id,
                    aux,
                    far,
                    pc,
                );
                self.teardown_domain(tidx);
                return Cqe::simple(sqe.user_data, errno::OK, 0);
            }
            _ => return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
        }

        let ts = self.domain_timestamp_ns(tidx);
        let aux = (action as u32) | ((is_write as u32) << 8) | ((is_exec as u32) << 9);
        emit_flight(
            self.domains[tidx].flight_page(),
            ts,
            flight_event::FAULT_PAGER,
            target_id,
            aux,
            far,
            pc,
        );
        Cqe::simple(sqe.user_data, errno::OK, 0)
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
                    for vc in &mut self.domains[vidx].vcores {
                        if matches!(vc.state, VCoreState::Parked { .. }) {
                            vc.state = VCoreState::Runnable;
                            vc.ctx.set_return(errno::ERR_DEADLOCK);
                            woke = true;
                        }
                    }
                    if woke {
                        wake_idle_scheduler_core(me);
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

    fn op_ring_tap_attach(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let group_id = sqe.cap_or_grant;
        let tap_base_va = sqe.args[0];
        if tap_base_va == 0 || (tap_base_va & 0xFFF) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        let Some(gidx) = self.ipc_groups.iter().position(|g| g.group_id == group_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        if self.ipc_groups[gidx].tap.is_some() {
            return Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0);
        }

        let peer_prod_pa = self.ipc_groups[gidx].peer_prod_pa;
        let peer_cons_pa = self.ipc_groups[gidx].peer_cons_pa;
        let slab_pa = self.ipc_groups[gidx].slab_pa;
        let slab_meta = self.ipc_groups[gidx].slab_meta;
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
        let map_res: Result<(), i64> = (|| {
            let vs = &mut self.domains[domain_idx].vspace;
            vs.map_page(tap_base_va, peer_prod_pa, MapFlags::USER | MapFlags::READ)?;
            vs.map_page(
                tap_base_va + 0x1000,
                tap_up_cons_pa,
                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
            )?;
            vs.map_page(
                tap_base_va + 0x2000,
                tap_dn_prod_pa,
                MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
            )?;
            vs.map_page(
                tap_base_va + 0x3000,
                peer_cons_pa,
                MapFlags::USER | MapFlags::READ,
            )?;
            for p in 0..slab_pages {
                let va = tap_base_va + 0x4000 + (p * PAGE_SIZE) as u64;
                let pa = PhysAddr(slab_pa.0 + (p * PAGE_SIZE) as u64);
                vs.map_page(va, pa, MapFlags::USER | MapFlags::READ)?;
            }
            Ok(())
        })();

        if let Err(e) = map_res {
            let vs = &mut self.domains[domain_idx].vspace;
            for p in 0..(4 + slab_pages) {
                let _ = vs.unmap_page(tap_base_va + (p * PAGE_SIZE) as u64);
            }
            frame::free_frame(tap_up_cons_pa);
            frame::free_frame(tap_dn_prod_pa);
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let prod_dom_id = self.ipc_groups[gidx].producer_domain_id;
        let cons_dom_id = self.ipc_groups[gidx].consumer_domain_id;
        let prod_ring_va = self.ipc_groups[gidx].producer_ring_va;
        let cons_ring_va = self.ipc_groups[gidx].consumer_ring_va;

        if let Some(pid) = prod_dom_id {
            if let Some(pidx) = self.find_domain_idx(pid) {
                let _ = self.domains[pidx].vspace.map_page(
                    prod_ring_va + PAGE_SIZE as u64,
                    tap_up_cons_pa,
                    MapFlags::USER | MapFlags::READ,
                );
                let asid = self.domains[pidx].vspace.asid();
                VSpace::flush_asid(asid);
                self.domains[pidx]
                    .telemetry()
                    .tap_active
                    .store(1, Ordering::Release);
            }
        }
        if let Some(cid) = cons_dom_id {
            if let Some(cidx) = self.find_domain_idx(cid) {
                let _ = self.domains[cidx].vspace.map_page(
                    cons_ring_va,
                    tap_dn_prod_pa,
                    MapFlags::USER | MapFlags::READ,
                );
                let asid = self.domains[cidx].vspace.asid();
                VSpace::flush_asid(asid);
                self.domains[cidx]
                    .telemetry()
                    .tap_active
                    .store(1, Ordering::Release);
            }
        }

        crate::arch::tlb_shootdown_all();

        let caller_id = self.domains[domain_idx].id;
        let resync_mode = (sqe.flags & sqe_flags::TAP_RESYNC_MODE) != 0;
        self.ipc_groups[gidx].tap = Some(RingTapState {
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
            group_id,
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

    fn op_ring_tap_detach(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let group_id = sqe.cap_or_grant;
        let caller_id = self.domains[domain_idx].id;
        let Some(gidx) = self.ipc_groups.iter().position(|g| g.group_id == group_id) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        let Some(tap) = self.ipc_groups[gidx].tap else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        if tap.tap_domain_id != caller_id {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        self.ipc_groups[gidx].tap = None;

        let peer_prod_pa = self.ipc_groups[gidx].peer_prod_pa;
        let peer_cons_pa = self.ipc_groups[gidx].peer_cons_pa;
        let slab_meta = self.ipc_groups[gidx].slab_meta;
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

        let prod_dom_id = self.ipc_groups[gidx].producer_domain_id;
        let cons_dom_id = self.ipc_groups[gidx].consumer_domain_id;
        let prod_ring_va = self.ipc_groups[gidx].producer_ring_va;
        let cons_ring_va = self.ipc_groups[gidx].consumer_ring_va;

        if let Some(pid) = prod_dom_id {
            if let Some(pidx) = self.find_domain_idx(pid) {
                let _ = self.domains[pidx].vspace.map_page(
                    prod_ring_va + PAGE_SIZE as u64,
                    peer_cons_pa,
                    MapFlags::USER | MapFlags::READ,
                );
                let asid = self.domains[pidx].vspace.asid();
                VSpace::flush_asid(asid);
                self.domains[pidx]
                    .telemetry()
                    .tap_active
                    .store(0, Ordering::Release);
            }
        }
        if let Some(cid) = cons_dom_id {
            if let Some(cidx) = self.find_domain_idx(cid) {
                let _ = self.domains[cidx].vspace.map_page(
                    cons_ring_va,
                    peer_prod_pa,
                    MapFlags::USER | MapFlags::READ,
                );
                let asid = self.domains[cidx].vspace.asid();
                VSpace::flush_asid(asid);
                self.domains[cidx]
                    .telemetry()
                    .tap_active
                    .store(0, Ordering::Release);
            }
        }

        {
            let vs = &mut self.domains[domain_idx].vspace;
            for p in 0..(4 + slab_pages) {
                let _ = vs.unmap_page(tap.tap_base_va + (p * PAGE_SIZE) as u64);
            }
        }

        crate::arch::tlb_shootdown_all();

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
            group_id,
            0,
            tap.tap_base_va,
        );

        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn op_pci_enum_info(&self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let dev_idx = sqe.args[0] as usize;
        let query = sqe.args[1];
        let sub = sqe.args[2] as usize;

        hw::iommu::with_hardware_state(|st| {
            let Some(dev) = st.device(dev_idx) else {
                return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
            };
            match query {
                pci_query::IDENTITY => Cqe {
                    user_data: sqe.user_data,
                    result: dev.packed_vendor_device() as i64,
                    flags: 0,
                    aux32: dev.packed_bdf_irq(),
                    aux64: dev.packed_class(),
                },
                pci_query::BAR_INFO => {
                    if sub >= 6 {
                        return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
                    }
                    let bar = dev.bars[sub];
                    Cqe {
                        user_data: sqe.user_data,
                        result: bar.size as i64,
                        flags: 0,
                        aux32: bar.flags(),
                        aux64: bar.base,
                    }
                }
                pci_query::VIRTIO_CAP => {
                    if !(1..=4).contains(&sub) {
                        return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
                    }
                    let Some(cap) = dev.virtio_caps[sub] else {
                        return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
                    };
                    Cqe {
                        user_data: sqe.user_data,
                        result: cap.bar as i64,
                        flags: 0,
                        aux32: cap.offset,
                        aux64: cap.notify_off_multiplier as u64,
                    }
                }
                _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
            }
        })
    }

    fn op_platform_mmio_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let device_id = sqe.args[0];
        let dst_va = sqe.args[1];
        if device_id != cairn_abi::platform_mmio::CONSOLE_UART
            || dst_va == 0
            || (dst_va & 0xFFF) != 0
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if let Err(e) = validate_user_va_range(dst_va, PAGE_SIZE as u64) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let Some((uart_pa, uart_kind)) = crate::arch::PLATFORM_UART_MMIO else {
            return Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0);
        };
        let flags = MapFlags::USER | MapFlags::READ | MapFlags::WRITE | MapFlags::DEVICE;
        if let Err(e) = self.domains[domain_idx]
            .vspace
            .map_page(dst_va, PhysAddr(uart_pa), flags)
        {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        Cqe {
            user_data: sqe.user_data,
            result: PAGE_SIZE as i64,
            flags: 0,
            aux32: uart_kind,
            aux64: uart_pa,
        }
    }

    fn op_pci_bar_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let dev_idx = sqe.args[0] as usize;
        let bar_idx = sqe.args[1] as usize;
        let dst_va = sqe.args[2];
        if bar_idx >= 6 || dst_va == 0 || (dst_va & 0xFFF) != 0 {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let Some(bar) =
            hw::iommu::with_hardware_state(|st| st.device(dev_idx).map(|d| d.bars[bar_idx]))
        else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        if bar.base == 0 || bar.size == 0 || bar.is_io {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let base_aligned = bar.base & !0xFFF;
        let pages = ((bar.size as usize).saturating_add(PAGE_SIZE - 1) / PAGE_SIZE).clamp(1, 64);
        if let Err(e) = validate_user_va_range(dst_va, (pages * PAGE_SIZE) as u64) {
            return Cqe::simple(sqe.user_data, e, 0);
        }
        let flags = MapFlags::USER | MapFlags::READ | MapFlags::WRITE | MapFlags::DEVICE;

        for p in 0..pages {
            let va = dst_va.wrapping_add((p * PAGE_SIZE) as u64);
            let pa = PhysAddr(base_aligned.wrapping_add((p * PAGE_SIZE) as u64));
            if let Err(e) = self.domains[domain_idx].vspace.map_page(va, pa, flags) {
                for r in 0..p {
                    let _ = self.domains[domain_idx]
                        .vspace
                        .unmap_page(dst_va.wrapping_add((r * PAGE_SIZE) as u64));
                }
                return Cqe::simple(sqe.user_data, e, 0);
            }
        }
        Cqe::simple(sqe.user_data, bar.size as i64, 0)
    }

    fn op_iommu_domain_create(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        if self.domains[domain_idx].trust_tier > TrustTier::System {
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        let dev_idx = sqe.args[0] as usize;
        let Some(req_id) =
            hw::iommu::with_hardware_state(|st| st.device(dev_idx).map(|d| d.requester_id()))
        else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };

        let (iommu_dom, kind) = match hw::iommu::with_backend(|be| {
            let dom = be.create_domain()?;
            be.attach_device(dom, req_id)?;
            Ok::<(u32, u32), i64>((dom, be.kind()))
        }) {
            Ok(v) => v,
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let rights = cap_rights::READ
            | cap_rights::WRITE
            | cap_rights::DMA
            | cap_rights::REVOKE
            | cap_rights::GRANT;
        match self.alloc_cap(
            domain_idx,
            CapKind::IommuDomain,
            iommu_dom as u64,
            rights,
            None,
        ) {
            Ok((cap_id, _)) => {
                self.iommu_devices.push((iommu_dom, dev_idx));
                let ts = self.domain_timestamp_ns(domain_idx);
                emit_flight(
                    self.domains[domain_idx].flight_page(),
                    ts,
                    flight_event::IOMMU_OP,
                    self.domains[domain_idx].id,
                    iommu_dom,
                    req_id as u64,
                    kind as u64,
                );
                Cqe {
                    user_data: sqe.user_data,
                    result: cap_id.raw() as i64,
                    flags: 0,
                    aux32: kind,
                    aux64: iommu_dom as u64,
                }
            }
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_iommu_map(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let cap_id = CapId(sqe.cap_or_grant);
        let iommu_dom_id = match self.domains[domain_idx]
            .cspace
            .lookup(cap_id, cap_rights::DMA)
        {
            Ok(e) if e.kind == CapKind::IommuDomain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let iova = sqe.args[0];
        let user_va = sqe.args[1];
        let len = sqe.args[2];
        let writable = sqe.args[3] != 0;

        if (iova & 0xFFF) != 0
            || (user_va & 0xFFF) != 0
            || (len & 0xFFF) != 0
            || !(4096..=65536).contains(&len)
            || iova.checked_add(len).is_none()
            || user_va.checked_add(len).is_none()
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let page_count = (len as usize) / PAGE_SIZE;
        let mut translated: Vec<(u64, u64)> = Vec::with_capacity(page_count);
        for p in 0..page_count {
            let off = (p * PAGE_SIZE) as u64;
            let Some(pa) = self.domains[domain_idx].vspace.translate(user_va + off) else {
                return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
            };
            translated.push((iova + off, pa.0 & !0xFFF));
        }

        let map_res: Result<(), i64> = hw::iommu::with_backend(|be| {
            for (idx, &(page_iova, page_pa)) in translated.iter().enumerate() {
                if let Err(e) = be.map_page(iommu_dom_id, page_iova, page_pa, writable) {
                    for &(prev_iova, _) in &translated[..idx] {
                        let _ = be.unmap_page(iommu_dom_id, prev_iova);
                    }
                    be.sync_iotlb(iommu_dom_id);
                    return Err(e);
                }
            }
            be.sync_iotlb(iommu_dom_id);
            Ok(())
        });

        if let Err(e) = map_res {
            return Cqe::simple(sqe.user_data, e, 0);
        }

        let owner_id = self.domains[domain_idx].id;
        for (page_iova, page_pa) in translated {
            self.iommu_mappings
                .push((iommu_dom_id, page_iova, page_pa, owner_id));
        }
        self.domains[domain_idx]
            .telemetry()
            .iommu_maps
            .fetch_add(1, Ordering::Relaxed);
        let ts = self.domain_timestamp_ns(domain_idx);
        emit_flight(
            self.domains[domain_idx].flight_page(),
            ts,
            flight_event::IOMMU_OP,
            owner_id,
            iommu_dom_id,
            iova,
            len,
        );
        Cqe::simple(sqe.user_data, errno::OK, 0)
    }

    fn op_iommu_unmap(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let cap_id = CapId(sqe.cap_or_grant);
        let iommu_dom_id = match self.domains[domain_idx]
            .cspace
            .lookup(cap_id, cap_rights::DMA)
        {
            Ok(e) if e.kind == CapKind::IommuDomain => e.object_id as u32,
            Ok(_) => return Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        let iova = sqe.args[0];
        let len = sqe.args[1];
        if (iova & 0xFFF) != 0
            || (len & 0xFFF) != 0
            || !(4096..=65536).contains(&len)
            || iova.checked_add(len).is_none()
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let page_count = (len as usize) / PAGE_SIZE;
        let res: Result<(), i64> = hw::iommu::with_backend(|be| {
            let mut first_err = Ok(());
            for p in 0..page_count {
                let page_iova = iova + (p * PAGE_SIZE) as u64;
                if let Err(e) = be.unmap_page(iommu_dom_id, page_iova) {
                    if first_err.is_ok() {
                        first_err = Err(e);
                    }
                }
            }
            be.sync_iotlb(iommu_dom_id);
            first_err
        });

        let end_iova = iova + len;
        self.iommu_mappings.retain(|&(dom, page_iova, _, _)| {
            !(dom == iommu_dom_id && page_iova >= iova && page_iova < end_iova)
        });

        let ts = self.domain_timestamp_ns(domain_idx);
        emit_flight(
            self.domains[domain_idx].flight_page(),
            ts,
            flight_event::IOMMU_OP,
            self.domains[domain_idx].id,
            iommu_dom_id,
            iova,
            len,
        );

        match res {
            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }

    fn op_dma_drain_confirm(&mut self, domain_idx: usize, sqe: Sqe) -> Cqe {
        let drain_id = sqe.args[0];
        let caller_id = self.domains[domain_idx].id;
        match self.dma_drain.confirm_drain(caller_id, drain_id) {
            Ok(entry) => {
                self.finish_dma_drain_unmap(entry, false);
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }
            Err(e) => Cqe::simple(sqe.user_data, e, 0),
        }
    }
}

/// Entry point executed on secondary SMP cores (`cpu_id >= 1`).
///
/// - **Core 1** (`cpu_id == 1`): dedicated zero-trap `SQPOLL` core polling registered rings
///   and advancing QSBR quiescent states with zero `SCHED` lock contention.
/// - **Cores 2..N** (`cpu_id >= 2`): full SMP VCore scheduler cores executing runnable VCores
///   concurrently alongside Core 0 once `boot_root_supervisor` publishes `SCHED_READY`.
pub fn ap_main(cpu_id: u32) -> ! {
    if cpu_id == 1 {
        sqpoll_core_loop(cpu_id);
    }

    let idx = (cpu_id as usize).min(MAX_CPUS - 1);
    if let Some(telem) = crate::kmsg::sys_telemetry() {
        telem.cpus[idx].online.store(1, Ordering::Release);
        telem.cpus[idx].role.store(cpu_role::IDLE, Ordering::Release);
    }

    while !SCHED_READY.load(Ordering::Acquire) {
        fence(Ordering::SeqCst);
        CPU_QUIESCENT_EPOCH[idx].store(
            GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
            Ordering::Release,
        );
        core::hint::spin_loop();
    }

    smp_vcore_scheduler_loop(cpu_id);
}

/// Dedicated zero-trap `SQPOLL` loop executed on Core 1 with adaptive idle sleep.
///
/// Actively spins with zero traps while registered rings are submitting work (plus a 5 ms
/// grace window after the last serviced SQE), then arms `SQ_NOTIFY_ON_EMPTY` with a full
/// Dekker re-check and parks in `wait_for_interrupt()` so idle systems burn ~0% CPU.
fn sqpoll_core_loop(cpu_id: u32) -> ! {
    let cpu = crate::arch::current_cpu();
    let idx = (cpu_id as usize).min(MAX_CPUS - 1);
    if let Some(telem) = crate::kmsg::sys_telemetry() {
        telem.cpus[idx].online.store(1, Ordering::Release);
        telem.cpus[idx].role.store(cpu_role::SQPOLL, Ordering::Release);
        telem.cpus[idx].current_domain_id.store(0, Ordering::Relaxed);
    }

    crate::arch::enable_interrupts();
    let mut last_active_ns: u64 = 0;

    loop {
        let poll_start_ns = crate::arch::monotonic_ns();
        let serviced = sqpoll::poll_once();
        let now_ns = crate::arch::monotonic_ns();

        cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
        fence(Ordering::SeqCst);
        CPU_QUIESCENT_EPOCH[idx].store(
            GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
            Ordering::Release,
        );

        let active_rings = sqpoll::active_count();
        if serviced > 0 {
            last_active_ns = now_ns;
        }

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            telem.cpus[idx].ipi_count.store(
                cpu.ipi_count.load(Ordering::Relaxed) as u64,
                Ordering::Relaxed,
            );
            telem
                .sqpoll_total_ops
                .store(sqpoll::total_serviced(), Ordering::Relaxed);
            if serviced > 0 {
                let busy_ns = now_ns.saturating_sub(poll_start_ns).max(1);
                telem.cpus[idx]
                    .sqpoll_ticks
                    .fetch_add(busy_ns, Ordering::Relaxed);
            }
        }

        if serviced > 0 {
            continue;
        }

        // Stay in zero-trap active spin while at least one ring is registered and inside
        // the adaptive 5 ms idle grace window; otherwise enter Dekker-safe WFI/HLT sleep.
        let idle_elapsed = now_ns.saturating_sub(last_active_ns);
        if active_rings > 0 && last_active_ns != 0 && idle_elapsed < SQPOLL_IDLE_TIMEOUT_NS {
            let spin_start = crate::arch::monotonic_ns();
            core::hint::spin_loop();
            let spin_ns = crate::arch::monotonic_ns().saturating_sub(spin_start).max(1);
            if let Some(telem) = crate::kmsg::sys_telemetry() {
                telem.cpus[idx]
                    .sqpoll_ticks
                    .fetch_add(spin_ns, Ordering::Relaxed);
            }
            continue;
        }

        // Dekker sleep protocol: publish SQ_NOTIFY_ON_EMPTY, SeqCst fence, re-check rings.
        if active_rings > 0 {
            sqpoll::set_notify_on_empty(true);
            fence(Ordering::SeqCst);
            if sqpoll::poll_once() > 0 {
                last_active_ns = crate::arch::monotonic_ns();
                continue;
            }
        }

        // Re-publish QSBR quiescent epoch immediately before parking.
        fence(Ordering::SeqCst);
        CPU_QUIESCENT_EPOCH[idx].store(
            GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
            Ordering::Release,
        );

        let sleep_start_ns = crate::arch::monotonic_ns();
        SQPOLL_SLEEPING.store(true, Ordering::Release);
        crate::arch::enable_interrupts();
        crate::arch::wait_for_interrupt();
        SQPOLL_SLEEPING.store(false, Ordering::Release);
        let sleep_ns = crate::arch::monotonic_ns()
            .saturating_sub(sleep_start_ns)
            .max(1);

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            telem.cpus[idx]
                .idle_ticks
                .fetch_add(sleep_ns, Ordering::Relaxed);
        }

        // If woken while rings are registered (e.g. OP_SQPOLL_ENABLE or SUBMIT kick),
        // grant a fresh 5 ms zero-trap polling window.
        if sqpoll::active_count() > 0 {
            sqpoll::set_notify_on_empty(false);
            last_active_ns = crate::arch::monotonic_ns();
        }
    }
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
            root_quota,
            None,
            SPAWN_ROLE_STANDALONE,
        )
        .expect("failed to create root supervisor domain");
    let entry_va = elf::load_elf64(&mut rt.domains[init_idx].vspace, init_elf)
        .expect("failed to load init.elf");
    let init_sp = rt.domains[init_idx].stack_top_va;
    rt.domains[init_idx].vcores[0].ctx =
        UserContext::new(entry_va, init_sp, USER_BOOTSTRAP_VA as u64);
    rt.domains[init_idx].vcores[0].state = VCoreState::Runnable;
    rt.refresh_system_telemetry();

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

/// True multi-core SMP VCore scheduler loop executed concurrently on Core 0 and Cores 2..N.
///
/// Never holds `SCHED` while executing userspace (`user::run_user`).
fn smp_vcore_scheduler_loop(cpu_id: u32) -> ! {
    let cpu = crate::arch::current_cpu();
    let cpu_idx = (cpu_id as usize).min(MAX_CPUS - 1);
    let mut last_tier = TrustTier::System;

    if let Some(telem) = crate::kmsg::sys_telemetry() {
        telem.cpus[cpu_idx].online.store(1, Ordering::Release);
    }

    // Ensure IRQs are unmasked outside critical sections so AP/BSP cores service IPIs & timers.
    crate::arch::enable_interrupts();

    loop {
        let picked = {
            let mut guard = SCHED.lock();
            let rt = guard.as_mut().expect("SCHED uninitialized");
            rt.sync_remote_quiescent_states();
            rt.drain_qsbr_reclaimable();
            rt.poll_expired_dma_drains();
            rt.poll_timers_and_deadlines();
            let _ = rt.poll_external_irqs();
            rt.refresh_system_telemetry();
            rt.pick_next_vcore(cpu_id)
        };

        let Some((dom_idx, vcore_idx, dom_id, tier, vspace_token, mut local_ctx)) = picked else {
            if let Some(telem) = crate::kmsg::sys_telemetry() {
                telem.cpus[cpu_idx].online.store(1, Ordering::Relaxed);
                telem.cpus[cpu_idx]
                    .role
                    .store(cpu_role::IDLE, Ordering::Relaxed);
                telem.cpus[cpu_idx]
                    .current_domain_id
                    .store(0, Ordering::Relaxed);
                telem.cpus[cpu_idx].ipi_count.store(
                    cpu.ipi_count.load(Ordering::Relaxed) as u64,
                    Ordering::Relaxed,
                );
            }
            cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
            fence(Ordering::SeqCst);
            CPU_QUIESCENT_EPOCH[cpu_idx].store(
                GLOBAL_QSBR_EPOCH.load(Ordering::Acquire),
                Ordering::Release,
            );
            let idle_start_ns = crate::arch::monotonic_ns();
            IDLE_SCHED_CORES.fetch_or(1u64 << cpu_idx, Ordering::AcqRel);
            crate::arch::enable_interrupts();
            crate::arch::wait_for_interrupt();
            IDLE_SCHED_CORES.fetch_and(!(1u64 << cpu_idx), Ordering::AcqRel);
            let idle_ns = crate::arch::monotonic_ns()
                .saturating_sub(idle_start_ns)
                .max(1);
            if let Some(telem) = crate::kmsg::sys_telemetry() {
                telem.cpus[cpu_idx]
                    .idle_ticks
                    .fetch_add(idle_ns, Ordering::Relaxed);
            }
            continue;
        };

        if tier != last_tier {
            crate::arch::cross_tier_barrier();
            last_tier = tier;
        }

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            let role = match tier {
                TrustTier::Kernel | TrustTier::System => cpu_role::SYSTEM,
                TrustTier::User => cpu_role::USER,
                TrustTier::Untrusted => cpu_role::UNTRUSTED,
            };
            telem.cpus[cpu_idx].online.store(1, Ordering::Relaxed);
            telem.cpus[cpu_idx].role.store(role, Ordering::Relaxed);
            telem.cpus[cpu_idx]
                .current_domain_id
                .store(dom_id, Ordering::Relaxed);
            telem.cpus[cpu_idx].ipi_count.store(
                cpu.ipi_count.load(Ordering::Relaxed) as u64,
                Ordering::Relaxed,
            );
        }

        vspace_token.activate();
        let enter_ns = crate::arch::monotonic_ns();
        let exit = unsafe { user::run_user(&mut local_ctx) };
        let exit_ns = crate::arch::monotonic_ns();
        // Detach the user VSpace before releasing `vc.running_on` so another core can safely
        // free a dead domain's page tables without any remote CPU still referencing them in CR3/satp.
        VSpace::activate_kernel();

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            let user_ns = exit_ns.saturating_sub(enter_ns).max(1);
            telem.cpus[cpu_idx]
                .user_ticks
                .fetch_add(user_ns, Ordering::Relaxed);
        }

        // Re-acquire SCHED to commit register state, advance QSBR, and handle the trap/IRQ.
        let mut guard = SCHED.lock();
        let rt = guard.as_mut().expect("SCHED uninitialized");
        rt.core_running_tier[cpu_idx] = None;

        if !rt.domains[dom_idx].is_dead() {
            rt.domains[dom_idx]
                .telemetry()
                .cpu_ns
                .fetch_add(exit_ns.saturating_sub(enter_ns), Ordering::Relaxed);
        }

        {
            let vc = &mut rt.domains[dom_idx].vcores[vcore_idx];
            vc.running_on = None;
            if vc.state != VCoreState::Dead {
                vc.ctx = local_ctx;
            }
        }

        // If this domain was killed while this VCore was running on our core, finish freeing
        // its page tables and owned frames now that no VCore is executing in its VSpace.
        if rt.domains[dom_idx].is_dead()
            && !rt.domains[dom_idx].page_tables_freed
            && !rt.domains[dom_idx].any_vcore_running()
        {
            rt.finalize_dead_domain_resources(dom_idx);
        }

        // Record QSBR quiescent state on every userspace -> kernel boundary and drain frames.
        rt.qsbr.quiescent_state(cpu_idx);
        rt.sync_remote_quiescent_states();
        rt.drain_qsbr_reclaimable();

        if let Some(telem) = crate::kmsg::sys_telemetry() {
            let kern_ns = crate::arch::monotonic_ns()
                .saturating_sub(exit_ns)
                .max(1);
            telem.cpus[cpu_idx]
                .kernel_ticks
                .fetch_add(kern_ns, Ordering::Relaxed);
        }

        if rt.domains[dom_idx].vcores[vcore_idx].state == VCoreState::Dead {
            continue;
        }

        match exit {
            UserExit::RingEnter {
                flags,
                min_complete,
                deadline_ns,
            } => {
                if let Some(telem) = crate::kmsg::sys_telemetry() {
                    telem.trap_total_count.fetch_add(1, Ordering::Relaxed);
                }
                rt.domains[dom_idx]
                    .telemetry()
                    .ring_enters
                    .fetch_add(1, Ordering::Relaxed);
                let ts = rt.domain_timestamp_ns(dom_idx);
                emit_flight(
                    rt.domains[dom_idx].flight_page(),
                    ts,
                    flight_event::RING_ENTER,
                    dom_id,
                    flags as u32,
                    min_complete,
                    deadline_ns,
                );

                if (flags & enter_flags::SUBMIT) != 0 {
                    rt.drain_system_sq(dom_idx);
                }
                if rt.domains[dom_idx].vcores[vcore_idx].state == VCoreState::Dead {
                    continue;
                }
                rt.domains[dom_idx].vcores[vcore_idx]
                    .ctx
                    .set_return(errno::OK);

                if (flags & enter_flags::WAIT) != 0 {
                    let ready = rt.domains[dom_idx].unread_cqes() as u64;
                    let bm_pending = rt.domains[dom_idx].active_bitmap().any_pending(1);
                    if ready < min_complete && !bm_pending {
                        if deadline_ns > 0 && crate::arch::monotonic_ns() >= deadline_ns {
                            rt.domains[dom_idx].vcores[vcore_idx]
                                .ctx
                                .set_return(errno::ERR_TIMEOUT);
                        } else {
                            rt.domains[dom_idx].vcores[vcore_idx].state = VCoreState::Parked {
                                min_complete,
                                deadline_ns,
                            };
                        }
                    }
                }
            }
            UserExit::Irq => {
                rt.poll_timers_and_deadlines();
                let _ = rt.poll_external_irqs();
            }
            UserExit::PageFault {
                far,
                pc,
                esr,
                is_write,
                is_exec,
            } => {
                // 1. Inline demand-zero anon page fault fast-path (§8).
                let in_anon = !is_exec
                    && rt.domains[dom_idx]
                        .anon_ranges
                        .iter()
                        .any(|&(s, e)| far >= s && far < e);
                if in_anon {
                    let qid = rt.domains[dom_idx].quota_id;
                    let page_va = far & !0xFFF;
                    if validate_user_va_range(page_va, PAGE_SIZE as u64).is_ok()
                        && rt.quotas.charge(qid, PAGE_SIZE as u64).is_ok()
                    {
                        if let Some(pa) = frame::alloc_frame() {
                            if rt.domains[dom_idx]
                                .vspace
                                .map_page(
                                    page_va,
                                    pa,
                                    MapFlags::USER | MapFlags::READ | MapFlags::WRITE,
                                )
                                .is_ok()
                            {
                                rt.domains[dom_idx].owned_frames.push(pa);
                                rt.domains[dom_idx]
                                    .telemetry()
                                    .page_faults_inline
                                    .fetch_add(1, Ordering::Relaxed);
                                rt.sync_domain_quota_telemetry(dom_idx);
                                let ts = rt.domain_timestamp_ns(dom_idx);
                                emit_flight(
                                    rt.domains[dom_idx].flight_page(),
                                    ts,
                                    flight_event::FAULT_INLINE,
                                    dom_id,
                                    is_write as u32,
                                    far,
                                    pc,
                                );
                                continue;
                            }
                            frame::free_frame(pa);
                        }
                        rt.quotas.refund(qid, PAGE_SIZE as u64);
                    }
                }

                // 2. Registered userspace pager ring notification (§8).
                if let Some(pager_id) = rt.domains[dom_idx].pager_domain_id {
                    if let Some(pager_idx) = rt.find_domain_idx(pager_id) {
                        if !rt.domains[pager_idx].is_dead() {
                            let pager_cookie = rt.domains[dom_idx].pager_cookie;
                            rt.domains[dom_idx].vcores[vcore_idx].state =
                                VCoreState::FrozenFault {
                                    far,
                                    pc,
                                    is_write,
                                    is_exec,
                                };
                            rt.domains[dom_idx]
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
                            let ts = rt.domain_timestamp_ns(dom_idx);
                            emit_flight(
                                rt.domains[dom_idx].flight_page(),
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
                            rt.push_system_cqe(pager_idx, fault_cqe);
                            continue;
                        }
                    }
                }

                // 3. Unhandled page fault.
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
                rt.domains[dom_idx].vcores[vcore_idx].state = VCoreState::Faulted;
                if dom_id == 1 && vcore_idx == 0 {
                    // Root supervisor primary VCore faulted -> abort cleanly with non-zero code.
                    crate::arch::shutdown_with_code(1);
                }
            }
            UserExit::Exception { ec, esr, elr, far } => {
                crate::kprintln!(
                    "[EXC ] domain={} vcore={} exception: EC={:#x} ESR={:#018x} ELR={:#018x} FAR={:#018x}",
                    dom_id,
                    vcore_idx,
                    ec,
                    esr,
                    elr,
                    far
                );
                rt.domains[dom_idx].vcores[vcore_idx].state = VCoreState::Faulted;
                if dom_id == 1 && vcore_idx == 0 {
                    crate::arch::shutdown_with_code(1);
                }
            }
        }
    }
}
