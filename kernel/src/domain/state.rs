//! Lock-free per-CPU & per-domain fast-path state and strict 4-level lock hierarchy.
//!
//! # Strict Lock Ordering Hierarchy
//! To guarantee AB-BA deadlock freedom across all SMP cores (`aarch64`, `x86_64`, `riscv64`),
//! locks MUST ONLY be acquired in strictly increasing level order:
//!
//! - **Level 0 (Lock-free atomics)**:
//!   - [`CORE_STATES`] (cache-line-aligned per-CPU scheduling/SMT/QSBR state)
//!   - [`DOMAIN_META`] (cache-line-aligned per-domain state, futex waiter count & telemetry shadow)
//!   - [`DomainMemLock::futex_waiters_count`] (per-domain lock-free futex waiter count)
//!   - [`GLOBAL_RUNNABLE_COUNT`], [`PENDING_WAIT_DEADLINES`], [`SCHED_WAKE_SEQ`],
//!     [`LAST_HOUSEKEEP_NS`], [`LAST_TELEMETRY_NS`], [`EARLIEST_DMA_DRAIN_DEADLINE_NS`],
//!     [`EARLIEST_ESCROW_EXPIRY_NS`]
//!   - [`GLOBAL_QSBR_EPOCH`], [`IDLE_SCHED_CORES`], [`SQPOLL_SLEEPING`], [`SCHED_READY`]
//!   - [`SYSTEM_SHUTTING_DOWN`], [`SHUTDOWN_PARKED_CPUS`]
//!   - [`HAS_CONSOLE_WAITERS`], [`PENDING_QSBR_RECLAIM`]
//!   - [`GLOBAL_PENDING_WAIT_ANY_COUNT`], [`GLOBAL_DOORBELL_WAIT_ANY_COUNT`],
//!     [`GLOBAL_IRQ_WAIT_ANY_COUNT`]
//!   - [`ACTIVE_DOMAINS_COUNT`], [`ACTIVE_VCORES_COUNT`], [`DOMAIN_SLAB_PAGES`],
//!     [`IOMMU_DOMAINS_COUNT`], [`QSBR_QUARANTINED_COUNT`]
//!   - [`PEER_RING_COUNT`], [`STANDALONE_SLAB_PAGES`], [`NEXT_ENDPOINT_ID`],
//!     [`NEXT_WATCH_GEN`], [`NEXT_SLAB_ID`], [`NEXT_SLAB_SLOT`]
//! - **Level 1**: [`SCHED`] (`IrqSpinLock<Option<KernelRuntime>>`) — global domain table,
//!   CSpace/CDT, QSBR, memory objects, IOMMU/DMA drain, escrow, DAG watchdog, console RX buffer.
//! - **Level 2**: Per-domain [`DomainMemLock`] and per-VCore [`VCoreSchedHandle`] — never
//!   nested with each other, never holding two Level 2 locks simultaneously, and never
//!   acquiring [`SCHED`]. Standalone Level 2 acquisitions (without holding [`SCHED`]) power
//!   the zero-`SCHED` demand-zero fault path, per-CPU runqueue picking, work-stealing,
//!   context switching, external IRQ delivery, tickless timer expiry, and hot syscalls.
//! - **Level 3 (Leaf locks — mutually non-nesting, NEVER acquire Level 1, Level 2, or
//!   another Level 3 lock)**:
//!   - [`QUOTAS`] (`IrqSpinLock<MemoryQuotaTable>`) — hierarchical attenuated memory quotas.
//!     May be acquired under [`SCHED`] (Level 1) or standalone [`DomainMemLock`] (Level 2).
//!   - [`IPC_STATE`] (`IrqSpinLock<IpcRegistry>`) — capability-backed inter-domain peer ring
//!     pairs, doorbell routing table, and standalone shared buffer slabs.
//!   - [`IRQ_STATE`] (`IrqSpinLock<IrqRegistry>`) — hardware IRQ watches and pending IRQ
//!     bitmask/list enabling zero-`SCHED` external IRQ delivery and `OP_IRQ_ACK`.
//!   - [`TIMER_STATE`] (`IrqSpinLock<TimerRegistry>`) — active per-VCore and per-Domain
//!     deadlines enabling zero-`SCHED` tickless timer, `OP_WAIT_ANY`, `Parked`, and
//!     `OP_FUTEX` timeout expiration.
//!   - [`CPU_RUNQUEUES`]`[cpu]` (`[CachePadded<IrqSpinLock<CpuRunQueue>>; MAX_CPUS]`) —
//!     per-CPU cache-line-padded FIFO ready queues. Never hold two CPU runqueue locks
//!     simultaneously.
//!   - [`VCoreFastState::sys_ring`] (`IrqSpinLock<VCoreSysRing>`) — per-VCore SystemRing
//!     consumer/producer lock enabling zero-`SCHED` fast-path syscalls and cross-domain
//!     doorbell/IRQ watch CQE delivery. Never hold two `VCoreFastState::sys_ring` locks at once.
//!
//! **Invariants**:
//! 1. Never acquire a lower-or-equal level lock while holding a higher level lock.
//! 2. All Level 3 locks are strict leaves (only heap/frame allocation may occur inside).

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

use cairn_abi::{
    ActiveBitmap, ConsumerControl, DomainTelemetry, FlightRecorderPage, PAGE_SIZE, ProducerControl,
    TrustTier, errno,
};
use cairn_core::quota::{MemoryQuotaTable, QuotaId};
use cairn_core::slab::BufferSlabMeta;

use crate::arch::MAX_CPUS;
use crate::arch::user::UserContext;
use crate::arch::vspace::VSpace;
use crate::mm::frame::{self, PhysAddr};

use super::{
    DoorbellTarget, FutexWaiter, IrqWatch, KernelRuntime, PEER_PROD_VA, PeerRingPair,
    PendingWaitAny, SLAB_SLOT_COUNT, SLAB_SLOT_SIZE, SLAB_VA, SlabMapping, StandaloneSlab,
    VCoreState, VCoreSysRing, VSpaceToken, VmaAllocator, WATCH_IDX_PEER,
};

/// Maximum number of domains mirrored in the lock-free [`DOMAIN_META`] shadow table.
pub(super) const MAX_DOMAINS: usize = 1024;

/// Sentinel stored in [`CoreState::running_domain`] while a CPU is idle.
pub(super) const CORE_IDLE_DOMAIN: u32 = u32::MAX;

/// Sentinel stored in [`CoreState::running_tier`] while a CPU is idle.
pub(super) const CORE_IDLE_TIER: u8 = u8::MAX;

/// Sentinel stored in [`DomainAtomicMeta::state`] for unallocated domain slots.
pub(super) const DOMAIN_META_STATE_NONE: u8 = u8::MAX;

/// IRQ-safe spinlock protecting global SMP kernel state ([`SCHED`] and [`IPC_STATE`]).
///
/// Re-enables interrupts while spinning under contention so cross-core TLB shootdown
/// and timer IPIs are serviced promptly without stalling the lock holder.
pub(super) struct IrqSpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

impl<T> IrqSpinLock<T> {
    pub(super) const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    pub(super) fn lock(&self) -> IrqSpinLockGuard<'_, T> {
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

    #[inline]
    pub(super) fn try_lock(&self) -> Option<IrqSpinLockGuard<'_, T>> {
        let saved_irq = crate::arch::irq_save_disable();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(IrqSpinLockGuard {
                lock: self,
                saved_irq,
            })
        } else {
            crate::arch::irq_restore(saved_irq);
            None
        }
    }
}

pub(super) struct IrqSpinLockGuard<'a, T> {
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

/// Cache-line-isolated wrapper aligned to 128 bytes to eliminate false sharing across
/// 64B (x86_64 adjacent-line prefetcher) and 128B (Apple Silicon / Neoverse) cache lines.
#[repr(C, align(128))]
pub(super) struct CachePadded<T>(pub(super) T);

impl<T> CachePadded<T> {
    pub(super) const fn new(val: T) -> Self {
        Self(val)
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

/// Cache-line-aligned per-CPU lock-free scheduling, SMT trust-tier, and QSBR state.
///
/// Isolating each core onto its own 128-byte cache line eliminates false sharing across
/// idle/SQPOLL/scheduler cores and allows lock-free idle fast-path checks before touching
/// [`SCHED`].
#[repr(C, align(128))]
pub(super) struct CoreState {
    /// Currently executing domain ID on this CPU, or [`CORE_IDLE_DOMAIN`] (`u32::MAX`) when idle.
    pub(super) running_domain: AtomicU32,
    /// O(1) hint of unowned runnable VCores whose preferred CPU (`last_cpu`) is this core.
    pub(super) local_runnable_hint: AtomicU32,
    /// Lock-free observed QSBR quiescent epoch published by this CPU.
    pub(super) quiescent_epoch: AtomicU64,
    /// Currently executing `TrustTier as u8`, or [`CORE_IDLE_TIER`] (`u8::MAX`) when idle.
    /// Read atomically by SMT sibling (`cpu_id ^ 1`) for lock-free trust-tier isolation.
    pub(super) running_tier: AtomicU8,
    /// Set by a waker before issuing an IPI to wake this core out of idle `WFI`/`HLT`.
    pub(super) wake_pending: AtomicBool,
    /// Set when the currently executing VCore on this core has been stopped/killed or preempted.
    pub(super) need_resched: AtomicBool,
}

impl CoreState {
    pub(super) const fn new() -> Self {
        Self {
            running_domain: AtomicU32::new(CORE_IDLE_DOMAIN),
            local_runnable_hint: AtomicU32::new(0),
            quiescent_epoch: AtomicU64::new(0),
            running_tier: AtomicU8::new(CORE_IDLE_TIER),
            wake_pending: AtomicBool::new(false),
            need_resched: AtomicBool::new(false),
        }
    }

    #[inline]
    pub(super) fn set_running(&self, dom_id: u32, tier: TrustTier) {
        self.running_domain.store(dom_id, Ordering::Release);
        self.running_tier.store(tier as u8, Ordering::Release);
    }

    #[inline]
    pub(super) fn set_idle(&self) {
        self.running_domain.store(CORE_IDLE_DOMAIN, Ordering::Release);
        self.running_tier.store(CORE_IDLE_TIER, Ordering::Release);
        self.need_resched.store(false, Ordering::Release);
    }

    #[inline]
    pub(super) fn running_tier_opt(&self) -> Option<TrustTier> {
        match self.running_tier.load(Ordering::Acquire) {
            0 => Some(TrustTier::Kernel),
            1 => Some(TrustTier::System),
            2 => Some(TrustTier::User),
            3 => Some(TrustTier::Untrusted),
            _ => None,
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<CoreState>() == 128);
    assert!(core::mem::align_of::<CoreState>() == 128);
};

/// Cache-line-aligned per-domain lock-free state and hot telemetry shadow.
///
/// Updated atomically on every state transition, ring enter, SQE execution, futex wait/wake,
/// and doorbell signal so hot status checks (`OP_INSPECT`, `WaitSource::OtherDomain`,
/// uncontended `OP_FUTEX(WAKE)`) avoid scanning `KernelRuntime.domains` or locking
/// [`DomainMemLock`].
#[repr(C, align(128))]
pub(super) struct DomainAtomicMeta {
    /// Non-zero exit or fatal fault marker once the domain terminates/faults (`0` while live).
    pub(super) exit_marker: AtomicU64,
    /// Cumulative `ring_enter` traps executed by this domain.
    pub(super) ring_enters: AtomicU64,
    /// Cumulative System SQEs processed for this domain.
    pub(super) sqes_processed: AtomicU64,
    /// Monotonic doorbell signal sequence delivered to this domain.
    pub(super) doorbell_seq: AtomicU64,
    /// Most recent `OP_NOP` `user_data` observed for this domain (read by `OP_INSPECT`).
    pub(super) last_nop_user_data: AtomicU64,
    /// Exact count of currently parked `OP_FUTEX(WAIT)` waiters in this domain (Level 0 fast path).
    pub(super) futex_waiters_count: AtomicU32,
    /// Number of in-flight zero-`SCHED` writers preparing/pushing CQEs to VCore 0's SystemRing.
    /// `op_sqpoll_enable` waits for this count to drain to 0 after setting `sqpoll_enabled = true`
    /// so no in-flight lock-free writer can race with Core 1 SQPOLL or drop an already-popped CQE.
    pub(super) sqpoll_ring0_writers: AtomicU32,
    /// Shadow of `Domain::inspect_state() as u8`, or [`DOMAIN_META_STATE_NONE`] if unused.
    pub(super) state: AtomicU8,
    /// `true` once this domain is registered for foreign syscall trapping (`OP_SYSCALL_TRAP_REGISTER`).
    pub(super) syscall_trapped: AtomicBool,
    /// `true` while Core 1 SQPOLL is actively polling this domain's VCore 0 SystemRing.
    pub(super) sqpoll_enabled: AtomicBool,
}

impl DomainAtomicMeta {
    pub(super) const fn new() -> Self {
        Self {
            exit_marker: AtomicU64::new(0),
            ring_enters: AtomicU64::new(0),
            sqes_processed: AtomicU64::new(0),
            doorbell_seq: AtomicU64::new(0),
            last_nop_user_data: AtomicU64::new(0),
            futex_waiters_count: AtomicU32::new(0),
            sqpoll_ring0_writers: AtomicU32::new(0),
            state: AtomicU8::new(DOMAIN_META_STATE_NONE),
            syscall_trapped: AtomicBool::new(false),
            sqpoll_enabled: AtomicBool::new(false),
        }
    }

    #[inline]
    pub(super) fn reset(&self, initial_state: u8) {
        self.exit_marker.store(0, Ordering::Release);
        self.ring_enters.store(0, Ordering::Relaxed);
        self.sqes_processed.store(0, Ordering::Relaxed);
        self.doorbell_seq.store(0, Ordering::Relaxed);
        self.last_nop_user_data.store(0, Ordering::Relaxed);
        self.futex_waiters_count.store(0, Ordering::Release);
        self.sqpoll_ring0_writers.store(0, Ordering::Release);
        self.state.store(initial_state, Ordering::Release);
        self.syscall_trapped.store(false, Ordering::Release);
        self.sqpoll_enabled.store(false, Ordering::Release);
    }
}

/// RAII Dekker guard synchronizing lock-free VCore 0 SystemRing CQE writers against
/// `op_sqpoll_enable`.
///
/// While held, `op_sqpoll_enable` cannot hand VCore 0's ring to Core 1 SQPOLL, so the
/// holder may safely pop Level 2 timer/wait/futex entries and unconditionally push their
/// CQEs under `vcore0.lock_ring()` with zero possibility of CQE loss or ring races.
pub(super) struct Ring0WriterGuard {
    meta: &'static DomainAtomicMeta,
}

impl Ring0WriterGuard {
    #[inline]
    pub(super) fn try_enter(dom_id: u32) -> Option<Self> {
        let meta = domain_meta(dom_id)?;
        meta.sqpoll_ring0_writers.fetch_add(1, Ordering::SeqCst);
        if meta.sqpoll_enabled.load(Ordering::SeqCst) {
            meta.sqpoll_ring0_writers.fetch_sub(1, Ordering::Release);
            return None;
        }
        Some(Self { meta })
    }
}

impl Drop for Ring0WriterGuard {
    #[inline]
    fn drop(&mut self) {
        self.meta
            .sqpoll_ring0_writers
            .fetch_sub(1, Ordering::Release);
    }
}

const _: () = {
    assert!(core::mem::size_of::<DomainAtomicMeta>() == 128);
    assert!(core::mem::align_of::<DomainAtomicMeta>() == 128);
};

/// Fast-path VCore state mirror stored in [`VCoreFastState::state`].
pub(super) const VCORE_FAST_RUNNABLE: u8 = 0;
pub(super) const VCORE_FAST_PARKED: u8 = 1;
pub(super) const VCORE_FAST_DEAD: u8 = 2;
pub(super) const VCORE_FAST_OTHER: u8 = 3;

/// Per-VCore fast-path handle shared between `VCoreSlot`, the scheduler loop, and
/// `DoorbellTarget::target_fast` so hot syscalls execute without acquiring Level 1 [`SCHED`].
///
/// Physical ring pages (`prod_pa`, `cons_pa`, `bitmap_pa`) are always retired through QSBR
/// after all VCores cease running, guaranteeing zero use-after-free while a CPU holds an
/// `Arc<VCoreFastState>` between userspace exits.
pub(super) struct VCoreFastState {
    pub(super) base_va: u64,
    pub(super) prod_pa: PhysAddr,
    pub(super) cons_pa: PhysAddr,
    pub(super) bitmap_pa: PhysAddr,
    /// Lock-free mirror of `VCoreState` (`VCORE_FAST_*`), synchronized with `SeqCst` on park.
    pub(super) state: AtomicU8,
    /// Exact count of `pending_wait_any` entries on this VCore.
    pub(super) pending_wait_any_count: AtomicU32,
    /// True while an async `OP_TIMER_ARM` deadline is armed on this VCore.
    pub(super) pending_timer: AtomicBool,
    /// Number of 64-bit `ActiveBitmap` words (`1..=ACTIVE_BITMAP_WORDS`) with registered watches.
    pub(super) max_watch_words: AtomicU32,
    /// Set by doorbell/IRQ/VCore-wake senders so fresh wakeups never stall behind armed timers.
    pub(super) pending_wakeup: AtomicBool,
    /// True while a CPU is actively inside zero-`SCHED` `try_fast_ring_enter` on this VCore.
    pub(super) in_fast_ring_enter: AtomicBool,
    /// Level 3 leaf lock protecting the mutable `RingConsumer` cursors of this VCore's SystemRing.
    pub(super) sys_ring: IrqSpinLock<VCoreSysRing>,
}

impl VCoreFastState {
    pub(super) fn new(ring: VCoreSysRing, initial_state: u8) -> Self {
        let base_va = ring.base_va;
        let prod_pa = ring.prod_pa;
        let cons_pa = ring.cons_pa;
        let bitmap_pa = ring.bitmap_pa;
        Self {
            base_va,
            prod_pa,
            cons_pa,
            bitmap_pa,
            state: AtomicU8::new(initial_state),
            pending_wait_any_count: AtomicU32::new(0),
            pending_timer: AtomicBool::new(false),
            max_watch_words: AtomicU32::new(1),
            pending_wakeup: AtomicBool::new(false),
            in_fast_ring_enter: AtomicBool::new(false),
            sys_ring: IrqSpinLock::new(ring),
        }
    }

    #[inline]
    pub(super) fn record_watch_idx(&self, watch_idx: u32) {
        let words = ((watch_idx / 64) + 1).min(cairn_rt::ACTIVE_BITMAP_WORDS as u32);
        self.max_watch_words.fetch_max(words, Ordering::Release);
    }

    #[inline]
    pub(super) fn watch_word_limit(&self) -> usize {
        self.max_watch_words
            .load(Ordering::Acquire)
            .clamp(1, cairn_rt::ACTIVE_BITMAP_WORDS as u32) as usize
    }

    #[inline]
    pub(super) fn signal_wakeup(&self, watch_idx: u32) {
        self.record_watch_idx(watch_idx);
        self.pending_wakeup.store(true, Ordering::SeqCst);
    }

    #[inline]
    pub(super) fn clear_pending_wakeup(&self) {
        self.pending_wakeup.store(false, Ordering::SeqCst);
    }

    #[inline]
    pub(super) fn lock_ring(&self) -> IrqSpinLockGuard<'_, VCoreSysRing> {
        self.sys_ring.lock()
    }

    #[inline]
    pub(super) fn active_bitmap(&self) -> &'static ActiveBitmap {
        unsafe { &*(frame::phys_to_virt(self.bitmap_pa) as *const ActiveBitmap) }
    }

    #[inline]
    pub(super) fn unread_cqes(&self) -> u32 {
        let p = unsafe { &*(frame::phys_to_virt(self.prod_pa) as *const ProducerControl) };
        let c = unsafe { &*(frame::phys_to_virt(self.cons_pa) as *const ConsumerControl) };
        let tail = c.cq_tail.load(Ordering::Acquire);
        let head = p.cq_head.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    #[inline]
    pub(super) fn owns_frame(&self, pa: PhysAddr) -> bool {
        self.prod_pa == pa || self.cons_pa == pa || self.bitmap_pa == pa
    }
}

/// Mutable per-domain virtual memory, anonymous range, auto-VMA, owned-frame, futex,
/// and doorbell-capability mirror state protected by [`DomainMemLock`] (Level 2).
pub(super) struct DomainMemState {
    pub(super) vspace: VSpace,
    pub(super) anon_ranges: Vec<(u64, u64)>,
    pub(super) vma: VmaAllocator,
    pub(super) owned_frames: Vec<PhysAddr>,
    pub(super) futex_waiters: Vec<FutexWaiter>,
    /// Mirror of live `(cap_id_raw, doorbell_id)` entries with `cap_rights::SIGNAL` in this
    /// domain's `CSpace`, enabling zero-`SCHED` `OP_DOORBELL_RING` capability lookup.
    pub(super) doorbell_caps: Vec<(u32, usize)>,
    /// Mirror of live `(cap_id_raw, hw_irq)` entries with `cap_rights::WAIT` in this
    /// domain's `CSpace`, enabling zero-`SCHED` `OP_IRQ_ACK` capability lookup.
    pub(super) irq_caps: Vec<(u32, u32)>,
    /// Mirror of live per-domain VCore scheduling handles indexed by `vcore_idx`,
    /// enabling zero-`SCHED` `OP_VCORE_WAKE` sibling wakeup.
    pub(super) vcores: Vec<Option<Arc<VCoreSchedHandle>>>,
    /// Guarded bootstrap BufferSlab physical base (`PhysAddr::ZERO` once invalidated on
    /// peer endpoint revocation so kernel HHDM reads/writes can never UAF freed frames).
    pub(super) slab_pa: PhysAddr,
    /// Metadata for `slab_pa`.
    pub(super) slab_meta: BufferSlabMeta,
    /// `Some(endpoint_id)` when `slab_pa` is backed by a revocable `PeerRingPair`.
    pub(super) slab_endpoint_id: Option<u64>,
    /// Set to `true` under lock during `teardown_domain` so standalone demand-zero fault
    /// fast paths immediately abort before page tables can be reclaimed.
    pub(super) dead: bool,
    /// Set to `true` under lock in `finalize_dead_domain_resources` before freeing page tables.
    pub(super) page_tables_freed: bool,
    /// Next expected sequential demand-zero VA (`page_va + mapped_bytes`) for adaptive prefaulting.
    pub(super) last_fault_next_va: u64,
    /// Consecutive sequential demand-zero pages faulted without break (drives 16-page / 2 MiB promotion).
    pub(super) seq_fault_pages: u32,
}

/// Cache-line-isolated Level 2 per-domain lock wrapping [`DomainMemState`] plus immutable
/// domain descriptors needed by zero-`SCHED` demand-zero fault and syscall fast paths.
#[repr(C, align(128))]
pub(super) struct DomainMemLock {
    pub(super) domain_id: u32,
    pub(super) trust_tier: TrustTier,
    pub(super) quota_id: QuotaId,
    pub(super) telemetry_pa: PhysAddr,
    pub(super) flight_pa: PhysAddr,
    /// Lock-free mirror of `state.futex_waiters.len()` (also mirrored into [`DOMAIN_META`]).
    pub(super) futex_waiters_count: AtomicU32,
    /// Lock-free mirror of `state.dead` checked by scheduler fast paths before QSBR publish.
    dead: AtomicBool,
    state: IrqSpinLock<DomainMemState>,
}

impl DomainMemLock {
    pub(super) fn new(
        domain_id: u32,
        trust_tier: TrustTier,
        quota_id: QuotaId,
        telemetry_pa: PhysAddr,
        flight_pa: PhysAddr,
        state: DomainMemState,
    ) -> Self {
        Self {
            domain_id,
            trust_tier,
            quota_id,
            telemetry_pa,
            flight_pa,
            futex_waiters_count: AtomicU32::new(0),
            dead: AtomicBool::new(false),
            state: IrqSpinLock::new(state),
        }
    }

    #[inline]
    pub(super) fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn mark_dead(&self) -> bool {
        self.dead.swap(true, Ordering::SeqCst)
    }

    #[inline]
    pub(super) fn lock(&self) -> IrqSpinLockGuard<'_, DomainMemState> {
        self.state.lock()
    }

    #[inline]
    pub(super) fn register_doorbell_cap(&self, cap_id: u32, db_id: usize) {
        let mut mem = self.state.lock();
        if let Some(entry) = mem.doorbell_caps.iter_mut().find(|(c, _)| *c == cap_id) {
            entry.1 = db_id;
        } else {
            mem.doorbell_caps.push((cap_id, db_id));
        }
    }

    #[inline]
    pub(super) fn unregister_doorbell_cap(&self, cap_id: u32) {
        let mut mem = self.state.lock();
        mem.doorbell_caps.retain(|&(c, _)| c != cap_id);
    }

    #[inline]
    pub(super) fn lookup_doorbell_cap(&self, cap_id: u32) -> Option<usize> {
        let mem = self.state.lock();
        if mem.dead {
            return None;
        }
        mem.doorbell_caps
            .iter()
            .find(|&&(c, _)| c == cap_id)
            .map(|&(_, db_id)| db_id)
    }

    #[inline]
    pub(super) fn register_irq_cap(&self, cap_id: u32, hw_irq: u32) {
        let mut mem = self.state.lock();
        if let Some(entry) = mem.irq_caps.iter_mut().find(|(c, _)| *c == cap_id) {
            entry.1 = hw_irq;
        } else {
            mem.irq_caps.push((cap_id, hw_irq));
        }
    }

    #[inline]
    pub(super) fn unregister_irq_cap(&self, cap_id: u32) {
        let mut mem = self.state.lock();
        mem.irq_caps.retain(|&(c, _)| c != cap_id);
    }

    #[inline]
    pub(super) fn lookup_irq_cap(&self, cap_id: u32) -> Option<u32> {
        let mem = self.state.lock();
        if mem.dead {
            return None;
        }
        mem.irq_caps
            .iter()
            .find(|&&(c, _)| c == cap_id)
            .map(|&(_, hw_irq)| hw_irq)
    }

    #[inline]
    pub(super) fn has_irq_cap_for(&self, hw_irq: u32) -> bool {
        let mem = self.state.lock();
        if mem.dead {
            return false;
        }
        mem.irq_caps.iter().any(|&(_, irq)| irq == hw_irq)
    }

    #[inline]
    pub(super) fn set_vcore_handle(&self, vcore_idx: usize, handle: Arc<VCoreSchedHandle>) {
        let mut mem = self.state.lock();
        if mem.vcores.len() <= vcore_idx {
            mem.vcores.resize_with(vcore_idx + 1, || None);
        }
        mem.vcores[vcore_idx] = Some(handle);
    }

    #[inline]
    pub(super) fn clear_vcore_handle(&self, vcore_idx: usize) {
        let mut mem = self.state.lock();
        if let Some(slot) = mem.vcores.get_mut(vcore_idx) {
            *slot = None;
        }
    }

    #[inline]
    pub(super) fn lookup_vcore_handle(&self, vcore_idx: usize) -> Option<Arc<VCoreSchedHandle>> {
        let mem = self.state.lock();
        if mem.dead {
            return None;
        }
        mem.vcores.get(vcore_idx).and_then(|s| s.as_ref()).cloned()
    }

    #[inline]
    pub(super) fn futex_waiter_count(&self) -> u32 {
        self.futex_waiters_count.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn sync_futex_waiter_count(&self, count: usize) {
        let n = count as u32;
        self.futex_waiters_count.store(n, Ordering::SeqCst);
        if let Some(meta) = domain_meta(self.domain_id) {
            meta.futex_waiters_count.store(n, Ordering::SeqCst);
        }
    }

    #[inline]
    pub(super) fn telemetry(&self) -> &'static DomainTelemetry {
        unsafe { &*(frame::phys_to_virt(self.telemetry_pa) as *const DomainTelemetry) }
    }

    #[inline]
    pub(super) fn flight_page(&self) -> &'static FlightRecorderPage {
        unsafe { &*(frame::phys_to_virt(self.flight_pa) as *const FlightRecorderPage) }
    }

    #[inline]
    pub(super) fn coarsen_timestamp_ns(&self, ns: u64) -> u64 {
        if self.trust_tier >= TrustTier::Untrusted {
            ns & !0xF_FFFF
        } else {
            ns
        }
    }

    #[inline]
    pub(super) fn domain_timestamp_ns(&self) -> u64 {
        self.coarsen_timestamp_ns(crate::arch::monotonic_ns())
    }
}

/// Mutable per-VCore scheduling, wait, timer & register context protected by [`VCoreSchedHandle`] (Level 2).
pub(super) struct VCoreSchedMutable {
    pub(super) ctx: UserContext,
    pub(super) state: VCoreState,
    pub(super) running_on: Option<u32>,
    pub(super) last_cpu: Option<u32>,
    pub(super) queued_on: Option<usize>,
    pub(super) slice_used_ns: u64,
    pub(super) dead: bool,
    pub(super) pending_wait_any: Vec<PendingWaitAny>,
    pub(super) timer_deadline_ns: Option<(u64, u64)>,
}

/// Per-VCore cache-line-isolated scheduling handle stored in both [`super::VCoreSlot`] and
/// per-CPU [`CPU_RUNQUEUES`].
///
/// Immutable identity fields (`dom_idx`, `vcore_idx`, `dom_id`, `tier`, `vspace_token`,
/// `dom_mem`, `vcore_fast`) can be inspected lock-free (e.g., for priority and SMT sibling
/// trust-tier isolation inside Level 3 [`CPU_RUNQUEUES`]). Mutable scheduling fields live
/// under Level 2 `inner` (`IrqSpinLock<VCoreSchedMutable>`), enabling zero-`SCHED` idle
/// wakeup, timer-preempt/yield context switches, and busiest-first work-stealing.
pub(super) struct VCoreSchedHandle {
    pub(super) dom_idx: usize,
    pub(super) vcore_idx: usize,
    pub(super) dom_id: u32,
    pub(super) tier: TrustTier,
    pub(super) vspace_token: VSpaceToken,
    pub(super) dom_mem: Arc<DomainMemLock>,
    pub(super) vcore_fast: Option<Arc<VCoreFastState>>,
    /// Logical CPU ID while this VCore has activated its user `VSpace` and is entering/in
    /// userspace, or `u32::MAX` once `VSpace::activate_kernel()` has detached it (cleared
    /// BEFORE acquiring `SCHED.lock()` so `OP_VCORE_STOP` can wait synchronously without deadlock).
    pub(super) on_cpu: AtomicU32,
    inner: IrqSpinLock<VCoreSchedMutable>,
}

impl VCoreSchedHandle {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        dom_idx: usize,
        vcore_idx: usize,
        dom_id: u32,
        tier: TrustTier,
        vspace_token: VSpaceToken,
        dom_mem: Arc<DomainMemLock>,
        vcore_fast: Option<Arc<VCoreFastState>>,
        ctx: UserContext,
        state: VCoreState,
    ) -> Self {
        Self {
            dom_idx,
            vcore_idx,
            dom_id,
            tier,
            vspace_token,
            dom_mem,
            vcore_fast,
            on_cpu: AtomicU32::new(u32::MAX),
            inner: IrqSpinLock::new(VCoreSchedMutable {
                ctx,
                state,
                running_on: None,
                last_cpu: None,
                queued_on: None,
                slice_used_ns: 0,
                dead: state == VCoreState::Dead,
                pending_wait_any: Vec::new(),
                timer_deadline_ns: None,
            }),
        }
    }

    #[inline]
    pub(super) fn lock(&self) -> IrqSpinLockGuard<'_, VCoreSchedMutable> {
        self.inner.lock()
    }
}

/// Per-CPU FIFO ready queue storing unowned runnable [`Arc<VCoreSchedHandle>`] entries.
///
/// Protected by [`CPU_RUNQUEUES`]`[cpu]` (Level 3 leaf lock). Never acquires [`SCHED`],
/// [`DomainMemLock`], [`VCoreSchedHandle`], [`QUOTAS`], [`IPC_STATE`], or another CPU's
/// runqueue lock.
pub(super) struct CpuRunQueue {
    pub(super) entries: VecDeque<Arc<VCoreSchedHandle>>,
}

impl CpuRunQueue {
    pub(super) const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }
}

/// Per-CPU cache-line-aligned lock-free state array indexed by logical `cpu_id`.
pub(super) static CORE_STATES: [CoreState; MAX_CPUS] = [const { CoreState::new() }; MAX_CPUS];

/// Per-domain cache-line-aligned lock-free status & telemetry shadow indexed by `domain_id`.
pub(super) static DOMAIN_META: [DomainAtomicMeta; MAX_DOMAINS] =
    [const { DomainAtomicMeta::new() }; MAX_DOMAINS];

/// Returns the lock-free [`DomainAtomicMeta`] shadow entry for `domain_id` if in range.
#[inline]
pub(super) fn domain_meta(domain_id: u32) -> Option<&'static DomainAtomicMeta> {
    DOMAIN_META.get(domain_id as usize)
}

/// Level 1 global SMP microkernel runtime protected by [`IrqSpinLock`].
pub(super) static SCHED: CachePadded<IrqSpinLock<Option<KernelRuntime>>> =
    CachePadded::new(IrqSpinLock::new(None));

/// Level 3 leaf lock protecting the hierarchical attenuated [`MemoryQuotaTable`].
/// Strictly ordered after [`SCHED`] (Level 1) and [`DomainMemLock`] (Level 2); never acquires
/// any other lock so the demand-zero page fault fast path can enforce exact byte-for-byte
/// quota limits without touching [`SCHED`].
pub(super) static QUOTAS: CachePadded<IrqSpinLock<MemoryQuotaTable>> =
    CachePadded::new(IrqSpinLock::new(MemoryQuotaTable::new()));

/// Level 3 leaf lock protecting capability-backed peer ring pairs, doorbell routing, and
/// standalone shared buffer slabs. Never acquires [`SCHED`], [`DomainMemLock`], [`QUOTAS`],
/// [`IRQ_STATE`], [`TIMER_STATE`], or [`CPU_RUNQUEUES`].
pub(super) static IPC_STATE: CachePadded<IrqSpinLock<IpcRegistry>> =
    CachePadded::new(IrqSpinLock::new(IpcRegistry::new()));

/// Level 3 leaf lock protecting hardware IRQ watch registrations and pending external IRQs.
/// Enables zero-`SCHED` external IRQ delivery and `OP_IRQ_ACK`.
pub(super) static IRQ_STATE: CachePadded<IrqSpinLock<IrqRegistry>> =
    CachePadded::new(IrqSpinLock::new(IrqRegistry::new()));

/// Level 3 leaf lock protecting active per-VCore and per-Domain timer/wait/futex deadlines.
/// Enables zero-`SCHED` tickless timer expiration and exact O(active_timers) deadline tracking.
pub(super) static TIMER_STATE: CachePadded<IrqSpinLock<TimerRegistry>> =
    CachePadded::new(IrqSpinLock::new(TimerRegistry::new()));

/// Level 3 per-CPU cache-line-padded FIFO ready queues indexed by logical `cpu_id`.
/// Strict leaf lock: never acquires [`SCHED`], [`DomainMemLock`], [`QUOTAS`], [`IPC_STATE`],
/// [`IRQ_STATE`], [`TIMER_STATE`], or another CPU's runqueue lock simultaneously.
pub(super) static CPU_RUNQUEUES: [CachePadded<IrqSpinLock<CpuRunQueue>>; MAX_CPUS] =
    [const { CachePadded::new(IrqSpinLock::new(CpuRunQueue::new())) }; MAX_CPUS];

/// Atomically decrements [`GLOBAL_RUNNABLE_COUNT`] by `n` with saturating protection.
#[inline]
pub(super) fn decrement_global_runnable(n: u32) {
    if n == 0 {
        return;
    }
    let mut cur = GLOBAL_RUNNABLE_COUNT.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(n);
        match GLOBAL_RUNNABLE_COUNT.compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

/// Published once Core 0 has loaded `init.elf` into `SCHED` so AP scheduler cores can start.
pub(super) static SCHED_READY: AtomicBool = AtomicBool::new(false);

/// Set to `true` during graceful `OP_SYSTEM_SHUTDOWN` so all secondary CPUs park cleanly.
pub(super) static SYSTEM_SHUTTING_DOWN: CachePadded<AtomicBool> =
    CachePadded::new(AtomicBool::new(false));

/// Count of secondary CPUs that have observed [`SYSTEM_SHUTTING_DOWN`] and parked.
pub(super) static SHUTDOWN_PARKED_CPUS: CachePadded<AtomicU32> =
    CachePadded::new(AtomicU32::new(0));

/// Lock-free count of unowned (`running_on.is_none()`) runnable VCores across all domains.
/// Checked by idle scheduler cores before acquiring [`SCHED`].
pub(super) static GLOBAL_RUNNABLE_COUNT: CachePadded<AtomicU32> =
    CachePadded::new(AtomicU32::new(0));

/// Earliest pending timer, parked-VCore timeout, `OP_WAIT_ANY`, DMA drain, or escrow expiry
/// deadline in monotonic nanoseconds (`u64::MAX` when no timed waiters exist).
pub(super) static PENDING_WAIT_DEADLINES: CachePadded<AtomicU64> =
    CachePadded::new(AtomicU64::new(u64::MAX));

/// Monotonic nanosecond timestamp of the most recent global housekeeping pass.
pub(super) static LAST_HOUSEKEEP_NS: CachePadded<AtomicU64> = CachePadded::new(AtomicU64::new(0));

/// Monotonic nanosecond timestamp of the most recent lock-free 40 Hz system telemetry refresh.
pub(super) static LAST_TELEMETRY_NS: CachePadded<AtomicU64> = CachePadded::new(AtomicU64::new(0));

/// Earliest pending IOMMU DMA drain deadline (`u64::MAX` when no drains are active).
pub(super) static EARLIEST_DMA_DRAIN_DEADLINE_NS: CachePadded<AtomicU64> =
    CachePadded::new(AtomicU64::new(u64::MAX));

/// Earliest pending escrow capability grant expiry (`u64::MAX` when escrow is empty).
pub(super) static EARLIEST_ESCROW_EXPIRY_NS: CachePadded<AtomicU64> =
    CachePadded::new(AtomicU64::new(u64::MAX));

/// Monotonic wake sequence bumped whenever a VCore becomes runnable or an idle wake is issued.
/// Used by the Dekker idle sleep protocol to prevent missed wakeups without spinning.
pub(super) static SCHED_WAKE_SEQ: CachePadded<AtomicU64> = CachePadded::new(AtomicU64::new(0));

/// Lock-free mirror of `KernelRuntime.qsbr.global_epoch()` for AP SQPOLL & idle cores.
pub(super) static GLOBAL_QSBR_EPOCH: CachePadded<AtomicU64> = CachePadded::new(AtomicU64::new(1));

/// Bitmask of scheduler cores currently sleeping in `wait_for_interrupt` (for instant IPI wakeup).
pub(super) static IDLE_SCHED_CORES: CachePadded<AtomicU64> = CachePadded::new(AtomicU64::new(0));

/// True while the dedicated `SQPOLL` core (Core 1) is parked in adaptive idle `wait_for_interrupt`.
pub(super) static SQPOLL_SLEEPING: CachePadded<AtomicBool> =
    CachePadded::new(AtomicBool::new(false));

/// True while at least one System/Kernel domain has a pending `OP_WAIT_ANY` on console/self-ring.
pub(super) static HAS_CONSOLE_WAITERS: CachePadded<AtomicBool> =
    CachePadded::new(AtomicBool::new(false));

/// True while a userspace domain (`tty-svc`) owns direct MMIO access to the console UART.
pub(super) static CONSOLE_OWNED_BY_USER: AtomicBool = AtomicBool::new(false);

/// True while `KernelRuntime.qsbr.pending_count() > 0` so Core 0 drains quarantined frames.
pub(super) static PENDING_QSBR_RECLAIM: AtomicBool = AtomicBool::new(false);

/// Exact lock-free count of active `PendingWaitAny` registrations across all live domains.
pub(super) static GLOBAL_PENDING_WAIT_ANY_COUNT: AtomicU32 = AtomicU32::new(0);

/// Exact lock-free count of active `PendingWaitAny` registrations watching a `WaitSource::Doorbell`.
pub(super) static GLOBAL_DOORBELL_WAIT_ANY_COUNT: AtomicU32 = AtomicU32::new(0);

/// Exact lock-free count of active `PendingWaitAny` registrations watching a `WaitSource::Irq`.
pub(super) static GLOBAL_IRQ_WAIT_ANY_COUNT: AtomicU32 = AtomicU32::new(0);

/// Lock-free telemetry mirrors updated on cold domain/VCore/IOMMU/QSBR transitions so the
/// 40 Hz `SystemTelemetryPage` refresh runs completely without acquiring Level 1 [`SCHED`].
pub(super) static ACTIVE_DOMAINS_COUNT: AtomicU32 = AtomicU32::new(0);
pub(super) static ACTIVE_VCORES_COUNT: AtomicU32 = AtomicU32::new(0);
pub(super) static DOMAIN_SLAB_PAGES: AtomicU64 = AtomicU64::new(0);
pub(super) static IOMMU_DOMAINS_COUNT: AtomicU32 = AtomicU32::new(0);
pub(super) static QSBR_QUARANTINED_COUNT: AtomicU64 = AtomicU64::new(0);

/// Lock-free mirror of `IPC_STATE.peer_rings.len()` for telemetry reads without locking `IPC_STATE`.
pub(super) static PEER_RING_COUNT: AtomicU32 = AtomicU32::new(0);

/// Lock-free mirror of total physical pages held by `IPC_STATE.standalone_slabs`.
pub(super) static STANDALONE_SLAB_PAGES: AtomicU64 = AtomicU64::new(0);

/// Lock-free monotonic ID generators for IPC endpoints, watch generations, and standalone slabs.
pub(super) static NEXT_ENDPOINT_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_WATCH_GEN: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_SLAB_ID: AtomicU64 = AtomicU64::new(2);
pub(super) static NEXT_SLAB_SLOT: AtomicU32 = AtomicU32::new(2);

/// Hardware IRQ watch table and pending external IRQ queue protected by Level 3 [`IRQ_STATE`].
/// Never acquires [`SCHED`], [`DomainMemLock`], [`VCoreSchedHandle`], or any other Level 3 lock.
pub(super) struct IrqRegistry {
    pub(super) watches: Vec<IrqWatch>,
    pub(super) pending_irqs: Vec<u32>,
}

impl IrqRegistry {
    pub(super) const fn new() -> Self {
        Self {
            watches: Vec::new(),
            pending_irqs: Vec::new(),
        }
    }

    pub(super) fn add_watch(&mut self, watch: IrqWatch) {
        self.watches
            .retain(|w| !(w.domain_id == watch.domain_id && w.hw_irq == watch.hw_irq));
        self.watches.push(watch);
    }

    /// Removes `(domain_id, hw_irq)` watches; returns `true` if no watchers remain for `hw_irq`.
    pub(super) fn remove_watch(&mut self, domain_id: u32, hw_irq: u32) -> bool {
        self.watches
            .retain(|w| !(w.domain_id == domain_id && w.hw_irq == hw_irq));
        !self.watches.iter().any(|w| w.hw_irq == hw_irq)
    }

    /// Removes all IRQ watches belonging to `domain_id` and returns any `hw_irq` lines that
    /// now have zero remaining watchers (and should therefore be masked in hardware).
    pub(super) fn remove_domain(&mut self, domain_id: u32) -> Vec<u32> {
        let mut removed: Vec<u32> = Vec::new();
        self.watches.retain(|w| {
            if w.domain_id == domain_id {
                if !removed.contains(&w.hw_irq) {
                    removed.push(w.hw_irq);
                }
                false
            } else {
                true
            }
        });
        removed.retain(|&hw_irq| !self.watches.iter().any(|w| w.hw_irq == hw_irq));
        removed
    }

    /// Rebinds any watches owned by a dying secondary VCore `(domain_id, vcore_idx)` to the
    /// domain's fallback live VCore (typically VCore 0), or drops them if none exists.
    pub(super) fn rebind_vcore(
        &mut self,
        domain_id: u32,
        dead_vcore_idx: u32,
        fallback: Option<(u32, Arc<VCoreFastState>, Arc<VCoreSchedHandle>)>,
    ) {
        match fallback {
            Some((fb_idx, fb_fast, fb_sched)) => {
                for w in &mut self.watches {
                    if w.domain_id == domain_id && w.vcore_idx == dead_vcore_idx {
                        w.vcore_idx = fb_idx;
                        w.target_fast = Arc::clone(&fb_fast);
                        w.target_sched = Arc::clone(&fb_sched);
                    }
                }
            }
            None => {
                self.watches
                    .retain(|w| !(w.domain_id == domain_id && w.vcore_idx == dead_vcore_idx));
            }
        }
    }
}

/// Active timer/wait/park/futex deadlines protected by Level 3 [`TIMER_STATE`].
/// Never acquires [`SCHED`], [`DomainMemLock`], [`VCoreSchedHandle`], or any other Level 3 lock.
pub(super) struct TimerRegistry {
    /// Deduped earliest known deadline per live `(dom_id, vcore_idx)` handle.
    pub(super) vcore_deadlines: Vec<(u64, Arc<VCoreSchedHandle>)>,
    /// Deduped earliest known timed futex deadline per live `dom_id`.
    pub(super) futex_deadlines: Vec<(u64, Arc<DomainMemLock>)>,
}

impl TimerRegistry {
    pub(super) const fn new() -> Self {
        Self {
            vcore_deadlines: Vec::new(),
            futex_deadlines: Vec::new(),
        }
    }

    pub(super) fn recompute_earliest_deadline(&self) -> u64 {
        let mut earliest = EARLIEST_DMA_DRAIN_DEADLINE_NS
            .load(Ordering::Acquire)
            .min(EARLIEST_ESCROW_EXPIRY_NS.load(Ordering::Acquire));
        for (dl, _) in &self.vcore_deadlines {
            earliest = earliest.min(*dl);
        }
        for (dl, _) in &self.futex_deadlines {
            earliest = earliest.min(*dl);
        }
        PENDING_WAIT_DEADLINES.store(earliest, Ordering::Release);
        earliest
    }

    pub(super) fn register_vcore(&mut self, deadline_ns: u64, handle: &Arc<VCoreSchedHandle>) {
        if deadline_ns == 0 || deadline_ns == u64::MAX {
            return;
        }
        let dom_id = handle.dom_id;
        let vcore_idx = handle.vcore_idx;
        if let Some(entry) = self
            .vcore_deadlines
            .iter_mut()
            .find(|(_, h)| h.dom_id == dom_id && h.vcore_idx == vcore_idx)
        {
            if deadline_ns < entry.0 {
                entry.0 = deadline_ns;
            }
            entry.1 = Arc::clone(handle);
        } else {
            self.vcore_deadlines.push((deadline_ns, Arc::clone(handle)));
        }
        PENDING_WAIT_DEADLINES.fetch_min(deadline_ns, Ordering::AcqRel);
    }

    pub(super) fn register_futex(&mut self, deadline_ns: u64, dom_mem: &Arc<DomainMemLock>) {
        if deadline_ns == 0 || deadline_ns == u64::MAX {
            return;
        }
        let dom_id = dom_mem.domain_id;
        if let Some(entry) = self
            .futex_deadlines
            .iter_mut()
            .find(|(_, m)| m.domain_id == dom_id)
        {
            if deadline_ns < entry.0 {
                entry.0 = deadline_ns;
            }
            entry.1 = Arc::clone(dom_mem);
        } else {
            self.futex_deadlines
                .push((deadline_ns, Arc::clone(dom_mem)));
        }
        PENDING_WAIT_DEADLINES.fetch_min(deadline_ns, Ordering::AcqRel);
    }

    pub(super) fn drain_expired(
        &mut self,
        now_ns: u64,
    ) -> (Vec<Arc<VCoreSchedHandle>>, Vec<Arc<DomainMemLock>>) {
        let mut exp_vcores: Vec<Arc<VCoreSchedHandle>> = Vec::new();
        let mut i = 0usize;
        while i < self.vcore_deadlines.len() {
            if self.vcore_deadlines[i].0 <= now_ns {
                let (_, h) = self.vcore_deadlines.swap_remove(i);
                exp_vcores.push(h);
            } else {
                i += 1;
            }
        }
        let mut exp_futexes: Vec<Arc<DomainMemLock>> = Vec::new();
        let mut j = 0usize;
        while j < self.futex_deadlines.len() {
            if self.futex_deadlines[j].0 <= now_ns {
                let (_, m) = self.futex_deadlines.swap_remove(j);
                exp_futexes.push(m);
            } else {
                j += 1;
            }
        }
        self.recompute_earliest_deadline();
        (exp_vcores, exp_futexes)
    }

    pub(super) fn prune_domain(&mut self, dom_id: u32) {
        self.vcore_deadlines.retain(|(_, h)| h.dom_id != dom_id);
        self.futex_deadlines.retain(|(_, m)| m.domain_id != dom_id);
        self.recompute_earliest_deadline();
    }

    pub(super) fn prune_vcore(&mut self, dom_id: u32, vcore_idx: usize) {
        self.vcore_deadlines
            .retain(|(_, h)| !(h.dom_id == dom_id && h.vcore_idx == vcore_idx));
        self.recompute_earliest_deadline();
    }
}

#[inline]
pub(super) fn register_vcore_deadline(deadline_ns: u64, handle: &Arc<VCoreSchedHandle>) {
    if deadline_ns == 0 || deadline_ns == u64::MAX {
        return;
    }
    TIMER_STATE.lock().register_vcore(deadline_ns, handle);
}

#[inline]
pub(super) fn register_futex_deadline(deadline_ns: u64, dom_mem: &Arc<DomainMemLock>) {
    if deadline_ns == 0 || deadline_ns == u64::MAX {
        return;
    }
    TIMER_STATE.lock().register_futex(deadline_ns, dom_mem);
}

#[inline]
pub(super) fn sync_dma_drain_deadline(deadline_ns: u64) {
    EARLIEST_DMA_DRAIN_DEADLINE_NS.store(deadline_ns, Ordering::Release);
    if deadline_ns != u64::MAX {
        let mut reg = TIMER_STATE.lock();
        PENDING_WAIT_DEADLINES.fetch_min(deadline_ns, Ordering::AcqRel);
        let _ = &mut reg;
    } else {
        TIMER_STATE.lock().recompute_earliest_deadline();
    }
}

#[inline]
pub(super) fn sync_escrow_expiry_deadline(deadline_ns: u64) {
    EARLIEST_ESCROW_EXPIRY_NS.store(deadline_ns, Ordering::Release);
    if deadline_ns != u64::MAX {
        let mut reg = TIMER_STATE.lock();
        PENDING_WAIT_DEADLINES.fetch_min(deadline_ns, Ordering::AcqRel);
        let _ = &mut reg;
    } else {
        TIMER_STATE.lock().recompute_earliest_deadline();
    }
}

/// Capability-backed inter-domain peer ring pairs, doorbell targets, and standalone shared
/// buffer slabs.
///
/// Protected by [`IPC_STATE`] (Level 3 leaf lock). Never acquires [`SCHED`] (Level 1).
pub(super) struct IpcRegistry {
    pub(super) peer_rings: Vec<PeerRingPair>,
    pub(super) doorbells: Vec<DoorbellTarget>,
    pub(super) standalone_slabs: Vec<StandaloneSlab>,
}

impl IpcRegistry {
    pub(super) const fn new() -> Self {
        Self {
            peer_rings: Vec::new(),
            doorbells: Vec::new(),
            standalone_slabs: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn sync_slab_pages(&self) {
        let total: u64 = self.standalone_slabs.iter().map(|s| s.pages as u64).sum();
        STANDALONE_SLAB_PAGES.store(total, Ordering::Release);
    }

    pub(super) fn find_peer_ring(&self, endpoint_id: u64) -> Option<usize> {
        self.peer_rings
            .iter()
            .position(|r| r.endpoint_id == endpoint_id)
    }

    /// Computes total physical bytes required to allocate a new `PeerRingPair` (`2 + slab_pages`)
    /// and validates `requested_slot_size` before touching `QUOTAS` or `IPC_STATE`.
    pub(super) fn peer_ring_alloc_bytes(requested_slot_size: u32) -> Result<u64, i64> {
        let slot_size = if requested_slot_size == 0 {
            SLAB_SLOT_SIZE
        } else if requested_slot_size.is_power_of_two()
            && (PAGE_SIZE as u32..=65_536).contains(&requested_slot_size)
        {
            requested_slot_size
        } else {
            return Err(errno::ERR_INVAL);
        };
        let slot_count = if slot_size <= SLAB_SLOT_SIZE {
            SLAB_SLOT_COUNT
        } else {
            8
        };
        let slab_pages = ((slot_size as usize) * (slot_count as usize)) / PAGE_SIZE;
        Ok(((2 + slab_pages) * PAGE_SIZE) as u64)
    }

    pub(super) fn get_or_create_peer_ring(
        &mut self,
        endpoint_id: u64,
        owner_quota: QuotaId,
        charged_bytes: u64,
    ) -> Result<(usize, bool), i64> {
        self.get_or_create_peer_ring_sized(endpoint_id, 0, owner_quota, charged_bytes)
    }

    pub(super) fn get_or_create_peer_ring_sized(
        &mut self,
        endpoint_id: u64,
        requested_slot_size: u32,
        owner_quota: QuotaId,
        charged_bytes: u64,
    ) -> Result<(usize, bool), i64> {
        if let Some(pos) = self.find_peer_ring(endpoint_id) {
            if requested_slot_size != 0
                && requested_slot_size != self.peer_rings[pos].slab_meta.slot_size
            {
                return Err(errno::ERR_INVAL);
            }
            return Ok((pos, false));
        }
        let slot_size = if requested_slot_size == 0 {
            SLAB_SLOT_SIZE
        } else if requested_slot_size.is_power_of_two()
            && (PAGE_SIZE as u32..=65_536).contains(&requested_slot_size)
        {
            requested_slot_size
        } else {
            return Err(errno::ERR_INVAL);
        };
        // Keep slab memory compact: 16 slots for 4 KiB (64 KiB total), 8 slots for 8–64 KiB
        // (e.g. 8 x 32 KiB = 256 KiB = 64 pages, fitting a single order-6 buddy block).
        let slot_count = if slot_size <= SLAB_SLOT_SIZE {
            SLAB_SLOT_COUNT
        } else {
            8
        };
        let peer_prod_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
        let Some(peer_cons_pa) = frame::alloc_frame() else {
            frame::free_frame(peer_prod_pa);
            return Err(errno::ERR_NOMEM);
        };
        let slab_pages = ((slot_size as usize) * (slot_count as usize)) / PAGE_SIZE;
        let Some(slab_pa) = frame::alloc_contiguous(slab_pages) else {
            frame::free_frame(peer_cons_pa);
            frame::free_frame(peer_prod_pa);
            return Err(errno::ERR_NOMEM);
        };
        let slab_meta = match BufferSlabMeta::new(1, 1, slab_pa.0, slot_size, slot_count) {
            Ok(m) => m,
            Err(e) => {
                frame::free_contiguous(slab_pa, slab_pages);
                frame::free_frame(peer_cons_pa);
                frame::free_frame(peer_prod_pa);
                return Err(e);
            }
        };

        let db_to_consumer = self.doorbells.len();
        let gen1 = NEXT_WATCH_GEN.fetch_add(1, Ordering::Relaxed);
        self.doorbells.push(DoorbellTarget {
            target_domain_id: 0,
            target_vcore: 0,
            watch_idx: WATCH_IDX_PEER,
            watch_gen: gen1,
            pending_signals: 0,
            target_fast: None,
            target_sched: None,
        });

        let db_to_producer = self.doorbells.len();
        let gen2 = NEXT_WATCH_GEN.fetch_add(1, Ordering::Relaxed);
        self.doorbells.push(DoorbellTarget {
            target_domain_id: 0,
            target_vcore: 0,
            watch_idx: WATCH_IDX_PEER,
            watch_gen: gen2,
            pending_signals: 0,
            target_fast: None,
            target_sched: None,
        });

        let idx = self.peer_rings.len();
        self.peer_rings.push(PeerRingPair {
            endpoint_id,
            peer_prod_pa,
            peer_cons_pa,
            slab_pa,
            slab_meta,
            owner_quota,
            charged_bytes,
            producer_domain_id: None,
            consumer_domain_id: None,
            producer_ring_va: PEER_PROD_VA,
            producer_slab_va: SLAB_VA,
            consumer_ring_va: PEER_PROD_VA,
            consumer_slab_va: SLAB_VA,
            mappings: Vec::new(),
            db_to_consumer,
            db_to_producer,
            tap: None,
        });
        PEER_RING_COUNT.store(self.peer_rings.len() as u32, Ordering::Release);
        Ok((idx, true))
    }

    pub(super) fn peer_ring_endpoints_for_quota(&self, qid: QuotaId) -> Vec<u64> {
        self.peer_rings
            .iter()
            .filter(|r| r.owner_quota == qid && r.charged_bytes > 0)
            .map(|r| r.endpoint_id)
            .collect()
    }

    pub(super) fn remove_peer_ring_by_endpoint(&mut self, endpoint_id: u64) -> Option<PeerRingPair> {
        let pos = self.find_peer_ring(endpoint_id)?;
        let ring = self.peer_rings.swap_remove(pos);
        if let Some(db) = self.doorbells.get_mut(ring.db_to_consumer) {
            db.target_domain_id = 0;
            db.target_vcore = 0;
            db.pending_signals = 0;
            db.target_fast = None;
            db.target_sched = None;
        }
        if let Some(db) = self.doorbells.get_mut(ring.db_to_producer) {
            db.target_domain_id = 0;
            db.target_vcore = 0;
            db.pending_signals = 0;
            db.target_fast = None;
            db.target_sched = None;
        }
        PEER_RING_COUNT.store(self.peer_rings.len() as u32, Ordering::Release);
        Some(ring)
    }

    pub(super) fn owns_peer_ring_frame(&self, pa: PhysAddr) -> bool {
        self.peer_rings.iter().any(|r| {
            if pa == r.peer_prod_pa || pa == r.peer_cons_pa {
                return true;
            }
            if let Some(tap) = r.tap {
                if pa == tap.tap_up_cons_pa || pa == tap.tap_dn_prod_pa {
                    return true;
                }
            }
            let slab_bytes = r.slab_meta.total_bytes() as u64;
            let start = r.slab_pa.0;
            let end = start.saturating_add(slab_bytes);
            pa.0 >= start && pa.0 < end
        })
    }

    pub(super) fn detach_domain_rings(&mut self, domain_id: u32) {
        for ring in &mut self.peer_rings {
            if ring.producer_domain_id == Some(domain_id) {
                ring.producer_domain_id = None;
                ring.producer_ring_va = 0;
                ring.producer_slab_va = 0;
                if let Some(db) = self.doorbells.get_mut(ring.db_to_producer) {
                    db.target_domain_id = 0;
                    db.target_vcore = 0;
                    db.target_fast = None;
                    db.target_sched = None;
                }
            }
            if ring.consumer_domain_id == Some(domain_id) {
                ring.consumer_domain_id = None;
                ring.consumer_ring_va = 0;
                ring.consumer_slab_va = 0;
                if let Some(db) = self.doorbells.get_mut(ring.db_to_consumer) {
                    db.target_domain_id = 0;
                    db.target_vcore = 0;
                    db.target_fast = None;
                    db.target_sched = None;
                }
            }
            ring.mappings.retain(|m| m.domain_id != domain_id);
        }
        for db in &mut self.doorbells {
            if db.target_domain_id == domain_id {
                db.target_fast = None;
                db.target_sched = None;
            }
        }
    }

    /// Rebinds any doorbells targeting a dying secondary VCore `(domain_id, dead_vcore_idx)`
    /// to the domain's fallback live VCore (typically VCore 0), or clears their cached fast
    /// handles if none exists.
    pub(super) fn rebind_vcore(
        &mut self,
        domain_id: u32,
        dead_vcore_idx: u32,
        fallback: Option<(u32, Arc<VCoreFastState>, Arc<VCoreSchedHandle>)>,
    ) {
        for db in &mut self.doorbells {
            if db.target_domain_id == domain_id && db.target_vcore == dead_vcore_idx {
                match &fallback {
                    Some((fb_idx, fb_fast, fb_sched)) => {
                        db.target_vcore = *fb_idx;
                        db.target_fast = Some(Arc::clone(fb_fast));
                        db.target_sched = Some(Arc::clone(fb_sched));
                    }
                    None => {
                        db.target_fast = None;
                        db.target_sched = None;
                    }
                }
            }
        }
    }

    pub(super) fn detach_domain_slabs(&mut self, domain_id: u32) {
        for slab in &mut self.standalone_slabs {
            slab.mappings.retain(|m| m.domain_id != domain_id);
        }
    }

    /// Removes, trims, or splits any `StandaloneSlab::mappings` overlapping `[va, va + len)`
    /// in `domain_id` when userspace unmaps pages via `OP_MEM_UNMAP`.
    pub(super) fn prune_slab_mappings(&mut self, domain_id: u32, va: u64, len: u64) {
        let unmap_end = va.saturating_add(len);
        for slab in &mut self.standalone_slabs {
            let mut i = 0usize;
            while i < slab.mappings.len() {
                let m = slab.mappings[i];
                if m.domain_id != domain_id {
                    i += 1;
                    continue;
                }
                let m_end = m.va.saturating_add((m.pages * PAGE_SIZE) as u64);
                if m_end <= va || m.va >= unmap_end {
                    i += 1;
                    continue;
                }
                if va <= m.va && unmap_end >= m_end {
                    slab.mappings.swap_remove(i);
                } else if va <= m.va && unmap_end < m_end {
                    slab.mappings[i].va = unmap_end;
                    slab.mappings[i].pages = ((m_end - unmap_end) as usize) / PAGE_SIZE;
                    i += 1;
                } else if va > m.va && unmap_end >= m_end {
                    slab.mappings[i].pages = ((va - m.va) as usize) / PAGE_SIZE;
                    i += 1;
                } else {
                    slab.mappings[i].pages = ((va - m.va) as usize) / PAGE_SIZE;
                    slab.mappings.push(SlabMapping {
                        domain_id: m.domain_id,
                        va: unmap_end,
                        pages: ((m_end - unmap_end) as usize) / PAGE_SIZE,
                    });
                    i += 1;
                }
            }
        }
    }

    pub(super) fn owns_slab_frame(&self, pa: PhysAddr) -> bool {
        self.standalone_slabs.iter().any(|s| {
            let start = s.slab_pa.0;
            let end = start + (s.pages * PAGE_SIZE) as u64;
            pa.0 >= start && pa.0 < end
        })
    }

    pub(super) fn take_slabs_for_quota(&mut self, qid: QuotaId) -> Vec<StandaloneSlab> {
        let mut removed = Vec::new();
        let mut j = 0usize;
        while j < self.standalone_slabs.len() {
            if self.standalone_slabs[j].owner_quota == qid {
                removed.push(self.standalone_slabs.swap_remove(j));
            } else {
                j += 1;
            }
        }
        if !removed.is_empty() {
            self.sync_slab_pages();
        }
        removed
    }

    pub(super) fn remove_slab_by_id(&mut self, slab_id: u64) -> Option<StandaloneSlab> {
        let pos = self.standalone_slabs.iter().position(|s| s.id == slab_id)?;
        let slab = self.standalone_slabs.swap_remove(pos);
        self.sync_slab_pages();
        Some(slab)
    }

    pub(super) fn peer_ring_has_pending_for_domain(&self, ridx: usize, dom_id: u32) -> bool {
        let r = &self.peer_rings[ridx];
        if r.producer_domain_id == Some(dom_id) {
            let prod =
                unsafe { &*(frame::phys_to_virt(r.peer_prod_pa) as *const ProducerControl) };
            let cons_pa = r.tap.map(|t| t.tap_up_cons_pa).unwrap_or(r.peer_cons_pa);
            let cons = unsafe { &*(frame::phys_to_virt(cons_pa) as *const ConsumerControl) };
            let cq_tail = cons.cq_tail.load(Ordering::Acquire);
            let cq_head = prod.cq_head.load(Ordering::Acquire);
            return cq_tail != cq_head;
        }
        if r.consumer_domain_id == Some(dom_id) {
            let prod_pa = r.tap.map(|t| t.tap_dn_prod_pa).unwrap_or(r.peer_prod_pa);
            let prod = unsafe { &*(frame::phys_to_virt(prod_pa) as *const ProducerControl) };
            let cons =
                unsafe { &*(frame::phys_to_virt(r.peer_cons_pa) as *const ConsumerControl) };
            let sq_tail = prod.sq_tail.load(Ordering::Acquire);
            let sq_head = cons.sq_head.load(Ordering::Acquire);
            return sq_tail != sq_head;
        }
        false
    }

    pub(super) fn is_doorbell_wait_ready(&self, db_idx: usize, dom_id: u32) -> bool {
        if self
            .doorbells
            .get(db_idx)
            .is_some_and(|d| d.pending_signals > 0)
        {
            return true;
        }
        for ridx in 0..self.peer_rings.len() {
            let r = &self.peer_rings[ridx];
            if r.db_to_consumer == db_idx || r.db_to_producer == db_idx {
                let incoming_db = if r.producer_domain_id == Some(dom_id) {
                    Some(r.db_to_producer)
                } else if r.consumer_domain_id == Some(dom_id) {
                    Some(r.db_to_consumer)
                } else {
                    None
                };
                if let Some(in_db) = incoming_db {
                    if self
                        .doorbells
                        .get(in_db)
                        .is_some_and(|d| d.pending_signals > 0)
                    {
                        return true;
                    }
                }
                if self.peer_ring_has_pending_for_domain(ridx, dom_id) {
                    return true;
                }
            }
        }
        false
    }

    pub(super) fn is_endpoint_ring_ready(&self, ep_id: u64, dom_id: u32) -> bool {
        for ridx in 0..self.peer_rings.len() {
            if self.peer_rings[ridx].endpoint_id == ep_id
                && self.peer_ring_has_pending_for_domain(ridx, dom_id)
            {
                return true;
            }
        }
        false
    }

    pub(super) fn consume_doorbell_ready(&mut self, db_idx: usize, dom_id: u32) {
        if let Some(d) = self.doorbells.get_mut(db_idx) {
            if d.pending_signals > 0 {
                d.pending_signals = 0;
            }
        }
        for ridx in 0..self.peer_rings.len() {
            let r = &self.peer_rings[ridx];
            if r.db_to_consumer == db_idx || r.db_to_producer == db_idx {
                let incoming_db = if r.producer_domain_id == Some(dom_id) {
                    Some(r.db_to_producer)
                } else if r.consumer_domain_id == Some(dom_id) {
                    Some(r.db_to_consumer)
                } else {
                    None
                };
                if let Some(in_db) = incoming_db {
                    if let Some(d) = self.doorbells.get_mut(in_db) {
                        d.pending_signals = 0;
                    }
                }
            }
        }
    }
}
