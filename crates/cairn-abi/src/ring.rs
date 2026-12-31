//! Asymmetric SPSC Ring Pair wire ABI and lock-free Dekker-ordered ring handles.

use core::mem::{align_of, offset_of, size_of};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use crate::opcodes::cqe_flags;

/// `ProducerControl.flags` bit: producer is parking/idle and requires a doorbell kick on new CQEs.
pub const PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY: u32 = 1 << 0;
/// `ConsumerControl.flags` bit: consumer is parking/idle and requires a doorbell kick on new SQEs.
pub const CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY: u32 = 1 << 0;
/// `ConsumerControl.flags` bit: completion queue overflowed at least once.
pub const CONSUMER_FLAG_CQ_OVERFLOW: u32 = 1 << 1;
/// Control flag set by kernel on optional non-1:1 `OP_RING_TAP` detach to re-seed private shadow counters.
pub const CTRL_FLAG_RESYNC_COUNTERS: u32 = 1 << 2;

/// Producer-owned control header (Producer RW, Consumer RO), 1 cache line.
#[repr(C, align(64))]
pub struct ProducerControl {
    pub sq_tail: AtomicU32,
    pub cq_head: AtomicU32,
    pub flags: AtomicU32,
    pub reserved: [u8; 52],
}

impl ProducerControl {
    pub const fn new() -> Self {
        Self {
            sq_tail: AtomicU32::new(0),
            cq_head: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            reserved: [0u8; 52],
        }
    }
}

impl Default for ProducerControl {
    fn default() -> Self {
        Self::new()
    }
}

/// Consumer-owned control header (Producer RO, Consumer RW), 1 cache line.
#[repr(C, align(64))]
pub struct ConsumerControl {
    pub sq_head: AtomicU32,
    pub cq_tail: AtomicU32,
    pub flags: AtomicU32,
    pub reserved: [u8; 52],
}

impl ConsumerControl {
    pub const fn new() -> Self {
        Self {
            sq_head: AtomicU32::new(0),
            cq_tail: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            reserved: [0u8; 52],
        }
    }
}

impl Default for ConsumerControl {
    fn default() -> Self {
        Self::new()
    }
}

/// 64-byte Submission Queue Entry (1 cache line, zero padding).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sqe {
    pub opcode: u16,
    pub flags: u16,
    /// Target `CapId` on System SQ; escrow `grant_id` on peer/transfer ops.
    pub cap_or_grant: u32,
    pub user_data: u64,
    pub slab_slot: u16,
    pub slab_gen: u16,
    pub slot_idx: u32,
    pub slab_offset: u32,
    pub len: u32,
    pub args: [u64; 4],
}

impl Sqe {
    #[inline]
    pub const fn nop(user_data: u64) -> Self {
        Self {
            opcode: crate::opcodes::opcode::OP_NOP,
            flags: 0,
            cap_or_grant: 0,
            user_data,
            slab_slot: 0,
            slab_gen: 0,
            slot_idx: 0,
            slab_offset: 0,
            len: 0,
            args: [0; 4],
        }
    }
}

/// 32-byte Completion Queue Entry (2 per cache line, zero padding).
/// `flags` is invariant at byte offset 16 across all CQE kinds.
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cqe {
    pub user_data: u64,
    pub result: i64,
    pub flags: u32,
    pub aux32: u32,
    pub aux64: u64,
}

impl Cqe {
    #[inline]
    pub const fn simple(user_data: u64, result: i64, flags: u32) -> Self {
        Self {
            user_data,
            result,
            flags,
            aux32: 0,
            aux64: 0,
        }
    }

    #[inline]
    pub const fn slab(
        user_data: u64,
        result: i64,
        extra_flags: u32,
        slab_slot: u16,
        slab_gen: u16,
        slot_idx: u32,
        extra: u32,
    ) -> Self {
        Self {
            user_data,
            result,
            flags: cqe_flags::SLAB | extra_flags,
            aux32: ((slab_gen as u32) << 16) | (slab_slot as u32),
            aux64: ((extra as u64) << 32) | (slot_idx as u64),
        }
    }

    #[inline]
    pub const fn watch(
        user_data: u64,
        result: i64,
        extra_flags: u32,
        bitmap_word_hint: u32,
        watch_gen: u64,
    ) -> Self {
        Self {
            user_data,
            result,
            flags: cqe_flags::WATCH | extra_flags,
            aux32: bitmap_word_hint,
            aux64: watch_gen,
        }
    }

    #[inline]
    pub const fn fault(
        pager_cookie: u64,
        fault_addr: u64,
        access_flags: u32,
        domain_badge: u16,
        vcore_id: u16,
        fault_pc: u64,
    ) -> Self {
        Self {
            user_data: pager_cookie,
            result: fault_addr as i64,
            flags: cqe_flags::FAULT | access_flags,
            aux32: ((domain_badge as u32) << 16) | (vcore_id as u32),
            aux64: fault_pc,
        }
    }

    #[inline]
    pub const fn slab_slot(&self) -> u16 {
        (self.aux32 & 0xFFFF) as u16
    }

    #[inline]
    pub const fn slab_gen(&self) -> u16 {
        (self.aux32 >> 16) as u16
    }

    #[inline]
    pub const fn slot_idx(&self) -> u32 {
        (self.aux64 & 0xFFFF_FFFF) as u32
    }

    #[inline]
    pub const fn slab_extra(&self) -> u32 {
        (self.aux64 >> 32) as u32
    }

    #[inline]
    pub const fn watch_gen(&self) -> u64 {
        self.aux64
    }

    #[inline]
    pub const fn bitmap_word_hint(&self) -> u32 {
        self.aux32
    }

    #[inline]
    pub const fn fault_addr(&self) -> u64 {
        self.result as u64
    }

    #[inline]
    pub const fn fault_pc(&self) -> u64 {
        self.aux64
    }

    #[inline]
    pub const fn fault_vcore_id(&self) -> u16 {
        (self.aux32 & 0xFFFF) as u16
    }

    #[inline]
    pub const fn fault_domain_badge(&self) -> u16 {
        (self.aux32 >> 16) as u16
    }
}

/// Returned when pushing to a full SQ or CQ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingFull;

/// Producer-side handle for an asymmetric SPSC ring pair.
///
/// Holds RW access to `ProducerControl` + SQ entries and RO access to `ConsumerControl` + CQ entries.
/// Ring masks and shadow counters live exclusively in private memory.
pub struct RingProducer {
    prod: NonNull<ProducerControl>,
    cons: NonNull<ConsumerControl>,
    sq_entries: NonNull<Sqe>,
    cq_entries: NonNull<Cqe>,
    sq_mask: u32,
    cq_mask: u32,
    sq_cap: u32,
    local_sq_tail: u32,
    cached_sq_head: u32,
    local_cq_head: u32,
    cached_cq_tail: u32,
}

unsafe impl Send for RingProducer {}

impl RingProducer {
    /// Creates a new producer handle over mapped asymmetric ring memory.
    ///
    /// # Safety
    /// - `prod` and `sq_entries` must be valid, aligned, and uniquely writable by this producer.
    /// - `cons` and `cq_entries` must be valid, aligned, and readable for the lifetime of this handle.
    /// - `sq_len` and `cq_len` must be non-zero powers of two matching the mapped arrays.
    pub unsafe fn new(
        prod: NonNull<ProducerControl>,
        cons: NonNull<ConsumerControl>,
        sq_entries: NonNull<Sqe>,
        sq_len: u32,
        cq_entries: NonNull<Cqe>,
        cq_len: u32,
    ) -> Self {
        assert!(sq_len.is_power_of_two() && sq_len >= 2);
        assert!(cq_len.is_power_of_two() && cq_len >= 2);
        let p = unsafe { prod.as_ref() };
        let c = unsafe { cons.as_ref() };
        Self {
            prod,
            cons,
            sq_entries,
            cq_entries,
            sq_mask: sq_len - 1,
            cq_mask: cq_len - 1,
            sq_cap: sq_len,
            local_sq_tail: p.sq_tail.load(Ordering::Relaxed),
            cached_sq_head: c.sq_head.load(Ordering::Acquire),
            local_cq_head: p.cq_head.load(Ordering::Relaxed),
            cached_cq_tail: c.cq_tail.load(Ordering::Acquire),
        }
    }

    /// Re-seeds private shadow counters after an explicit `RESYNC_COUNTERS` tap detach.
    #[inline]
    pub fn resync_if_requested(&mut self) -> bool {
        let p = unsafe { self.prod.as_ref() };
        let flags = p.flags.load(Ordering::Acquire);
        if (flags & CTRL_FLAG_RESYNC_COUNTERS) != 0 {
            let c = unsafe { self.cons.as_ref() };
            self.local_sq_tail = p.sq_tail.load(Ordering::Acquire);
            self.cached_sq_head = c.sq_head.load(Ordering::Acquire);
            self.local_cq_head = p.cq_head.load(Ordering::Acquire);
            self.cached_cq_tail = c.cq_tail.load(Ordering::Acquire);
            p.flags
                .fetch_and(!CTRL_FLAG_RESYNC_COUNTERS, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Stages one `Sqe` into the local SQ ring without yet publishing `sq_tail`.
    #[inline]
    pub fn push_sqe(&mut self, sqe: Sqe) -> Result<(), RingFull> {
        if self.local_sq_tail.wrapping_sub(self.cached_sq_head) >= self.sq_cap {
            let c = unsafe { self.cons.as_ref() };
            self.cached_sq_head = c.sq_head.load(Ordering::Acquire);
            if self.local_sq_tail.wrapping_sub(self.cached_sq_head) >= self.sq_cap {
                return Err(RingFull);
            }
        }
        let idx = (self.local_sq_tail & self.sq_mask) as usize;
        unsafe {
            self.sq_entries.as_ptr().add(idx).write_volatile(sqe);
        }
        self.local_sq_tail = self.local_sq_tail.wrapping_add(1);
        Ok(())
    }

    /// Publishes staged SQEs and executes the Dekker StoreLoad barrier.
    ///
    /// Returns `true` if `SQ_NOTIFY_ON_EMPTY` is observed set and the producer
    /// must issue a doorbell / `ring_enter` wakeup.
    #[inline]
    pub fn flush_sq(&mut self) -> bool {
        let p = unsafe { self.prod.as_ref() };
        p.sq_tail.store(self.local_sq_tail, Ordering::Release);
        // Mandatory StoreLoad barrier (Dekker protocol) for weak-memory arches.
        fence(Ordering::SeqCst);
        let c = unsafe { self.cons.as_ref() };
        (c.flags.load(Ordering::Acquire) & CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY) != 0
    }

    /// Pops one `Cqe` by value (anti-TOCTOU copy) if available.
    #[inline]
    pub fn pop_cqe(&mut self) -> Option<Cqe> {
        if self.local_cq_head == self.cached_cq_tail {
            let c = unsafe { self.cons.as_ref() };
            self.cached_cq_tail = c.cq_tail.load(Ordering::Acquire);
            if self.local_cq_head == self.cached_cq_tail {
                return None;
            }
        }
        let idx = (self.local_cq_head & self.cq_mask) as usize;
        let cqe = unsafe { self.cq_entries.as_ptr().add(idx).read_volatile() };
        self.local_cq_head = self.local_cq_head.wrapping_add(1);
        Some(cqe)
    }

    /// Publishes `cq_head` after consuming one or more CQEs.
    #[inline]
    pub fn commit_cq(&mut self) {
        let p = unsafe { self.prod.as_ref() };
        p.cq_head.store(self.local_cq_head, Ordering::Release);
    }

    /// Clears `PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY` while actively polling CQEs.
    #[inline]
    pub fn clear_cq_notify_on_empty(&mut self) {
        let p = unsafe { self.prod.as_ref() };
        if (p.flags.load(Ordering::Relaxed) & PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY) != 0 {
            p.flags
                .fetch_and(!PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY, Ordering::Release);
        }
    }

    /// Arms `PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY` with the Dekker StoreLoad fence and
    /// re-checks `cq_tail`. Returns `true` if CQ is confirmed empty and safe to park;
    /// returns `false` (and clears the flag) if a CQE raced in.
    #[inline]
    pub fn arm_cq_notify_and_check_empty(&mut self) -> bool {
        let p = unsafe { self.prod.as_ref() };
        p.flags
            .fetch_or(PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY, Ordering::Release);
        fence(Ordering::SeqCst);
        let c = unsafe { self.cons.as_ref() };
        let tail = c.cq_tail.load(Ordering::Acquire);
        self.cached_cq_tail = tail;
        if self.local_cq_head != tail {
            p.flags
                .fetch_and(!PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY, Ordering::Release);
            false
        } else {
            true
        }
    }
}

/// Consumer-side handle for an asymmetric SPSC ring pair.
///
/// Holds RO access to `ProducerControl` + SQ entries and RW access to `ConsumerControl` + CQ entries.
pub struct RingConsumer {
    prod: NonNull<ProducerControl>,
    cons: NonNull<ConsumerControl>,
    sq_entries: NonNull<Sqe>,
    cq_entries: NonNull<Cqe>,
    sq_mask: u32,
    cq_mask: u32,
    cq_cap: u32,
    local_sq_head: u32,
    cached_sq_tail: u32,
    local_cq_tail: u32,
    cached_cq_head: u32,
}

unsafe impl Send for RingConsumer {}

impl RingConsumer {
    /// Creates a new consumer handle over mapped asymmetric ring memory.
    ///
    /// # Safety
    /// - `cons` and `cq_entries` must be valid, aligned, and uniquely writable by this consumer.
    /// - `prod` and `sq_entries` must be valid, aligned, and readable for the lifetime of this handle.
    /// - `sq_len` and `cq_len` must be non-zero powers of two matching the mapped arrays.
    pub unsafe fn new(
        prod: NonNull<ProducerControl>,
        cons: NonNull<ConsumerControl>,
        sq_entries: NonNull<Sqe>,
        sq_len: u32,
        cq_entries: NonNull<Cqe>,
        cq_len: u32,
    ) -> Self {
        assert!(sq_len.is_power_of_two() && sq_len >= 2);
        assert!(cq_len.is_power_of_two() && cq_len >= 2);
        let p = unsafe { prod.as_ref() };
        let c = unsafe { cons.as_ref() };
        Self {
            prod,
            cons,
            sq_entries,
            cq_entries,
            sq_mask: sq_len - 1,
            cq_mask: cq_len - 1,
            cq_cap: cq_len,
            local_sq_head: c.sq_head.load(Ordering::Relaxed),
            cached_sq_tail: p.sq_tail.load(Ordering::Acquire),
            local_cq_tail: c.cq_tail.load(Ordering::Relaxed),
            cached_cq_head: p.cq_head.load(Ordering::Acquire),
        }
    }

    /// Re-seeds private shadow counters after an explicit `RESYNC_COUNTERS` tap detach.
    #[inline]
    pub fn resync_if_requested(&mut self) -> bool {
        let c = unsafe { self.cons.as_ref() };
        let flags = c.flags.load(Ordering::Acquire);
        if (flags & CTRL_FLAG_RESYNC_COUNTERS) != 0 {
            let p = unsafe { self.prod.as_ref() };
            self.local_sq_head = c.sq_head.load(Ordering::Acquire);
            self.cached_sq_tail = p.sq_tail.load(Ordering::Acquire);
            self.local_cq_tail = c.cq_tail.load(Ordering::Acquire);
            self.cached_cq_head = p.cq_head.load(Ordering::Acquire);
            c.flags
                .fetch_and(!CTRL_FLAG_RESYNC_COUNTERS, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Clears `SQ_NOTIFY_ON_EMPTY` while actively draining a burst.
    #[inline]
    pub fn clear_notify_on_empty(&mut self) {
        let c = unsafe { self.cons.as_ref() };
        if (c.flags.load(Ordering::Relaxed) & CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY) != 0 {
            c.flags
                .fetch_and(!CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY, Ordering::Release);
        }
    }

    /// Non-destructively peeks the next unconsumed `Sqe` by value (anti-TOCTOU single-fetch)
    /// without advancing `local_sq_head`. Call [`Self::advance_sq`] once consumed.
    #[inline]
    pub fn peek_sqe(&mut self) -> Option<Sqe> {
        if self.local_sq_head == self.cached_sq_tail {
            let p = unsafe { self.prod.as_ref() };
            self.cached_sq_tail = p.sq_tail.load(Ordering::Acquire);
            if self.local_sq_head == self.cached_sq_tail {
                return None;
            }
        }
        let idx = (self.local_sq_head & self.sq_mask) as usize;
        Some(unsafe { self.sq_entries.as_ptr().add(idx).read_volatile() })
    }

    /// Advances `local_sq_head` by one slot after a [`Self::peek_sqe`] entry is consumed.
    #[inline]
    pub fn advance_sq(&mut self) {
        self.local_sq_head = self.local_sq_head.wrapping_add(1);
    }

    /// Pops one `Sqe` by value into private memory (anti-TOCTOU single-fetch).
    #[inline]
    pub fn pop_sqe(&mut self) -> Option<Sqe> {
        if self.local_sq_head == self.cached_sq_tail {
            let p = unsafe { self.prod.as_ref() };
            self.cached_sq_tail = p.sq_tail.load(Ordering::Acquire);
            if self.local_sq_head == self.cached_sq_tail {
                return None;
            }
        }
        let idx = (self.local_sq_head & self.sq_mask) as usize;
        // Single-fetch copy into private register/stack value to eliminate TOCTOU races.
        let sqe = unsafe { self.sq_entries.as_ptr().add(idx).read_volatile() };
        self.local_sq_head = self.local_sq_head.wrapping_add(1);
        Some(sqe)
    }

    /// Publishes `sq_head` after consuming SQEs.
    #[inline]
    pub fn commit_sq(&mut self) {
        let c = unsafe { self.cons.as_ref() };
        c.sq_head.store(self.local_sq_head, Ordering::Release);
    }

    /// Non-destructively checks whether at least one unconsumed SQE is currently visible.
    #[inline]
    pub fn has_pending_sq(&mut self) -> bool {
        if self.local_sq_head != self.cached_sq_tail {
            return true;
        }
        let p = unsafe { self.prod.as_ref() };
        self.cached_sq_tail = p.sq_tail.load(Ordering::Acquire);
        self.local_sq_head != self.cached_sq_tail
    }

    /// Arms `SQ_NOTIFY_ON_EMPTY` with the Dekker StoreLoad fence and re-checks `sq_tail`.
    ///
    /// Returns `true` if the SQ is confirmed empty and it is safe to park;
    /// returns `false` (and clears `SQ_NOTIFY_ON_EMPTY`) if new SQEs raced in.
    #[inline]
    pub fn arm_notify_and_check_empty(&mut self) -> bool {
        let c = unsafe { self.cons.as_ref() };
        c.flags
            .fetch_or(CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY, Ordering::Release);
        // Mandatory StoreLoad barrier (Dekker protocol) for weak-memory arches.
        fence(Ordering::SeqCst);
        let p = unsafe { self.prod.as_ref() };
        let tail = p.sq_tail.load(Ordering::Acquire);
        self.cached_sq_tail = tail;
        if self.local_sq_head != tail {
            c.flags
                .fetch_and(!CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY, Ordering::Release);
            false
        } else {
            true
        }
    }

    /// Stages one `Cqe` into the CQ ring.
    #[inline]
    pub fn push_cqe(&mut self, cqe: Cqe) -> Result<(), RingFull> {
        if self.local_cq_tail.wrapping_sub(self.cached_cq_head) >= self.cq_cap {
            let p = unsafe { self.prod.as_ref() };
            self.cached_cq_head = p.cq_head.load(Ordering::Acquire);
            if self.local_cq_tail.wrapping_sub(self.cached_cq_head) >= self.cq_cap {
                let c = unsafe { self.cons.as_ref() };
                c.flags
                    .fetch_or(CONSUMER_FLAG_CQ_OVERFLOW, Ordering::Release);
                return Err(RingFull);
            }
        }
        let idx = (self.local_cq_tail & self.cq_mask) as usize;
        unsafe {
            self.cq_entries.as_ptr().add(idx).write_volatile(cqe);
        }
        self.local_cq_tail = self.local_cq_tail.wrapping_add(1);
        Ok(())
    }

    /// Publishes staged CQEs with Release ordering.
    #[inline]
    pub fn flush_cq(&mut self) {
        let c = unsafe { self.cons.as_ref() };
        c.cq_tail.store(self.local_cq_tail, Ordering::Release);
    }

    /// Publishes staged CQEs and executes the symmetric Dekker StoreLoad barrier.
    ///
    /// Returns `true` if `PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY` is observed set and the
    /// consumer must ring the producer's wakeup doorbell; returns `false` when the
    /// producer is actively polling (skipping the kernel doorbell syscall + IPI).
    #[inline]
    pub fn flush_cq_needs_notify(&mut self) -> bool {
        let c = unsafe { self.cons.as_ref() };
        c.cq_tail.store(self.local_cq_tail, Ordering::Release);
        fence(Ordering::SeqCst);
        let p = unsafe { self.prod.as_ref() };
        (p.flags.load(Ordering::Acquire) & PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY) != 0
    }

    /// Returns number of unconsumed CQ slots available (approximate from cached head).
    #[inline]
    pub fn cq_free_slots(&mut self) -> u32 {
        let p = unsafe { self.prod.as_ref() };
        self.cached_cq_head = p.cq_head.load(Ordering::Acquire);
        self.cq_cap
            .saturating_sub(self.local_cq_tail.wrapping_sub(self.cached_cq_head))
    }
}

// Compile-time ABI layout invariants.
const _: () = {
    assert!(size_of::<ProducerControl>() == 64);
    assert!(align_of::<ProducerControl>() == 64);
    assert!(size_of::<ConsumerControl>() == 64);
    assert!(align_of::<ConsumerControl>() == 64);
    assert!(size_of::<Sqe>() == 64);
    assert!(align_of::<Sqe>() == 64);
    assert!(size_of::<Cqe>() == 32);
    assert!(align_of::<Cqe>() == 32);
    assert!(offset_of!(Cqe, user_data) == 0);
    assert!(offset_of!(Cqe, result) == 8);
    assert!(offset_of!(Cqe, flags) == 16);
    assert!(offset_of!(Cqe, aux32) == 20);
    assert!(offset_of!(Cqe, aux64) == 24);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitmap::ActiveBitmap;
    use crate::opcodes::TrustTier;
    use std::boxed::Box;
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread;
    use std::vec;

    #[test]
    fn cqe_payload_views_roundtrip() {
        let slab = Cqe::slab(0x11, 4096, 0, 7, 42, 1234, 99);
        assert_eq!(slab.user_data, 0x11);
        assert_eq!(slab.result, 4096);
        assert_ne!(slab.flags & cqe_flags::SLAB, 0);
        assert_eq!(slab.slab_slot(), 7);
        assert_eq!(slab.slab_gen(), 42);
        assert_eq!(slab.slot_idx(), 1234);
        assert_eq!(slab.slab_extra(), 99);

        let fault = Cqe::fault(
            0xdead_beef,
            0xffff_0000_1234_5000,
            cqe_flags::FAULT_WRITE,
            5,
            3,
            0x0000_0000_0040_1234,
        );
        assert_ne!(fault.flags & cqe_flags::FAULT, 0);
        assert_ne!(fault.flags & cqe_flags::FAULT_WRITE, 0);
        assert_eq!(fault.fault_addr(), 0xffff_0000_1234_5000);
        assert_eq!(fault.fault_pc(), 0x0000_0000_0040_1234);
        assert_eq!(fault.fault_domain_badge(), 5);
        assert_eq!(fault.fault_vcore_id(), 3);

        let watch = Cqe::watch(0x77, 0, cqe_flags::MORE, 12, 0x0123_4567_89ab_cdef);
        assert_ne!(watch.flags & cqe_flags::WATCH, 0);
        assert_ne!(watch.flags & cqe_flags::MORE, 0);
        assert_eq!(watch.bitmap_word_hint(), 12);
        assert_eq!(watch.watch_gen(), 0x0123_4567_89ab_cdef);
    }

    #[test]
    fn trust_tier_dag_rules() {
        use TrustTier::*;
        assert!(User.can_park_wait_on(System));
        assert!(Untrusted.can_park_wait_on(User));
        assert!(System.can_park_wait_on(System));
        assert!(!System.can_park_wait_on(User));
        assert!(!System.can_park_wait_on(Untrusted));
        assert!(!Kernel.can_park_wait_on(System));

        assert!(System.can_spawn(User));
        assert!(System.can_spawn(System));
        assert!(!User.can_spawn(System));
    }

    #[test]
    fn active_bitmap_mark_and_drain() {
        let bm = Box::new(ActiveBitmap::new());
        assert!(!bm.any_pending(8));
        assert!(bm.mark_active(0));
        assert!(!bm.mark_active(0)); // already set
        assert!(bm.mark_active(63));
        assert!(bm.mark_active(64));
        assert!(bm.mark_active(500));

        let mut seen = vec![];
        let count = bm.drain_range(16, |idx| seen.push(idx));
        assert_eq!(count, 4);
        assert_eq!(seen, vec![0, 63, 64, 500]);
        assert!(!bm.any_pending(16));
    }

    #[test]
    fn spsc_ring_wraparound_and_dekker_multithread_stress() {
        const RING_LEN: u32 = 64;
        const TOTAL_MSGS: u64 = 100_000;

        let prod_ctrl = Box::into_raw(Box::new(ProducerControl::new()));
        let cons_ctrl = Box::into_raw(Box::new(ConsumerControl::new()));
        let mut sq_vec = vec![Sqe::default(); RING_LEN as usize].into_boxed_slice();
        let mut cq_vec = vec![Cqe::default(); RING_LEN as usize].into_boxed_slice();
        let sq_ptr = NonNull::new(sq_vec.as_mut_ptr()).unwrap();
        let cq_ptr = NonNull::new(cq_vec.as_mut_ptr()).unwrap();
        let prod_nn = NonNull::new(prod_ctrl).unwrap();
        let cons_nn = NonNull::new(cons_ctrl).unwrap();

        let mut producer =
            unsafe { RingProducer::new(prod_nn, cons_nn, sq_ptr, RING_LEN, cq_ptr, RING_LEN) };
        let mut consumer =
            unsafe { RingConsumer::new(prod_nn, cons_nn, sq_ptr, RING_LEN, cq_ptr, RING_LEN) };

        // Simulated kernel doorbell + ActiveBitmap wakeup channel.
        let doorbell = Arc::new((Mutex::new(false), Condvar::new()));
        let bitmap = Arc::new(ActiveBitmap::new());
        let db_cons = Arc::clone(&doorbell);
        let bm_cons = Arc::clone(&bitmap);

        let consumer_thread = thread::spawn(move || {
            let mut processed = 0u64;
            while processed < TOTAL_MSGS {
                let mut drained = false;
                while let Some(sqe) = consumer.pop_sqe() {
                    drained = true;
                    assert_eq!(sqe.user_data, processed);
                    loop {
                        if consumer
                            .push_cqe(Cqe::simple(sqe.user_data, (sqe.user_data * 2) as i64, 0))
                            .is_ok()
                        {
                            break;
                        }
                        consumer.flush_cq();
                        thread::yield_now();
                    }
                    processed += 1;
                }
                if drained {
                    consumer.commit_sq();
                    consumer.flush_cq();
                    continue;
                }
                if consumer.arm_notify_and_check_empty() {
                    let (lock, cv) = &*db_cons;
                    let mut kicked = lock.lock().unwrap();
                    while !*kicked && !bm_cons.any_pending(1) {
                        kicked = cv.wait(kicked).unwrap();
                    }
                    *kicked = false;
                    let mut woken = 0;
                    bm_cons.drain_range(1, |_| woken += 1);
                    let _ = woken;
                    consumer.clear_notify_on_empty();
                }
            }
        });

        let mut sent = 0u64;
        let mut completed = 0u64;
        while completed < TOTAL_MSGS {
            let mut pushed_any = false;
            while sent < TOTAL_MSGS && sent - completed < (RING_LEN as u64) {
                let sqe = Sqe::nop(sent);
                if producer.push_sqe(sqe).is_ok() {
                    sent += 1;
                    pushed_any = true;
                } else {
                    break;
                }
            }
            if pushed_any && producer.flush_sq() {
                bitmap.mark_active(0);
                let (lock, cv) = &*doorbell;
                let mut kicked = lock.lock().unwrap();
                *kicked = true;
                cv.notify_one();
            }
            let mut popped_any = false;
            while let Some(cqe) = producer.pop_cqe() {
                assert_eq!(cqe.user_data, completed);
                assert_eq!(cqe.result, (completed * 2) as i64);
                completed += 1;
                popped_any = true;
            }
            if popped_any {
                producer.commit_cq();
            } else {
                thread::yield_now();
            }
        }

        consumer_thread.join().unwrap();

        unsafe {
            drop(Box::from_raw(prod_ctrl));
            drop(Box::from_raw(cons_ctrl));
        }
    }
}
