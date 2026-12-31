//! Affine linear `BufferSlab` slot ownership (`SlabPool` and `SlabLease<'a>`).
//!
//! Enforces single-owner discipline over shared `BufferSlab` slots on a single VCore
//! with zero heap allocation and zero atomic overhead:
//!
//! - [`SlabPool`] tracks up to 256 locally owned slots in a private `Cell<[u64; 4]>`
//!   bitset (`!Sync`, single-VCore).
//! - [`SlabLease`] grants exclusive `&[u8]` / `&mut [u8]` access to its single slot.
//! - Dropping a [`SlabLease`] automatically returns its slot to the pool.
//! - Calling [`SlabLease::into_inflight_slot`] consumes the lease *without* returning
//!   the slot to the free pool so ownership can be handed across an SPSC ring to a peer.
//! - When the peer's CQE returns the slot, [`SlabPool::reclaim_slot`] restores it to
//!   the local free bitset (rejecting out-of-range, reserved, or already-free slots).

use core::cell::Cell;
use core::fmt;

use cairn_rt::SlabView;

/// Single-VCore affine slot allocator over a mapped [`SlabView`].
///
/// Tracks up to [`Self::MAX_SLOTS`] (256) slots using interior mutability (`Cell`)
/// so multiple non-overlapping [`SlabLease`] handles can coexist safely without
/// atomic synchronization overhead. Distinguishes free slots (`free_bits`),
/// locally leased [`SlabLease`] slots (neither bit set), and in-flight slots
/// (`inflight_bits`) so forged or duplicate peer CQEs cannot prematurely reclaim
/// an active local lease.
pub struct SlabPool {
    view: SlabView,
    free_bits: Cell<[u64; 4]>,
    inflight_bits: Cell<[u64; 4]>,
    managed_mask: [u64; 4],
}

impl SlabPool {
    /// Maximum number of slots tracked by a single `SlabPool`.
    pub const MAX_SLOTS: u32 = 256;

    /// Creates a new `SlabPool` marking slots `0..view.slot_count().min(256)` as available.
    #[inline]
    pub fn new(view: SlabView) -> Self {
        Self::with_reserved_slots(view, 0)
    }

    /// Creates a new `SlabPool` with the bits set in `reserved_mask` (for slots `0..64`)
    /// excluded from allocation (e.g., reserving slot `0` for console output).
    pub fn with_reserved_slots(view: SlabView, reserved_mask: u64) -> Self {
        let count = view.slot_count().min(Self::MAX_SLOTS);
        let mut mask = [0u64; 4];

        for slot_idx in 0..count {
            if slot_idx < 64 && ((reserved_mask >> slot_idx) & 1) != 0 {
                continue;
            }
            if view
                .validate_range(slot_idx, 0, view.slot_size())
                .is_none()
            {
                continue;
            }
            let word = (slot_idx / 64) as usize;
            let bit = 1u64 << (slot_idx % 64);
            mask[word] |= bit;
        }

        Self {
            view,
            free_bits: Cell::new(mask),
            inflight_bits: Cell::new([0u64; 4]),
            managed_mask: mask,
        }
    }

    /// Returns the total number of slots in the underlying slab.
    #[inline]
    pub const fn slot_count(&self) -> u32 {
        self.view.slot_count()
    }

    /// Returns the slab's CSpace/table slot identifier.
    #[inline]
    pub const fn slab_slot(&self) -> u16 {
        self.view.slab_slot()
    }

    /// Returns the slab's generation tag.
    #[inline]
    pub const fn slab_gen(&self) -> u16 {
        self.view.slab_gen()
    }

    /// Returns the fixed byte size of each slot in the slab.
    #[inline]
    pub const fn slot_size(&self) -> u32 {
        self.view.slot_size()
    }

    /// Returns the total number of slots managed by this pool (excluding reserved slots).
    #[inline]
    pub const fn capacity(&self) -> u32 {
        self.managed_mask[0].count_ones()
            + self.managed_mask[1].count_ones()
            + self.managed_mask[2].count_ones()
            + self.managed_mask[3].count_ones()
    }

    /// Returns the number of slots currently available for local acquisition.
    #[inline]
    pub fn available_count(&self) -> u32 {
        let bits = self.free_bits.get();
        bits[0].count_ones() + bits[1].count_ones() + bits[2].count_ones() + bits[3].count_ones()
    }

    /// Returns `true` if `slot_idx` is currently available in the local free bitset.
    #[inline]
    pub fn is_available(&self, slot_idx: u32) -> bool {
        if slot_idx >= Self::MAX_SLOTS {
            return false;
        }
        let word = (slot_idx / 64) as usize;
        let bit = 1u64 << (slot_idx % 64);
        (self.free_bits.get()[word] & bit) != 0
    }

    /// Attempts to acquire exclusive ownership of one free slot from this pool.
    #[inline]
    pub fn try_acquire(&self) -> Option<SlabLease<'_>> {
        let mut bits = self.free_bits.get();
        for (word_idx, word) in bits.iter_mut().enumerate() {
            if *word != 0 {
                let tz = word.trailing_zeros();
                *word &= !(1u64 << tz);
                self.free_bits.set(bits);
                let slot_idx = (word_idx as u32) * 64 + tz;
                return Some(SlabLease {
                    pool: self,
                    view: self.view,
                    slot_idx,
                });
            }
        }
        None
    }

    /// Returns the number of slots currently handed off in-flight to a peer.
    #[inline]
    pub fn inflight_count(&self) -> u32 {
        let bits = self.inflight_bits.get();
        bits[0].count_ones() + bits[1].count_ones() + bits[2].count_ones() + bits[3].count_ones()
    }

    /// Returns `true` if `slot_idx` is currently in-flight with a peer.
    #[inline]
    pub fn is_inflight(&self, slot_idx: u32) -> bool {
        if slot_idx >= Self::MAX_SLOTS {
            return false;
        }
        let word = (slot_idx / 64) as usize;
        let bit = 1u64 << (slot_idx % 64);
        (self.inflight_bits.get()[word] & bit) != 0
    }

    /// Marks a locally leased slot as in-flight when consumed by [`SlabLease::into_inflight_slot`].
    #[inline]
    fn mark_inflight(&self, slot_idx: u32) {
        let word = (slot_idx / 64) as usize;
        let bit = 1u64 << (slot_idx % 64);
        debug_assert!((self.managed_mask[word] & bit) != 0);
        debug_assert!((self.free_bits.get()[word] & bit) == 0);
        let mut inflight = self.inflight_bits.get();
        debug_assert!((inflight[word] & bit) == 0);
        inflight[word] |= bit;
        self.inflight_bits.set(inflight);
    }

    /// Returns a locally leased slot directly to the free bitset when [`SlabLease`] is dropped.
    #[inline]
    fn release_local_slot(&self, slot_idx: u32) {
        if slot_idx >= Self::MAX_SLOTS {
            return;
        }
        let word = (slot_idx / 64) as usize;
        let bit = 1u64 << (slot_idx % 64);
        debug_assert!((self.managed_mask[word] & bit) != 0);
        debug_assert!((self.inflight_bits.get()[word] & bit) == 0);
        let mut free = self.free_bits.get();
        debug_assert!((free[word] & bit) == 0);
        free[word] |= bit;
        self.free_bits.set(free);
    }

    /// Returns a previously handed-off (`into_inflight_slot`) slot to the free pool
    /// after a peer CQE returns ownership.
    ///
    /// Returns `false` if `slot_idx` is out of range, reserved, already free, or still
    /// held locally by an active [`SlabLease`] (preventing forged/duplicate peer CQEs
    /// from prematurely reclaiming leased memory).
    #[inline]
    pub fn reclaim_slot(&self, slot_idx: u32) -> bool {
        if slot_idx >= Self::MAX_SLOTS {
            return false;
        }
        let word = (slot_idx / 64) as usize;
        let bit = 1u64 << (slot_idx % 64);
        if (self.managed_mask[word] & bit) == 0 {
            return false;
        }
        let mut inflight = self.inflight_bits.get();
        if (inflight[word] & bit) == 0 {
            return false;
        }
        inflight[word] &= !bit;
        self.inflight_bits.set(inflight);
        let mut free = self.free_bits.get();
        free[word] |= bit;
        self.free_bits.set(free);
        true
    }
}

impl fmt::Debug for SlabPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlabPool")
            .field("slab_slot", &self.slab_slot())
            .field("slab_gen", &self.slab_gen())
            .field("slot_size", &self.slot_size())
            .field("capacity", &self.capacity())
            .field("available", &self.available_count())
            .finish()
    }
}

/// Exclusive affine lease on a single slot inside a [`SlabPool`].
///
/// Dropping the lease returns the slot to its parent [`SlabPool`]. To transfer
/// ownership across an SPSC ring without returning it locally, call
/// [`SlabLease::into_inflight_slot`].
pub struct SlabLease<'a> {
    pool: &'a SlabPool,
    view: SlabView,
    slot_idx: u32,
}

impl fmt::Debug for SlabLease<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlabLease")
            .field("slab_slot", &self.slab_slot())
            .field("slab_gen", &self.slab_gen())
            .field("slot_idx", &self.slot_idx)
            .field("slot_size", &self.slot_size())
            .finish()
    }
}

impl<'a> SlabLease<'a> {
    /// Returns the leased slot's index within the `BufferSlab`.
    #[inline]
    pub const fn slot_idx(&self) -> u32 {
        self.slot_idx
    }

    /// Returns the parent slab's slot identifier.
    #[inline]
    pub const fn slab_slot(&self) -> u16 {
        self.view.slab_slot()
    }

    /// Returns the parent slab's generation tag.
    #[inline]
    pub const fn slab_gen(&self) -> u16 {
        self.view.slab_gen()
    }

    /// Returns the fixed byte size of this slot.
    #[inline]
    pub const fn slot_size(&self) -> u32 {
        self.view.slot_size()
    }

    /// Returns a shared byte slice covering the entire leased slot.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.view
            .slot_slice(self.slot_idx, 0, self.view.slot_size())
            .unwrap_or(&[])
    }

    /// Returns a mutable byte slice covering the entire leased slot.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.view
            .slot_slice_mut(self.slot_idx, 0, self.view.slot_size())
            .unwrap_or(&mut [])
    }

    /// Copies `src` into this slot starting at byte `offset`.
    ///
    /// Returns `false` if `offset + src.len()` exceeds the slot size.
    #[inline]
    pub fn write_bytes(&mut self, offset: u32, src: &[u8]) -> bool {
        self.view.write_from(self.slot_idx, offset, src)
    }

    /// Copies bytes from this slot starting at byte `offset` into `dst`.
    ///
    /// Returns `false` if `offset + dst.len()` exceeds the slot size.
    #[inline]
    pub fn read_bytes(&self, offset: u32, dst: &mut [u8]) -> bool {
        self.view.read_into(self.slot_idx, offset, dst)
    }

    /// Consumes this lease *without* returning the slot to [`SlabPool`], marking it
    /// in-flight and yielding `slot_idx` for handoff across an SPSC ring.
    ///
    /// Ownership is restored once the peer completes the operation and the caller
    /// invokes [`SlabPool::reclaim_slot`].
    #[inline]
    pub fn into_inflight_slot(self) -> u32 {
        let idx = self.slot_idx;
        self.pool.mark_inflight(idx);
        core::mem::forget(self);
        idx
    }
}

impl Drop for SlabLease<'_> {
    #[inline]
    fn drop(&mut self) {
        self.pool.release_local_slot(self.slot_idx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    #[test]
    fn acquire_drop_reclaim_and_exhaustion() {
        let mut backing = vec![0u8; 64 * 4];
        let view = unsafe { SlabView::new(backing.as_mut_ptr(), 3, 9, 64, 4) };
        let pool = SlabPool::new(view);

        assert_eq!(pool.capacity(), 4);
        assert_eq!(pool.available_count(), 4);

        let mut l0 = pool.try_acquire().unwrap();
        let mut l1 = pool.try_acquire().unwrap();
        let l2 = pool.try_acquire().unwrap();
        let l3 = pool.try_acquire().unwrap();
        assert!(pool.try_acquire().is_none());
        assert_eq!(pool.available_count(), 0);

        assert_eq!(l0.slot_idx(), 0);
        assert_eq!(l0.slab_slot(), 3);
        assert_eq!(l0.slab_gen(), 9);
        assert_eq!(l1.slot_idx(), 1);
        assert_eq!(l2.slot_idx(), 2);
        assert_eq!(l3.slot_idx(), 3);

        // Disjoint concurrent mutable access to distinct slots.
        assert!(l0.write_bytes(0, b"hello"));
        assert!(l1.write_bytes(4, b"cairn"));
        assert_eq!(&l0.as_slice()[..5], b"hello");
        let mut buf = [0u8; 5];
        assert!(l1.read_bytes(4, &mut buf));
        assert_eq!(&buf, b"cairn");

        // Out-of-bounds writes/reads fail safely.
        assert!(!l0.write_bytes(60, b"too-long"));
        assert!(!l0.read_bytes(62, &mut buf));

        // Dropping l2 automatically returns slot 2.
        drop(l2);
        assert_eq!(pool.available_count(), 1);
        assert!(pool.is_available(2));
        let l2_again = pool.try_acquire().unwrap();
        assert_eq!(l2_again.slot_idx(), 2);
        drop(l2_again);

        // Handoff l0 does NOT return slot 0 on consume.
        let inflight_idx = l0.into_inflight_slot();
        assert_eq!(inflight_idx, 0);
        assert!(!pool.is_available(0));
        assert_eq!(pool.available_count(), 1);

        // Reclaiming slot 0 returns it; double-reclaim returns false.
        assert!(pool.reclaim_slot(0));
        assert!(!pool.reclaim_slot(0));
        assert!(pool.is_available(0));
        assert_eq!(pool.available_count(), 2);

        // Out-of-range reclaim returns false.
        assert!(!pool.reclaim_slot(4));
        assert!(!pool.reclaim_slot(256));

        drop(l1);
        drop(l3);
        assert_eq!(pool.available_count(), 4);
    }

    #[test]
    fn reserved_slots_are_never_allocated_or_reclaimed() {
        let mut backing = vec![0u8; 32 * 4];
        let view = unsafe { SlabView::new(backing.as_mut_ptr(), 1, 1, 32, 4) };
        // Reserve slot 0 (e.g. console) and slot 2.
        let pool = SlabPool::with_reserved_slots(view, (1 << 0) | (1 << 2));

        assert_eq!(pool.capacity(), 2);
        assert_eq!(pool.available_count(), 2);
        assert!(!pool.is_available(0));
        assert!(!pool.is_available(2));
        assert!(!pool.reclaim_slot(0));
        assert!(!pool.reclaim_slot(2));

        let a = pool.try_acquire().unwrap();
        let b = pool.try_acquire().unwrap();
        assert_eq!(a.slot_idx(), 1);
        assert_eq!(b.slot_idx(), 3);
        assert!(pool.try_acquire().is_none());
    }

    #[test]
    fn supports_up_to_256_slots() {
        let mut backing = vec![0u8; 8 * 300];
        let view = unsafe { SlabView::new(backing.as_mut_ptr(), 0, 1, 8, 300) };
        let pool = SlabPool::new(view);
        assert_eq!(pool.capacity(), 256);

        let mut inflight = vec![];
        for expected in 0..256u32 {
            let lease = pool.try_acquire().unwrap();
            assert_eq!(lease.slot_idx(), expected);
            inflight.push(lease.into_inflight_slot());
        }
        assert!(pool.try_acquire().is_none());
        assert_eq!(pool.available_count(), 0);

        for idx in inflight {
            assert!(pool.reclaim_slot(idx));
        }
        assert_eq!(pool.available_count(), 256);
    }

    #[test]
    fn reclaim_slot_rejects_locally_leased_and_duplicate_inflight_slots() {
        let mut backing = vec![0u8; 64 * 2];
        let view = unsafe { SlabView::new(backing.as_mut_ptr(), 1, 2, 64, 2) };
        let pool = SlabPool::new(view);

        let mut lease_a = pool.try_acquire().unwrap();
        assert_eq!(lease_a.slot_idx(), 0);
        assert!(!pool.is_available(0));
        assert!(!pool.is_inflight(0));
        assert_eq!(pool.inflight_count(), 0);

        // A forged or premature reclaim on an active local lease must fail.
        assert!(!pool.reclaim_slot(0));
        assert!(!pool.is_available(0));
        assert_eq!(pool.available_count(), 1);
        assert!(lease_a.write_bytes(0, b"owned"));

        // Hand off slot 0 in-flight, then reclaim once; second reclaim after re-acquiring
        // a new local lease on slot 0 must fail.
        let idx = lease_a.into_inflight_slot();
        assert_eq!(idx, 0);
        assert!(pool.is_inflight(0));
        assert_eq!(pool.inflight_count(), 1);
        assert!(pool.reclaim_slot(0));
        assert!(!pool.is_inflight(0));
        assert_eq!(pool.inflight_count(), 0);

        let lease_b = pool.try_acquire().unwrap();
        assert_eq!(lease_b.slot_idx(), 0);
        assert!(!pool.reclaim_slot(0));
        drop(lease_b);
        assert_eq!(pool.available_count(), 2);
    }
}
