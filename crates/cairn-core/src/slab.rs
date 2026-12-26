//! `BufferSlab` metadata, bounds validation, and consumer-private in-flight slot tracking (§3.3, §6).
//!
//! Zero-copy IPC passes fixed-slot descriptors `(slab_slot, slab_gen, slot_idx, slab_offset, len)`
//! instead of raw virtual pointers. Consumers validate generation tags and checked byte ranges
//! via [`BufferSlabMeta::validate_range`] and enforce exclusive in-flight slot ownership via
//! [`InflightSlotBitset`], rejecting duplicate in-flight `slot_idx` submissions with `ERR_DUP_SLOT`.

use cairn_abi::PAGE_SIZE;
use cairn_abi::Sqe;
use cairn_abi::errno::{ERR_DUP_SLOT, ERR_INVAL, ERR_REVOKED};

/// Number of `u64` words in [`InflightSlotBitset`] (`16 * 64 = 1024` slots).
pub const INFLIGHT_BITSET_WORDS: usize = 16;

/// Maximum number of slots supported per `BufferSlab`.
pub const MAX_SLAB_SLOTS: u32 = (INFLIGHT_BITSET_WORDS * 64) as u32;

/// Descriptor metadata for a mapped `BufferSlab`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferSlabMeta {
    /// Table slot index identifying this slab within a peer/domain mapping table.
    pub slab_slot: u16,
    /// Monotonic generation counter protecting against stale slab reuse.
    pub slab_gen: u16,
    /// Page-aligned physical base address of the backing memory region.
    pub phys_base: u64,
    /// Fixed byte size of each slot.
    pub slot_size: u32,
    /// Total number of slots in this slab (`1..=MAX_SLAB_SLOTS`).
    pub slot_count: u32,
}

impl BufferSlabMeta {
    /// Constructs and validates a new [`BufferSlabMeta`].
    ///
    /// Returns `Err(ERR_INVAL)` if:
    /// - `phys_base` is not page-aligned (`PAGE_SIZE`),
    /// - `slot_size == 0`,
    /// - `slot_count == 0` or `slot_count > MAX_SLAB_SLOTS`, or
    /// - total byte span overflows `usize`/`u64` or `phys_base + total_bytes` overflows `u64`.
    pub fn new(
        slab_slot: u16,
        slab_gen: u16,
        phys_base: u64,
        slot_size: u32,
        slot_count: u32,
    ) -> Result<Self, i64> {
        if (phys_base & ((PAGE_SIZE as u64) - 1)) != 0 {
            return Err(ERR_INVAL);
        }
        if slot_size == 0 || slot_count == 0 || slot_count > MAX_SLAB_SLOTS {
            return Err(ERR_INVAL);
        }
        let total = (slot_size as u64)
            .checked_mul(slot_count as u64)
            .ok_or(ERR_INVAL)?;
        if usize::try_from(total).is_err() {
            return Err(ERR_INVAL);
        }
        phys_base.checked_add(total).ok_or(ERR_INVAL)?;

        Ok(Self {
            slab_slot,
            slab_gen,
            phys_base,
            slot_size,
            slot_count,
        })
    }

    /// Returns the total byte span (`slot_size * slot_count`) of this slab.
    #[inline]
    pub const fn total_bytes(&self) -> u64 {
        (self.slot_size as u64) * (self.slot_count as u64)
    }

    /// Validates `(slab_gen, slot_idx, offset, len)` against this slab's metadata and
    /// returns the checked byte offset from the base of the slab.
    ///
    /// Returns:
    /// - `Err(ERR_REVOKED)` if `slab_gen != self.slab_gen` (stale/revoked slab reference).
    /// - `Err(ERR_INVAL)` if `slot_idx >= self.slot_count`, `offset + len` overflows `u32`,
    ///   or `offset + len > self.slot_size`.
    #[inline]
    pub fn validate_range(
        &self,
        slab_gen: u16,
        slot_idx: u32,
        offset: u32,
        len: u32,
    ) -> Result<usize, i64> {
        if slab_gen != self.slab_gen {
            return Err(ERR_REVOKED);
        }
        if slot_idx >= self.slot_count || self.slot_count > MAX_SLAB_SLOTS {
            return Err(ERR_INVAL);
        }
        let end = offset.checked_add(len).ok_or(ERR_INVAL)?;
        if end > self.slot_size {
            return Err(ERR_INVAL);
        }
        let slot_base = (slot_idx as u64)
            .checked_mul(self.slot_size as u64)
            .ok_or(ERR_INVAL)?;
        let byte_offset = slot_base.checked_add(offset as u64).ok_or(ERR_INVAL)?;
        usize::try_from(byte_offset).map_err(|_| ERR_INVAL)
    }

    /// Validates an [`Sqe`]'s slab fields against this slab and returns its byte offset.
    #[inline]
    pub fn validate_sqe(&self, sqe: &Sqe) -> Result<usize, i64> {
        if sqe.slab_slot != self.slab_slot {
            return Err(ERR_INVAL);
        }
        self.validate_range(sqe.slab_gen, sqe.slot_idx, sqe.slab_offset, sqe.len)
    }

    /// Validates the descriptor range and returns its physical starting address.
    #[inline]
    pub fn phys_addr_for(
        &self,
        slab_gen: u16,
        slot_idx: u32,
        offset: u32,
        len: u32,
    ) -> Result<u64, i64> {
        let byte_offset = self.validate_range(slab_gen, slot_idx, offset, len)?;
        self.phys_base
            .checked_add(byte_offset as u64)
            .ok_or(ERR_INVAL)
    }
}

/// Consumer-private bitset tracking currently in-flight `BufferSlab` slots (up to 1024 slots).
///
/// Prevents a rogue or buggy producer from submitting the same `slot_idx` concurrently
/// before the consumer completes and releases it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InflightSlotBitset {
    words: [u64; INFLIGHT_BITSET_WORDS],
    inflight_count: u32,
}

impl InflightSlotBitset {
    /// Creates an empty bitset with zero in-flight slots.
    #[inline]
    pub const fn new() -> Self {
        Self {
            words: [0u64; INFLIGHT_BITSET_WORDS],
            inflight_count: 0,
        }
    }

    /// Claims `slot_idx` as in-flight within a slab of `slot_count` slots.
    ///
    /// Returns:
    /// - `Err(ERR_INVAL)` if `slot_count > MAX_SLAB_SLOTS` or `slot_idx >= slot_count`.
    /// - `Err(ERR_DUP_SLOT)` if `slot_idx` is already marked in-flight.
    #[inline]
    pub fn claim(&mut self, slot_idx: u32, slot_count: u32) -> Result<(), i64> {
        if slot_count > MAX_SLAB_SLOTS || slot_idx >= slot_count {
            return Err(ERR_INVAL);
        }
        let word = (slot_idx / 64) as usize;
        let mask = 1u64 << (slot_idx % 64);
        if (self.words[word] & mask) != 0 {
            return Err(ERR_DUP_SLOT);
        }
        self.words[word] |= mask;
        self.inflight_count += 1;
        Ok(())
    }

    /// Releases a previously claimed `slot_idx`.
    ///
    /// Returns `Err(ERR_INVAL)` if `slot_idx >= MAX_SLAB_SLOTS` or the slot is not in-flight.
    #[inline]
    pub fn release(&mut self, slot_idx: u32) -> Result<(), i64> {
        if slot_idx >= MAX_SLAB_SLOTS {
            return Err(ERR_INVAL);
        }
        let word = (slot_idx / 64) as usize;
        let mask = 1u64 << (slot_idx % 64);
        if (self.words[word] & mask) == 0 {
            return Err(ERR_INVAL);
        }
        self.words[word] &= !mask;
        self.inflight_count -= 1;
        Ok(())
    }

    /// Validates `(slab_gen, slot_idx, offset, len)` against `meta` and atomically claims
    /// `slot_idx` only if validation succeeds.
    ///
    /// Returns the checked byte offset within the slab on success.
    #[inline]
    pub fn validate_and_claim(
        &mut self,
        meta: &BufferSlabMeta,
        slab_gen: u16,
        slot_idx: u32,
        offset: u32,
        len: u32,
    ) -> Result<usize, i64> {
        let byte_offset = meta.validate_range(slab_gen, slot_idx, offset, len)?;
        self.claim(slot_idx, meta.slot_count)?;
        Ok(byte_offset)
    }

    /// Returns `true` if `slot_idx` is currently marked in-flight.
    #[inline]
    pub const fn is_inflight(&self, slot_idx: u32) -> bool {
        if slot_idx >= MAX_SLAB_SLOTS {
            return false;
        }
        let word = (slot_idx / 64) as usize;
        let mask = 1u64 << (slot_idx % 64);
        (self.words[word] & mask) != 0
    }

    /// Returns the number of slots currently in-flight.
    #[inline]
    pub const fn inflight_count(&self) -> u32 {
        self.inflight_count
    }

    /// Returns `true` if no slots are currently in-flight.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.inflight_count == 0
    }

    /// Clears all in-flight bits (e.g., on slab unmap/teardown).
    #[inline]
    pub fn clear(&mut self) {
        self.words = [0u64; INFLIGHT_BITSET_WORDS];
        self.inflight_count = 0;
    }
}

impl Default for InflightSlotBitset {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta() -> BufferSlabMeta {
        BufferSlabMeta::new(3, 7, 0x8000_0000, 4096, 128).unwrap()
    }

    #[test]
    fn meta_construction_checks() {
        // Unaligned physical base rejected.
        assert_eq!(BufferSlabMeta::new(0, 1, 0x1001, 4096, 16), Err(ERR_INVAL));
        // Zero slot size or zero / excessive slot count rejected.
        assert_eq!(BufferSlabMeta::new(0, 1, 0x1000, 0, 16), Err(ERR_INVAL));
        assert_eq!(BufferSlabMeta::new(0, 1, 0x1000, 4096, 0), Err(ERR_INVAL));
        assert_eq!(
            BufferSlabMeta::new(0, 1, 0x1000, 4096, MAX_SLAB_SLOTS + 1),
            Err(ERR_INVAL)
        );
        // Maximum 1024 slots succeeds.
        let max = BufferSlabMeta::new(1, 2, 0x2000_0000, 4096, MAX_SLAB_SLOTS).unwrap();
        assert_eq!(max.total_bytes(), 4096 * 1024);
    }

    #[test]
    fn validate_range_generation_and_bounds() {
        let meta = sample_meta();

        // Valid full slot and sub-range.
        assert_eq!(meta.validate_range(7, 0, 0, 4096), Ok(0));
        assert_eq!(meta.validate_range(7, 5, 128, 256), Ok(5 * 4096 + 128));
        assert_eq!(meta.validate_range(7, 127, 4096, 0), Ok(127 * 4096 + 4096));
        assert_eq!(
            meta.phys_addr_for(7, 5, 128, 256),
            Ok(0x8000_0000 + 5 * 4096 + 128)
        );

        // Stale / mismatched generation rejected with ERR_REVOKED.
        assert_eq!(meta.validate_range(6, 0, 0, 64), Err(ERR_REVOKED));
        assert_eq!(meta.validate_range(8, 0, 0, 64), Err(ERR_REVOKED));

        // Out-of-bounds slot_idx rejected.
        assert_eq!(meta.validate_range(7, 128, 0, 64), Err(ERR_INVAL));
        assert_eq!(meta.validate_range(7, u32::MAX, 0, 64), Err(ERR_INVAL));

        // Out-of-bounds offset + len rejected.
        assert_eq!(meta.validate_range(7, 0, 4096, 1), Err(ERR_INVAL));
        assert_eq!(meta.validate_range(7, 0, 2048, 2049), Err(ERR_INVAL));
    }

    #[test]
    fn validate_range_integer_overflow_rejected() {
        let meta = sample_meta();

        // Classic u32 wrap-around attacks: offset + len wraps below slot_size.
        assert_eq!(meta.validate_range(7, 0, u32::MAX, 1), Err(ERR_INVAL));
        assert_eq!(meta.validate_range(7, 0, u32::MAX - 10, 20), Err(ERR_INVAL));
        assert_eq!(
            meta.validate_range(7, 0, 0x8000_0000, 0x8000_0000),
            Err(ERR_INVAL)
        );
        assert_eq!(
            meta.validate_range(7, 0, u32::MAX, u32::MAX),
            Err(ERR_INVAL)
        );
    }

    #[test]
    fn inflight_duplicate_rejection_and_release_reclaim() {
        let meta = sample_meta();
        let mut inflight = InflightSlotBitset::new();
        assert!(inflight.is_empty());

        // Out-of-bounds claim rejected.
        assert_eq!(inflight.claim(128, meta.slot_count), Err(ERR_INVAL));
        assert_eq!(inflight.claim(0, MAX_SLAB_SLOTS + 1), Err(ERR_INVAL));

        // Claim across word boundaries (0, 63, 64, 127).
        for &idx in &[0u32, 63, 64, 127] {
            assert_eq!(inflight.claim(idx, meta.slot_count), Ok(()));
            assert!(inflight.is_inflight(idx));
        }
        assert_eq!(inflight.inflight_count(), 4);

        // Duplicate in-flight submission MUST return ERR_DUP_SLOT.
        assert_eq!(inflight.claim(63, meta.slot_count), Err(ERR_DUP_SLOT));
        assert_eq!(inflight.claim(64, meta.slot_count), Err(ERR_DUP_SLOT));
        assert_eq!(inflight.inflight_count(), 4);

        // Release and re-claim succeeds.
        assert_eq!(inflight.release(63), Ok(()));
        assert!(!inflight.is_inflight(63));
        assert_eq!(inflight.inflight_count(), 3);

        // Double release rejected.
        assert_eq!(inflight.release(63), Err(ERR_INVAL));
        assert_eq!(inflight.release(MAX_SLAB_SLOTS), Err(ERR_INVAL));

        // Re-claim works cleanly.
        assert_eq!(inflight.claim(63, meta.slot_count), Ok(()));
        assert!(inflight.is_inflight(63));
        assert_eq!(inflight.inflight_count(), 4);

        // Combined validate_and_claim does not claim on validation failure.
        assert_eq!(
            inflight.validate_and_claim(&meta, 99, 10, 0, 64),
            Err(ERR_REVOKED)
        );
        assert!(!inflight.is_inflight(10));

        assert_eq!(
            inflight.validate_and_claim(&meta, 7, 10, u32::MAX, 4),
            Err(ERR_INVAL)
        );
        assert!(!inflight.is_inflight(10));

        assert_eq!(
            inflight.validate_and_claim(&meta, 7, 10, 256, 512),
            Ok(10 * 4096 + 256)
        );
        assert!(inflight.is_inflight(10));
        assert_eq!(
            inflight.validate_and_claim(&meta, 7, 10, 256, 512),
            Err(ERR_DUP_SLOT)
        );
    }

    #[test]
    fn max_1024_slots_boundary() {
        let meta = BufferSlabMeta::new(0, 1, 0x4000_0000, 64, MAX_SLAB_SLOTS).unwrap();
        let mut inflight = InflightSlotBitset::new();

        for idx in 0..MAX_SLAB_SLOTS {
            assert_eq!(
                inflight.validate_and_claim(&meta, 1, idx, 0, 64),
                Ok((idx as usize) * 64)
            );
        }
        assert_eq!(inflight.inflight_count(), MAX_SLAB_SLOTS);
        assert_eq!(inflight.claim(1023, MAX_SLAB_SLOTS), Err(ERR_DUP_SLOT));

        for idx in 0..MAX_SLAB_SLOTS {
            assert_eq!(inflight.release(idx), Ok(()));
        }
        assert!(inflight.is_empty());
    }
}
