//! Arch-independent 2-level capability table (CSpace).
//!
//! Each Cairn Domain owns a growable 2-level (`L1 -> L2`) table indexed by
//! [`CapId`]:
//! - `L1`: fixed array of 64 lazy `Option<Box<L2Slab>>` pointers.
//! - `L2`: fixed 64-slot slab of [`CapEntry`] descriptors.
//! - Maximum capacity: `64 * 64 = 4096` capabilities per Domain with O(1)
//!   indexing (`l1 = id >> 6`, `l2 = id & 63`) and O(1) lowest-free-slot
//!   allocation via bitmaps.
//!
//! Every slot carries a monotonic generation stamp (`r#gen`, escaped because
//! `gen` is a reserved keyword in Rust 2024) incremented on every clear and
//! reuse to support lock-free QSBR/epoch validation.

use alloc::boxed::Box;
use cairn_abi::{CapId, errno};

/// Number of L1 entries (each lazily pointing to an [`L2Slab`]).
pub const L1_SLOTS: usize = 64;

/// Number of capability slots per [`L2Slab`].
pub const L2_SLOTS: usize = 64;

/// Maximum number of capabilities addressable in a single [`CSpace`] (4096).
pub const MAX_CAPS: usize = L1_SLOTS * L2_SLOTS;

/// Sentinel `cdt_node` value for capabilities that are not tracked in the CDT
/// (e.g., ephemeral ring endpoints).
pub const NO_CDT_NODE: u32 = u32::MAX;

/// Byte footprint of one L2 slab allocation (for `MemoryQuota` accounting).
pub const L2_SLAB_BYTES: usize = core::mem::size_of::<L2Slab>();

/// Kernel object category referenced by a [`CapEntry`].
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum CapKind {
    #[default]
    Empty = 0,
    Domain = 1,
    VCore = 2,
    Memory = 3,
    BufferSlab = 4,
    RingEndpoint = 5,
    Doorbell = 6,
    MemoryQuota = 7,
    IommuDomain = 8,
    PciDevice = 9,
    Irq = 10,
    CapEndpoint = 11,
}

impl CapKind {
    /// Convert this capability kind into its compact `u16` tag for CDT/escrow storage.
    #[inline]
    pub const fn tag(self) -> u16 {
        self as u16
    }

    /// Reconstruct a [`CapKind`] from its `u16` tag.
    #[inline]
    pub const fn from_tag(tag: u16) -> Option<Self> {
        match tag {
            0 => Some(Self::Empty),
            1 => Some(Self::Domain),
            2 => Some(Self::VCore),
            3 => Some(Self::Memory),
            4 => Some(Self::BufferSlab),
            5 => Some(Self::RingEndpoint),
            6 => Some(Self::Doorbell),
            7 => Some(Self::MemoryQuota),
            8 => Some(Self::IommuDomain),
            9 => Some(Self::PciDevice),
            10 => Some(Self::Irq),
            11 => Some(Self::CapEndpoint),
            _ => None,
        }
    }
}

/// Single capability descriptor stored in an [`L2Slab`] slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapEntry {
    /// Kernel object kind; [`CapKind::Empty`] denotes an unoccupied slot.
    pub kind: CapKind,
    /// Opaque kernel object identifier.
    pub object_id: u64,
    /// Monotonically attenuated rights bitmask (`cairn_abi::cap_rights`).
    pub rights: u32,
    /// Associated CDT node index, or [`NO_CDT_NODE`] (`u32::MAX`) for non-CDT caps.
    pub cdt_node: u32,
    /// Monotonic generation stamp incremented on every slot reuse and clear.
    pub r#gen: u32,
    /// Atomic tombstone flag set immediately on revocation before teardown completes.
    pub revoking: bool,
}

impl CapEntry {
    /// Construct an unoccupied slot entry with generation 0.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            kind: CapKind::Empty,
            object_id: 0,
            rights: 0,
            cdt_node: NO_CDT_NODE,
            r#gen: 0,
            revoking: false,
        }
    }

    /// Construct a populated capability entry (generation is assigned by [`CSpace`]).
    #[inline]
    pub const fn new(kind: CapKind, object_id: u64, rights: u32, cdt_node: u32) -> Self {
        Self {
            kind,
            object_id,
            rights,
            cdt_node,
            r#gen: 0,
            revoking: false,
        }
    }

    /// Return the slot's generation stamp.
    #[inline]
    pub const fn generation(&self) -> u32 {
        self.r#gen
    }

    /// Returns `true` if this slot is unoccupied.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        matches!(self.kind, CapKind::Empty)
    }
}

impl Default for CapEntry {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

/// Second-level capability slab holding [`L2_SLOTS`] (64) entries.
#[derive(Debug)]
pub struct L2Slab {
    slots: [CapEntry; L2_SLOTS],
    /// Bit `i` is set iff `slots[i].kind != CapKind::Empty`.
    occupied: u64,
}

impl L2Slab {
    #[inline]
    const fn new() -> Self {
        Self {
            slots: [CapEntry::empty(); L2_SLOTS],
            occupied: 0,
        }
    }

    #[inline]
    const fn is_full(&self) -> bool {
        self.occupied == u64::MAX
    }
}

/// Per-Domain 2-level (`L1 -> L2`) growable capability table.
#[derive(Debug)]
pub struct CSpace {
    l1: [Option<Box<L2Slab>>; L1_SLOTS],
    /// Bit `i` is set iff `l1[i]` is allocated and all 64 of its slots are occupied.
    l1_full: u64,
    /// Number of currently occupied capability slots.
    len: usize,
    /// Number of allocated L2 slabs.
    allocated_slabs: usize,
}

impl CSpace {
    /// Create an empty CSpace with zero L2 slabs allocated.
    #[inline]
    pub const fn new() -> Self {
        Self {
            l1: [const { None }; L1_SLOTS],
            l1_full: 0,
            len: 0,
            allocated_slabs: 0,
        }
    }

    /// Number of occupied capability slots across all slabs.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no capability slots are occupied.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of L2 slabs currently allocated for this CSpace.
    #[inline]
    pub const fn allocated_slabs(&self) -> usize {
        self.allocated_slabs
    }

    /// Decompose a [`CapId`] into `(l1_index, l2_index)`, or `None` if out of range.
    #[inline]
    const fn split_index(cap_id: CapId) -> Option<(usize, usize)> {
        let raw = cap_id.raw() as usize;
        if raw >= MAX_CAPS {
            return None;
        }
        Some((raw >> 6, raw & 63))
    }

    /// Insert `entry` at an explicit `cap_id` slot.
    ///
    /// Returns `Ok(allocated_new_l2_slab)` so the caller can bill `MemoryQuota`
    /// when a new [`L2Slab`] was allocated.
    ///
    /// Errors:
    /// - [`errno::ERR_INVAL`]: `cap_id` is out of range (`>= MAX_CAPS`) or `entry.kind == CapKind::Empty`.
    /// - [`errno::ERR_BUSY`]: the target slot is already occupied.
    pub fn insert_at(&mut self, cap_id: CapId, entry: CapEntry) -> Result<bool, i64> {
        if entry.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let (l1_idx, l2_idx) = Self::split_index(cap_id).ok_or(errno::ERR_INVAL)?;

        let allocated_new = match self.l1[l1_idx].as_ref() {
            Some(slab) => {
                if (slab.occupied & (1u64 << l2_idx)) != 0 {
                    return Err(errno::ERR_BUSY);
                }
                false
            }
            None => {
                self.l1[l1_idx] = Some(Box::new(L2Slab::new()));
                self.allocated_slabs += 1;
                true
            }
        };

        let slab = self.l1[l1_idx].as_mut().expect("L2 slab must be present");
        let slot = &mut slab.slots[l2_idx];
        let next_gen = slot.r#gen.wrapping_add(1);
        *slot = CapEntry {
            r#gen: next_gen,
            ..entry
        };
        slab.occupied |= 1u64 << l2_idx;
        if slab.is_full() {
            self.l1_full |= 1u64 << l1_idx;
        }
        self.len += 1;
        Ok(allocated_new)
    }

    /// Allocate the lowest free [`CapId`] slot and insert `entry`.
    ///
    /// Returns `Ok((cap_id, allocated_new_l2_slab))` so the caller can bill
    /// `MemoryQuota` when a new [`L2Slab`] was allocated.
    ///
    /// Errors:
    /// - [`errno::ERR_INVAL`]: `entry.kind == CapKind::Empty`.
    /// - [`errno::ERR_NOMEM`]: all [`MAX_CAPS`] slots are occupied.
    pub fn alloc(&mut self, entry: CapEntry) -> Result<(CapId, bool), i64> {
        if entry.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let free_l1 = !self.l1_full;
        if free_l1 == 0 {
            return Err(errno::ERR_NOMEM);
        }
        let l1_idx = free_l1.trailing_zeros() as usize;

        let allocated_new = if self.l1[l1_idx].is_none() {
            self.l1[l1_idx] = Some(Box::new(L2Slab::new()));
            self.allocated_slabs += 1;
            true
        } else {
            false
        };

        let slab = self.l1[l1_idx].as_mut().expect("L2 slab must be present");
        let l2_idx = (!slab.occupied).trailing_zeros() as usize;
        let slot = &mut slab.slots[l2_idx];
        let next_gen = slot.r#gen.wrapping_add(1);
        *slot = CapEntry {
            r#gen: next_gen,
            ..entry
        };
        slab.occupied |= 1u64 << l2_idx;
        if slab.is_full() {
            self.l1_full |= 1u64 << l1_idx;
        }
        self.len += 1;

        let cap_id = CapId(((l1_idx << 6) | l2_idx) as u32);
        Ok((cap_id, allocated_new))
    }

    /// Updates `cdt_node` in-place on an occupied slot without bumping its generation.
    #[inline]
    pub fn set_cdt_node(&mut self, cap_id: CapId, cdt_node: u32) -> Result<(), i64> {
        let (l1_idx, l2_idx) = Self::split_index(cap_id).ok_or(errno::ERR_BADCAP)?;
        let slab = self.l1[l1_idx].as_mut().ok_or(errno::ERR_BADCAP)?;
        if (slab.occupied & (1u64 << l2_idx)) == 0 {
            return Err(errno::ERR_BADCAP);
        }
        slab.slots[l2_idx].cdt_node = cdt_node;
        Ok(())
    }

    /// Look up `cap_id` in O(1) and verify it is live and holds all `required_rights`.
    ///
    /// Errors:
    /// - [`errno::ERR_BADCAP`]: `cap_id` is out of range or unoccupied.
    /// - [`errno::ERR_REVOKED`]: slot has been marked `revoking`.
    /// - [`errno::ERR_PERM`]: slot lacks one or more bits in `required_rights`.
    #[inline]
    pub fn lookup(&self, cap_id: CapId, required_rights: u32) -> Result<&CapEntry, i64> {
        let (l1_idx, l2_idx) = Self::split_index(cap_id).ok_or(errno::ERR_BADCAP)?;
        let slab = self.l1[l1_idx].as_deref().ok_or(errno::ERR_BADCAP)?;
        let entry = &slab.slots[l2_idx];
        if entry.is_empty() {
            return Err(errno::ERR_BADCAP);
        }
        if entry.revoking {
            return Err(errno::ERR_REVOKED);
        }
        if (entry.rights & required_rights) != required_rights {
            return Err(errno::ERR_PERM);
        }
        Ok(entry)
    }

    /// Remove and return the capability stored at `cap_id`, clearing the slot
    /// and incrementing its generation stamp.
    ///
    /// Errors:
    /// - [`errno::ERR_BADCAP`]: `cap_id` is out of range or unoccupied.
    pub fn remove(&mut self, cap_id: CapId) -> Result<CapEntry, i64> {
        let (l1_idx, l2_idx) = Self::split_index(cap_id).ok_or(errno::ERR_BADCAP)?;
        let slab = self.l1[l1_idx].as_deref_mut().ok_or(errno::ERR_BADCAP)?;
        let slot = &mut slab.slots[l2_idx];
        if slot.is_empty() {
            return Err(errno::ERR_BADCAP);
        }

        let removed = *slot;
        *slot = CapEntry {
            kind: CapKind::Empty,
            object_id: 0,
            rights: 0,
            cdt_node: NO_CDT_NODE,
            r#gen: removed.r#gen.wrapping_add(1),
            revoking: false,
        };
        slab.occupied &= !(1u64 << l2_idx);
        self.l1_full &= !(1u64 << l1_idx);
        self.len -= 1;
        Ok(removed)
    }

    /// Mark an occupied capability slot as revoking for instant access denial.
    ///
    /// Returns `true` if the slot existed and was occupied, or `false` otherwise.
    pub fn mark_revoking(&mut self, cap_id: CapId) -> bool {
        let Some((l1_idx, l2_idx)) = Self::split_index(cap_id) else {
            return false;
        };
        let Some(slab) = self.l1[l1_idx].as_deref_mut() else {
            return false;
        };
        let slot = &mut slab.slots[l2_idx];
        if slot.is_empty() {
            return false;
        }
        slot.revoking = true;
        true
    }

    /// Inspect raw slot metadata (even if `revoking`), returning `None` if out of
    /// range or empty.
    #[inline]
    pub fn get_raw(&self, cap_id: CapId) -> Option<&CapEntry> {
        let (l1_idx, l2_idx) = Self::split_index(cap_id)?;
        let slab = self.l1[l1_idx].as_deref()?;
        let entry = &slab.slots[l2_idx];
        if entry.is_empty() { None } else { Some(entry) }
    }

    /// Return the current generation stamp of a slot (0 if its L2 slab has not
    /// been allocated yet), or `None` if `cap_id` is out of range.
    #[inline]
    pub fn slot_gen(&self, cap_id: CapId) -> Option<u32> {
        let (l1_idx, l2_idx) = Self::split_index(cap_id)?;
        Some(match self.l1[l1_idx].as_deref() {
            Some(slab) => slab.slots[l2_idx].r#gen,
            None => 0,
        })
    }
}

impl Default for CSpace {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::cap_rights;

    fn sample_entry(kind: CapKind, object_id: u64, rights: u32) -> CapEntry {
        CapEntry::new(kind, object_id, rights, NO_CDT_NODE)
    }

    #[test]
    fn new_cspace_is_empty_and_lazy() {
        let cs = CSpace::new();
        assert!(cs.is_empty());
        assert_eq!(cs.len(), 0);
        assert_eq!(cs.allocated_slabs(), 0);
        assert_eq!(cs.lookup(CapId(0), 0), Err(errno::ERR_BADCAP));
        assert_eq!(cs.lookup(CapId::INVALID, 0), Err(errno::ERR_BADCAP));
    }

    #[test]
    fn insert_at_and_lookup_rights() {
        let mut cs = CSpace::new();
        let entry = CapEntry::new(
            CapKind::Memory,
            0xDEAD_BEEF,
            cap_rights::READ | cap_rights::MAP,
            42,
        );

        // First insert in L1 slab 0 allocates a new L2 slab.
        assert_eq!(cs.insert_at(CapId(3), entry), Ok(true));
        assert_eq!(cs.allocated_slabs(), 1);
        assert_eq!(cs.len(), 1);

        // Second insert in same L1 slab reuses it.
        assert_eq!(
            cs.insert_at(CapId(63), sample_entry(CapKind::Doorbell, 9, cap_rights::SIGNAL)),
            Ok(false)
        );
        assert_eq!(cs.allocated_slabs(), 1);

        // Insert into L1 slab 1 allocates a second L2 slab.
        assert_eq!(
            cs.insert_at(CapId(64), sample_entry(CapKind::Irq, 7, cap_rights::WAIT)),
            Ok(true)
        );
        assert_eq!(cs.allocated_slabs(), 2);

        // Duplicate insert fails with ERR_BUSY.
        assert_eq!(cs.insert_at(CapId(3), entry), Err(errno::ERR_BUSY));

        // Out-of-range insert fails with ERR_INVAL without allocating.
        assert_eq!(cs.insert_at(CapId(MAX_CAPS as u32), entry), Err(errno::ERR_INVAL));
        assert_eq!(cs.insert_at(CapId::INVALID, entry), Err(errno::ERR_INVAL));
        assert_eq!(cs.insert_at(CapId(0), CapEntry::empty()), Err(errno::ERR_INVAL));

        // Lookup checks rights bitmask accurately.
        let found = cs.lookup(CapId(3), cap_rights::READ).unwrap();
        assert_eq!(found.kind, CapKind::Memory);
        assert_eq!(found.object_id, 0xDEAD_BEEF);
        assert_eq!(found.cdt_node, 42);
        assert_eq!(found.r#gen, 1);
        assert!(cs.lookup(CapId(3), cap_rights::READ | cap_rights::MAP).is_ok());
        assert_eq!(cs.lookup(CapId(3), cap_rights::WRITE), Err(errno::ERR_PERM));
        assert_eq!(
            cs.lookup(CapId(3), cap_rights::READ | cap_rights::WRITE),
            Err(errno::ERR_PERM)
        );
    }

    #[test]
    fn alloc_picks_lowest_free_slot_and_tracks_slabs() {
        let mut cs = CSpace::new();

        // Reserve 0..=3 like boot self-caps.
        for id in 0..4 {
            let expected_new = id == 0;
            assert_eq!(
                cs.insert_at(CapId(id), sample_entry(CapKind::Domain, id as u64, cap_rights::ALL)),
                Ok(expected_new)
            );
        }

        // Next alloc picks slot 4 without allocating a new L2 slab.
        let (cap4, new_slab) = cs
            .alloc(sample_entry(CapKind::BufferSlab, 100, cap_rights::READ))
            .unwrap();
        assert_eq!(cap4, CapId(4));
        assert!(!new_slab);

        // Remove slot 2; next alloc must reuse lowest free slot (2).
        let removed = cs.remove(CapId(2)).unwrap();
        assert_eq!(removed.object_id, 2);
        let (reused, new_slab) = cs
            .alloc(sample_entry(CapKind::MemoryQuota, 200, cap_rights::ALL))
            .unwrap();
        assert_eq!(reused, CapId(2));
        assert!(!new_slab);

        // Generation bumped on initial insert (1), remove (2), and reuse (3).
        assert_eq!(cs.lookup(CapId(2), 0).unwrap().r#gen, 3);
    }

    #[test]
    fn remove_bumps_generation_and_clears_slot() {
        let mut cs = CSpace::new();
        assert_eq!(cs.slot_gen(CapId(10)), Some(0));

        cs.insert_at(
            CapId(10),
            sample_entry(CapKind::RingEndpoint, 55, cap_rights::SIGNAL),
        )
        .unwrap();
        assert_eq!(cs.slot_gen(CapId(10)), Some(1));

        let removed = cs.remove(CapId(10)).unwrap();
        assert_eq!(removed.kind, CapKind::RingEndpoint);
        assert_eq!(removed.object_id, 55);
        assert_eq!(removed.r#gen, 1);

        // Slot is now empty and its generation bumped to 2.
        assert_eq!(cs.slot_gen(CapId(10)), Some(2));
        assert_eq!(cs.lookup(CapId(10), 0), Err(errno::ERR_BADCAP));
        assert_eq!(cs.remove(CapId(10)), Err(errno::ERR_BADCAP));
    }

    #[test]
    fn mark_revoking_immediately_denies_lookup() {
        let mut cs = CSpace::new();
        assert!(!cs.mark_revoking(CapId(0)));
        assert!(!cs.mark_revoking(CapId::INVALID));

        cs.insert_at(
            CapId(5),
            sample_entry(CapKind::PciDevice, 123, cap_rights::DMA),
        )
        .unwrap();
        assert!(cs.lookup(CapId(5), cap_rights::DMA).is_ok());

        assert!(cs.mark_revoking(CapId(5)));
        assert_eq!(cs.lookup(CapId(5), 0), Err(errno::ERR_REVOKED));
        assert_eq!(cs.lookup(CapId(5), cap_rights::DMA), Err(errno::ERR_REVOKED));

        // Raw inspection still sees the revoking slot until removed.
        let raw = cs.get_raw(CapId(5)).unwrap();
        assert!(raw.revoking);
        assert_eq!(raw.object_id, 123);

        // Removing clears the revoking flag for future reuse.
        let removed = cs.remove(CapId(5)).unwrap();
        assert!(removed.revoking);
        cs.insert_at(
            CapId(5),
            sample_entry(CapKind::PciDevice, 456, cap_rights::DMA),
        )
        .unwrap();
        assert_eq!(cs.lookup(CapId(5), cap_rights::DMA).unwrap().object_id, 456);
    }

    #[test]
    fn fill_all_4096_slots_and_exhaust() {
        let mut cs = CSpace::new();
        let mut slabs_allocated = 0usize;

        for expected_id in 0..MAX_CAPS {
            let (cap_id, new_slab) = cs
                .alloc(sample_entry(
                    CapKind::CapEndpoint,
                    expected_id as u64,
                    cap_rights::GRANT,
                ))
                .unwrap();
            assert_eq!(cap_id.raw() as usize, expected_id);
            if new_slab {
                slabs_allocated += 1;
            }
            assert_eq!(new_slab, expected_id % L2_SLOTS == 0);
        }

        assert_eq!(slabs_allocated, L1_SLOTS);
        assert_eq!(cs.allocated_slabs(), L1_SLOTS);
        assert_eq!(cs.len(), MAX_CAPS);
        assert_eq!(
            cs.alloc(sample_entry(CapKind::Memory, 9999, cap_rights::READ)),
            Err(errno::ERR_NOMEM)
        );

        // Free one slot in the last slab and verify alloc finds it immediately.
        let target = CapId((MAX_CAPS - 1) as u32);
        cs.remove(target).unwrap();
        let (reallocated, new_slab) = cs
            .alloc(sample_entry(CapKind::IommuDomain, 777, cap_rights::DMA))
            .unwrap();
        assert_eq!(reallocated, target);
        assert!(!new_slab);
        assert_eq!(cs.lookup(target, cap_rights::DMA).unwrap().object_id, 777);
    }

    #[test]
    fn cap_kind_tag_roundtrip() {
        let all_kinds = [
            CapKind::Empty,
            CapKind::Domain,
            CapKind::VCore,
            CapKind::Memory,
            CapKind::BufferSlab,
            CapKind::RingEndpoint,
            CapKind::Doorbell,
            CapKind::MemoryQuota,
            CapKind::IommuDomain,
            CapKind::PciDevice,
            CapKind::Irq,
            CapKind::CapEndpoint,
        ];
        for kind in all_kinds {
            assert_eq!(CapKind::from_tag(kind.tag()), Some(kind));
        }
        assert_eq!(CapKind::from_tag(99), None);
    }
}
