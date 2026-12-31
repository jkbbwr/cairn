//! Shared 9-bit-per-level radix page-table walking, allocation, splitting, unmapping,
//! and reclamation helpers used by `vspace.rs` and `iommu.rs` across `aarch64`, `x86_64`,
//! and `riscv64`.
//!
//! Level convention (uniform across all 3/4/5-level 4 KiB radix formats):
//! - `level == 0`: 4 KiB leaf table (AArch64 L3, x86_64 PT, RISC-V L0)
//! - `level == 1`: 2 MiB huge/megapage table (AArch64 L2, x86_64 PD, RISC-V L1)
//! - `level == 2`: 1 GiB table (AArch64 L1, x86_64 PDPT, RISC-V L2 / Sv39 root)
//! - `level == 3`: 512 GiB table (AArch64 L0, x86_64 PML4, RISC-V Sv48 root)
//! - `level == 4`: 256 TiB table (RISC-V Sv57 root)
//!
//! Architecture-specific PTE permission/cache bits, TLB/IOTLB invalidation instructions,
//! instruction cache barriers, and MMU root registers stay explicit in each arch module.

#![allow(dead_code)]

#[cfg(not(test))]
use cairn_abi::errno::{ERR_BUSY, ERR_NOMEM};
#[cfg(test)]
const ERR_NOMEM: i64 = -12;
#[cfg(test)]
const ERR_BUSY: i64 = -16;

/// Standard 4 KiB page granule shared by all Cairn page-table formats.
pub const PAGE_SIZE: usize = 4096;
/// Hardware 2 MiB huge/large page size (`512 * 4 KiB` pages at radix level 1).
pub const HUGE_PAGE_SIZE: usize = 2 * 1024 * 1024;
/// Byte-offset mask within a 2 MiB huge page.
pub const HUGE_PAGE_MASK: u64 = (HUGE_PAGE_SIZE as u64) - 1;

/// Extracts the 9-bit table index (`0..512`) for `va` at radix `level` (`0` = 4 KiB).
#[inline]
pub const fn va_level_index(va: u64, level: usize) -> usize {
    ((va >> (12 + level * 9)) & 0x1FF) as usize
}

/// Architecture-specific descriptor decoding/encoding hooks for a 512-entry 64-bit radix table.
pub trait PtConfig {
    /// Returns `true` if `entry` is valid/present.
    fn is_valid(entry: u64) -> bool;

    /// Returns `true` if `entry` at `level` (`level >= 1`) points to a child page table.
    fn is_branch(entry: u64, level: usize) -> bool;

    /// Returns `true` if `entry` at `level` is a leaf mapping (`level == 0` for 4 KiB pages,
    /// `level == 1` for 2 MiB blocks/megapages, etc.).
    fn is_leaf(entry: u64, level: usize) -> bool;

    /// Extracts the physical address encoded in `entry` (table PA for branches, page/block PA for leaves).
    fn entry_addr(entry: u64, level: usize) -> u64;

    /// Encodes a non-leaf branch descriptor pointing to child table `next_pa`.
    fn make_branch(next_pa: u64) -> u64;

    /// Converts a level-1 (2 MiB) leaf descriptor into a level-0 (4 KiB) leaf descriptor for
    /// sub-page `sub_pa`, preserving all permission/caching attributes.
    #[inline]
    fn split_2m_leaf(_huge_entry: u64, _sub_pa: u64) -> u64 {
        0
    }
}

/// Backing memory and frame allocator interface for page-table walks (implemented by
/// [`KernelPtMem`] in Ring-0 and by mock tables in host unit tests).
pub trait PtMem {
    fn read_entry(&self, table_pa: u64, idx: usize) -> u64;
    fn write_entry(&mut self, table_pa: u64, idx: usize, val: u64);
    fn alloc_table(&mut self) -> Option<u64>;
    fn free_table(&mut self, table_pa: u64);
}

/// Ring-0 [`PtMem`] backed directly by the physical frame allocator and HHDM volatile accesses.
#[cfg(not(test))]
#[derive(Clone, Copy, Default)]
pub struct KernelPtMem;

#[cfg(not(test))]
impl PtMem for KernelPtMem {
    #[inline]
    fn read_entry(&self, table_pa: u64, idx: usize) -> u64 {
        let ptr = crate::mm::frame::phys_to_virt(crate::mm::frame::PhysAddr(table_pa)) as *const u64;
        unsafe { ptr.add(idx).read_volatile() }
    }

    #[inline]
    fn write_entry(&mut self, table_pa: u64, idx: usize, val: u64) {
        let ptr = crate::mm::frame::phys_to_virt(crate::mm::frame::PhysAddr(table_pa)) as *mut u64;
        unsafe { ptr.add(idx).write_volatile(val) }
    }

    #[inline]
    fn alloc_table(&mut self) -> Option<u64> {
        crate::mm::frame::alloc_frame().map(|pa| pa.0)
    }

    #[inline]
    fn free_table(&mut self, table_pa: u64) {
        crate::mm::frame::free_frame(crate::mm::frame::PhysAddr(table_pa));
    }
}

/// Result returned by [`unmap_4k_walk`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmap4kOutcome {
    /// Target lay inside a 2 MiB huge page which was split into 511 4 KiB entries (leaving
    /// the target unmapped) and flushed via `on_split_flush`. Carries the unmapped 4 KiB PA.
    Split2m(u64),
    /// Cleared an existing 4 KiB leaf PTE to `0`; caller must perform arch 4 KiB TLB flush /
    /// barrier. Carries the previously mapped 4 KiB PA.
    Cleared4k(u64),
}

/// Translates `va` through a `levels`-deep radix table without mutating it, returning
/// `(phys_addr, raw_leaf_entry, leaf_level)`.
pub fn translate_entry<C: PtConfig, M: PtMem>(
    mem: &M,
    root_pa: u64,
    levels: usize,
    va: u64,
) -> Option<(u64, u64, usize)> {
    let mut table_pa = root_pa;
    for level in (0..levels).rev() {
        let idx = va_level_index(va, level);
        let entry = mem.read_entry(table_pa, idx);
        if !C::is_valid(entry) {
            return None;
        }
        if C::is_leaf(entry, level) {
            let shift = 12 + level * 9;
            let offset_mask = (1u64 << shift) - 1;
            let base = C::entry_addr(entry, level) & !offset_mask;
            return Some((base | (va & offset_mask), entry, level));
        }
        if C::is_branch(entry, level) && level > 0 {
            table_pa = C::entry_addr(entry, level);
        } else {
            return None;
        }
    }
    None
}

/// Translates `va` through a `levels`-deep radix table without mutating it.
///
/// Supports 4 KiB leaves as well as higher-level huge/mega/gigapage leaves whenever
/// `C::is_leaf(entry, level)` returns `true`.
pub fn translate<C: PtConfig, M: PtMem>(
    mem: &M,
    root_pa: u64,
    levels: usize,
    va: u64,
) -> Option<u64> {
    translate_entry::<C, M>(mem, root_pa, levels, va).map(|(pa, _, _)| pa)
}

/// If `va` currently falls inside a level-1 (2 MiB) leaf mapping, splits it into 512
/// identical 4 KiB level-0 entries and returns `Ok(true)`. Returns `Ok(false)` if `va`
/// is not inside a 2 MiB leaf, or `Err(ERR_NOMEM)` if allocating the new L0 table fails
/// (leaving the existing 2 MiB leaf completely untouched).
pub fn ensure_split_2m<C: PtConfig, M: PtMem>(
    mem: &mut M,
    root_pa: u64,
    levels: usize,
    va: u64,
    split_bbm: bool,
    on_split_flush: impl FnOnce(),
) -> Result<bool, i64> {
    let Some(l1_pa) = walk_to_level::<C, M>(mem, root_pa, levels, 1, va) else {
        return Ok(false);
    };
    let l1_idx = va_level_index(va, 1);
    let entry = mem.read_entry(l1_pa, l1_idx);
    if !C::is_leaf(entry, 1) {
        return Ok(false);
    }
    split_2m_entry::<C, M>(mem, l1_pa, l1_idx, entry, None, split_bbm, on_split_flush)?;
    Ok(true)
}

/// Splits a level-1 (2 MiB) leaf descriptor at `(l1_pa, l1_idx)` into a newly allocated
/// 512-entry level-0 (4 KiB) table preserving attributes, optionally omitting `skip_l0_idx`.
///
/// When `break_before_make` is `true` (AArch64), clears the level-1 entry to `0` and invokes
/// `on_flush` before publishing the new branch descriptor; otherwise publishes the branch
/// descriptor first and then invokes `on_flush` (x86_64 / RISC-V).
pub fn split_2m_entry<C: PtConfig, M: PtMem>(
    mem: &mut M,
    l1_pa: u64,
    l1_idx: usize,
    huge_entry: u64,
    skip_l0_idx: Option<usize>,
    break_before_make: bool,
    on_flush: impl FnOnce(),
) -> Result<u64, i64> {
    let l0_pa = mem.alloc_table().ok_or(ERR_NOMEM)?;
    let base_pa = C::entry_addr(huge_entry, 1) & !HUGE_PAGE_MASK;
    for i in 0..512usize {
        if skip_l0_idx == Some(i) {
            continue;
        }
        let pte = C::split_2m_leaf(huge_entry, base_pa + (i * PAGE_SIZE) as u64);
        mem.write_entry(l0_pa, i, pte);
    }

    let branch = C::make_branch(l0_pa);
    if break_before_make {
        mem.write_entry(l1_pa, l1_idx, 0);
        on_flush();
        mem.write_entry(l1_pa, l1_idx, branch);
    } else {
        // Ensure all 512 L0 leaf PTE stores are globally visible before publishing the L1
        // branch pointer (required under RISC-V RVWMO so remote harts never walk zeroed L0s).
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        mem.write_entry(l1_pa, l1_idx, branch);
        on_flush();
    }
    Ok(l0_pa)
}

/// Walks from root (`levels - 1`) down to level 0, allocating missing intermediate tables
/// and cleanly splitting any level-1 (2 MiB) leaf encountered along the way.
///
/// Returns the physical address of the level-0 (4 KiB) table.
pub fn walk_to_l0_alloc<C: PtConfig, M: PtMem>(
    mem: &mut M,
    root_pa: u64,
    levels: usize,
    va: u64,
    split_bbm: bool,
    on_split_flush: impl FnOnce(),
) -> Result<u64, i64> {
    let mut table_pa = root_pa;
    let mut flush_opt = Some(on_split_flush);

    for level in (1..levels).rev() {
        let idx = va_level_index(va, level);
        let entry = mem.read_entry(table_pa, idx);
        if !C::is_valid(entry) {
            let next_pa = mem.alloc_table().ok_or(ERR_NOMEM)?;
            mem.write_entry(table_pa, idx, C::make_branch(next_pa));
            table_pa = next_pa;
        } else if C::is_branch(entry, level) {
            table_pa = C::entry_addr(entry, level);
        } else if level == 1 && C::is_leaf(entry, 1) {
            let flush = flush_opt.take().unwrap();
            table_pa = split_2m_entry::<C, M>(mem, table_pa, idx, entry, None, split_bbm, flush)?;
        } else {
            return Err(ERR_BUSY);
        }
    }
    Ok(table_pa)
}

/// Walks from root (`levels - 1`) down to `target_level`, allocating missing intermediate
/// tables and returning `Err(ERR_BUSY)` if any non-branch valid entry is encountered above
/// `target_level`.
pub fn walk_to_level_alloc<C: PtConfig, M: PtMem>(
    mem: &mut M,
    root_pa: u64,
    levels: usize,
    target_level: usize,
    va: u64,
) -> Result<u64, i64> {
    let mut table_pa = root_pa;
    for level in ((target_level + 1)..levels).rev() {
        let idx = va_level_index(va, level);
        let entry = mem.read_entry(table_pa, idx);
        if !C::is_valid(entry) {
            let next_pa = mem.alloc_table().ok_or(ERR_NOMEM)?;
            mem.write_entry(table_pa, idx, C::make_branch(next_pa));
            table_pa = next_pa;
        } else if C::is_branch(entry, level) {
            table_pa = C::entry_addr(entry, level);
        } else {
            return Err(ERR_BUSY);
        }
    }
    Ok(table_pa)
}

/// Read-only walk from root (`levels - 1`) down to `target_level`, returning `None` if any
/// intermediate entry is invalid or not a branch.
pub fn walk_to_level<C: PtConfig, M: PtMem>(
    mem: &M,
    root_pa: u64,
    levels: usize,
    target_level: usize,
    va: u64,
) -> Option<u64> {
    let mut table_pa = root_pa;
    for level in ((target_level + 1)..levels).rev() {
        let idx = va_level_index(va, level);
        let entry = mem.read_entry(table_pa, idx);
        if !C::is_branch(entry, level) {
            return None;
        }
        table_pa = C::entry_addr(entry, level);
    }
    Some(table_pa)
}

/// Inspects `old_entry` at level-1 `(l1_pa, l1_idx)` prior to installing a 2 MiB leaf:
/// if it points to an L0 table whose 512 entries are all invalid, clears the slot, invokes
/// `on_flush`, and returns `Ok(Some(old_l0_pa))` so the caller can retire/free the detached
/// table AFTER cross-CPU TLB/paging-structure shootdown completes. Returns `Err(ERR_BUSY)` if
/// any L0 entry is still valid, or `Ok(None)` if `old_entry` is not a branch.
pub fn try_reclaim_empty_l0<C: PtConfig, M: PtMem>(
    mem: &mut M,
    l1_pa: u64,
    l1_idx: usize,
    old_entry: u64,
    on_flush: impl FnOnce(),
) -> Result<Option<u64>, i64> {
    if !C::is_branch(old_entry, 1) {
        return Ok(None);
    }
    let old_l0_pa = C::entry_addr(old_entry, 1);
    for i in 0..512usize {
        if C::is_valid(mem.read_entry(old_l0_pa, i)) {
            return Err(ERR_BUSY);
        }
    }
    mem.write_entry(l1_pa, l1_idx, 0);
    on_flush();
    Ok(Some(old_l0_pa))
}

/// Unmaps a single 4 KiB page at `va`, cleanly splitting a 2 MiB level-1 leaf if `va` falls
/// inside one, and propagating `Err(ERR_NOMEM)` if allocating the split L0 table fails.
pub fn unmap_4k_walk_fallible<C: PtConfig, M: PtMem>(
    mem: &mut M,
    root_pa: u64,
    levels: usize,
    va: u64,
    split_bbm: bool,
    on_split_flush: impl FnOnce(),
) -> Result<Option<Unmap4kOutcome>, i64> {
    let mut table_pa = root_pa;
    let l0_idx = va_level_index(va, 0);
    let mut flush_opt = Some(on_split_flush);

    for level in (1..levels).rev() {
        let idx = va_level_index(va, level);
        let entry = mem.read_entry(table_pa, idx);
        if C::is_branch(entry, level) {
            table_pa = C::entry_addr(entry, level);
        } else if level == 1 && C::is_leaf(entry, 1) {
            let target_pa =
                (C::entry_addr(entry, 1) & !HUGE_PAGE_MASK) + (l0_idx * PAGE_SIZE) as u64;
            let flush = flush_opt.take().unwrap();
            split_2m_entry::<C, M>(
                mem,
                table_pa,
                idx,
                entry,
                Some(l0_idx),
                split_bbm,
                flush,
            )?;
            return Ok(Some(Unmap4kOutcome::Split2m(target_pa)));
        } else {
            return Ok(None);
        }
    }

    let entry = mem.read_entry(table_pa, l0_idx);
    if !C::is_leaf(entry, 0) {
        return Ok(None);
    }
    let old_pa = C::entry_addr(entry, 0);
    mem.write_entry(table_pa, l0_idx, 0);
    Ok(Some(Unmap4kOutcome::Cleared4k(old_pa)))
}

/// Unmaps a single 4 KiB page at `va`, cleanly splitting a 2 MiB level-1 leaf if `va` falls
/// inside one.
pub fn unmap_4k_walk<C: PtConfig, M: PtMem>(
    mem: &mut M,
    root_pa: u64,
    levels: usize,
    va: u64,
    split_bbm: bool,
    on_split_flush: impl FnOnce(),
) -> Option<Unmap4kOutcome> {
    unmap_4k_walk_fallible::<C, M>(mem, root_pa, levels, va, split_bbm, on_split_flush)
        .ok()
        .flatten()
}

/// Unmaps a 2 MiB level-1 leaf descriptor at 2 MiB-aligned `va`, returning its base PA.
/// Caller performs arch TLB invalidation upon receiving `Some(base_pa)`.
pub fn unmap_2m_walk<C: PtConfig, M: PtMem>(
    mem: &mut M,
    root_pa: u64,
    levels: usize,
    va: u64,
) -> Option<u64> {
    let l1_pa = walk_to_level::<C, M>(mem, root_pa, levels, 1, va)?;
    let l1_idx = va_level_index(va, 1);
    let entry = mem.read_entry(l1_pa, l1_idx);
    if !C::is_leaf(entry, 1) {
        return None;
    }
    let pa = C::entry_addr(entry, 1) & !HUGE_PAGE_MASK;
    mem.write_entry(l1_pa, l1_idx, 0);
    Some(pa)
}

/// Unmaps `pages` contiguous 4 KiB pages starting at `va`, fast-pathing 2 MiB-aligned
/// chunks via `unmap_2m` without splitting before falling back to `unmap_4k`.
#[inline]
pub fn unmap_range_2m_fast<T, P>(
    ctx: &mut T,
    va: u64,
    pages: usize,
    mut unmap_2m: impl FnMut(&mut T, u64) -> Option<P>,
    mut unmap_4k: impl FnMut(&mut T, u64) -> Option<P>,
) {
    let mut i = 0usize;
    while i < pages {
        let cur_va = va.wrapping_add((i * PAGE_SIZE) as u64);
        if (pages - i) >= 512 && (cur_va & HUGE_PAGE_MASK) == 0 && unmap_2m(ctx, cur_va).is_some()
        {
            i += 512;
            continue;
        }
        let _ = unmap_4k(ctx, cur_va);
        i += 1;
    }
}

/// Recursively frees all non-leaf intermediate tables reachable from `root_pa` within root
/// slots `root_start..root_end`, and then frees `root_pa` itself (never freeing mapped leaf
/// data frames).
pub fn free_tables_range<C: PtConfig, M: PtMem>(
    mem: &mut M,
    root_pa: u64,
    levels: usize,
    root_start: usize,
    root_end: usize,
) {
    if root_pa == 0 || levels == 0 {
        return;
    }
    let top_level = levels - 1;
    if top_level > 0 {
        for idx in root_start..root_end {
            let entry = mem.read_entry(root_pa, idx);
            if C::is_branch(entry, top_level) {
                free_subtree::<C, M>(mem, C::entry_addr(entry, top_level), top_level - 1);
            }
        }
    }
    mem.free_table(root_pa);
}

fn free_subtree<C: PtConfig, M: PtMem>(mem: &mut M, table_pa: u64, level: usize) {
    if level > 0 {
        for idx in 0..512usize {
            let entry = mem.read_entry(table_pa, idx);
            if C::is_branch(entry, level) {
                free_subtree::<C, M>(mem, C::entry_addr(entry, level), level - 1);
            }
        }
    }
    mem.free_table(table_pa);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    struct MockMem {
        tables: Vec<Option<[u64; 512]>>,
        live_count: usize,
        fail_alloc: bool,
    }

    impl MockMem {
        fn new() -> Self {
            // Reserve slot 0 so PA 0 stays null sentinel.
            Self {
                tables: std::vec![None],
                live_count: 0,
                fail_alloc: false,
            }
        }

        fn idx_for(pa: u64) -> usize {
            assert_eq!(pa & 0xFFF, 0);
            (pa >> 12) as usize
        }
    }

    impl PtMem for MockMem {
        fn read_entry(&self, table_pa: u64, idx: usize) -> u64 {
            self.tables[Self::idx_for(table_pa)].expect("live table")[idx]
        }

        fn write_entry(&mut self, table_pa: u64, idx: usize, val: u64) {
            self.tables[Self::idx_for(table_pa)].as_mut().expect("live table")[idx] = val;
        }

        fn alloc_table(&mut self) -> Option<u64> {
            if self.fail_alloc {
                return None;
            }
            let slot = self.tables.len();
            self.tables.push(Some([0u64; 512]));
            self.live_count += 1;
            Some((slot as u64) << 12)
        }

        fn free_table(&mut self, table_pa: u64) {
            let slot = Self::idx_for(table_pa);
            assert!(self.tables[slot].is_some(), "double free table {table_pa:#x}");
            self.tables[slot] = None;
            self.live_count -= 1;
        }
    }

    // Simulated AArch64 4-level descriptor format (TABLE=0b11, BLOCK=0b01, PAGE=0b11).
    struct ArmCfg;
    const ARM_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
    const ARM_HUGE_MASK: u64 = 0x0000_FFFF_FFE0_0000;
    impl PtConfig for ArmCfg {
        fn is_valid(e: u64) -> bool {
            (e & 1) != 0
        }
        fn is_branch(e: u64, level: usize) -> bool {
            level > 0 && (e & 0b11) == 0b11
        }
        fn is_leaf(e: u64, level: usize) -> bool {
            match level {
                0 => (e & 0b11) == 0b11,
                1 => (e & 0b11) == 0b01,
                _ => false,
            }
        }
        fn entry_addr(e: u64, level: usize) -> u64 {
            if level == 1 && (e & 0b11) == 0b01 {
                e & ARM_HUGE_MASK
            } else {
                e & ARM_ADDR_MASK
            }
        }
        fn make_branch(pa: u64) -> u64 {
            (pa & ARM_ADDR_MASK) | 0b11
        }
        fn split_2m_leaf(huge: u64, sub_pa: u64) -> u64 {
            (sub_pa & ARM_ADDR_MASK) | ((huge & !ARM_HUGE_MASK & !0b11) | 0b11)
        }
    }

    // Simulated RISC-V Sv39/Sv48 descriptor format (PPN in bits [53:10], V=1, RWX=0b1110).
    struct RiscvCfg;
    const RV_PPN_MASK: u64 = 0x0000_0FFF_FFFF_FFFF;
    impl PtConfig for RiscvCfg {
        fn is_valid(e: u64) -> bool {
            (e & 1) != 0
        }
        fn is_branch(e: u64, _level: usize) -> bool {
            (e & 1) != 0 && (e & 0b1110) == 0
        }
        fn is_leaf(e: u64, _level: usize) -> bool {
            (e & 1) != 0 && (e & 0b1110) != 0
        }
        fn entry_addr(e: u64, _level: usize) -> u64 {
            ((e >> 10) & RV_PPN_MASK) << 12
        }
        fn make_branch(pa: u64) -> u64 {
            (((pa >> 12) & RV_PPN_MASK) << 10) | 1
        }
        fn split_2m_leaf(huge: u64, sub_pa: u64) -> u64 {
            (((sub_pa >> 12) & RV_PPN_MASK) << 10) | (huge & 0x3FF)
        }
    }

    #[test]
    fn arm_4k_2m_split_reclaim_and_free_no_leaks() {
        let mut mem = MockMem::new();
        let root = mem.alloc_table().unwrap();

        // Map 4 KiB page and translate with sub-page offset.
        let va4k = 0x0000_1234_5678_9000u64;
        let pa4k = 0x0000_0000_8000_4000u64;
        let l0 = walk_to_l0_alloc::<ArmCfg, _>(&mut mem, root, 4, va4k, true, || {}).unwrap();
        mem.write_entry(l0, va_level_index(va4k, 0), pa4k | 0b11 | (1 << 10));
        assert_eq!(
            translate::<ArmCfg, _>(&mem, root, 4, va4k + 0x345),
            Some(pa4k + 0x345)
        );

        // Unmap 4 KiB page and verify translation disappears.
        assert_eq!(
            unmap_4k_walk::<ArmCfg, _>(&mut mem, root, 4, va4k, true, || {}),
            Some(Unmap4kOutcome::Cleared4k(pa4k))
        );
        assert_eq!(translate::<ArmCfg, _>(&mem, root, 4, va4k), None);

        // Now reclaim empty L0 table at the 2 MiB boundary and map a 2 MiB block.
        let va2m = va4k & !HUGE_PAGE_MASK;
        let pa2m = 0x0000_0000_4020_0000u64;
        let l1 = walk_to_level_alloc::<ArmCfg, _>(&mut mem, root, 4, 1, va2m).unwrap();
        let l1_idx = va_level_index(va2m, 1);
        let old = mem.read_entry(l1, l1_idx);
        let mut flushed = false;
        assert_eq!(
            try_reclaim_empty_l0::<ArmCfg, _>(&mut mem, l1, l1_idx, old, || flushed = true),
            Ok(Some(l0))
        );
        mem.free_table(l0);
        assert!(flushed);

        let block_attrs = (1u64 << 10) | (1u64 << 53) | 0b01;
        mem.write_entry(l1, l1_idx, pa2m | block_attrs);
        assert_eq!(
            translate::<ArmCfg, _>(&mem, root, 4, va2m + 0x10_0123),
            Some(pa2m + 0x10_0123)
        );

        // Unmap a single 4 KiB hole inside the 2 MiB block; triggers split with BBM flush.
        let hole_va = va2m + PAGE_SIZE as u64;
        let mut bbm_flushed = false;
        assert_eq!(
            unmap_4k_walk::<ArmCfg, _>(&mut mem, root, 4, hole_va, true, || {
                bbm_flushed = true;
            }),
            Some(Unmap4kOutcome::Split2m(pa2m + PAGE_SIZE as u64))
        );
        assert!(bbm_flushed);
        assert_eq!(translate::<ArmCfg, _>(&mem, root, 4, hole_va), None);
        assert_eq!(translate::<ArmCfg, _>(&mem, root, 4, va2m), Some(pa2m));
        assert_eq!(
            translate::<ArmCfg, _>(&mem, root, 4, va2m + 2 * PAGE_SIZE as u64),
            Some(pa2m + 2 * PAGE_SIZE as u64)
        );

        // Freeing all page tables must leave zero live frames.
        free_tables_range::<ArmCfg, _>(&mut mem, root, 4, 0, 512);
        assert_eq!(mem.live_count, 0);
    }

    #[test]
    fn riscv_sv39_lower_half_free_preserves_upper_half_and_handles_oom() {
        let mut mem = MockMem::new();
        let root = mem.alloc_table().unwrap();
        let kernel_sub = mem.alloc_table().unwrap();
        // Install a simulated shared kernel upper-half table at slot 256.
        mem.write_entry(root, 256, RiscvCfg::make_branch(kernel_sub));

        // Map a 2 MiB megapage in lower-half Sv39, verify direct unmap_2m_walk.
        let va2m = 0x0000_0000_2000_0000u64;
        let pa2m = 0x0000_0000_9000_0000u64;
        let l1 = walk_to_level_alloc::<RiscvCfg, _>(&mut mem, root, 3, 1, va2m).unwrap();
        let l1_idx = va_level_index(va2m, 1);
        let leaf_flags = 0xD7u64; // V|R|W|U|A|D
        mem.write_entry(l1, l1_idx, (((pa2m >> 12) & RV_PPN_MASK) << 10) | leaf_flags);
        assert_eq!(
            translate::<RiscvCfg, _>(&mem, root, 3, va2m + 0x1F_FABC),
            Some(pa2m + 0x1F_FABC)
        );
        assert_eq!(unmap_2m_walk::<RiscvCfg, _>(&mut mem, root, 3, va2m), Some(pa2m));
        assert_eq!(translate::<RiscvCfg, _>(&mem, root, 3, va2m), None);

        // Simulate OOM when allocating a new branch table.
        mem.fail_alloc = true;
        assert_eq!(
            walk_to_l0_alloc::<RiscvCfg, _>(&mut mem, root, 3, 0x0000_0001_0000_0000, false, || {}),
            Err(ERR_NOMEM)
        );
        mem.fail_alloc = false;

        // Free lower-half 0..256 only: kernel_sub in slot 256 must stay untouched.
        free_tables_range::<RiscvCfg, _>(&mut mem, root, 3, 0, 256);
        assert_eq!(mem.live_count, 1);
        mem.free_table(kernel_sub);
        assert_eq!(mem.live_count, 0);
    }

    #[test]
    fn unmap_range_2m_fast_skips_aligned_huge_chunks() {
        let base = 0x0000_0000_2000_0000u64;
        let mut counts = (0usize, 0usize);
        // 1 unaligned 4K lead + 1 aligned 2M (512 pages) + 3 trailing 4K pages.
        unmap_range_2m_fast(
            &mut counts,
            base - PAGE_SIZE as u64,
            1 + 512 + 3,
            |c, va| {
                if va == base {
                    c.0 += 1;
                    Some(va)
                } else {
                    None
                }
            },
            |c, va| {
                c.1 += 1;
                Some(va)
            },
        );
        assert_eq!(counts, (1, 4));
    }
}
