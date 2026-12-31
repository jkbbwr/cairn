#![allow(dead_code)]
//! AArch64 4-level `TTBR0_EL1` user address-space manager (`VSpace`).
//!
//! Manages 48-bit user virtual address spaces (`0x0000_0000_0000_0000 .. 0x0000_FFFF_FFFF_FFFF`)
//! using 4 KiB translation granules (L0 -> L1 -> L2 -> L3), ASID-tagged non-global (`nG`)
//! page descriptors, strict `PXN` enforcement for user mappings, and explicit `TCR_EL1`
//! TTBR0 walk initialization.

use core::arch::asm;
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use crate::arch::MapFlags;
use crate::arch::pt_walk::{self, KernelPtMem, PtConfig, PtMem, Unmap4kOutcome};
use crate::mm::frame::{self, PAGE_SIZE, PhysAddr};

/// Cached hardware maximum ASID (`65535` for 16-bit ASIDs, `255` for 8-bit ASIDs).
static MAX_HW_ASID: AtomicU16 = AtomicU16::new(0);
/// Cached `MAIR_EL1` slot indices (`u64::MAX` until detected once at boot).
static NORMAL_WB_MAIR_IDX: AtomicU64 = AtomicU64::new(u64::MAX);
static DEVICE_MAIR_IDX: AtomicU64 = AtomicU64::new(u64::MAX);

/// Exclusive upper bound of valid 48-bit `TTBR0_EL1` user virtual addresses.
pub const USER_VA_LIMIT: u64 = 1u64 << 48;

/// Hardware 2 MiB huge/large page size (L2 block descriptor, 512 * 4 KiB pages).
pub const HUGE_PAGE_SIZE: usize = 2 * 1024 * 1024;
const HUGE_PAGE_MASK: u64 = (HUGE_PAGE_SIZE as u64) - 1;
const HUGE_PHYS_ADDR_MASK: u64 = 0x0000_FFFF_FFE0_0000;

const PHYS_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
const PAGE_OFFSET_MASK: u64 = (PAGE_SIZE as u64) - 1;

const DESC_VALID: u64 = 1 << 0;
const DESC_BLOCK: u64 = 0b01;
const DESC_TABLE: u64 = 0b11;
const DESC_PAGE: u64 = 0b11;
const DESC_TYPE_MASK: u64 = 0b11;

const AP_EL1_RW_EL0_NONE: u64 = 0b00 << 6;
const AP_EL1_RW_EL0_RW: u64 = 0b01 << 6;
const AP_EL1_RO_EL0_NONE: u64 = 0b10 << 6;
const AP_EL1_RO_EL0_RO: u64 = 0b11 << 6;

const SH_OUTER_SHAREABLE: u64 = 0b10 << 8;
const SH_INNER_SHAREABLE: u64 = 0b11 << 8;

const AF: u64 = 1 << 10;
const NG: u64 = 1 << 11;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

/// `TCR_EL1` bit masks and target values for 48-bit, 4 KiB `TTBR0_EL1` walks.
const TCR_T0SZ_48BIT: u64 = 16; // T0SZ[5:0] = 16 -> 64 - 16 = 48-bit VA
const TCR_EPD0_ENABLE: u64 = 0 << 7; // EPD0[7] = 0 -> enable TTBR0 walks
const TCR_IRGN0_WBWA: u64 = 0b01 << 8; // IRGN0[9:8] = Inner WB RW-allocate
const TCR_ORGN0_WBWA: u64 = 0b01 << 10; // ORGN0[11:10] = Outer WB RW-allocate
const TCR_SH0_ISH: u64 = 0b11 << 12; // SH0[13:12] = Inner Shareable
const TCR_TG0_4K: u64 = 0b00 << 14; // TG0[15:14] = 4 KiB granule
const TCR_A1_TTBR0: u64 = 0 << 22; // A1[22] = 0 -> TTBR0_EL1 defines ASID
const TCR_AS_16BIT: u64 = 1 << 36; // AS[36] = 1 -> 16-bit ASID (when supported)

const TCR_TTBR0_MASK: u64 = 0xFFFF | (1 << 22);
const TCR_TTBR0_VALUE: u64 =
    TCR_T0SZ_48BIT | TCR_EPD0_ENABLE | TCR_IRGN0_WBWA | TCR_ORGN0_WBWA | TCR_SH0_ISH | TCR_TG0_4K | TCR_A1_TTBR0;

use cairn_abi::errno;

/// Reads `ID_AA64MMFR0_EL1.ASIDBits` (`bits [7:4]`): `0b0010` => 16-bit (`65535`),
/// otherwise 8-bit (`255`), and caches the result.
#[inline]
pub fn max_hw_asid() -> u16 {
    let cached = MAX_HW_ASID.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let mmfr0: u64;
    unsafe {
        asm!("mrs {0}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack));
    }
    let max_asid = if ((mmfr0 >> 4) & 0xF) == 0b0010 {
        u16::MAX
    } else {
        u8::MAX as u16
    };
    MAX_HW_ASID.store(max_asid, Ordering::Release);
    max_asid
}

/// Allocates the next non-zero ASID within hardware `ID_AA64MMFR0_EL1.ASIDBits`.
/// On generation rollover, broadcasts `tlbi vmalle1is` across all cores so 8-bit
/// ASID hardware can never silently alias stale TLB entries.
#[allow(dead_code)]
pub fn alloc_asid(next_asid: &mut u16) -> u16 {
    let max_asid = max_hw_asid();
    if *next_asid == 0 || *next_asid > max_asid {
        super::smp::tlb_shootdown_all();
        *next_asid = 1;
    }
    let asid = *next_asid;
    *next_asid = if asid >= max_asid { 0 } else { asid + 1 };
    asid
}

/// Ensures `TCR_EL1` is configured for 48-bit 4 KiB `TTBR0_EL1` translation walks
/// with `EPD0 = 0`, `A1 = 0`, and 16-bit ASIDs when hardware supports them.
///
/// Limine may hand off with `EPD0 = 1` or a non-48-bit `T0SZ`, so calling this
/// once during boot (and idempotently in `VSpace::activate`) guarantees valid EL0 walks.
pub fn init_user_tcr() {
    let cur_tcr: u64;
    unsafe {
        asm!("mrs {0}, tcr_el1", out(reg) cur_tcr, options(nomem, nostack));
    }

    let supports_16bit_asid = max_hw_asid() == u16::MAX;
    let mut target = (cur_tcr & !TCR_TTBR0_MASK) | TCR_TTBR0_VALUE;
    if supports_16bit_asid {
        target |= TCR_AS_16BIT;
    } else {
        target &= !TCR_AS_16BIT;
    }

    if target != cur_tcr {
        unsafe {
            asm!(
                "msr tcr_el1, {0}",
                "isb",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                in(reg) target,
                options(nomem, nostack)
            );
        }
    }
}

/// Detects (or installs in slot 6) a Normal Write-Back RW-Allocate (`0xFF`) slot in `MAIR_EL1`,
/// caching the slot index after first lookup to avoid `mrs mair_el1` on every `map_page`.
#[inline]
fn normal_wb_mair_index() -> u64 {
    let cached = NORMAL_WB_MAIR_IDX.load(Ordering::Relaxed);
    if cached != u64::MAX {
        return cached;
    }
    let mair: u64;
    unsafe {
        asm!("mrs {0}, mair_el1", out(reg) mair, options(nomem, nostack));
    }
    for idx in 0..8u64 {
        if ((mair >> (idx * 8)) & 0xFF) == 0xFF {
            NORMAL_WB_MAIR_IDX.store(idx, Ordering::Relaxed);
            return idx;
        }
    }
    // Slot 6 avoids colliding with slot 7 used as fallback by `mm.rs` for Device-nGnRnE (0x00).
    let updated = (mair & !(0xFFu64 << 48)) | (0xFFu64 << 48);
    unsafe {
        asm!(
            "msr mair_el1, {0}",
            "isb",
            in(reg) updated,
            options(nomem, nostack)
        );
    }
    NORMAL_WB_MAIR_IDX.store(6, Ordering::Relaxed);
    6
}

/// Detects (or installs in slot 7) a Device-nGnRnE (`0x00`) slot in `MAIR_EL1`,
/// caching the slot index after first lookup.
#[inline]
fn device_mair_index() -> u64 {
    let cached = DEVICE_MAIR_IDX.load(Ordering::Relaxed);
    if cached != u64::MAX {
        return cached;
    }
    let mair: u64;
    unsafe {
        asm!("mrs {0}, mair_el1", out(reg) mair, options(nomem, nostack));
    }
    for idx in 0..8u64 {
        if ((mair >> (idx * 8)) & 0xFF) == 0x00 {
            DEVICE_MAIR_IDX.store(idx, Ordering::Relaxed);
            return idx;
        }
    }
    let updated = mair & !(0xFFu64 << 56);
    unsafe {
        asm!(
            "msr mair_el1, {0}",
            "isb",
            in(reg) updated,
            options(nomem, nostack)
        );
    }
    DEVICE_MAIR_IDX.store(7, Ordering::Relaxed);
    7
}

struct AArch64PtConfig;

impl PtConfig for AArch64PtConfig {
    #[inline]
    fn is_valid(entry: u64) -> bool {
        (entry & DESC_VALID) != 0
    }
    #[inline]
    fn is_branch(entry: u64, level: usize) -> bool {
        level > 0 && (entry & DESC_TYPE_MASK) == DESC_TABLE
    }
    #[inline]
    fn is_leaf(entry: u64, level: usize) -> bool {
        match level {
            0 => (entry & DESC_TYPE_MASK) == DESC_PAGE,
            1 => (entry & DESC_TYPE_MASK) == DESC_BLOCK,
            _ => false,
        }
    }
    #[inline]
    fn entry_addr(entry: u64, level: usize) -> u64 {
        if level == 1 && (entry & DESC_TYPE_MASK) == DESC_BLOCK {
            entry & HUGE_PHYS_ADDR_MASK
        } else {
            entry & PHYS_ADDR_MASK
        }
    }
    #[inline]
    fn make_branch(next_pa: u64) -> u64 {
        (next_pa & PHYS_ADDR_MASK) | DESC_TABLE
    }
    #[inline]
    fn split_2m_leaf(block_entry: u64, sub_pa: u64) -> u64 {
        let page_attrs = (block_entry & !HUGE_PHYS_ADDR_MASK & !DESC_TYPE_MASK) | DESC_PAGE;
        (sub_pa & PHYS_ADDR_MASK) | page_attrs
    }
}

#[inline]
fn tlbi_va(asid: u16, va: u64) {
    let arg = ((asid as u64) << 48) | ((va >> 12) & 0x0000_0FFF_FFFF_FFFF);
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vae1is, {0}",
            "dsb ish",
            "isb",
            in(reg) arg,
            options(nomem, nostack)
        );
    }
}

/// Cleans dirty D-cache lines for `[pa, pa + len)` via HHDM to the Point of Unification (PoU)
/// before issuing `ic ialluis`, per ARMv8-A ARM §B2.4.4. Elides `dc cvau` only when
/// `CTR_EL0.IDC == 1` guarantees hardware D-cache to I-cache coherency.
#[inline]
fn clean_dcache_to_pou(pa: PhysAddr, len: usize) {
    let ctr: u64;
    unsafe {
        asm!("mrs {0}, ctr_el0", out(reg) ctr, options(nomem, nostack));
    }
    // CTR_EL0.IDC (bit 28) == 1: data cache clean to PoU is not required for instruction fetch.
    if (ctr & (1u64 << 28)) == 0 {
        let dmin_line = ((ctr >> 16) & 0xF) as usize;
        let line_size = 4usize << dmin_line;
        let start = frame::phys_to_virt(pa) as usize;
        let end = start.saturating_add(len);
        let mut addr = start & !(line_size - 1);
        while addr < end {
            unsafe {
                asm!("dc cvau, {0}", in(reg) addr, options(nostack, preserves_flags));
            }
            addr += line_size;
        }
    }
    unsafe {
        asm!("dsb ish", options(nomem, nostack));
    }
}

/// 4-level AArch64 user address space (`TTBR0_EL1` root + ASID).
pub struct VSpace {
    pub root_phys: PhysAddr,
    pub asid: u16,
}

impl VSpace {
    /// Allocates a fresh zeroed 4 KiB L0 page table for a new user address space.
    pub fn new(asid: u16) -> Option<Self> {
        let root_phys = frame::alloc_frame()?;
        let max = max_hw_asid();
        let hw_asid = if asid == 0 {
            1
        } else if asid > max {
            ((asid - 1) % max) + 1
        } else {
            asid
        };
        Some(Self {
            root_phys,
            asid: hw_asid,
        })
    }

    #[inline]
    pub const fn root_phys(&self) -> PhysAddr {
        self.root_phys
    }

    #[inline]
    pub const fn asid(&self) -> u16 {
        self.asid
    }

    #[inline]
    fn encode_leaf_attrs(flags: MapFlags) -> u64 {
        let attr_idx = if flags.contains(MapFlags::DEVICE) {
            device_mair_index()
        } else {
            normal_wb_mair_index()
        };

        let sh = if flags.contains(MapFlags::DEVICE) {
            SH_OUTER_SHAREABLE
        } else {
            SH_INNER_SHAREABLE
        };

        let ap = if flags.contains(MapFlags::USER) {
            if flags.contains(MapFlags::WRITE) {
                AP_EL1_RW_EL0_RW
            } else {
                AP_EL1_RO_EL0_RO
            }
        } else if flags.contains(MapFlags::WRITE) {
            AP_EL1_RW_EL0_NONE
        } else {
            AP_EL1_RO_EL0_NONE
        };

        let mut xn = 0u64;
        if flags.contains(MapFlags::USER) {
            // EL1 must never execute EL0 pages (hardware PXN).
            xn |= PXN;
            if !flags.contains(MapFlags::EXEC) {
                xn |= UXN;
            }
        } else {
            xn |= UXN;
            if !flags.contains(MapFlags::EXEC) {
                xn |= PXN;
            }
        }

        (attr_idx << 2) | ap | sh | AF | NG | xn
    }

    #[inline]
    fn decode_leaf_flags(entry: u64) -> MapFlags {
        let ap = entry & (0b11 << 6);
        let is_user = ap == AP_EL1_RW_EL0_RW || ap == AP_EL1_RO_EL0_RO;
        let is_write = ap == AP_EL1_RW_EL0_RW || ap == AP_EL1_RW_EL0_NONE;
        let mut flags = MapFlags::READ;
        if is_user {
            flags |= MapFlags::USER;
            if (entry & UXN) == 0 {
                flags |= MapFlags::EXEC;
            }
        } else if (entry & PXN) == 0 {
            flags |= MapFlags::EXEC;
        }
        if is_write {
            flags |= MapFlags::WRITE;
        }
        let attr_idx = (entry >> 2) & 0x7;
        if attr_idx == device_mair_index() {
            flags |= MapFlags::DEVICE;
        }
        flags
    }

    /// True on AArch64 because `try_unmap_range` already broadcasts Inner-Shareable
    /// `tlbi vae1is` / `tlbi aside1is` + `dsb ish; isb` across all CPUs.
    pub const UNMAP_RANGE_BROADCASTS_TLB: bool = true;

    /// Returns `true` iff the 2 MiB L2 slot covering 2 MiB-aligned `va` is completely unmapped
    /// (neither a 2 MiB block nor an allocated L3 table exists there).
    pub fn is_2m_slot_empty(&self, va: u64) -> bool {
        if (va & HUGE_PAGE_MASK) != 0 || va >= USER_VA_LIMIT {
            return false;
        }
        let mem = KernelPtMem;
        let mut table_pa = self.root_phys.0;
        for level in (2..4).rev() {
            let entry = mem.read_entry(table_pa, pt_walk::va_level_index(va, level));
            if !AArch64PtConfig::is_branch(entry, level) {
                return (entry & DESC_VALID) == 0;
            }
            table_pa = AArch64PtConfig::entry_addr(entry, level);
        }
        let l2_entry = mem.read_entry(table_pa, pt_walk::va_level_index(va, 1));
        (l2_entry & DESC_VALID) == 0
    }

    /// Maps up to `count` contiguous 4 KiB pages starting at `(base_va, base_pa)` within a
    /// single L3 page table, stopping before any already-valid PTE (so concurrent sibling
    /// mappings are never overwritten). Returns the exact number of newly mapped pages.
    pub fn map_4k_batch_unmapped(
        &mut self,
        base_va: u64,
        base_pa: PhysAddr,
        count: usize,
        flags: MapFlags,
    ) -> Result<usize, i64> {
        if count == 0
            || (base_va & PAGE_OFFSET_MASK) != 0
            || !base_pa.is_aligned()
            || base_va.checked_add((count * PAGE_SIZE) as u64).is_none_or(|e| e > USER_VA_LIMIT)
        {
            return Err(errno::ERR_INVAL);
        }
        let start_idx = pt_walk::va_level_index(base_va, 0);
        let max_in_l3 = (512 - start_idx).min(count);
        let asid = self.asid;
        let mut mem = KernelPtMem;
        let l3_pa = pt_walk::walk_to_l0_alloc::<AArch64PtConfig, _>(
            &mut mem,
            self.root_phys.0,
            4,
            base_va,
            true,
            || Self::flush_asid(asid),
        )?;
        let attrs = DESC_PAGE | Self::encode_leaf_attrs(flags);
        let mut mapped = 0usize;
        while mapped < max_in_l3 {
            let idx = start_idx + mapped;
            if (mem.read_entry(l3_pa, idx) & DESC_VALID) != 0 {
                break;
            }
            let pa = base_pa.0 + (mapped * PAGE_SIZE) as u64;
            mem.write_entry(l3_pa, idx, (pa & PHYS_ADDR_MASK) | attrs);
            mapped += 1;
        }
        if mapped > 0 {
            unsafe {
                asm!("dsb ishst", options(nomem, nostack));
            }
            if flags.contains(MapFlags::EXEC) {
                clean_dcache_to_pou(base_pa, mapped * PAGE_SIZE);
                unsafe {
                    asm!("ic ialluis", "dsb ish", "isb", options(nomem, nostack));
                }
            }
        }
        Ok(mapped)
    }

    /// Maps a single 4 KiB physical frame `pa` at user virtual address `va` with `flags`.
    ///
    /// Intermediate L1/L2/L3 tables are allocated on demand from the physical frame allocator.
    /// If `va` falls inside an existing 2 MiB L2 block mapping, the block is cleanly split into
    /// 512 4 KiB L3 entries before updating the target slot.
    pub fn map_page(&mut self, va: u64, pa: PhysAddr, flags: MapFlags) -> Result<(), i64> {
        if va >= USER_VA_LIMIT || (va & PAGE_OFFSET_MASK) != 0 || !pa.is_aligned() {
            return Err(errno::ERR_INVAL);
        }

        let asid = self.asid;
        let mut mem = KernelPtMem;
        let l3_pa = pt_walk::walk_to_l0_alloc::<AArch64PtConfig, _>(
            &mut mem,
            self.root_phys.0,
            4,
            va,
            true,
            || Self::flush_asid(asid),
        )?;

        let pte = (pa.0 & PHYS_ADDR_MASK) | DESC_PAGE | Self::encode_leaf_attrs(flags);
        let l3_idx = pt_walk::va_level_index(va, 0);
        let old = mem.read_entry(l3_pa, l3_idx);

        if (old & DESC_VALID) != 0 {
            // Break-before-make when replacing an existing valid PTE.
            mem.write_entry(l3_pa, l3_idx, 0);
            tlbi_va(asid, va);
        }

        mem.write_entry(l3_pa, l3_idx, pte);
        unsafe {
            asm!("dsb ishst", options(nomem, nostack));
        }
        if flags.contains(MapFlags::EXEC) {
            // Clean dirty D-cache lines to PoU before invalidating instruction caches.
            clean_dcache_to_pou(pa, PAGE_SIZE);
            unsafe {
                asm!("ic ialluis", "dsb ish", "isb", options(nomem, nostack));
            }
        }

        Ok(())
    }

    /// Maps a 2 MiB physically contiguous, 2 MiB-aligned block `pa` at 2 MiB-aligned `va`
    /// using an AArch64 L2 block descriptor (`0b01`).
    ///
    /// If an empty L3 page table was detached from the L2 slot, returns `Ok(Some(old_l3_pa))`
    /// so the caller can retire it via QSBR after cross-CPU TLB shootdown completes.
    pub fn map_2m_page(&mut self, va: u64, pa: PhysAddr, flags: MapFlags) -> Result<Option<PhysAddr>, i64> {
        if (va & HUGE_PAGE_MASK) != 0
            || (pa.0 & HUGE_PAGE_MASK) != 0
            || va.checked_add(HUGE_PAGE_SIZE as u64).is_none_or(|end| end > USER_VA_LIMIT)
        {
            return Err(errno::ERR_INVAL);
        }

        let asid = self.asid;
        let mut mem = KernelPtMem;
        let l2_pa =
            pt_walk::walk_to_level_alloc::<AArch64PtConfig, _>(&mut mem, self.root_phys.0, 4, 1, va)?;
        let l2_idx = pt_walk::va_level_index(va, 1);
        let old = mem.read_entry(l2_pa, l2_idx);
        let reclaimed_l0 = pt_walk::try_reclaim_empty_l0::<AArch64PtConfig, _>(
            &mut mem,
            l2_pa,
            l2_idx,
            old,
            || Self::flush_asid(asid),
        )?;
        if reclaimed_l0.is_none() && (old & DESC_VALID) != 0 {
            mem.write_entry(l2_pa, l2_idx, 0);
            Self::flush_asid(asid);
        }

        let block_desc =
            (pa.0 & HUGE_PHYS_ADDR_MASK) | DESC_BLOCK | Self::encode_leaf_attrs(flags);
        mem.write_entry(l2_pa, l2_idx, block_desc);
        unsafe {
            asm!("dsb ishst", options(nomem, nostack));
        }
        if flags.contains(MapFlags::EXEC) {
            clean_dcache_to_pou(pa, HUGE_PAGE_SIZE);
            unsafe {
                asm!("ic ialluis", "dsb ish", "isb", options(nomem, nostack));
            }
        }
        Ok(reclaimed_l0.map(PhysAddr))
    }

    /// Unmaps a 2 MiB L2 block descriptor at 2 MiB-aligned `va`, invalidates TLB entries,
    /// and returns its base physical address if a 2 MiB block was mapped there.
    pub fn unmap_2m_page(&mut self, va: u64) -> Option<PhysAddr> {
        if va >= USER_VA_LIMIT || (va & HUGE_PAGE_MASK) != 0 {
            return None;
        }
        let pa = pt_walk::unmap_2m_walk::<AArch64PtConfig, _>(
            &mut KernelPtMem,
            self.root_phys.0,
            4,
            va,
        )?;
        Self::flush_asid(self.asid);
        Some(PhysAddr(pa))
    }

    /// Unmaps the 4 KiB page at `va`, propagating `Err(ERR_NOMEM)` if splitting an enclosing
    /// 2 MiB L2 block fails under physical memory exhaustion.
    pub fn try_unmap_page(&mut self, va: u64) -> Result<Option<PhysAddr>, i64> {
        if va >= USER_VA_LIMIT || (va & PAGE_OFFSET_MASK) != 0 {
            return Ok(None);
        }
        let asid = self.asid;
        match pt_walk::unmap_4k_walk_fallible::<AArch64PtConfig, _>(
            &mut KernelPtMem,
            self.root_phys.0,
            4,
            va,
            true,
            || Self::flush_asid(asid),
        )? {
            None => Ok(None),
            Some(Unmap4kOutcome::Split2m(pa)) => {
                unsafe {
                    asm!("dsb ishst", options(nomem, nostack));
                }
                Ok(Some(PhysAddr(pa)))
            }
            Some(Unmap4kOutcome::Cleared4k(pa)) => {
                tlbi_va(asid, va);
                Ok(Some(PhysAddr(pa)))
            }
        }
    }

    /// Unmaps the 4 KiB page at `va`, invalidates its TLB entry, and returns the
    /// previously mapped physical address if present. Cleanly splits a 2 MiB L2 block
    /// if `va` targets a 4 KiB sub-page within it.
    pub fn unmap_page(&mut self, va: u64) -> Option<PhysAddr> {
        self.try_unmap_page(va).ok().flatten()
    }

    /// Atomically unmaps `pages` contiguous 4 KiB virtual pages starting at `va`, batching
    /// Inner-Shareable TLB invalidations (`tlbi vae1is` for `<= 16` pages, single `tlbi aside1is`
    /// for larger ranges or 2 MiB blocks) so callers do not need a second cross-core shootdown.
    ///
    /// Pre-splits any partial start/end 2 MiB boundaries BEFORE clearing any PTEs so an
    /// out-of-memory failure (`Err(ERR_NOMEM)`) leaves all mappings intact.
    pub fn try_unmap_range(&mut self, va: u64, pages: usize) -> Result<(), i64> {
        if pages == 0 {
            return Ok(());
        }
        let asid = self.asid;
        let mut mem = KernelPtMem;
        if ((va & HUGE_PAGE_MASK) != 0 || pages < 512)
            && va < USER_VA_LIMIT
            && pt_walk::ensure_split_2m::<AArch64PtConfig, _>(
                &mut mem,
                self.root_phys.0,
                4,
                va,
                true,
                || Self::flush_asid(asid),
            )?
        {
            unsafe {
                asm!("dsb ishst", options(nomem, nostack));
            }
        }
        let end_va = va.wrapping_add((pages * PAGE_SIZE) as u64);
        let last_va = va.wrapping_add(((pages - 1) * PAGE_SIZE) as u64);
        if (end_va & HUGE_PAGE_MASK) != 0
            && (last_va & !HUGE_PAGE_MASK) != (va & !HUGE_PAGE_MASK)
            && last_va < USER_VA_LIMIT
            && pt_walk::ensure_split_2m::<AArch64PtConfig, _>(
                &mut mem,
                self.root_phys.0,
                4,
                last_va,
                true,
                || Self::flush_asid(asid),
            )?
        {
            unsafe {
                asm!("dsb ishst", options(nomem, nostack));
            }
        }

        const MAX_VA_TLBI: usize = 16;
        let mut cleared_vas = [0u64; MAX_VA_TLBI];
        let mut cleared_count = 0usize;
        let mut need_asid_flush = false;
        let mut any_cleared = false;

        let mut i = 0usize;
        while i < pages {
            let cur_va = va.wrapping_add((i * PAGE_SIZE) as u64);
            if cur_va >= USER_VA_LIMIT {
                break;
            }
            if (pages - i) >= 512 && (cur_va & HUGE_PAGE_MASK) == 0 {
                if pt_walk::unmap_2m_walk::<AArch64PtConfig, _>(
                    &mut mem,
                    self.root_phys.0,
                    4,
                    cur_va,
                )
                .is_some()
                {
                    any_cleared = true;
                    need_asid_flush = true;
                    i += 512;
                    continue;
                }
            }
            if let Some(Unmap4kOutcome::Cleared4k(_)) =
                pt_walk::unmap_4k_walk_fallible::<AArch64PtConfig, _>(
                    &mut mem,
                    self.root_phys.0,
                    4,
                    cur_va,
                    true,
                    || Self::flush_asid(asid),
                )?
            {
                any_cleared = true;
                if !need_asid_flush && cleared_count < MAX_VA_TLBI {
                    cleared_vas[cleared_count] = cur_va;
                    cleared_count += 1;
                } else {
                    need_asid_flush = true;
                }
            }
            i += 1;
        }

        if any_cleared {
            if need_asid_flush {
                Self::flush_asid(asid);
            } else {
                unsafe {
                    asm!("dsb ishst", options(nomem, nostack));
                }
                let asid_hi = (asid as u64) << 48;
                for &cva in &cleared_vas[..cleared_count] {
                    let arg = asid_hi | ((cva >> 12) & 0x0000_0FFF_FFFF_FFFF);
                    unsafe {
                        asm!("tlbi vae1is, {0}", in(reg) arg, options(nomem, nostack));
                    }
                }
                unsafe {
                    asm!("dsb ish", "isb", options(nomem, nostack));
                }
            }
        }
        Ok(())
    }

    /// Unmaps `pages` contiguous 4 KiB virtual pages starting at `va`, fast-pathing aligned
    /// 2 MiB L2 block descriptors via [`Self::unmap_2m_page`] without splitting. For non-failable
    /// revocation paths, falls back to unmapping the enclosing 2 MiB block on OOM split failure.
    pub fn unmap_range(&mut self, va: u64, pages: usize) {
        let mut i = 0usize;
        while i < pages {
            let cur_va = va.wrapping_add((i * PAGE_SIZE) as u64);
            if (pages - i) >= 512
                && (cur_va & HUGE_PAGE_MASK) == 0
                && self.unmap_2m_page(cur_va).is_some()
            {
                i += 512;
                continue;
            }
            if self.try_unmap_page(cur_va).is_err() {
                let _ = self.unmap_2m_page(cur_va & !HUGE_PAGE_MASK);
            }
            i += 1;
        }
    }

    /// Translates a user virtual address through this page table (supporting both 4 KiB
    /// L3 pages and 2 MiB L2 block descriptors) without mutating it.
    pub fn translate(&self, va: u64) -> Option<PhysAddr> {
        self.translate_with_flags(va).map(|(pa, _)| pa)
    }

    /// Translates `va` and returns both its physical address and decoded leaf [`MapFlags`].
    pub fn translate_with_flags(&self, va: u64) -> Option<(PhysAddr, MapFlags)> {
        if va >= USER_VA_LIMIT {
            return None;
        }
        let (pa, entry, _) =
            pt_walk::translate_entry::<AArch64PtConfig, _>(&KernelPtMem, self.root_phys.0, 4, va)?;
        Some((PhysAddr(pa), Self::decode_leaf_flags(entry)))
    }

    /// Activates this `VSpace` on the current CPU by loading `TTBR0_EL1` with
    /// `(asid << 48) | root_phys` (`TCR_EL1` is initialized once at BSP/AP boot via `init_user_tcr`).
    #[inline]
    pub fn activate(&self) {
        let ttbr0 = ((self.asid as u64) << 48) | (self.root_phys.0 & PHYS_ADDR_MASK);
        unsafe {
            asm!(
                "msr ttbr0_el1, {0}",
                "isb",
                in(reg) ttbr0,
                options(nomem, nostack)
            );
        }
    }

    /// Detaches any user `VSpace` from `TTBR0_EL1` on the current CPU (higher-half kernel
    /// mappings live exclusively in `TTBR1_EL1`).
    pub fn activate_kernel() {
        unsafe {
            asm!(
                "msr ttbr0_el1, xzr",
                "isb",
                options(nomem, nostack)
            );
        }
    }

    /// Invalidates all Inner-Shareable EL1/EL0 TLB entries tagged with `asid`.
    pub fn flush_asid(asid: u16) {
        let arg = (asid as u64) << 48;
        unsafe {
            asm!(
                "dsb ishst",
                "tlbi aside1is, {0}",
                "dsb ish",
                "isb",
                in(reg) arg,
                options(nomem, nostack)
            );
        }
    }

    /// Releases all intermediate page-table frames (L3, L2, L1, and L0) owned by
    /// this `VSpace` without freeing the mapped leaf data frames.
    ///
    /// Caller must ensure this `VSpace` is no longer active in `TTBR0_EL1` on any CPU
    /// and flush its ASID before reusing the ASID.
    pub fn free_page_tables(&mut self) {
        if self.root_phys.is_null() {
            return;
        }
        pt_walk::free_tables_range::<AArch64PtConfig, _>(
            &mut KernelPtMem,
            self.root_phys.0,
            4,
            0,
            512,
        );
        self.root_phys = PhysAddr::ZERO;
    }
}
