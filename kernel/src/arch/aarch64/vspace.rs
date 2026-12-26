#![allow(dead_code)]
//! AArch64 4-level `TTBR0_EL1` user address-space manager (`VSpace`).
//!
//! Manages 48-bit user virtual address spaces (`0x0000_0000_0000_0000 .. 0x0000_FFFF_FFFF_FFFF`)
//! using 4 KiB translation granules (L0 -> L1 -> L2 -> L3), ASID-tagged non-global (`nG`)
//! page descriptors, strict `PXN` enforcement for user mappings, and explicit `TCR_EL1`
//! TTBR0 walk initialization.

use core::arch::asm;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use cairn_abi::errno;

use crate::mm::frame::{self, PAGE_SIZE, PhysAddr};

/// Exclusive upper bound of valid 48-bit `TTBR0_EL1` user virtual addresses.
pub const USER_VA_LIMIT: u64 = 1u64 << 48;

const PHYS_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
const PAGE_OFFSET_MASK: u64 = (PAGE_SIZE as u64) - 1;

const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE: u64 = 0b11;
const DESC_PAGE: u64 = 0b11;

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

/// Page mapping permissions and memory-type bitflags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MapFlags(u32);

impl MapFlags {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const USER: Self = Self(1 << 3);
    pub const DEVICE: Self = Self(1 << 4);

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & (Self::READ.0 | Self::WRITE.0 | Self::EXEC.0 | Self::USER.0 | Self::DEVICE.0))
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for MapFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for MapFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for MapFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for MapFlags {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Ensures `TCR_EL1` is configured for 48-bit 4 KiB `TTBR0_EL1` translation walks
/// with `EPD0 = 0`, `A1 = 0`, and 16-bit ASIDs when hardware supports them.
///
/// Limine may hand off with `EPD0 = 1` or a non-48-bit `T0SZ`, so calling this
/// once during boot (and idempotently in `VSpace::activate`) guarantees valid EL0 walks.
pub fn init_user_tcr() {
    let cur_tcr: u64;
    let mmfr0: u64;
    unsafe {
        asm!("mrs {0}, tcr_el1", out(reg) cur_tcr, options(nomem, nostack));
        asm!("mrs {0}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack));
    }

    let supports_16bit_asid = ((mmfr0 >> 4) & 0xF) == 0b0010;
    let mut target = (cur_tcr & !TCR_TTBR0_MASK) | TCR_TTBR0_VALUE;
    if supports_16bit_asid {
        target |= TCR_AS_16BIT;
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

/// Detects (or installs in slot 6) a Normal Write-Back RW-Allocate (`0xFF`) slot in `MAIR_EL1`.
fn normal_wb_mair_index() -> u64 {
    let mair: u64;
    unsafe {
        asm!("mrs {0}, mair_el1", out(reg) mair, options(nomem, nostack));
    }
    for idx in 0..8u64 {
        if ((mair >> (idx * 8)) & 0xFF) == 0xFF {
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
    6
}

/// Detects (or installs in slot 7) a Device-nGnRnE (`0x00`) slot in `MAIR_EL1`.
fn device_mair_index() -> u64 {
    let mair: u64;
    unsafe {
        asm!("mrs {0}, mair_el1", out(reg) mair, options(nomem, nostack));
    }
    for idx in 0..8u64 {
        if ((mair >> (idx * 8)) & 0xFF) == 0x00 {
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
    7
}

#[inline]
fn table_slice_mut(pa: PhysAddr) -> &'static mut [u64; 512] {
    unsafe { &mut *(frame::phys_to_virt(pa) as *mut [u64; 512]) }
}

#[inline]
fn table_slice(pa: PhysAddr) -> &'static [u64; 512] {
    unsafe { &*(frame::phys_to_virt(pa) as *const [u64; 512]) }
}

#[inline]
fn va_indices(va: u64) -> [usize; 4] {
    [
        ((va >> 39) & 0x1FF) as usize,
        ((va >> 30) & 0x1FF) as usize,
        ((va >> 21) & 0x1FF) as usize,
        ((va >> 12) & 0x1FF) as usize,
    ]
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

/// 4-level AArch64 user address space (`TTBR0_EL1` root + ASID).
pub struct VSpace {
    pub root_phys: PhysAddr,
    pub asid: u16,
}

impl VSpace {
    /// Allocates a fresh zeroed 4 KiB L0 page table for a new user address space.
    pub fn new(asid: u16) -> Option<Self> {
        let root_phys = frame::alloc_frame()?;
        Some(Self { root_phys, asid })
    }

    #[inline]
    pub const fn root_phys(&self) -> PhysAddr {
        self.root_phys
    }

    #[inline]
    pub const fn asid(&self) -> u16 {
        self.asid
    }

    /// Maps a single 4 KiB physical frame `pa` at user virtual address `va` with `flags`.
    ///
    /// Intermediate L1/L2/L3 tables are allocated on demand from the physical frame allocator.
    /// User mappings always set `PXN` (EL1 never executes EL0 code) and `nG` (ASID-tagged),
    /// and set `UXN` whenever `MapFlags::EXEC` is not present.
    pub fn map_page(&mut self, va: u64, pa: PhysAddr, flags: MapFlags) -> Result<(), i64> {
        if va >= USER_VA_LIMIT || (va & PAGE_OFFSET_MASK) != 0 || !pa.is_aligned() {
            return Err(errno::ERR_INVAL);
        }

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        // Walk L0 -> L1 -> L2, allocating missing intermediate tables.
        for &idx in &idxs[..3] {
            let table = table_slice_mut(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & DESC_VALID) == 0 {
                let next_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
                let desc = (next_pa.0 & PHYS_ADDR_MASK) | DESC_TABLE;
                unsafe {
                    (&raw mut table[idx]).write_volatile(desc);
                }
                table_pa = next_pa;
            } else if (entry & DESC_TABLE) == DESC_TABLE {
                table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
            } else {
                // Encountered a block descriptor where a table was expected.
                return Err(errno::ERR_BUSY);
            }
        }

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

        let pte = (pa.0 & PHYS_ADDR_MASK) | DESC_PAGE | (attr_idx << 2) | ap | sh | AF | NG | xn;

        let l3 = table_slice_mut(table_pa);
        let slot = &raw mut l3[idxs[3]];
        let old = unsafe { slot.read_volatile() };

        if (old & DESC_VALID) != 0 {
            // Break-before-make when replacing an existing valid PTE.
            unsafe {
                slot.write_volatile(0);
            }
            tlbi_va(self.asid, va);
        }

        unsafe {
            slot.write_volatile(pte);
            asm!("dsb ishst", options(nomem, nostack));
            if flags.contains(MapFlags::EXEC) {
                // Ensure newly mapped executable code is visible to the instruction cache.
                asm!("ic ialluis", "dsb ish", "isb", options(nomem, nostack));
            }
        }

        Ok(())
    }

    /// Unmaps the 4 KiB page at `va`, invalidates its TLB entry, and returns the
    /// previously mapped physical address if present.
    pub fn unmap_page(&mut self, va: u64) -> Option<PhysAddr> {
        if va >= USER_VA_LIMIT || (va & PAGE_OFFSET_MASK) != 0 {
            return None;
        }

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        for &idx in &idxs[..3] {
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & DESC_TABLE) != DESC_TABLE {
                return None;
            }
            table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
        }

        let l3 = table_slice_mut(table_pa);
        let slot = &raw mut l3[idxs[3]];
        let entry = unsafe { slot.read_volatile() };
        if (entry & DESC_PAGE) != DESC_PAGE {
            return None;
        }

        let pa = PhysAddr(entry & PHYS_ADDR_MASK);
        unsafe {
            slot.write_volatile(0);
        }
        tlbi_va(self.asid, va);
        Some(pa)
    }

    /// Translates a user virtual address through this page table without mutating it.
    pub fn translate(&self, va: u64) -> Option<PhysAddr> {
        if va >= USER_VA_LIMIT {
            return None;
        }

        let idxs = va_indices(va);
        let mut table_pa = self.root_phys;

        for &idx in &idxs[..3] {
            let table = table_slice(table_pa);
            let entry = unsafe { (&raw const table[idx]).read_volatile() };
            if (entry & DESC_TABLE) != DESC_TABLE {
                return None;
            }
            table_pa = PhysAddr(entry & PHYS_ADDR_MASK);
        }

        let l3 = table_slice(table_pa);
        let entry = unsafe { (&raw const l3[idxs[3]]).read_volatile() };
        if (entry & DESC_PAGE) != DESC_PAGE {
            return None;
        }

        Some(PhysAddr((entry & PHYS_ADDR_MASK) | (va & PAGE_OFFSET_MASK)))
    }

    /// Activates this `VSpace` on the current CPU by loading `TTBR0_EL1` with
    /// `(asid << 48) | root_phys` and ensuring `TCR_EL1` has TTBR0 walks enabled.
    pub fn activate(&self) {
        init_user_tcr();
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

        let l0 = table_slice(self.root_phys);
        for &l0e in l0.iter() {
            if (l0e & DESC_TABLE) != DESC_TABLE {
                continue;
            }
            let l1_pa = PhysAddr(l0e & PHYS_ADDR_MASK);
            let l1 = table_slice(l1_pa);
            for &l1e in l1.iter() {
                if (l1e & DESC_TABLE) != DESC_TABLE {
                    continue;
                }
                let l2_pa = PhysAddr(l1e & PHYS_ADDR_MASK);
                let l2 = table_slice(l2_pa);
                for &l2e in l2.iter() {
                    if (l2e & DESC_TABLE) != DESC_TABLE {
                        continue;
                    }
                    let l3_pa = PhysAddr(l2e & PHYS_ADDR_MASK);
                    frame::free_frame(l3_pa);
                }
                frame::free_frame(l2_pa);
            }
            frame::free_frame(l1_pa);
        }

        frame::free_frame(self.root_phys);
        self.root_phys = PhysAddr::ZERO;
    }
}
