//! AArch64 early Device-nGnRnE MMIO page-table mapper (`TTBR1_EL1`).
//!
//! Maps physical MMIO ranges (GICv3 `0x0800_0000`, PL011 `0x0900_0000`, SMMUv3 `0x0905_0000`)
//! into a dedicated higher-half window (`MMIO_VIRT_BASE`, L0 index 510) with strict
//! Device-nGnRnE memory attributes (`PXN | UXN | AF | EL1 RW`).

use core::arch::asm;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use cairn_abi::errno;

use crate::mm::frame::{self, PAGE_SIZE, PhysAddr};

/// Dedicated higher-half virtual base for kernel MMIO mappings (L0 index 510 in 48-bit VA).
pub const MMIO_VIRT_BASE: u64 = 0xffff_ff00_0000_0000;

/// Pre-mapped early low MMIO window (`0x0800_0000..0x0a00_0000`, 32 MiB) at `MMIO_VIRT_BASE + phys`.
const EARLY_MMIO_START: u64 = 0x0800_0000;
const EARLY_MMIO_END: u64 = 0x0a00_0000;

/// Dynamic 4 KiB Device-nGnRnE MMIO bump window inside `TTBR1_EL1` L0[510], L1[4..512] (508 GiB).
const MMIO_DYN_BASE: u64 = 0xffff_ff01_0000_0000;
const MMIO_DYN_END: u64 = 0xffff_ff80_0000_0000;

const L0_INDEX_MMIO: usize = 510;
const PHYS_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
const PAGE_OFFSET_MASK: u64 = (PAGE_SIZE as u64) - 1;

const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE: u64 = 0b11;
const DESC_BLOCK: u64 = 0b01;
const DESC_PAGE: u64 = 0b11;
const SH_OUTER_SHAREABLE: u64 = 0b10 << 8;
const AF: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

#[repr(C, align(4096))]
struct PageTable([u64; 512]);

static mut MMIO_L1: PageTable = PageTable([0; 512]);
static mut MMIO_L2: PageTable = PageTable([0; 512]);

static MMIO_LOCK: AtomicBool = AtomicBool::new(false);
static MMIO_DYN_NEXT: AtomicU64 = AtomicU64::new(MMIO_DYN_BASE);

#[inline]
fn lock_mmio() {
    while MMIO_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        while MMIO_LOCK.load(Ordering::Relaxed) {
            spin_loop();
        }
    }
}

#[inline]
fn unlock_mmio() {
    MMIO_LOCK.store(false, Ordering::Release);
}

/// Finds or installs a Device-nGnRnE (`0x00`) attribute index in `MAIR_EL1`.
fn ensure_device_mair_index() -> u64 {
    let mair: u64;
    unsafe {
        asm!("mrs {0}, mair_el1", out(reg) mair, options(nomem, nostack));
    }
    // Search for an existing Device-nGnRnE (0x00) slot.
    for idx in 0..8u64 {
        if ((mair >> (idx * 8)) & 0xFF) == 0x00 {
            return idx;
        }
    }
    // Otherwise repurpose slot 7 to Device-nGnRnE (0x00).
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

/// Maps QEMU `virt` low MMIO (`0x0800_0000..0x0a00_0000`, 32 MiB) as Device-nGnRnE 2 MiB blocks
/// at `MMIO_VIRT_BASE + phys`.
pub fn init_early_mmio(hhdm_offset: u64, kernel_phys_base: u64, kernel_virt_base: u64) {
    let attr_idx = ensure_device_mair_index();

    let ttbr1: u64;
    unsafe {
        asm!("mrs {0}, ttbr1_el1", out(reg) ttbr1, options(nomem, nostack));
    }
    let l0_phys = ttbr1 & 0x0000_FFFF_FFFF_F000;
    let l0_virt = (hhdm_offset + l0_phys) as *mut u64;

    let virt_to_phys = |v: u64| -> u64 { kernel_phys_base + (v - kernel_virt_base) };

    let l1_phys = virt_to_phys(&raw const MMIO_L1 as u64);
    let l2_phys = virt_to_phys(&raw const MMIO_L2 as u64);

    // Block attributes: Device-nGnRnE, EL1 RW (AP=00), AF=1, PXN|UXN.
    let block_flags = DESC_BLOCK | (attr_idx << 2) | AF | PXN | UXN;

    unsafe {
        // Map 0x0800_0000..0x0a00_0000 (L2 indices 64..80, 2 MiB each = 32 MiB).
        let l2 = &raw mut MMIO_L2;
        for idx in 64..80usize {
            let phys = (idx as u64) * (2 * 1024 * 1024);
            (*l2).0[idx] = phys | block_flags;
        }

        // L1[0] covers 0..1 GiB -> points to MMIO_L2.
        let l1 = &raw mut MMIO_L1;
        (*l1).0[0] = l2_phys | DESC_TABLE;

        // Publish into active TTBR1 L0 table at index 510.
        l0_virt.add(L0_INDEX_MMIO).write_volatile(l1_phys | DESC_TABLE);

        asm!(
            "dsb ishst",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            options(nomem, nostack)
        );
    }
}

#[inline]
pub const fn mmio_virt(phys: u64) -> usize {
    (MMIO_VIRT_BASE + phys) as usize
}

/// Maps `[phys, phys + size)` into kernel `TTBR1_EL1` virtual memory as Device-nGnRnE,
/// EL1 RW, non-executable (`PXN | UXN`), preserving the sub-page offset of `phys`.
///
/// Low QEMU `virt` peripherals in `0x0800_0000..0x0a00_0000` reuse the pre-mapped early
/// MMIO window directly; arbitrary 40-bit+ addresses (PCIe ECAM, BARs, etc.) are mapped
/// dynamically at 4 KiB granularity inside `MMIO_DYN_BASE` (`L0[510], L1[4..512]`).
pub fn map_kernel_mmio_region(phys: u64, size: usize) -> Result<*mut u8, i64> {
    if size == 0 {
        return Err(errno::ERR_INVAL);
    }

    if phys >= EARLY_MMIO_START
        && phys
            .checked_add(size as u64)
            .is_some_and(|end| end <= EARLY_MMIO_END)
    {
        return Ok(mmio_virt(phys) as *mut u8);
    }

    let offset = (phys & PAGE_OFFSET_MASK) as usize;
    let phys_aligned = phys & !PAGE_OFFSET_MASK;
    let total_len = offset.checked_add(size).ok_or(errno::ERR_INVAL)?;
    let pages = total_len
        .checked_add(PAGE_SIZE - 1)
        .ok_or(errno::ERR_INVAL)?
        / PAGE_SIZE;
    let map_bytes = (pages as u64)
        .checked_mul(PAGE_SIZE as u64)
        .ok_or(errno::ERR_INVAL)?;
    phys_aligned.checked_add(map_bytes).ok_or(errno::ERR_INVAL)?;

    lock_mmio();
    let result = map_dynamic_mmio_locked(phys_aligned, pages, offset);
    unlock_mmio();
    result
}

fn map_dynamic_mmio_locked(
    phys_aligned: u64,
    pages: usize,
    offset: usize,
) -> Result<*mut u8, i64> {
    let map_bytes = (pages as u64) * (PAGE_SIZE as u64);
    let va_base = MMIO_DYN_NEXT.load(Ordering::Relaxed);
    let va_end = va_base.checked_add(map_bytes).ok_or(errno::ERR_NOMEM)?;
    if va_end > MMIO_DYN_END {
        return Err(errno::ERR_NOMEM);
    }

    let attr_idx = ensure_device_mair_index();
    let pte_flags = DESC_PAGE | (attr_idx << 2) | SH_OUTER_SHAREABLE | AF | PXN | UXN;

    for i in 0..pages {
        let va = va_base + (i as u64) * (PAGE_SIZE as u64);
        let pa = phys_aligned + (i as u64) * (PAGE_SIZE as u64);

        let l1_idx = ((va >> 30) & 0x1FF) as usize;
        let l2_idx = ((va >> 21) & 0x1FF) as usize;
        let l3_idx = ((va >> 12) & 0x1FF) as usize;

        // L1 -> L2
        let l1_slot = unsafe { &raw mut (*(&raw mut MMIO_L1)).0[l1_idx] };
        let l1_entry = unsafe { l1_slot.read_volatile() };
        let l2_pa = if (l1_entry & DESC_VALID) == 0 {
            let next_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
            unsafe {
                l1_slot.write_volatile((next_pa.0 & PHYS_ADDR_MASK) | DESC_TABLE);
            }
            next_pa
        } else if (l1_entry & DESC_TABLE) == DESC_TABLE {
            PhysAddr(l1_entry & PHYS_ADDR_MASK)
        } else {
            return Err(errno::ERR_BUSY);
        };

        // L2 -> L3
        let l2 = unsafe { &mut *(frame::phys_to_virt(l2_pa) as *mut [u64; 512]) };
        let l2_slot = &raw mut l2[l2_idx];
        let l2_entry = unsafe { l2_slot.read_volatile() };
        let l3_pa = if (l2_entry & DESC_VALID) == 0 {
            let next_pa = frame::alloc_frame().ok_or(errno::ERR_NOMEM)?;
            unsafe {
                l2_slot.write_volatile((next_pa.0 & PHYS_ADDR_MASK) | DESC_TABLE);
            }
            next_pa
        } else if (l2_entry & DESC_TABLE) == DESC_TABLE {
            PhysAddr(l2_entry & PHYS_ADDR_MASK)
        } else {
            return Err(errno::ERR_BUSY);
        };

        // L3 leaf 4 KiB Device-nGnRnE page
        let l3 = unsafe { &mut *(frame::phys_to_virt(l3_pa) as *mut [u64; 512]) };
        let pte = (pa & PHYS_ADDR_MASK) | pte_flags;
        unsafe {
            (&raw mut l3[l3_idx]).write_volatile(pte);
        }
    }

    MMIO_DYN_NEXT.store(va_end, Ordering::Relaxed);
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nomem, nostack)
        );
    }

    Ok((va_base + offset as u64) as *mut u8)
}
