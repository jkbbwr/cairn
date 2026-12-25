//! AArch64 early Device-nGnRnE MMIO page-table mapper (`TTBR1_EL1`).
//!
//! Maps physical MMIO ranges (GICv3 `0x0800_0000`, PL011 `0x0900_0000`, SMMUv3 `0x0905_0000`)
//! into a dedicated higher-half window (`MMIO_VIRT_BASE`, L0 index 510) with strict
//! Device-nGnRnE memory attributes (`PXN | UXN | AF | EL1 RW`).

use core::arch::asm;

/// Dedicated higher-half virtual base for kernel MMIO mappings (L0 index 510 in 48-bit VA).
pub const MMIO_VIRT_BASE: u64 = 0xffff_ff00_0000_0000;

const L0_INDEX_MMIO: usize = 510;
const DESC_TABLE: u64 = 0b11;
const DESC_BLOCK: u64 = 0b01;
const AF: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

#[repr(C, align(4096))]
struct PageTable([u64; 512]);

static mut MMIO_L1: PageTable = PageTable([0; 512]);
static mut MMIO_L2: PageTable = PageTable([0; 512]);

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
