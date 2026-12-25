//! Minimal ARM GICv3 driver for QEMU `virt` (`GICD = 0x0800_0000`, `GICR = 0x080a_0000`).

use core::arch::asm;

const GICD_PHYS_BASE: u64 = 0x0800_0000;
const GICR_PHYS_BASE: u64 = 0x080a_0000;

const GICD_CTLR: usize = 0x0000;
const GICR_WAKER: usize = 0x0014;
/// SGI_base frame is 64 KiB after RD_base for each redistributor.
const GICR_SGI_BASE: usize = 0x1_0000;
const GICR_IGROUPR0: usize = GICR_SGI_BASE + 0x0080;
const GICR_ISENABLER0: usize = GICR_SGI_BASE + 0x0100;
const GICR_IPRIORITYR: usize = GICR_SGI_BASE + 0x0400;

#[inline]
unsafe fn mmio_read32(addr: usize) -> u32 {
    unsafe { (addr as *const u32).read_volatile() }
}

#[inline]
unsafe fn mmio_write32(addr: usize, val: u32) {
    unsafe { (addr as *mut u32).write_volatile(val) }
}

/// Initializes GICv3 Distributor, CPU 0 Redistributor, and EL1 ICC system registers.
pub fn init() {
    let gicd = super::mm::mmio_virt(GICD_PHYS_BASE);
    let gicr = super::mm::mmio_virt(GICR_PHYS_BASE);

    unsafe {
        // Enable Affinity Routing (ARE_NS) + Group 1 Non-Secure in GICD_CTLR.
        let ctlr = mmio_read32(gicd + GICD_CTLR);
        mmio_write32(gicd + GICD_CTLR, ctlr | (1 << 4) | (1 << 1) | (1 << 0));

        // Wake Redistributor 0: clear ProcessorSleep (bit 1), wait for ChildrenAsleep (bit 2) == 0.
        let waker = mmio_read32(gicr + GICR_WAKER);
        mmio_write32(gicr + GICR_WAKER, waker & !(1 << 1));
        while (mmio_read32(gicr + GICR_WAKER) & (1 << 2)) != 0 {
            core::hint::spin_loop();
        }

        // Route all SGIs/PPIs (0..31) to Non-Secure Group 1.
        mmio_write32(gicr + GICR_IGROUPR0, 0xFFFF_FFFF);

        // Set default priority (0x80) for PPIs 0..31.
        for i in 0..8 {
            mmio_write32(gicr + GICR_IPRIORITYR + i * 4, 0x8080_8080);
        }

        // Enable Non-Secure Physical Timer PPI (INTID 30).
        mmio_write32(gicr + GICR_ISENABLER0, 1u32 << super::timer::TIMER_PPI_INTID);

        // Enable ICC system register interface (ICC_SRE_EL1.SRE = 1).
        let mut sre: u64;
        asm!("mrs {0}, icc_sre_el1", out(reg) sre, options(nomem, nostack));
        sre |= 1;
        asm!(
            "msr icc_sre_el1, {0}",
            "isb",
            in(reg) sre,
            options(nomem, nostack)
        );

        // Allow all interrupt priorities (PMR = 0xFF), binary point = 0, enable Group 1 IRQs.
        asm!(
            "msr icc_pmr_el1, {pmr}",
            "msr icc_bpr1_el1, {bpr}",
            "msr icc_igrpen1_el1, {en}",
            "isb",
            pmr = in(reg) 0xFFu64,
            bpr = in(reg) 0u64,
            en = in(reg) 1u64,
            options(nomem, nostack)
        );
    }
}

#[inline]
pub fn ack_irq() -> u32 {
    let iar: u64;
    unsafe {
        asm!("mrs {0}, icc_iar1_el1", out(reg) iar, options(nomem, nostack));
    }
    (iar & 0x00FF_FFFF) as u32
}

#[inline]
pub fn eoi_irq(intid: u32) {
    unsafe {
        asm!(
            "msr icc_eoir1_el1, {0}",
            "isb",
            in(reg) intid as u64,
            options(nomem, nostack)
        );
    }
}
