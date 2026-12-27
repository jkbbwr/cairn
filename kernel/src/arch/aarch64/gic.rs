//! Minimal ARM GICv3 driver for QEMU `virt` (`GICD = 0x0800_0000`, `GICR = 0x080a_0000`).

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

/// QEMU `virt` PL011 UART SPI 1 (`32 + 1 = INTID 33`).
pub const PLATFORM_CONSOLE_IRQ: u32 = 33;

const GICD_PHYS_BASE: u64 = 0x0800_0000;
const GICR_PHYS_BASE: u64 = 0x080a_0000;

const GICD_CTLR: usize = 0x0000;
const GICD_IGROUPR: usize = 0x0080;
const GICD_ISENABLER: usize = 0x0100;
const GICD_ICENABLER: usize = 0x0180;
const GICD_IPRIORITYR: usize = 0x0400;
const GICD_IROUTER: usize = 0x6000;

const GICR_WAKER: usize = 0x0014;
/// SGI_base frame is 64 KiB after RD_base for each redistributor.
const GICR_SGI_BASE: usize = 0x1_0000;
const GICR_IGROUPR0: usize = GICR_SGI_BASE + 0x0080;
const GICR_ISENABLER0: usize = GICR_SGI_BASE + 0x0100;
const GICR_IPRIORITYR: usize = GICR_SGI_BASE + 0x0400;

const SPI_MIN_INTID: u32 = 32;
const MAX_EXT_IRQ: u32 = 256;

/// Lock-free pending bitmap for external SPIs (INTIDs `0..256`).
static PENDING_EXT_IRQS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

#[inline]
unsafe fn mmio_read32(addr: usize) -> u32 {
    unsafe { (addr as *const u32).read_volatile() }
}

#[inline]
unsafe fn mmio_write32(addr: usize, val: u32) {
    unsafe { (addr as *mut u32).write_volatile(val) }
}

#[inline]
unsafe fn mmio_write64(addr: usize, val: u64) {
    unsafe { (addr as *mut u64).write_volatile(val) }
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

/// Configures and enables an external GICv3 SPI (`32..256`) on the Distributor, routing to core 0.
#[allow(dead_code)]
pub fn enable_external_irq(irq: u32) {
    if !(SPI_MIN_INTID..MAX_EXT_IRQ).contains(&irq) {
        return;
    }
    let gicd = super::mm::mmio_virt(GICD_PHYS_BASE);
    let reg_idx = (irq as usize) / 32;
    let bit_mask = 1u32 << (irq % 32);
    let prio_reg = gicd + GICD_IPRIORITYR + ((irq as usize) / 4) * 4;
    let prio_shift = ((irq as usize) % 4) * 8;
    let irouter_reg = gicd + GICD_IROUTER + (irq as usize) * 8;

    unsafe {
        // Assign SPI to Non-Secure Group 1.
        let group_reg = gicd + GICD_IGROUPR + reg_idx * 4;
        let grp = mmio_read32(group_reg);
        mmio_write32(group_reg, grp | bit_mask);

        // Set default priority (0x80).
        let prio = mmio_read32(prio_reg);
        mmio_write32(
            prio_reg,
            (prio & !(0xFFu32 << prio_shift)) | (0x80u32 << prio_shift),
        );

        // Route SPI to core 0 (Affinity 0.0.0.0, Interrupt_Routing_Mode = 0).
        mmio_write64(irouter_reg, 0u64);

        // Enable SPI delivery in the Distributor.
        mmio_write32(gicd + GICD_ISENABLER + reg_idx * 4, bit_mask);
        asm!("dsb sy", "isb", options(nomem, nostack));
    }

    if irq == PLATFORM_CONSOLE_IRQ {
        super::uart::set_rx_irq_enabled(true);
    }
}

/// Masks an external GICv3 SPI (`32..256`) via `GICD_ICENABLER`.
#[allow(dead_code)]
pub fn mask_external_irq(irq: u32) {
    if !(SPI_MIN_INTID..MAX_EXT_IRQ).contains(&irq) {
        return;
    }
    let gicd = super::mm::mmio_virt(GICD_PHYS_BASE);
    let reg_idx = (irq as usize) / 32;
    let bit_mask = 1u32 << (irq % 32);
    unsafe {
        mmio_write32(gicd + GICD_ICENABLER + reg_idx * 4, bit_mask);
        asm!("dsb sy", options(nomem, nostack));
    }
}

/// Unmasks an external GICv3 SPI (`32..256`) via `GICD_ISENABLER` (e.g. after userspace `OP_IRQ_ACK`).
#[allow(dead_code)]
pub fn unmask_external_irq(irq: u32) {
    if !(SPI_MIN_INTID..MAX_EXT_IRQ).contains(&irq) {
        return;
    }
    let gicd = super::mm::mmio_virt(GICD_PHYS_BASE);
    let reg_idx = (irq as usize) / 32;
    let bit_mask = 1u32 << (irq % 32);
    unsafe {
        mmio_write32(gicd + GICD_ISENABLER + reg_idx * 4, bit_mask);
        asm!("dsb sy", options(nomem, nostack));
    }
}

/// Masks an incoming external SPI (`32..256`) and records it as pending.
///
/// Masking MUST precede publishing to `PENDING_EXT_IRQS` so a concurrent SMP core cannot pop,
/// deliver, and `OP_IRQ_ACK` (unmask) the SPI before this handler finishes masking it.
pub fn record_external_irq(irq: u32) {
    if !(SPI_MIN_INTID..MAX_EXT_IRQ).contains(&irq) {
        return;
    }
    mask_external_irq(irq);
    let word = (irq as usize) / 64;
    let mask = 1u64 << ((irq as usize) % 64);
    PENDING_EXT_IRQS[word].fetch_or(mask, Ordering::Release);
}

/// Atomically claims and returns the lowest pending external IRQ (`0..256`), if any.
#[allow(dead_code)]
pub fn pop_pending_external_irq() -> Option<u32> {
    for (word_idx, slot) in PENDING_EXT_IRQS.iter().enumerate() {
        loop {
            let bits = slot.load(Ordering::Acquire);
            if bits == 0 {
                break;
            }
            let bit = bits.trailing_zeros();
            let mask = 1u64 << bit;
            if slot
                .compare_exchange_weak(bits, bits & !mask, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some((word_idx as u32) * 64 + bit);
            }
        }
    }
    None
}
