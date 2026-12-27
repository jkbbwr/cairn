//! x86_64 Local APIC (xAPIC MMIO / x2APIC MSR) driver, IOAPIC external IRQ routing,
//! legacy 8259 PIC masking, and periodic Local APIC timer.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};

use super::cpu::{
    IA32_APIC_BASE, outb, rdmsr, restore_interrupts, save_and_disable_interrupts, wrmsr,
};

/// IDT vector assigned to the Local APIC periodic timer IRQ.
pub const TIMER_VECTOR: u8 = 32;
/// Base IDT vector assigned to IOAPIC external IRQs (`0x30 + irq`).
pub const EXT_IRQ_VECTOR_BASE: u8 = 0x30;
/// Exclusive upper bound of IDT vectors registered for IOAPIC external IRQs (`0x30..0x48`, GSIs `0..24`).
pub const EXT_IRQ_VECTOR_END: u8 = 0x48;
/// IDT vector assigned to APIC spurious interrupts (must NOT be EOI'd).
pub const SPURIOUS_VECTOR: u8 = 0xFF;

const IOAPIC_PHYS_BASE: u64 = 0xFEC0_0000;
const IOAPIC_REG_SEL: usize = 0x00;
const IOAPIC_REG_WIN: usize = 0x10;
const IOAPIC_REDTBL_BASE: u32 = 0x10;
const IOAPIC_REDIR_ACTIVE_LOW: u32 = 1 << 13;
const IOAPIC_REDIR_LEVEL: u32 = 1 << 15;
const IOAPIC_REDIR_MASKED: u32 = 1 << 16;
const IOAPIC_MAX_GSI: u32 = 24;

const APIC_BASE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const APIC_BASE_X2APIC_ENABLE: u64 = 1 << 10;
const APIC_BASE_GLOBAL_ENABLE: u64 = 1 << 11;

const APIC_REG_ID: u32 = 0x020;
const APIC_REG_TPR: u32 = 0x080;
const APIC_REG_EOI: u32 = 0x0B0;
const APIC_REG_SVR: u32 = 0x0F0;
const APIC_REG_ICR_LO: u32 = 0x300;
const APIC_REG_ICR_HI: u32 = 0x310;
const APIC_REG_LVT_TMR: u32 = 0x320;
const APIC_REG_TMR_ICR: u32 = 0x380;
const APIC_REG_TMR_DCR: u32 = 0x3E0;

const X2APIC_MSR_BASE: u32 = 0x800;
const X2APIC_MSR_ID: u32 = 0x802;
const X2APIC_MSR_ICR: u32 = 0x830;

const ICR_DELIVERY_STATUS: u32 = 1 << 12;
const ICR_LEVEL_ASSERT: u32 = 1 << 14;
const ICR_WAIT_MAX_SPINS: u32 = 1_000_000;

const SVR_ENABLE: u32 = 1 << 8;
const LVT_TIMER_PERIODIC: u32 = 1 << 17;
/// Divide Configuration Register value `0x03` => divide APIC bus clock by 16.
const TMR_DIVIDE_BY_16: u32 = 0x03;
/// Periodic initial count (~16.8 ms at QEMU's 1 GHz / 16 = 62.5 MHz APIC clock).
const TMR_INITIAL_COUNT: u32 = 0x0010_0000;
/// Nominal divided Local APIC timer counter frequency on QEMU (1 GHz / 16).
const DEFAULT_TIMER_FREQ_HZ: u64 = 62_500_000;

static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);
static APIC_MMIO_VIRT: AtomicU64 = AtomicU64::new(0);
static USE_X2APIC: AtomicBool = AtomicBool::new(false);
static IOAPIC_MMIO_VIRT: AtomicUsize = AtomicUsize::new(0);
static IOAPIC_LOCK: AtomicBool = AtomicBool::new(false);
static PENDING_EXT_IRQS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// Records the Limine HHDM base offset during `early_init`.
pub fn set_hhdm_offset(hhdm_offset: u64) {
    HHDM_OFFSET.store(hhdm_offset, Ordering::Release);
}

#[inline]
fn apic_read(reg: u32) -> u32 {
    if USE_X2APIC.load(Ordering::Relaxed) {
        let msr = X2APIC_MSR_BASE + (reg >> 4);
        unsafe { rdmsr(msr) as u32 }
    } else {
        let base = APIC_MMIO_VIRT.load(Ordering::Acquire);
        if base != 0 {
            unsafe { ((base + reg as u64) as *const u32).read_volatile() }
        } else {
            0
        }
    }
}

#[inline]
fn apic_write(reg: u32, val: u32) {
    if USE_X2APIC.load(Ordering::Relaxed) {
        let msr = X2APIC_MSR_BASE + (reg >> 4);
        unsafe {
            wrmsr(msr, val as u64);
        }
    } else {
        let base = APIC_MMIO_VIRT.load(Ordering::Acquire);
        if base != 0 {
            unsafe {
                ((base + reg as u64) as *mut u32).write_volatile(val);
            }
        }
    }
}

/// Remaps the legacy dual-8259A PIC away from CPU exception vectors and masks all IRQs.
fn disable_legacy_pic() {
    unsafe {
        // ICW1: begin initialization sequence in cascade mode with ICW4.
        outb(0x20, 0x11);
        outb(0xA0, 0x11);
        // ICW2: remap master to 0x28..0x2F and slave to 0x30..0x37.
        outb(0x21, 0x28);
        outb(0xA1, 0x30);
        // ICW3: cascade wiring.
        outb(0x21, 0x04);
        outb(0xA1, 0x02);
        // ICW4: 8086/88 mode.
        outb(0x21, 0x01);
        outb(0xA1, 0x01);
        // Mask every IRQ line on both master and slave PICs.
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);
    }
}

/// Masks the legacy 8259 PIC, enables the Local APIC (`SVR = 0x1FF`), and starts
/// the periodic Local APIC timer on vector `32` (divisor 16, count `0x10_0000`).
pub fn init() {
    disable_legacy_pic();

    let msr = unsafe { rdmsr(IA32_APIC_BASE) };
    let x2apic = (msr & APIC_BASE_X2APIC_ENABLE) != 0;
    USE_X2APIC.store(x2apic, Ordering::Release);

    if !x2apic {
        if (msr & APIC_BASE_GLOBAL_ENABLE) == 0 {
            unsafe {
                wrmsr(IA32_APIC_BASE, msr | APIC_BASE_GLOBAL_ENABLE);
            }
        }
        let phys_base = msr & APIC_BASE_ADDR_MASK;
        let hhdm = HHDM_OFFSET.load(Ordering::Acquire);
        let virt_base = hhdm.wrapping_add(phys_base);
        // Limine Base Revision 3 does not pre-map unallocated MMIO holes (like 0xFEE0_0000)
        // in HHDM; explicitly map the xAPIC page with PCD|PWT|NX in the kernel PML4.
        super::vspace::map_kernel_mmio_page(virt_base, crate::mm::frame::PhysAddr(phys_base))
            .expect("failed to map Local APIC MMIO page");
        APIC_MMIO_VIRT.store(virt_base, Ordering::Release);
    }

    // Accept all interrupt priorities.
    apic_write(APIC_REG_TPR, 0);
    // Enable Local APIC and set spurious interrupt vector to 0xFF.
    apic_write(APIC_REG_SVR, SVR_ENABLE | (SPURIOUS_VECTOR as u32));
    // Configure periodic APIC timer on vector 32, divide by 16.
    apic_write(APIC_REG_TMR_DCR, TMR_DIVIDE_BY_16);
    apic_write(APIC_REG_LVT_TMR, LVT_TIMER_PERIODIC | (TIMER_VECTOR as u32));
    apic_write(APIC_REG_TMR_ICR, TMR_INITIAL_COUNT);

    super::smp::record_bsp_lapic_id(lapic_id());
}

/// Enables the calling secondary CPU's Local APIC (`SVR = 0x1FF`, `TPR = 0`)
/// without touching the legacy 8259 PIC or reprogramming BSP mappings.
pub fn init_ap() {
    let x2apic = USE_X2APIC.load(Ordering::Acquire);
    let mut msr = unsafe { rdmsr(IA32_APIC_BASE) };
    if (msr & APIC_BASE_GLOBAL_ENABLE) == 0 {
        msr |= APIC_BASE_GLOBAL_ENABLE;
        unsafe {
            wrmsr(IA32_APIC_BASE, msr);
        }
    }
    if x2apic && (msr & APIC_BASE_X2APIC_ENABLE) == 0 {
        msr |= APIC_BASE_X2APIC_ENABLE;
        unsafe {
            wrmsr(IA32_APIC_BASE, msr);
        }
    }

    apic_write(APIC_REG_TPR, 0);
    apic_write(APIC_REG_SVR, SVR_ENABLE | (SPURIOUS_VECTOR as u32));
}

/// Programs this secondary CPU's Local APIC periodic timer (vector `0x20`, divider 16,
/// initial count `100_000`) so Ring-3 VCores scheduled on AP cores receive preemptive ticks.
pub fn init_ap_timer() {
    apic_write(APIC_REG_TMR_DCR, TMR_DIVIDE_BY_16);
    apic_write(APIC_REG_LVT_TMR, LVT_TIMER_PERIODIC | (TIMER_VECTOR as u32));
    apic_write(APIC_REG_TMR_ICR, 100_000);
}

/// Returns the calling CPU's hardware Local APIC ID.
#[inline]
pub fn lapic_id() -> u32 {
    if USE_X2APIC.load(Ordering::Acquire) {
        unsafe { rdmsr(X2APIC_MSR_ID) as u32 }
    } else {
        apic_read(APIC_REG_ID) >> 24
    }
}

/// Sends a fixed-delivery physical-destination IPI with `vector` to `target_lapic_id`.
pub fn send_ipi_vector(target_lapic_id: u32, vector: u8) {
    fence(Ordering::SeqCst);

    if USE_X2APIC.load(Ordering::Acquire) {
        let icr = ((target_lapic_id as u64) << 32) | (ICR_LEVEL_ASSERT as u64) | (vector as u64);
        unsafe {
            wrmsr(X2APIC_MSR_ICR, icr);
        }
        return;
    }

    if APIC_MMIO_VIRT.load(Ordering::Acquire) == 0 {
        return;
    }

    let saved_flags = save_and_disable_interrupts();
    for _ in 0..ICR_WAIT_MAX_SPINS {
        if (apic_read(APIC_REG_ICR_LO) & ICR_DELIVERY_STATUS) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    apic_write(APIC_REG_ICR_HI, target_lapic_id << 24);
    apic_write(APIC_REG_ICR_LO, ICR_LEVEL_ASSERT | (vector as u32));
    for _ in 0..ICR_WAIT_MAX_SPINS {
        if (apic_read(APIC_REG_ICR_LO) & ICR_DELIVERY_STATUS) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    restore_interrupts(saved_flags);
}

/// Sends End-Of-Interrupt (EOI) to the Local APIC.
#[inline]
pub fn eoi() {
    apic_write(APIC_REG_EOI, 0);
}

/// Handles a Local APIC timer tick (vector 32), advancing per-CPU tick & QSBR counters
/// and acknowledging the interrupt with EOI.
pub fn handle_timer_irq() {
    let cpu = super::cpu::current_cpu();
    cpu.tick_count.fetch_add(1, Ordering::Relaxed);
    cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
    crate::vdso::update_fallback_mono(super::smp::monotonic_ns());
    eoi();
}

/// Returns the Local APIC timer counter frequency in Hz.
#[inline]
pub fn timer_freq_hz() -> u64 {
    DEFAULT_TIMER_FREQ_HZ
}

#[inline]
fn ioapic_lock() -> u64 {
    let saved = save_and_disable_interrupts();
    while IOAPIC_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        while IOAPIC_LOCK.load(Ordering::Relaxed) {
            core::hint::spin_loop();
        }
    }
    saved
}

#[inline]
fn ioapic_unlock(saved_flags: u64) {
    IOAPIC_LOCK.store(false, Ordering::Release);
    restore_interrupts(saved_flags);
}

#[inline]
fn ioapic_base() -> usize {
    let cached = IOAPIC_MMIO_VIRT.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }

    if let Ok(ptr) = super::vspace::map_kernel_mmio_region(IOAPIC_PHYS_BASE, 4096) {
        let addr = ptr as usize;
        match IOAPIC_MMIO_VIRT.compare_exchange(0, addr, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => addr,
            Err(existing) => existing,
        }
    } else {
        0
    }
}

#[inline]
unsafe fn ioapic_read_reg(base: usize, reg: u32) -> u32 {
    unsafe {
        ((base + IOAPIC_REG_SEL) as *mut u32).write_volatile(reg);
        ((base + IOAPIC_REG_WIN) as *const u32).read_volatile()
    }
}

#[inline]
unsafe fn ioapic_write_reg(base: usize, reg: u32, val: u32) {
    unsafe {
        ((base + IOAPIC_REG_SEL) as *mut u32).write_volatile(reg);
        ((base + IOAPIC_REG_WIN) as *mut u32).write_volatile(val);
    }
}

/// Programs IOAPIC redirection entry `gsi` to deliver fixed-mode `vector` to LAPIC 0.
///
/// ISA console IRQ (`PLATFORM_CONSOLE_IRQ == 4`) is edge-triggered active-high;
/// PCI INTx GSIs (`>= 9`, e.g. 10/11 or 16..23 on QEMU `q35`/`pc`) are level-triggered active-low.
fn ioapic_write_redir(gsi: u32, vector: u8, masked: bool) {
    if gsi >= IOAPIC_MAX_GSI {
        return;
    }
    let base = ioapic_base();
    if base == 0 {
        return;
    }

    let reg_lo = IOAPIC_REDTBL_BASE + 2 * gsi;
    let reg_hi = reg_lo + 1;
    let trig_pol = if gsi != super::PLATFORM_CONSOLE_IRQ && gsi >= 9 {
        IOAPIC_REDIR_LEVEL | IOAPIC_REDIR_ACTIVE_LOW
    } else {
        0
    };
    let lo = (vector as u32) | trig_pol | if masked { IOAPIC_REDIR_MASKED } else { 0 };
    let hi = 0u32; // Destination LAPIC ID 0.

    let saved = ioapic_lock();
    unsafe {
        ioapic_write_reg(base, reg_hi, hi);
        ioapic_write_reg(base, reg_lo, lo);
    }
    ioapic_unlock(saved);
}

/// Routes IOAPIC GSI `irq` (`< 24`) to IDT vector `0x30 + irq`, unmasked, targeting LAPIC 0.
///
/// For COM1 (`irq == 4`), also enables UART receive-data-available interrupts (`IER.ERBFI`).
pub fn enable_external_irq(irq: u32) {
    if irq >= IOAPIC_MAX_GSI {
        return;
    }

    let vector = EXT_IRQ_VECTOR_BASE.wrapping_add(irq as u8);
    ioapic_write_redir(irq, vector, false);

    if irq == super::PLATFORM_CONSOLE_IRQ {
        super::serial::set_rx_irq_enabled(true);
    }
}

/// Masks IOAPIC redirection entry `irq` by setting mask bit 16.
pub fn mask_external_irq(irq: u32) {
    if irq >= IOAPIC_MAX_GSI {
        return;
    }
    let base = ioapic_base();
    if base == 0 {
        return;
    }

    let reg_lo = IOAPIC_REDTBL_BASE + 2 * irq;
    let saved = ioapic_lock();
    unsafe {
        let val = ioapic_read_reg(base, reg_lo);
        ioapic_write_reg(base, reg_lo, val | IOAPIC_REDIR_MASKED);
    }
    ioapic_unlock(saved);
}

/// Unmasks IOAPIC redirection entry `irq` by clearing mask bit 16.
pub fn unmask_external_irq(irq: u32) {
    if irq >= IOAPIC_MAX_GSI {
        return;
    }
    let base = ioapic_base();
    if base == 0 {
        return;
    }

    let reg_lo = IOAPIC_REDTBL_BASE + 2 * irq;
    let saved = ioapic_lock();
    unsafe {
        let val = ioapic_read_reg(base, reg_lo);
        ioapic_write_reg(base, reg_lo, val & !IOAPIC_REDIR_MASKED);
    }
    ioapic_unlock(saved);
}

/// Masks IOAPIC line `irq` and records it in the lock-free pending external IRQ bitmap
/// for asynchronous IRQ-as-CQE delivery.
pub fn record_external_irq(irq: u32) {
    mask_external_irq(irq);
    let idx = (irq / 64) as usize;
    if idx < PENDING_EXT_IRQS.len() {
        let bit = 1u64 << (irq % 64);
        PENDING_EXT_IRQS[idx].fetch_or(bit, Ordering::Release);
    }
}

/// Pops and returns the lowest pending external IRQ number, if any.
pub fn pop_pending_external_irq() -> Option<u32> {
    for (word_idx, word) in PENDING_EXT_IRQS.iter().enumerate() {
        loop {
            let bits = word.load(Ordering::Acquire);
            if bits == 0 {
                break;
            }
            let bit = bits.trailing_zeros();
            let cleared = bits & !(1u64 << bit);
            if word
                .compare_exchange_weak(bits, cleared, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some((word_idx as u32) * 64 + bit);
            }
        }
    }
    None
}
