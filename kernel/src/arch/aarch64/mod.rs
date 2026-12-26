//! AArch64 HAL backend (QEMU `virt`, GICv3, PL011 UART, ARMv8 Generic Timer, TPIDR_EL1).

pub mod cpu;
pub mod gic;
pub mod iommu;
pub mod mm;
pub mod smp;
pub mod timer;
pub mod uart;
pub mod user;
pub mod vectors;
pub mod vspace;

use core::arch::{asm, global_asm};

pub const ARCH_NAME: &str = "aarch64";

pub use cpu::{current_cpu, disable_interrupts, enable_interrupts, shutdown, wait_for_interrupt};
pub use mm::map_kernel_mmio_region;
pub use smp::{monotonic_ns, online_cpu_count, send_ipi, start_secondary_cpus, tlb_shootdown_all};
pub use timer::timer_freq_hz;
pub use uart::{console_read_byte, console_write_byte};

/// Microarchitectural speculation/serialization barrier executed on trust-tier transitions.
#[inline]
pub fn cross_tier_barrier() {
    unsafe {
        asm!("dsb ish", "isb", options(nomem, nostack));
    }
}

pub fn shutdown_with_code(_code: u32) -> ! {
    shutdown()
}

/// 64 KiB 16-byte-aligned early boot stack for BSP.
#[repr(C, align(16))]
struct BootStack([u8; 64 * 1024]);

#[unsafe(no_mangle)]
static mut BOOT_STACK: BootStack = BootStack([0; 64 * 1024]);

global_asm!(
    ".section .text._start, \"ax\"",
    ".global _start",
    "_start:",
    // Mask DAIF interrupts until vectors + GICv3 are configured.
    "msr daifset, #0xf",
    // Switch from EL1t (SP_EL0) to EL1h (SP_EL1) so exceptions and kernel share BOOT_STACK.
    "msr spsel, #1",
    // Ensure FP/SIMD (CPACR_EL1.FPEN = 0b11) is enabled for EL1 so compiler-emitted NEON never traps.
    "mrs x0, cpacr_el1",
    "orr x0, x0, #(3 << 20)",
    "msr cpacr_el1, x0",
    "isb",
    // Switch onto our own 64 KiB kernel boot stack.
    "adrp x0, BOOT_STACK",
    "add x0, x0, :lo12:BOOT_STACK",
    "add x0, x0, #65536",
    "mov sp, x0",
    // Clear frame pointer and enter Rust kernel main.
    "mov x29, xzr",
    "bl kmain",
    "1: wfi",
    "b 1b",
);

/// Initializes Device-nGnRnE MMIO, early PL011 serial, per-CPU `TPIDR_EL1`, and EL1 vectors.
pub fn early_init(hhdm_offset: u64, kernel_phys_base: u64, kernel_virt_base: u64) {
    smp::init_bsp_cpu();
    mm::init_early_mmio(hhdm_offset, kernel_phys_base, kernel_virt_base);
    uart::init();
    vectors::install();
}

/// Initializes GICv3 distributor/redistributor/CPU interface and arms the 10 ms generic timer tick.
pub fn init_irq_and_timer() {
    gic::init();
    timer::init(10); // 10 ms tick
}
