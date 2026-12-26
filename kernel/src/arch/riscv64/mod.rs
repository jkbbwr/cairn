//! RISC-V 64-bit HAL backend (QEMU `virt`, OpenSBI DBCN/TIME/SRST, Sv39/Sv48, `tp` per-CPU).

pub mod cpu;
pub mod iommu;
pub mod sbi;
pub mod smp;
pub mod trap;
pub mod user;
pub mod vspace;

use core::arch::{asm, global_asm};

pub const ARCH_NAME: &str = "riscv64";
/// QEMU `virt` 16550A UART0 PLIC external IRQ number.
#[allow(dead_code)]
pub const PLATFORM_CONSOLE_IRQ: u32 = 10;
/// QEMU `virt` NS16550A UART0 physical MMIO base + controller kind for userspace `tty-svc`.
pub const PLATFORM_UART_MMIO: Option<(u64, u32)> =
    Some((0x1000_0000, cairn_abi::platform_mmio::UART_KIND_NS16550A));

/// `sstatus.FS` = Dirty (`0b11 << 13`): enables RV64F/D floating-point instructions.
const SSTATUS_FS_DIRTY: u64 = 0b11 << 13;

pub use cpu::{
    current_cpu, disable_interrupts, enable_interrupts, shutdown, timer_freq_hz,
    wait_for_interrupt,
};
pub use sbi::{console_read_byte, console_write_byte};
#[allow(unused_imports)]
pub use smp::{
    monotonic_ns, online_cpu_count, send_ipi, start_secondary_cpus, tlb_shootdown_all,
};
#[allow(unused_imports)]
pub use trap::{
    enable_external_irq, mask_external_irq, pop_pending_external_irq, unmask_external_irq,
};
pub use vspace::map_kernel_mmio_region;

/// Microarchitectural speculation/serialization barrier executed on trust-tier transitions.
#[inline]
pub fn cross_tier_barrier() {
    unsafe {
        asm!("fence rw, rw", "fence.i", options(nomem, nostack));
    }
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
    // Mask supervisor interrupts and clear sie until trap vector + timer are configured.
    "csrci sstatus, 2",
    "csrw sie, zero",
    // Maintain S-mode invariant: sscratch == 0 while executing in S-mode.
    "csrw sscratch, zero",
    // Ensure SUM=0 (S-mode cannot accidentally access U pages) and FS=Initial (F/D enabled).
    "li t0, 1 << 18",
    "csrc sstatus, t0",
    "li t0, 1 << 13",
    "csrs sstatus, t0",
    // Switch onto our own 64 KiB kernel boot stack using PC-relative addressing.
    ".option push",
    ".option norelax",
    "lla sp, BOOT_STACK",
    ".option pop",
    "li t0, 65536",
    "add sp, sp, t0",
    // Clear frame pointer and enter Rust kernel main.
    "mv s0, zero",
    "call kmain",
    "1: wfi",
    "j 1b",
);

/// Initializes BSP per-CPU `tp`, enables `sstatus.FS`, captures boot `satp` paging mode
/// (Sv39/Sv48), and installs `stvec`.
pub fn early_init(hhdm_offset: u64, kernel_phys_base: u64, kernel_virt_base: u64) {
    unsafe {
        asm!("csrs sstatus, {0}", in(reg) SSTATUS_FS_DIRTY, options(nomem, nostack));
    }
    smp::init_bsp_cpu();
    vspace::init(hhdm_offset, kernel_phys_base, kernel_virt_base);
    trap::install();
}

/// Arms the 10 ms OpenSBI supervisor timer tick, enables `sie.STIE`, and maps UART RX MMIO.
pub fn init_irq_and_timer() {
    sbi::init_uart_rx();
    trap::init_timer(10);
}

pub fn shutdown_with_code(_code: u32) -> ! {
    shutdown()
}
