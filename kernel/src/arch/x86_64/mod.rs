//! x86_64 HAL backend (QEMU `q35`, COM1 `0x3F8`, GDT/TSS/IDT, Local APIC, `IA32_GS_BASE`,
//! 4-level PML4 paging, Ring-3 `iretq` + `syscall`).

pub mod apic;
pub mod cpu;
pub mod gdt_idt;
pub mod iommu;
pub mod serial;
pub mod smp;
pub mod user;
pub mod vspace;

use core::arch::{asm, global_asm};
use core::mem::size_of;

pub const ARCH_NAME: &str = "x86_64";
/// COM1 ISA IRQ 4 routed via IOAPIC to IDT vector `0x34`.
pub const PLATFORM_CONSOLE_IRQ: u32 = 4;
/// x86_64 COM1 uses legacy I/O port `0x3F8` rather than MMIO.
pub const PLATFORM_UART_MMIO: Option<(u64, u32)> = None;

pub use apic::{
    enable_external_irq, mask_external_irq, pop_pending_external_irq, timer_freq_hz,
    unmask_external_irq,
};
pub use cpu::{current_cpu, disable_interrupts, enable_interrupts, shutdown, wait_for_interrupt};
#[allow(unused_imports)]
pub use cpu::shutdown_with_code;
pub use serial::{console_read_byte, console_write_byte};
#[allow(unused_imports)]
pub use smp::{monotonic_ns, online_cpu_count, send_ipi, start_secondary_cpus, tlb_shootdown_all};
pub use vspace::map_kernel_mmio_region;

/// Microarchitectural speculation/serialization barrier executed on trust-tier transitions.
#[inline]
pub fn cross_tier_barrier() {
    unsafe {
        asm!("lfence", "mfence", options(nomem, nostack));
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
    // Mask interrupts and clear DF before entering Rust.
    "cli",
    "cld",
    // Enable SSE/FXSR (CR0: clear EM[2] & TS[3], set MP[1]; CR4: set OSFXSR[9] | OSXMMEXCPT[10])
    // so compiler-emitted SSE2 instructions never trigger #UD or #NM.
    "mov rax, cr0",
    "and ax, 0xfff3",
    "or  ax, 0x0002",
    "mov cr0, rax",
    "mov rax, cr4",
    "or  ax, 0x0600",
    "mov cr4, rax",
    // Switch onto our own 64 KiB 16-byte-aligned kernel boot stack.
    "lea rsp, [rip + BOOT_STACK]",
    "add rsp, 65536",
    "and rsp, -16",
    // Clear frame pointer and enter Rust kernel main.
    "xor rbp, rbp",
    "call kmain",
    "1: cli",
    "hlt",
    "jmp 1b",
);

/// Initializes COM1 serial, GDT/TSS/IDT, per-CPU `IA32_GS_BASE`, `EFER.NXE` + kernel PML4
/// tracking, `SYSCALL` MSRs, and records HHDM for the Local APIC.
pub fn early_init(hhdm_offset: u64, kernel_phys_base: u64, kernel_virt_base: u64) {
    user::ensure_fpu_enabled();
    serial::init();

    let boot_stack_top = (&raw const BOOT_STACK as u64) + (size_of::<BootStack>() as u64);
    gdt_idt::init(boot_stack_top);

    // Must run after GDT segment reload so `mov gs, ax` does not clear `IA32_GS_BASE`.
    cpu::init_bsp();
    vspace::init(hhdm_offset, kernel_phys_base, kernel_virt_base);
    user::init_syscall();
    apic::set_hhdm_offset(hhdm_offset);
}

/// Masks the legacy 8259 PIC, enables the Local APIC, and starts the periodic APIC timer.
pub fn init_irq_and_timer() {
    apic::init();
}
