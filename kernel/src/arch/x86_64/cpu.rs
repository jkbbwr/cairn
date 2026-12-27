//! x86_64 per-CPU locals (`IA32_GS_BASE`), MSR/port/control-register primitives,
//! interrupt masking, and QEMU shutdown.

#![allow(dead_code)]

use core::arch::asm;
use core::mem::{align_of, offset_of, size_of};

use crate::arch::PerCpu;

pub const IA32_APIC_BASE: u32 = 0x0000_001B;
pub const IA32_EFER: u32 = 0xC000_0080;
pub const IA32_STAR: u32 = 0xC000_0081;
pub const IA32_LSTAR: u32 = 0xC000_0082;
pub const IA32_CSTAR: u32 = 0xC000_0083;
pub const IA32_SFMASK: u32 = 0xC000_0084;
pub const IA32_FS_BASE: u32 = 0xC000_0100;
pub const IA32_GS_BASE: u32 = 0xC000_0101;
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// `IA32_EFER` System Call Extensions (`SYSCALL`/`SYSRET`) enable bit.
pub const EFER_SCE: u64 = 1 << 0;
/// `IA32_EFER` No-Execute (`NX`) page-table bit enable.
pub const EFER_NXE: u64 = 1 << 11;

/// Per-CPU x86_64 GS-base state padded to 128 bytes to avoid adjacent-line false sharing.
///
/// `per_cpu` sits at offset 0 so `&CpuLocal` and `&PerCpu` share the same base address.
/// The trailing scratch fields are accessed directly by assembly via `gs:[offset]`
/// during `syscall` and Ring-3 interrupt/exception transitions.
#[repr(C, align(128))]
pub struct CpuLocal {
    pub per_cpu: PerCpu,
    pub self_ptr: u64,
    pub kernel_rsp: u64,
    pub user_rsp_scratch: u64,
    pub active_user_ctx: u64,
}

impl CpuLocal {
    pub const fn new(cpu_id: u32) -> Self {
        Self {
            per_cpu: PerCpu::new(cpu_id),
            self_ptr: 0,
            kernel_rsp: 0,
            user_rsp_scratch: 0,
            active_user_ctx: 0,
        }
    }
}

const _: () = {
    assert!(offset_of!(CpuLocal, per_cpu) == 0);
    assert!(offset_of!(CpuLocal, self_ptr) == 64);
    assert!(offset_of!(CpuLocal, kernel_rsp) == 72);
    assert!(offset_of!(CpuLocal, user_rsp_scratch) == 80);
    assert!(offset_of!(CpuLocal, active_user_ctx) == 88);
    assert!(size_of::<CpuLocal>() == 128);
    assert!(align_of::<CpuLocal>() == 128);
};

/// Initializes BSP `CpuLocal` (`&CPUS[0]`) and binds `IA32_GS_BASE` (with `IA32_KERNEL_GS_BASE = 0`).
///
/// Must be called after `gdt_idt::init()` so segment selector reloads cannot clobber `GS_BASE`.
pub fn init_bsp() {
    super::smp::init_bsp_cpu();
}

/// Returns the current physical CPU's `PerCpu` record via `gs:[64]`.
#[inline]
pub fn current_cpu() -> &'static PerCpu {
    let ptr: u64;
    unsafe {
        asm!(
            "mov {0}, gs:[64]",
            out(reg) ptr,
            options(nomem, nostack, preserves_flags)
        );
        &*(ptr as *const PerCpu)
    }
}

#[inline]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
pub unsafe fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[inline]
pub unsafe fn outb(port: u16, val: u8) {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") val,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    unsafe {
        asm!(
            "in al, dx",
            in("dx") port,
            out("al") val,
            options(nomem, nostack, preserves_flags)
        );
    }
    val
}

#[inline]
pub unsafe fn outw(port: u16, val: u16) {
    unsafe {
        asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") val,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[inline]
pub unsafe fn outl(port: u16, val: u32) {
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") val,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[inline]
pub fn read_cr2() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {0}, cr2", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub fn read_cr3() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {0}, cr3", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
pub unsafe fn write_cr3(val: u64) {
    unsafe {
        asm!("mov cr3, {0}", in(reg) val, options(nostack, preserves_flags));
    }
}

#[inline]
pub fn enable_interrupts() {
    unsafe {
        asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

#[inline]
pub fn disable_interrupts() {
    unsafe {
        asm!("cli", options(nomem, nostack, preserves_flags));
    }
}

/// Saves `RFLAGS` and masks maskable interrupts (`cli`).
#[inline]
pub fn save_and_disable_interrupts() -> u64 {
    let rflags: u64;
    unsafe {
        asm!(
            "pushfq",
            "pop {0}",
            "cli",
            out(reg) rflags,
            options(nomem)
        );
    }
    rflags
}

/// Re-enables interrupts if `IF` (bit 9) was set in `saved_rflags`.
#[inline]
pub fn restore_interrupts(saved_rflags: u64) {
    if (saved_rflags & (1 << 9)) != 0 {
        enable_interrupts();
    }
}

#[inline]
pub fn wait_for_interrupt() {
    unsafe {
        asm!("hlt", options(nomem, nostack, preserves_flags));
    }
}

/// Atomically enables interrupts and halts (`sti; hlt` in a single asm block so the x86_64
/// one-instruction interrupt shadow prevents any lost-IRQ window before `hlt`).
#[inline]
pub fn wait_for_interrupt_atomic() {
    unsafe {
        asm!("sti", "hlt", options(nomem, nostack, preserves_flags));
    }
}

/// Exits QEMU cleanly via ACPI S5 (`0x604` / `0xB004`) with `isa-debug-exit` (`0xF4`) fallback.
pub fn shutdown() -> ! {
    disable_interrupts();
    unsafe {
        // QEMU q35 / i440fx ACPI PM1a_CNT S5 poweroff.
        outw(0x0604, 0x2000);
        // Older QEMU / Bochs ACPI shutdown port.
        outw(0xB004, 0x2000);
        // QEMU isa-debug-exit fallback.
        outb(0x00F4, 0x10);
    }
    loop {
        disable_interrupts();
        wait_for_interrupt();
    }
}

/// Exits QEMU with `code` via `isa-debug-exit` (`0xF4`), falling back to ACPI poweroff and halt.
pub fn shutdown_with_code(code: u32) -> ! {
    disable_interrupts();
    unsafe {
        outl(0x00F4, code);
        outb(0x00F4, code as u8);
        outw(0x0604, 0x2000);
        outw(0xB004, 0x2000);
    }
    loop {
        disable_interrupts();
        wait_for_interrupt();
    }
}

/// Reboots the machine via the 8042 keyboard controller reset pulse (`0x64 <- 0xFE`),
/// falling back to ICH9/Q35 reset (`0xCF9`) and a guaranteed zero-limit IDT triple fault.
pub fn reboot() -> ! {
    disable_interrupts();
    unsafe {
        for _ in 0..1024 {
            if (inb(0x0064) & 0x02) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        outb(0x0064, 0xFE);
        outb(0x0CF9, 0x06);

        #[repr(C, packed)]
        struct NullIdtr {
            limit: u16,
            base: u64,
        }
        let null_idtr = NullIdtr { limit: 0, base: 0 };
        asm!(
            "lidt [{0}]",
            "int3",
            in(reg) &null_idtr,
            options(nostack)
        );
    }
    loop {
        disable_interrupts();
        wait_for_interrupt();
    }
}
