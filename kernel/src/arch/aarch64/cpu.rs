//! AArch64 per-CPU locals (`TPIDR_EL1`), interrupt masking, and PSCI shutdown.

use core::arch::asm;

use crate::arch::PerCpu;

static BSP_CPU: PerCpu = PerCpu::new(0);

/// Binds BSP `PerCpu` struct into `TPIDR_EL1`.
pub fn init_bsp() {
    let ptr = (&BSP_CPU as *const PerCpu) as u64;
    unsafe {
        asm!("msr tpidr_el1, {0}", in(reg) ptr, options(nomem, nostack));
    }
}

/// Returns the current physical CPU's `PerCpu` record via `TPIDR_EL1`.
#[inline]
pub fn current_cpu() -> &'static PerCpu {
    let ptr: u64;
    unsafe {
        asm!("mrs {0}, tpidr_el1", out(reg) ptr, options(nomem, nostack, preserves_flags));
        &*(ptr as *const PerCpu)
    }
}

#[inline]
pub fn enable_interrupts() {
    unsafe {
        asm!("msr daifclr, #2", options(nomem, nostack));
    }
}

#[inline]
pub fn disable_interrupts() {
    unsafe {
        asm!("msr daifset, #2", options(nomem, nostack));
    }
}

#[inline]
pub fn wait_for_interrupt() {
    unsafe {
        asm!("wfi", options(nomem, nostack));
    }
}

/// Atomically sleeps until an interrupt is pending while IRQs are masked (`DAIF.I = 1`),
/// then unmasks IRQs so any pending interrupt handler runs immediately without a lost-IRQ
/// window between Dekker checks and `wfi`.
#[inline]
pub fn wait_for_interrupt_atomic() {
    unsafe {
        asm!(
            "dsb sy",
            "wfi",
            "msr daifclr, #2",
            "isb",
            options(nomem, nostack)
        );
    }
}

/// Powers off QEMU `virt` cleanly via PSCI 0.2 `SYSTEM_OFF` (`0x8400_0008`).
pub fn shutdown() -> ! {
    const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
    disable_interrupts();
    unsafe {
        #[cfg(feature = "direct-boot")]
        if crate::boot::direct::psci_use_smc() {
            asm!(
                "smc #0",
                in("x0") PSCI_SYSTEM_OFF,
                options(nomem, nostack)
            );
        } else {
            asm!(
                "hvc #0",
                in("x0") PSCI_SYSTEM_OFF,
                options(nomem, nostack)
            );
        }
        #[cfg(not(feature = "direct-boot"))]
        asm!(
            "hvc #0",
            in("x0") PSCI_SYSTEM_OFF,
            options(nomem, nostack)
        );
    }
    loop {
        disable_interrupts();
        wait_for_interrupt();
    }
}

/// Reboots QEMU `virt` / ARM64 hardware cleanly via PSCI 0.2 `SYSTEM_RESET` (`0x8400_0009`).
pub fn reboot() -> ! {
    const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;
    disable_interrupts();
    unsafe {
        #[cfg(feature = "direct-boot")]
        if crate::boot::direct::psci_use_smc() {
            asm!(
                "smc #0",
                in("x0") PSCI_SYSTEM_RESET,
                options(nomem, nostack)
            );
        } else {
            asm!(
                "hvc #0",
                in("x0") PSCI_SYSTEM_RESET,
                options(nomem, nostack)
            );
        }
        #[cfg(not(feature = "direct-boot"))]
        asm!(
            "hvc #0",
            in("x0") PSCI_SYSTEM_RESET,
            options(nomem, nostack)
        );
    }
    loop {
        disable_interrupts();
        wait_for_interrupt();
    }
}
