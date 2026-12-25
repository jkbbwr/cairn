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

/// Powers off QEMU `virt` cleanly via PSCI 0.2 `SYSTEM_OFF` (`0x8400_0008`).
pub fn shutdown() -> ! {
    const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
    unsafe {
        // QEMU `virt` uses HVC as the default PSCI conduit at EL1.
        asm!(
            "hvc #0",
            in("x0") PSCI_SYSTEM_OFF,
            options(nomem, nostack)
        );
    }
    loop {
        wait_for_interrupt();
    }
}
