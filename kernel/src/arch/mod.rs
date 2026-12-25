//! Architecture Hardware Abstraction Layer (HAL) boundary.
//!
//! M0 implements `aarch64`; M2 adds `x86_64` and `riscv64` behind this identical surface.

use core::sync::atomic::{AtomicU32, AtomicU64};

/// Cache-line-aligned per-CPU local state (SMP-ready from day 1).
#[repr(C, align(64))]
pub struct PerCpu {
    pub cpu_id: u32,
    pub current_vcore: u32,
    pub tick_count: AtomicU64,
    pub qsbr_epoch: AtomicU64,
    pub irq_nesting: AtomicU32,
    _pad: [u8; 36],
}

impl PerCpu {
    pub const fn new(cpu_id: u32) -> Self {
        Self {
            cpu_id,
            current_vcore: 0,
            tick_count: AtomicU64::new(0),
            qsbr_epoch: AtomicU64::new(0),
            irq_nesting: AtomicU32::new(0),
            _pad: [0; 36],
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<PerCpu>() == 64);
    assert!(core::mem::align_of::<PerCpu>() == 64);
};

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::{
    ARCH_NAME, console_write_byte, current_cpu, disable_interrupts, early_init, enable_interrupts,
    init_irq_and_timer, shutdown, timer_freq_hz, wait_for_interrupt,
};
