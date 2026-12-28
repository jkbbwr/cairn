//! Architecture Hardware Abstraction Layer (HAL) boundary.
//!
//! Shared arch-independent types (`PerCpu`, `MapFlags`, `UserExit`) plus identical
//! per-arch module exports for `aarch64`, `x86_64`, and `riscv64`.

#![allow(dead_code, unused_imports)]

pub mod common;
pub mod pt_walk;

use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};
use core::sync::atomic::{AtomicU32, AtomicU64};

/// Maximum physical CPU cores supported in v1.
pub const MAX_CPUS: usize = 16;

/// Cache-line-aligned per-CPU local state (SMP-ready across all 3 architectures).
///
/// On `aarch64` and `riscv64`, `PerCpu` is padded directly to 128 bytes to isolate
/// adjacent-line prefetchers and Apple Silicon / Neoverse 128-byte cache lines.
/// On `x86_64`, `PerCpu` remains 64 bytes so `CpuLocal`'s assembly `gs:[64..88]`
/// offsets remain exact while `CpuLocal` itself is padded to 128 bytes.
#[cfg_attr(target_arch = "x86_64", repr(C, align(64)))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C, align(128)))]
pub struct PerCpu {
    pub cpu_id: u32,
    pub current_vcore: u32,
    pub tick_count: AtomicU64,
    pub qsbr_epoch: AtomicU64,
    pub irq_nesting: AtomicU32,
    pub ipi_count: AtomicU32,
    pub online: AtomicU32,
    _pad: [u8; 28],
}

impl PerCpu {
    pub const fn new(cpu_id: u32) -> Self {
        Self {
            cpu_id,
            current_vcore: 0,
            tick_count: AtomicU64::new(0),
            qsbr_epoch: AtomicU64::new(0),
            irq_nesting: AtomicU32::new(0),
            ipi_count: AtomicU32::new(0),
            online: AtomicU32::new(0),
            _pad: [0; 28],
        }
    }
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(core::mem::size_of::<PerCpu>() == 64);
    assert!(core::mem::align_of::<PerCpu>() == 64);
};

#[cfg(not(target_arch = "x86_64"))]
const _: () = {
    assert!(core::mem::size_of::<PerCpu>() == 128);
    assert!(core::mem::align_of::<PerCpu>() == 128);
};

/// Arch-independent page mapping permissions and memory-type bitflags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MapFlags(u32);

impl MapFlags {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const USER: Self = Self(1 << 3);
    pub const DEVICE: Self = Self(1 << 4);

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & (Self::READ.0 | Self::WRITE.0 | Self::EXEC.0 | Self::USER.0 | Self::DEVICE.0))
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for MapFlags {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for MapFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for MapFlags {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for MapFlags {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Decoded arch-independent reason why userspace execution returned to the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserExit {
    /// Userspace invoked the single `ring_enter(flags, min_complete, deadline_ns)` trap.
    RingEnter {
        flags: u64,
        min_complete: u64,
        deadline_ns: u64,
    },
    /// A timer or external IRQ preempted userspace (already acknowledged and EOI'd).
    Irq,
    /// Userspace triggered an instruction or data page fault.
    PageFault {
        far: u64,
        pc: u64,
        esr: u64,
        is_write: bool,
        is_exec: bool,
    },
    /// Any other synchronous trap or hardware error.
    Exception {
        ec: u64,
        esr: u64,
        elr: u64,
        far: u64,
    },
}

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::{
    ARCH_NAME, PLATFORM_CONSOLE_IRQ, PLATFORM_UART_MMIO, arm_timer_deadline, console_read_byte,
    console_write_byte, cross_tier_barrier, current_cpu, detect_hwcap, disable_interrupts,
    early_init, enable_external_irq, enable_interrupts, has_pending_external_irq,
    init_irq_and_timer, iommu, map_kernel_mmio_region, mask_external_irq, monotonic_ns,
    online_cpu_count, pop_pending_external_irq, reboot, send_ipi, shutdown, shutdown_with_code,
    start_secondary_cpus, timer_freq_hz, tlb_shootdown_all, tlb_shootdown_asid,
    tlb_shootdown_asid_mask, unmask_external_irq, user, vspace, wait_for_interrupt,
    wait_for_interrupt_atomic,
};

#[cfg(target_arch = "x86_64")]
pub mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    ARCH_NAME, PLATFORM_CONSOLE_IRQ, PLATFORM_UART_MMIO, arm_timer_deadline, console_read_byte,
    console_write_byte, cross_tier_barrier, current_cpu, detect_hwcap, disable_interrupts,
    early_init, enable_external_irq, enable_interrupts, has_pending_external_irq,
    init_irq_and_timer, iommu, map_kernel_mmio_region, mask_external_irq, monotonic_ns,
    online_cpu_count, pop_pending_external_irq, reboot, send_ipi, shutdown, shutdown_with_code,
    start_secondary_cpus, timer_freq_hz, tlb_shootdown_all, tlb_shootdown_asid,
    tlb_shootdown_asid_mask, unmask_external_irq, user, vspace, wait_for_interrupt,
    wait_for_interrupt_atomic,
};

#[cfg(target_arch = "riscv64")]
pub mod riscv64;
#[cfg(target_arch = "riscv64")]
pub use riscv64::{
    ARCH_NAME, PLATFORM_CONSOLE_IRQ, PLATFORM_UART_MMIO, arm_timer_deadline, console_read_byte,
    console_write_byte, cross_tier_barrier, current_cpu, detect_hwcap, disable_interrupts,
    early_init, enable_external_irq, enable_interrupts, has_pending_external_irq,
    init_irq_and_timer, iommu, map_kernel_mmio_region, mask_external_irq, monotonic_ns,
    online_cpu_count, pop_pending_external_irq, reboot, send_ipi, shutdown, shutdown_with_code,
    start_secondary_cpus, timer_freq_hz, tlb_shootdown_all, tlb_shootdown_asid,
    tlb_shootdown_asid_mask, unmask_external_irq, user, vspace, wait_for_interrupt,
    wait_for_interrupt_atomic,
};

/// Atomically saves the current CPU's interrupt-enable state and disables maskable IRQs.
#[inline]
pub fn irq_save_disable() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::cpu::save_and_disable_interrupts()
    }
    #[cfg(target_arch = "aarch64")]
    {
        let daif: u64;
        unsafe {
            core::arch::asm!(
                "mrs {0}, daif",
                "msr daifset, #2",
                out(reg) daif,
                options(nomem, nostack)
            );
        }
        daif
    }
    #[cfg(target_arch = "riscv64")]
    {
        let sstatus: u64;
        unsafe {
            core::arch::asm!(
                "csrrci {0}, sstatus, 2",
                out(reg) sstatus,
                options(nomem, nostack)
            );
        }
        sstatus
    }
}

/// Restores the interrupt-enable state previously returned by [`irq_save_disable`].
#[inline]
pub fn irq_restore(saved: u64) {
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::cpu::restore_interrupts(saved);
    }
    #[cfg(target_arch = "aarch64")]
    {
        if (saved & (1 << 7)) == 0 {
            enable_interrupts();
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        if (saved & (1 << 1)) != 0 {
            enable_interrupts();
        }
    }
}
