//! Lock-free overwriting kernel log ring (`KernelLogPage` / `kmsg`) and
//! system-wide read-only telemetry page (`SystemTelemetryPage` for `htop`-style `top`).

use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Maximum physical CPUs tracked in [`SystemTelemetryPage`].
pub const MAX_TELEMETRY_CPUS: usize = 16;

/// Log severity levels for [`KernelLogEntry`].
pub mod kmsg_level {
    pub const INFO: u8 = 0;
    pub const WARN: u8 = 1;
    pub const ERROR: u8 = 2;
    pub const FAULT: u8 = 3;
}

/// Kernel subsystem tags for [`KernelLogEntry`].
pub mod kmsg_subsys {
    pub const BOOT: u8 = 0;
    pub const HW: u8 = 1;
    pub const SMP: u8 = 2;
    pub const IOMMU: u8 = 3;
    pub const SCHED: u8 = 4;
    pub const FAULT: u8 = 5;
    pub const IRQ: u8 = 6;
}

/// Compact 80-byte kernel log record stored in [`KernelLogPage`].
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KernelLogEntry {
    pub timestamp_ns: u64,
    pub cpu_id: u32,
    pub level: u8,
    pub subsys: u8,
    pub len: u8,
    pub _pad: u8,
    pub text: [u8; 64],
}

impl KernelLogEntry {
    pub const fn empty() -> Self {
        Self {
            timestamp_ns: 0,
            cpu_id: 0,
            level: 0,
            subsys: 0,
            len: 0,
            _pad: 0,
            text: [0u8; 64],
        }
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        let n = (self.len as usize).min(64);
        core::str::from_utf8(&self.text[..n]).unwrap_or("")
    }
}

impl Default for KernelLogEntry {
    fn default() -> Self {
        Self::empty()
    }
}

/// Number of 80-byte log entries fitting in a single 4 KiB [`KernelLogPage`].
pub const KMSG_SLOTS: usize = 48;

/// Lock-free overwriting kernel log ring (`kmsg` / `dmesg`) occupying exactly one 4 KiB page.
///
/// Mapped read-only to `System`-tier domains via `OP_KMSG_MAP`. Never stalls Ring-0;
/// slow readers detect dropped lines by comparing their cursor against `write_seq`.
#[repr(C, align(4096))]
pub struct KernelLogPage {
    pub write_seq: AtomicU64,
    pub capacity: u32,
    pub flags: AtomicU32,
    pub _hdr_pad: [u8; 48],
    pub entries: [KernelLogEntry; KMSG_SLOTS],
    pub _tail_pad: [u8; 4096 - 64 - (KMSG_SLOTS * 80)],
}

impl KernelLogPage {
    pub const fn new() -> Self {
        Self {
            write_seq: AtomicU64::new(0),
            capacity: KMSG_SLOTS as u32,
            flags: AtomicU32::new(0),
            _hdr_pad: [0u8; 48],
            entries: [KernelLogEntry::empty(); KMSG_SLOTS],
            _tail_pad: [0u8; 4096 - 64 - (KMSG_SLOTS * 80)],
        }
    }

    /// Appends one kernel log record (overwriting oldest on wrap).
    #[inline]
    pub fn push(&self, entry: KernelLogEntry) {
        let seq = self.write_seq.load(Ordering::Relaxed);
        let idx = (seq as usize) % KMSG_SLOTS;
        unsafe {
            let slot = (&raw const self.entries as *mut KernelLogEntry).add(idx);
            slot.write_volatile(entry);
        }
        self.write_seq.store(seq.wrapping_add(1), Ordering::Release);
    }

    /// Reads the next record at `cursor`, returning `(entry, dropped_count)` if available.
    #[inline]
    pub fn read_next(&self, cursor: &mut u64) -> Option<(KernelLogEntry, u64)> {
        let wseq = self.write_seq.load(Ordering::Acquire);
        if *cursor >= wseq {
            return None;
        }
        let cap = KMSG_SLOTS as u64;
        let mut dropped = 0u64;
        if wseq.wrapping_sub(*cursor) > cap {
            let earliest = wseq.wrapping_sub(cap);
            dropped = earliest.wrapping_sub(*cursor);
            *cursor = earliest;
        }
        let idx = (*cursor as usize) % KMSG_SLOTS;
        let entry = unsafe {
            let slot = (&raw const self.entries as *const KernelLogEntry).add(idx);
            slot.read_volatile()
        };
        *cursor = cursor.wrapping_add(1);
        Some((entry, dropped))
    }
}

impl Default for KernelLogPage {
    fn default() -> Self {
        Self::new()
    }
}

/// CPU role tags displayed in Cairn's `htop`-style `top` header.
pub mod cpu_role {
    pub const IDLE: u32 = 0;
    pub const SYSTEM: u32 = 1;
    pub const USER: u32 = 2;
    pub const UNTRUSTED: u32 = 3;
    pub const SQPOLL: u32 = 4;
    pub const KERNEL: u32 = 5;
}

/// Per-CPU cache-line-aligned telemetry counters (64 bytes).
#[repr(C, align(64))]
pub struct CpuTelemetry {
    pub online: AtomicU32,
    pub role: AtomicU32,
    pub current_domain_id: AtomicU32,
    pub _pad0: u32,
    pub user_ticks: AtomicU64,
    pub kernel_ticks: AtomicU64,
    pub sqpoll_ticks: AtomicU64,
    pub idle_ticks: AtomicU64,
    pub ipi_count: AtomicU64,
    pub _pad1: [u8; 8],
}

impl CpuTelemetry {
    pub const fn new() -> Self {
        Self {
            online: AtomicU32::new(0),
            role: AtomicU32::new(cpu_role::IDLE),
            current_domain_id: AtomicU32::new(0),
            _pad0: 0,
            user_ticks: AtomicU64::new(0),
            kernel_ticks: AtomicU64::new(0),
            sqpoll_ticks: AtomicU64::new(0),
            idle_ticks: AtomicU64::new(0),
            ipi_count: AtomicU64::new(0),
            _pad1: [0u8; 8],
        }
    }
}

impl Default for CpuTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

/// System-wide kernel-updated read-only telemetry page (1 page = 4096 bytes).
///
/// Mapped read-only via `OP_SYS_TELEMETRY_MAP` to power Cairn's `htop`-style `top`
/// header with zero syscalls per refresh.
#[repr(C, align(4096))]
pub struct SystemTelemetryPage {
    pub online_cpus: AtomicU32,
    pub iommu_kind: AtomicU32,
    pub iommu_domains: AtomicU32,
    pub active_rings: AtomicU32,
    pub active_domains: AtomicU32,
    pub active_vcores: AtomicU32,
    pub running_vcores: AtomicU32,
    pub _pad0: u32,
    pub total_frames: AtomicU64,
    pub free_frames: AtomicU64,
    pub slab_frames: AtomicU64,
    pub qsbr_epoch: AtomicU64,
    pub qsbr_quarantined: AtomicU64,
    pub sqpoll_total_ops: AtomicU64,
    pub trap_total_count: AtomicU64,
    pub uptime_ns: AtomicU64,
    pub _hdr_pad: [u8; 32],
    pub cpus: [CpuTelemetry; MAX_TELEMETRY_CPUS],
    pub _tail_pad: [u8; 4096 - 128 - (MAX_TELEMETRY_CPUS * 64)],
}

impl SystemTelemetryPage {
    pub const fn new() -> Self {
        Self {
            online_cpus: AtomicU32::new(1),
            iommu_kind: AtomicU32::new(0),
            iommu_domains: AtomicU32::new(0),
            active_rings: AtomicU32::new(0),
            active_domains: AtomicU32::new(0),
            active_vcores: AtomicU32::new(0),
            running_vcores: AtomicU32::new(0),
            _pad0: 0,
            total_frames: AtomicU64::new(0),
            free_frames: AtomicU64::new(0),
            slab_frames: AtomicU64::new(0),
            qsbr_epoch: AtomicU64::new(0),
            qsbr_quarantined: AtomicU64::new(0),
            sqpoll_total_ops: AtomicU64::new(0),
            trap_total_count: AtomicU64::new(0),
            uptime_ns: AtomicU64::new(0),
            _hdr_pad: [0u8; 32],
            cpus: [const { CpuTelemetry::new() }; MAX_TELEMETRY_CPUS],
            _tail_pad: [0u8; 4096 - 128 - (MAX_TELEMETRY_CPUS * 64)],
        }
    }
}

impl Default for SystemTelemetryPage {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = {
    assert!(size_of::<KernelLogEntry>() == 80);
    assert!(size_of::<KernelLogPage>() == 4096);
    assert!(align_of::<KernelLogPage>() == 4096);
    assert!(size_of::<CpuTelemetry>() == 64);
    assert!(align_of::<CpuTelemetry>() == 64);
    assert!(size_of::<SystemTelemetryPage>() == 4096);
    assert!(align_of::<SystemTelemetryPage>() == 4096);
};
