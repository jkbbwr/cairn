use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cairn_abi::{
    KMSG_SLOTS, KernelLogPage, MAX_TELEMETRY_CPUS, Sqe, SystemTelemetryPage, iommu_kind,
    kmsg_level, kmsg_subsys, opcode, pci_query,
};

use crate::error::{Error, Result};
use crate::rt::try_with_runtime;

const MAX_PCI_DEVICES: u32 = 32;

/// One decoded kernel log (`kmsg`) record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsgEntry {
    pub timestamp_ns: u64,
    pub level: u8,
    pub subsys: u8,
    pub message: String,
}

impl KmsgEntry {
    /// Subsystem label (e.g. `"BOOT"`, `"HW"`, `"SMP"`, `"IOMMU"`).
    #[inline]
    pub const fn subsys_name(&self) -> &'static str {
        kmsg_subsys_name(self.subsys)
    }

    /// True if this entry is a warning, error, or fault.
    #[inline]
    pub const fn is_severe(&self) -> bool {
        matches!(
            self.level,
            kmsg_level::WARN | kmsg_level::ERROR | kmsg_level::FAULT
        )
    }
}

/// Snapshot of Ring-0's lock-free `KernelLogPage` ring buffer.
#[derive(Clone, Debug, Default)]
pub struct KmsgSnapshot {
    pub entries: Vec<KmsgEntry>,
    pub dropped: u64,
}

/// Map a `kmsg_subsys::*` code to its short display label.
pub const fn kmsg_subsys_name(subsys: u8) -> &'static str {
    match subsys {
        kmsg_subsys::BOOT => "BOOT",
        kmsg_subsys::HW => "HW",
        kmsg_subsys::SMP => "SMP",
        kmsg_subsys::IOMMU => "IOMMU",
        kmsg_subsys::SCHED => "SCHED",
        kmsg_subsys::FAULT => "FAULT",
        kmsg_subsys::IRQ => "IRQ",
        _ => "KERN",
    }
}

/// Parse a case-insensitive subsystem filter name (`BOOT`, `HW`, `SMP`, `IOMMU`, `SCHED`, `FAULT`, `IRQ`).
pub fn parse_kmsg_subsys(name: &str) -> Option<u8> {
    if name.eq_ignore_ascii_case("BOOT") {
        Some(kmsg_subsys::BOOT)
    } else if name.eq_ignore_ascii_case("HW") {
        Some(kmsg_subsys::HW)
    } else if name.eq_ignore_ascii_case("SMP") {
        Some(kmsg_subsys::SMP)
    } else if name.eq_ignore_ascii_case("IOMMU") {
        Some(kmsg_subsys::IOMMU)
    } else if name.eq_ignore_ascii_case("SCHED") {
        Some(kmsg_subsys::SCHED)
    } else if name.eq_ignore_ascii_case("FAULT") {
        Some(kmsg_subsys::FAULT)
    } else if name.eq_ignore_ascii_case("IRQ") {
        Some(kmsg_subsys::IRQ)
    } else {
        None
    }
}

/// Lazily map Ring-0's read-only `KernelLogPage` and read a snapshot of all buffered entries.
pub fn kmsg() -> Result<KmsgSnapshot> {
    try_with_runtime(|rt| {
        let kmsg_va = rt.kmsg_map_va;
        if !rt.kmsg_mapped {
            let ud = rt.alloc_ud();
            let cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_KMSG_MAP,
                    user_data: ud,
                    args: [kmsg_va, 0, 0, 0],
                    ..Sqe::default()
                })
                .map_err(Error::Errno)?;
            if cqe.result < 0 {
                return Err(Error::Errno(cqe.result));
            }
            rt.kmsg_mapped = true;
        }
        // SAFETY: `OP_KMSG_MAP` mapped a valid read-only `KernelLogPage` at `kmsg_va`.
        let page = unsafe { &*(kmsg_va as *const KernelLogPage) };
        let mut entries = Vec::with_capacity(KMSG_SLOTS);
        let mut dropped_total = 0u64;
        let mut cursor = 0u64;
        while let Some((item, dropped)) = page.read_next(&mut cursor) {
            dropped_total = dropped_total.saturating_add(dropped);
            entries.push(KmsgEntry {
                timestamp_ns: item.timestamp_ns,
                level: item.level,
                subsys: item.subsys,
                message: String::from(item.as_str()),
            });
        }
        Ok(KmsgSnapshot {
            entries,
            dropped: dropped_total,
        })
    })
}

/// Per-CPU counters from Ring-0's `SystemTelemetryPage`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuStat {
    pub cpu_id: u32,
    pub online: bool,
    pub role: u32,
    pub current_domain_id: u32,
    pub user_ticks: u64,
    pub kernel_ticks: u64,
    pub sqpoll_ticks: u64,
    pub idle_ticks: u64,
}

/// Atomic snapshot of Ring-0's live `SystemTelemetryPage`.
#[derive(Clone, Debug, Default)]
pub struct SystemTelemetry {
    pub online_cpus: u32,
    pub iommu_kind: u32,
    pub iommu_domains: u32,
    pub active_rings: u32,
    pub active_domains: u32,
    pub active_vcores: u32,
    pub running_vcores: u32,
    pub total_frames: u64,
    pub free_frames: u64,
    pub slab_frames: u64,
    pub qsbr_epoch: u64,
    pub qsbr_quarantined: u64,
    pub sqpoll_total_ops: u64,
    pub trap_total_count: u64,
    pub uptime_ns: u64,
    pub cpus: Vec<CpuStat>,
}

/// Lazily map Ring-0's read-only `SystemTelemetryPage` and capture a live snapshot.
pub fn telemetry() -> Result<SystemTelemetry> {
    try_with_runtime(|rt| {
        let telem_va = rt.telem_map_va;
        if !rt.telem_mapped {
            let ud = rt.alloc_ud();
            let cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_SYS_TELEMETRY_MAP,
                    user_data: ud,
                    args: [telem_va, 0, 0, 0],
                    ..Sqe::default()
                })
                .map_err(Error::Errno)?;
            if cqe.result < 0 {
                return Err(Error::Errno(cqe.result));
            }
            rt.telem_mapped = true;
        }
        // SAFETY: `OP_SYS_TELEMETRY_MAP` mapped a valid read-only `SystemTelemetryPage` at `telem_va`.
        let page = unsafe { &*(telem_va as *const SystemTelemetryPage) };
        let online_cpus = page.online_cpus.load(Ordering::Acquire);
        let cpu_count = (online_cpus as usize).clamp(1, MAX_TELEMETRY_CPUS);
        let mut cpus = Vec::with_capacity(cpu_count);
        for i in 0..cpu_count {
            let c = &page.cpus[i];
            cpus.push(CpuStat {
                cpu_id: i as u32,
                online: c.online.load(Ordering::Acquire) != 0,
                role: c.role.load(Ordering::Acquire),
                current_domain_id: c.current_domain_id.load(Ordering::Acquire),
                user_ticks: c.user_ticks.load(Ordering::Acquire),
                kernel_ticks: c.kernel_ticks.load(Ordering::Acquire),
                sqpoll_ticks: c.sqpoll_ticks.load(Ordering::Acquire),
                idle_ticks: c.idle_ticks.load(Ordering::Acquire),
            });
        }
        Ok(SystemTelemetry {
            online_cpus,
            iommu_kind: page.iommu_kind.load(Ordering::Acquire),
            iommu_domains: page.iommu_domains.load(Ordering::Acquire),
            active_rings: page.active_rings.load(Ordering::Acquire),
            active_domains: page.active_domains.load(Ordering::Acquire),
            active_vcores: page.active_vcores.load(Ordering::Acquire),
            running_vcores: page.running_vcores.load(Ordering::Acquire),
            total_frames: page.total_frames.load(Ordering::Acquire),
            free_frames: page.free_frames.load(Ordering::Acquire),
            slab_frames: page.slab_frames.load(Ordering::Acquire),
            qsbr_epoch: page.qsbr_epoch.load(Ordering::Acquire),
            qsbr_quarantined: page.qsbr_quarantined.load(Ordering::Acquire),
            sqpoll_total_ops: page.sqpoll_total_ops.load(Ordering::Acquire),
            trap_total_count: page.trap_total_count.load(Ordering::Acquire),
            uptime_ns: page.uptime_ns.load(Ordering::Acquire),
            cpus,
        })
    })
}

/// Return the kernel-detected CPU hardware capability bitmask (`cairn_abi::hwcap::*`)
/// from the read-only Clock vDSO page, or `0` if unavailable.
#[inline]
pub fn hwcap() -> u64 {
    crate::rt::clock_vdso_hwcap()
}

/// Return the active hardware IOMMU backend identifier (`cairn_abi::iommu_kind::*`).
pub fn iommu_backend() -> Result<u32> {
    try_with_runtime(|rt| {
        let (_, iommu, _) = rt.sys_info_clock()?;
        Ok(iommu)
    })
}

/// Human-readable name for a `cairn_abi::iommu_kind::*` value.
pub const fn iommu_kind_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "ARM SMMUv3",
        iommu_kind::INTEL_VTD => "Intel VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V IOMMU",
        iommu_kind::IDENTITY_FALLBACK => "Identity Fallback",
        _ => "Unknown IOMMU",
    }
}

/// Decoded PCIe Base Address Register (BAR) entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciBarInfo {
    pub base: u64,
    pub size: u64,
    pub flags: u32,
}

/// Decoded VirtIO modern PCI capability (`cfg_type` 1..=4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioCapInfo {
    pub present: bool,
    pub bar: u8,
    pub offset: u32,
    pub notify_mult: u64,
}

/// Decoded PCIe device discovered via `OP_PCI_ENUM_INFO`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PciDeviceInfo {
    pub idx: u32,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub irq_line: u8,
    pub bars: [PciBarInfo; 6],
    pub has_virtio_caps: bool,
    pub virtio_caps: [VirtioCapInfo; 4],
}

impl PciDeviceInfo {
    /// Short human-readable PCI class label (`Stor`, `Eth`, `IOMMU`, `Brdg`, ...).
    pub const fn class_short(&self) -> &'static str {
        pci_class_short(self.class, self.subclass)
    }
}

/// Short human-readable label for a `(class, subclass)` pair.
pub const fn pci_class_short(class: u8, subclass: u8) -> &'static str {
    match (class, subclass) {
        (0x01, 0x00) => "SCSI",
        (0x01, 0x01) => "IDE",
        (0x01, 0x06) => "SATA",
        (0x01, 0x08) => "NVMe",
        (0x01, _) => "Stor",
        (0x02, 0x00) => "Eth",
        (0x02, _) => "Net",
        (0x03, _) => "Disp",
        (0x06, 0x00) => "Host",
        (0x06, 0x04) => "Brdg",
        (0x06, _) => "Brdg",
        (0x08, 0x06) => "IOMMU",
        (0x0c, 0x03) => "USB",
        _ => "Dev",
    }
}

/// Enumerate all PCIe devices visible to Ring-0 (`0..32`) with BAR and VirtIO cap metadata.
pub fn pci_devices() -> Result<Vec<PciDeviceInfo>> {
    try_with_runtime(|rt| {
        let mut devs = Vec::new();
        for dev_idx in 0..MAX_PCI_DEVICES {
            let ud = rt.alloc_ud();
            let Ok(id_cqe) = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_PCI_ENUM_INFO,
                user_data: ud,
                args: [dev_idx as u64, pci_query::IDENTITY, 0, 0],
                ..Sqe::default()
            }) else {
                break;
            };
            if id_cqe.result < 0 {
                break;
            }
            let packed_vd = id_cqe.result as u64;
            let bdf_irq = id_cqe.aux32;
            let class_packed = id_cqe.aux64;
            let mut entry = PciDeviceInfo {
                idx: dev_idx,
                bus: ((bdf_irq >> 16) & 0xFF) as u8,
                dev: ((bdf_irq >> 11) & 0x1F) as u8,
                func: ((bdf_irq >> 8) & 0x07) as u8,
                vendor_id: ((packed_vd >> 16) & 0xFFFF) as u16,
                device_id: (packed_vd & 0xFFFF) as u16,
                class: ((class_packed >> 16) & 0xFF) as u8,
                subclass: ((class_packed >> 8) & 0xFF) as u8,
                prog_if: (class_packed & 0xFF) as u8,
                irq_line: (bdf_irq & 0xFF) as u8,
                bars: [PciBarInfo::default(); 6],
                has_virtio_caps: false,
                virtio_caps: [VirtioCapInfo::default(); 4],
            };

            for bar_idx in 0..6u64 {
                let ud = rt.alloc_ud();
                if let Ok(cqe) = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_PCI_ENUM_INFO,
                    user_data: ud,
                    args: [dev_idx as u64, pci_query::BAR_INFO, bar_idx, 0],
                    ..Sqe::default()
                }) && cqe.result >= 0
                {
                    entry.bars[bar_idx as usize] = PciBarInfo {
                        base: cqe.aux64,
                        size: cqe.result as u64,
                        flags: cqe.aux32,
                    };
                }
            }

            for cfg_type in 1..=4u64 {
                let ud = rt.alloc_ud();
                if let Ok(cqe) = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_PCI_ENUM_INFO,
                    user_data: ud,
                    args: [dev_idx as u64, pci_query::VIRTIO_CAP, cfg_type, 0],
                    ..Sqe::default()
                }) && cqe.result >= 0
                {
                    if cfg_type == 1 {
                        entry.has_virtio_caps = true;
                    }
                    entry.virtio_caps[(cfg_type - 1) as usize] = VirtioCapInfo {
                        present: true,
                        bar: cqe.result as u8,
                        offset: cqe.aux32,
                        notify_mult: cqe.aux64,
                    };
                }
            }

            devs.push(entry);
        }
        Ok(devs)
    })
}

/// Snapshot of one supervisor-tracked domain returned by [`domains`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainInfo {
    pub alias: String,
    pub cap_id: cairn_abi::CapId,
    pub domain_id: u32,
    pub trust_tier: cairn_abi::TrustTier,
    pub state: i64,
    pub ring_enters: u64,
    pub sqes_processed: u64,
    pub faults_inline: u64,
    pub faults_pager: u64,
    pub quota_used: u64,
    pub quota_limit: u64,
    pub tap_active: bool,
}

/// Query active supervisor-tracked domains via `cairn.proc.v1` (`PROC_OP_LIST_DOMAINS`).
pub fn domains() -> Result<Vec<DomainInfo>> {
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let mut buf = [cairn_svc::proc::ProcDomainRecord::default(); 32];
        let count = proc.list_domains(&mut rt.sys, &mut buf)?;
        let mut out = Vec::with_capacity(count);
        for rec in &buf[..count] {
            let tier = match rec.trust_tier {
                0 => cairn_abi::TrustTier::Kernel,
                1 => cairn_abi::TrustTier::System,
                2 => cairn_abi::TrustTier::User,
                _ => cairn_abi::TrustTier::Untrusted,
            };
            out.push(DomainInfo {
                alias: String::from(rec.alias_str()),
                cap_id: cairn_abi::CapId(rec.cap_id),
                domain_id: rec.domain_id,
                trust_tier: tier,
                state: rec.state as i64,
                ring_enters: rec.ring_enters,
                sqes_processed: rec.sqes_processed,
                faults_inline: rec.faults_inline,
                faults_pager: rec.faults_pager,
                quota_used: rec.quota_used,
                quota_limit: rec.quota_limit,
                tap_active: rec.tap_active != 0,
            });
        }
        Ok(out)
    })
}

/// Request the supervisor to revoke a tracked domain capability (`PROC_OP_REVOKE_DOMAIN`).
/// Returns the number of CDT nodes torn down on success.
pub fn revoke_domain(cap_id: cairn_abi::CapId) -> Result<u64> {
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        Ok(proc.revoke_domain(&mut rt.sys, cap_id)?)
    })
}

/// Request a clean OS power-off (`proc_op::SHUTDOWN`; requires `sys` capability).
pub fn shutdown(exit_code: u32) -> Result<()> {
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        Ok(proc.shutdown(&mut rt.sys, exit_code)?)
    })
}
