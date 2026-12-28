//! VirtIO-PCI 1.0 modern transport, PCIe device discovery, BAR MMIO mapping,
//! and native hardware IOMMU DMA attachment/teardown (`VirtioPciTransport`).

use core::hint::spin_loop;
use core::ptr;

use cairn_abi::{errno, iommu_kind, opcode, pci_query};
use cairn_rt::{CapId, Sqe, SystemRing};

use crate::queue::{SplitVirtqueue, dma_mb};

/// Virtual address stride per PCI BAR slot mapped via `OP_PCI_BAR_MAP`.
pub const BAR_MAP_STRIDE: u64 = 0x0000_0000_0010_0000;

/// Maximum PCIe device slots scanned via `OP_PCI_ENUM_INFO`.
pub const MAX_PCI_DEVICES: u64 = 32;

/// VirtIO PCI vendor ID (`0x1AF4`).
pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;

/// Transitional VirtIO-Net PCI device ID.
pub const VIRTIO_DEV_NET_TRANSITIONAL: u16 = 0x1000;
/// Modern VirtIO-Net PCI device ID.
pub const VIRTIO_DEV_NET_MODERN: u16 = 0x1041;

/// Transitional VirtIO-Blk PCI device ID.
pub const VIRTIO_DEV_BLK_TRANSITIONAL: u16 = 0x1001;
/// Modern VirtIO-Blk PCI device ID.
pub const VIRTIO_DEV_BLK_MODERN: u16 = 0x1042;

/// Transitional VirtIO-RNG PCI device ID.
pub const VIRTIO_DEV_RNG_TRANSITIONAL: u16 = 0x1005;
/// Modern VirtIO-RNG PCI device ID.
pub const VIRTIO_DEV_RNG_MODERN: u16 = 0x1044;

/// VirtIO-PCI capability type: common configuration structure.
pub const VIRTIO_PCI_CAP_COMMON_CFG: u64 = 1;
/// VirtIO-PCI capability type: queue notification area.
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u64 = 2;
/// VirtIO-PCI capability type: ISR status register.
pub const VIRTIO_PCI_CAP_ISR_CFG: u64 = 3;
/// VirtIO-PCI capability type: device-specific configuration structure.
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u64 = 4;

// `virtio_pci_common_cfg` byte offsets (VirtIO 1.2 §4.1.4.3).
pub const COMMON_DEVICE_FEATURE_SELECT: usize = 0x00;
pub const COMMON_DEVICE_FEATURE: usize = 0x04;
pub const COMMON_DRIVER_FEATURE_SELECT: usize = 0x08;
pub const COMMON_DRIVER_FEATURE: usize = 0x0C;
pub const COMMON_DEVICE_STATUS: usize = 0x14;
pub const COMMON_QUEUE_SELECT: usize = 0x16;
pub const COMMON_QUEUE_SIZE: usize = 0x18;
pub const COMMON_QUEUE_ENABLE: usize = 0x1C;
pub const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1E;
pub const COMMON_QUEUE_DESC_LO: usize = 0x20;
pub const COMMON_QUEUE_DESC_HI: usize = 0x24;
pub const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
pub const COMMON_QUEUE_DRIVER_HI: usize = 0x2C;
pub const COMMON_QUEUE_DEVICE_LO: usize = 0x30;
pub const COMMON_QUEUE_DEVICE_HI: usize = 0x34;

// VirtIO device status bits (VirtIO 1.2 §2.1).
pub const STATUS_ACKNOWLEDGE: u8 = 1 << 0;
pub const STATUS_DRIVER: u8 = 1 << 1;
pub const STATUS_DRIVER_OK: u8 = 1 << 2;
pub const STATUS_FEATURES_OK: u8 = 1 << 3;

// Feature word 1 bits (feature bits 32..63).
/// VirtIO 1.0+ compliance (`VIRTIO_F_VERSION_1`, bit 32).
pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
/// Device requires platform/IOMMU DMA translation (`VIRTIO_F_ACCESS_PLATFORM`, bit 33).
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

// VirtIO-Net device feature bits (word 0, VirtIO 1.2 §5.1.3).
/// Device handles packets with partial checksum (`VIRTIO_NET_F_CSUM`, bit 0).
pub const VIRTIO_NET_F_CSUM: u32 = 1 << 0;
/// Device has given MAC address (`VIRTIO_NET_F_MAC`, bit 5).
pub const VIRTIO_NET_F_MAC: u32 = 1 << 5;
/// Configuration `status` field is available (`VIRTIO_NET_F_STATUS`, bit 16).
pub const VIRTIO_NET_F_STATUS: u32 = 1 << 16;
/// Control channel virtqueue is available (`VIRTIO_NET_F_CTRL_VQ`, bit 17).
pub const VIRTIO_NET_F_CTRL_VQ: u32 = 1 << 17;
/// Device supports multiqueue with automatic receive steering (`VIRTIO_NET_F_MQ`, bit 22).
pub const VIRTIO_NET_F_MQ: u32 = 1 << 22;

// VirtIO-Net device-specific PCI configuration offsets (VirtIO 1.2 §5.1.4).
/// 6-byte hardware MAC address (`mac[6]`).
pub const VIRTIO_NET_CFG_MAC_OFF: usize = 0x00;
/// 2-byte link status (`status`, le16).
pub const VIRTIO_NET_CFG_STATUS_OFF: usize = 0x06;
/// 2-byte maximum number of RX/TX virtqueue pairs (`max_virtqueue_pairs`, le16).
pub const VIRTIO_NET_CFG_MAX_VQ_PAIRS_OFF: usize = 0x08;

// VirtIO-Net control virtqueue command classes, commands, and status codes (VirtIO 1.2 §5.1.6.5).
/// Control virtqueue acknowledgment: command succeeded (`VIRTIO_NET_OK`).
pub const VIRTIO_NET_OK: u8 = 0;
/// Control virtqueue acknowledgment: command failed (`VIRTIO_NET_ERR`).
pub const VIRTIO_NET_ERR: u8 = 1;
/// Control virtqueue class for multiqueue receive steering (`VIRTIO_NET_CTRL_MQ`).
pub const VIRTIO_NET_CTRL_MQ: u8 = 4;
/// Control virtqueue command to configure active RX/TX queue pairs (`VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET`).
pub const VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET: u8 = 0;
/// Minimum valid virtqueue pair count for `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET`.
pub const VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN: u16 = 1;
/// Maximum valid virtqueue pair count for `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET`.
pub const VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX: u16 = 0x8000;

/// VirtIO-Net control virtqueue command header (`virtio_net_ctrl_hdr`, VirtIO 1.2 §5.1.6.5).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetCtrlHdr {
    pub class: u8,
    pub cmd: u8,
}

/// VirtIO-Net multiqueue pair-count command payload (`virtio_net_ctrl_mq`, VirtIO 1.2 §5.1.6.5.5).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetCtrlMq {
    /// Little-endian number of active RX/TX virtqueue pairs (`1..=max_virtqueue_pairs`).
    pub virtqueue_pairs: u16,
}

impl VirtioNetCtrlMq {
    /// Constructs a little-endian wire payload for `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET`.
    #[inline]
    pub const fn new(virtqueue_pairs: u16) -> Self {
        Self {
            virtqueue_pairs: virtqueue_pairs.to_le(),
        }
    }

    /// Returns the host-endian virtqueue pair count.
    #[inline]
    pub const fn pairs(self) -> u16 {
        u16::from_le(self.virtqueue_pairs)
    }
}

/// Returns the VirtIO-Net RX virtqueue index for zero-based queue pair `qpair` (`2 * qpair`).
///
/// Per VirtIO 1.2 §5.1.2: `receiveq1 = 0`, `receiveq2 = 2`, ..., `receiveqN = 2 * (N - 1)`.
#[inline]
pub const fn virtio_net_rx_queue_idx(qpair: usize) -> u16 {
    (qpair * 2) as u16
}

/// Returns the VirtIO-Net TX virtqueue index for zero-based queue pair `qpair` (`2 * qpair + 1`).
///
/// Per VirtIO 1.2 §5.1.2: `transmitq1 = 1`, `transmitq2 = 3`, ..., `transmitqN = 2 * (N - 1) + 1`.
#[inline]
pub const fn virtio_net_tx_queue_idx(qpair: usize) -> u16 {
    (qpair * 2 + 1) as u16
}

/// Returns the VirtIO-Net `controlq` virtqueue index (VirtIO 1.2 §5.1.2).
///
/// When `VIRTIO_NET_F_MQ` is negotiated (`has_mq == true`), `controlq` is located at
/// `2 * max_virtqueue_pairs` (with `N >= 1`). When `VIRTIO_NET_F_MQ` is not negotiated
/// (single-queue device with `VIRTIO_NET_F_CTRL_VQ`), `controlq` is at index `2`.
#[inline]
pub const fn virtio_net_ctrl_queue_idx(max_virtqueue_pairs: u16, has_mq: bool) -> u16 {
    if has_mq && max_virtqueue_pairs > 1 {
        max_virtqueue_pairs.saturating_mul(2)
    } else {
        2
    }
}

const _: () = {
    assert!(core::mem::size_of::<VirtioNetCtrlHdr>() == 2);
    assert!(core::mem::size_of::<VirtioNetCtrlMq>() == 2);
};

/// Maximum poll iterations waiting for `device_status == 0` during reset.
pub const MAX_RESET_SPINS: usize = 1_000_000;

/// Parsed VirtIO-PCI vendor capability location within a PCI BAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioCapLoc {
    /// PCI BAR index (`0..6`).
    pub bar: u8,
    /// Byte offset inside the BAR.
    pub offset: u32,
    /// `notify_off_multiplier` (meaningful for `VIRTIO_PCI_CAP_NOTIFY_CFG`).
    pub notify_mult: u32,
}

impl VirtioCapLoc {
    /// Parses a `VirtioCapLoc` from an `OP_PCI_ENUM_INFO` (`pci_query::VIRTIO_CAP`) CQE.
    #[inline]
    pub const fn from_cqe_fields(result: i64, aux32: u32, aux64: u64) -> Option<Self> {
        if result < 0 || result >= 6 {
            return None;
        }
        Some(Self {
            bar: result as u8,
            offset: aux32,
            notify_mult: aux64 as u32,
        })
    }

    /// Computes the mapped virtual address for this capability given `bar_map_base_va`.
    #[inline]
    pub const fn mapped_va(self, bar_map_base_va: u64) -> Option<u64> {
        if self.bar >= 6 {
            return None;
        }
        let Some(bar_va) = bar_map_base_va.checked_add((self.bar as u64) * BAR_MAP_STRIDE) else {
            return None;
        };
        bar_va.checked_add(self.offset as u64)
    }
}

/// Set of VirtIO-PCI 1.0 modern capabilities discovered for a single PCIe device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioPciCaps {
    pub common: VirtioCapLoc,
    pub notify: VirtioCapLoc,
    pub isr: Option<VirtioCapLoc>,
    pub device: Option<VirtioCapLoc>,
}

/// Controls whether `VIRTIO_PCI_CAP_DEVICE_CFG` is queried and required during probing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceCfgMode {
    /// Do not query `VIRTIO_PCI_CAP_DEVICE_CFG` (e.g. VirtIO-RNG).
    None,
    /// Query `VIRTIO_PCI_CAP_DEVICE_CFG` and map its BAR if present (e.g. VirtIO-Net).
    Optional,
    /// Require `VIRTIO_PCI_CAP_DEVICE_CFG` to be present (e.g. VirtIO-Blk).
    Required,
}

/// Configuration passed to [`VirtioPciTransport::probe_and_attach`].
#[derive(Clone, Copy, Debug)]
pub struct ProbeConfig {
    /// Transitional VirtIO PCI device ID (`0x1000..=0x103F`).
    pub transitional_id: u16,
    /// Modern VirtIO PCI device ID (`0x1040..=0x107F`).
    pub modern_id: u16,
    /// Zero-based ordinal among matching VirtIO devices (`0` = first).
    pub ordinal: usize,
    /// Base virtual address for BAR mappings (each BAR `b` maps at `base + b * BAR_MAP_STRIDE`).
    pub bar_map_base_va: u64,
    /// User virtual address of the page-aligned DMA buffer.
    pub dma_user_va: u64,
    /// Non-identity IOVA programmed into the hardware IOMMU for the DMA buffer.
    pub dma_iova: u64,
    /// Size of the contiguous DMA buffer in bytes.
    pub dma_len: u64,
    /// Whether device-specific configuration BAR capability is queried/required.
    pub device_cfg: DeviceCfgMode,
    /// When `true`, requires a native hardware IOMMU backend (`ARM_SMMUV3..=RISCV_IOMMU`).
    /// When `false`, also permits `IDENTITY_FALLBACK` (`0`).
    pub require_hw_iommu: bool,
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

/// Returns `true` if a packed PCI identity `(vendor << 16) | device` matches VirtIO vendor
/// `0x1AF4` and either `transitional_id` or `modern_id`.
#[inline]
pub const fn is_virtio_device_identity(
    packed: u64,
    transitional_id: u16,
    modern_id: u16,
) -> bool {
    let vendor = ((packed >> 16) & 0xFFFF) as u16;
    let device = (packed & 0xFFFF) as u16;
    vendor == VIRTIO_VENDOR_ID && (device == transitional_id || device == modern_id)
}

/// Counts PCIe devices matching `(VIRTIO_VENDOR_ID, transitional_id | modern_id)` across
/// device indices `0..MAX_PCI_DEVICES`.
pub fn count_virtio_pci_devices(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    transitional_id: u16,
    modern_id: u16,
) -> usize {
    let mut count = 0usize;
    for dev_idx in 0..MAX_PCI_DEVICES {
        let Ok(cqe) = sys.submit_sync(Sqe {
            opcode: opcode::OP_PCI_ENUM_INFO,
            user_data: bump_ud(next_ud),
            args: [dev_idx, pci_query::IDENTITY, 0, 0],
            ..Sqe::default()
        }) else {
            break;
        };
        if cqe.result < 0 {
            break;
        }
        if is_virtio_device_identity(cqe.result as u64, transitional_id, modern_id) {
            count += 1;
        }
    }
    count
}

/// Finds the `ordinal`-th PCIe device matching `(VIRTIO_VENDOR_ID, transitional_id | modern_id)`
/// and returns its PCIe device index.
pub fn find_virtio_pci_device(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    transitional_id: u16,
    modern_id: u16,
    ordinal: usize,
) -> Result<u64, i64> {
    let mut seen: usize = 0;
    for dev_idx in 0..MAX_PCI_DEVICES {
        let cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_PCI_ENUM_INFO,
            user_data: bump_ud(next_ud),
            args: [dev_idx, pci_query::IDENTITY, 0, 0],
            ..Sqe::default()
        })?;
        if cqe.result == errno::ERR_INVAL {
            break;
        }
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if is_virtio_device_identity(cqe.result as u64, transitional_id, modern_id) {
            if seen == ordinal {
                return Ok(dev_idx);
            }
            seen += 1;
        }
    }
    Err(errno::ERR_INVAL)
}

fn query_virtio_cap(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dev_idx: u64,
    cfg_type: u64,
) -> Option<VirtioCapLoc> {
    let cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_PCI_ENUM_INFO,
            user_data: bump_ud(next_ud),
            args: [dev_idx, pci_query::VIRTIO_CAP, cfg_type, 0],
            ..Sqe::default()
        })
        .ok()?;
    VirtioCapLoc::from_cqe_fields(cqe.result, cqe.aux32, cqe.aux64)
}

/// Queries VirtIO-PCI 1.0 modern capabilities (`COMMON`, `NOTIFY`, `ISR`, and optionally `DEVICE`).
pub fn query_virtio_caps(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dev_idx: u64,
    device_cfg_mode: DeviceCfgMode,
) -> Result<VirtioPciCaps, i64> {
    let common = query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_COMMON_CFG)
        .ok_or(errno::ERR_INVAL)?;
    let notify = query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_NOTIFY_CFG)
        .ok_or(errno::ERR_INVAL)?;
    let isr = query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_ISR_CFG);
    let device = match device_cfg_mode {
        DeviceCfgMode::None => None,
        DeviceCfgMode::Optional => {
            query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_DEVICE_CFG)
        }
        DeviceCfgMode::Required => Some(
            query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_DEVICE_CFG)
                .ok_or(errno::ERR_INVAL)?,
        ),
    };
    Ok(VirtioPciCaps {
        common,
        notify,
        isr,
        device,
    })
}

fn ensure_bar_mapped(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dev_idx: u64,
    bar: u8,
    bar_map_base_va: u64,
    mapped: &mut [bool; 6],
) -> Result<(), i64> {
    let idx = bar as usize;
    if idx >= 6 {
        return Err(errno::ERR_INVAL);
    }
    if mapped[idx] {
        return Ok(());
    }
    let dst_va = bar_map_base_va
        .checked_add((bar as u64) * BAR_MAP_STRIDE)
        .ok_or(errno::ERR_OVERFLOW)?;
    let cqe = sys.submit_sync(Sqe {
        opcode: opcode::OP_PCI_BAR_MAP,
        user_data: bump_ud(next_ud),
        args: [dev_idx, bar as u64, dst_va, 0],
        ..Sqe::default()
    })?;
    if cqe.result < 0 {
        return Err(cqe.result);
    }
    mapped[idx] = true;
    Ok(())
}

#[inline]
unsafe fn mmio_read8(base: *const u8, off: usize) -> u8 {
    unsafe { ptr::read_volatile(base.add(off)) }
}

#[inline]
unsafe fn mmio_write8(base: *mut u8, off: usize, val: u8) {
    unsafe { ptr::write_volatile(base.add(off), val) }
}

#[inline]
unsafe fn mmio_read16(base: *const u8, off: usize) -> u16 {
    unsafe { ptr::read_volatile(base.add(off) as *const u16) }
}

#[inline]
unsafe fn mmio_write16(base: *mut u8, off: usize, val: u16) {
    unsafe { ptr::write_volatile(base.add(off) as *mut u16, val) }
}

#[inline]
unsafe fn mmio_read32(base: *const u8, off: usize) -> u32 {
    unsafe { ptr::read_volatile(base.add(off) as *const u32) }
}

#[inline]
unsafe fn mmio_write32(base: *mut u8, off: usize, val: u32) {
    unsafe { ptr::write_volatile(base.add(off) as *mut u32, val) }
}

#[inline]
unsafe fn mmio_write64_split(base: *mut u8, off_lo: usize, off_hi: usize, val: u64) {
    unsafe {
        mmio_write32(base, off_lo, val as u32);
        mmio_write32(base, off_hi, (val >> 32) as u32);
    }
}

/// VirtIO-PCI 1.0 modern transport owning mapped BAR registers and an IOMMU-isolated DMA buffer.
pub struct VirtioPciTransport {
    pci_dev_idx: u32,
    irq_line: u8,
    iommu_cap: CapId,
    iommu_kind: u32,
    common_cfg: *mut u8,
    notify_base: *mut u8,
    notify_mult: u32,
    isr_cfg: Option<*const u8>,
    device_cfg: Option<*const u8>,
    dma_va: *mut u8,
    dma_iova: u64,
    dma_len: u64,
}

impl VirtioPciTransport {
    /// Discovers the matching VirtIO-PCI 1.0 device, maps its BARs, creates and attaches a
    /// hardware `IommuDomain`, maps the DMA buffer (`dma_user_va` -> `dma_iova`), and zeroes
    /// the DMA buffer.
    pub fn probe_and_attach(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        cfg: ProbeConfig,
    ) -> Result<Self, i64> {
        if cfg.bar_map_base_va == 0
            || cfg.dma_user_va == 0
            || cfg.dma_iova == 0
            || cfg.dma_len == 0
        {
            return Err(errno::ERR_INVAL);
        }

        // Step 1: Discover PCIe device, read its platform IRQ line, and query VirtIO caps.
        let dev_idx = find_virtio_pci_device(
            sys,
            next_ud,
            cfg.transitional_id,
            cfg.modern_id,
            cfg.ordinal,
        )?;
        let irq_line = sys
            .submit_sync(Sqe {
                opcode: opcode::OP_PCI_ENUM_INFO,
                user_data: bump_ud(next_ud),
                args: [dev_idx, pci_query::IDENTITY, 0, 0],
                ..Sqe::default()
            })
            .ok()
            .filter(|c| c.result >= 0)
            .map(|c| (c.aux32 & 0xFF) as u8)
            .unwrap_or(0);
        let caps = query_virtio_caps(sys, next_ud, dev_idx, cfg.device_cfg)?;

        // Step 2: Map required BARs via OP_PCI_BAR_MAP.
        let mut bar_mapped = [false; 6];
        ensure_bar_mapped(
            sys,
            next_ud,
            dev_idx,
            caps.common.bar,
            cfg.bar_map_base_va,
            &mut bar_mapped,
        )?;
        ensure_bar_mapped(
            sys,
            next_ud,
            dev_idx,
            caps.notify.bar,
            cfg.bar_map_base_va,
            &mut bar_mapped,
        )?;
        if let Some(dev_cap) = caps.device {
            ensure_bar_mapped(
                sys,
                next_ud,
                dev_idx,
                dev_cap.bar,
                cfg.bar_map_base_va,
                &mut bar_mapped,
            )?;
        }
        if let Some(isr) = caps.isr {
            ensure_bar_mapped(
                sys,
                next_ud,
                dev_idx,
                isr.bar,
                cfg.bar_map_base_va,
                &mut bar_mapped,
            )?;
        }

        let common_cfg = caps
            .common
            .mapped_va(cfg.bar_map_base_va)
            .ok_or(errno::ERR_OVERFLOW)? as *mut u8;
        let notify_base = caps
            .notify
            .mapped_va(cfg.bar_map_base_va)
            .ok_or(errno::ERR_OVERFLOW)? as *mut u8;
        let isr_cfg = match caps.isr {
            Some(cap) => Some(
                cap.mapped_va(cfg.bar_map_base_va)
                    .ok_or(errno::ERR_OVERFLOW)? as *const u8,
            ),
            None => None,
        };
        let device_cfg = match caps.device {
            Some(cap) => Some(
                cap.mapped_va(cfg.bar_map_base_va)
                    .ok_or(errno::ERR_OVERFLOW)? as *const u8,
            ),
            None => None,
        };

        // Step 3: Create and attach an IommuDomain.
        let iommu_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_IOMMU_DOMAIN_CREATE,
            user_data: bump_ud(next_ud),
            args: [dev_idx, 0, 0, 0],
            ..Sqe::default()
        })?;
        if iommu_cqe.result < 0 {
            return Err(iommu_cqe.result);
        }
        let iommu_cap = CapId(iommu_cqe.result as u32);
        let kind = iommu_cqe.aux32;
        let kind_ok = if cfg.require_hw_iommu {
            kind >= iommu_kind::ARM_SMMUV3 && kind <= iommu_kind::RISCV_IOMMU
        } else {
            kind <= iommu_kind::RISCV_IOMMU
        };
        if !kind_ok {
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: iommu_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            });
            return Err(errno::ERR_INVAL);
        }

        // Step 4: Map user DMA memory (`dma_user_va` -> `dma_iova`, writable).
        let map_cqe = match sys.submit_sync(Sqe {
            opcode: opcode::OP_IOMMU_MAP,
            cap_or_grant: iommu_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [cfg.dma_iova, cfg.dma_user_va, cfg.dma_len, 1],
            ..Sqe::default()
        }) {
            Ok(cqe) => cqe,
            Err(e) => {
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_CLOSE,
                    cap_or_grant: iommu_cap.raw(),
                    user_data: bump_ud(next_ud),
                    ..Sqe::default()
                });
                return Err(e);
            }
        };
        if map_cqe.result < 0 {
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: iommu_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            });
            return Err(map_cqe.result);
        }

        // Zero the DMA buffer before initializing virtqueue structures.
        let dma_va = cfg.dma_user_va as *mut u8;
        for off in 0..(cfg.dma_len as usize) {
            unsafe { ptr::write_volatile(dma_va.add(off), 0u8) };
        }

        Ok(Self {
            pci_dev_idx: dev_idx as u32,
            irq_line,
            iommu_cap,
            iommu_kind: kind,
            common_cfg,
            notify_base,
            notify_mult: caps.notify.notify_mult,
            isr_cfg,
            device_cfg,
            dma_va,
            dma_iova: cfg.dma_iova,
            dma_len: cfg.dma_len,
        })
    }

    /// Constructs a [`VirtioPciTransport`] from pre-mapped raw pointers (for host unit tests
    /// or custom transport wrappers).
    ///
    /// # Safety
    /// Any non-null MMIO/DMA pointers must be valid for the operations performed on them.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const unsafe fn from_raw(
        pci_dev_idx: u32,
        iommu_cap: CapId,
        iommu_kind: u32,
        common_cfg: *mut u8,
        notify_base: *mut u8,
        notify_mult: u32,
        isr_cfg: Option<*const u8>,
        device_cfg: Option<*const u8>,
        dma_va: *mut u8,
        dma_iova: u64,
        dma_len: u64,
    ) -> Self {
        Self {
            pci_dev_idx,
            irq_line: 0,
            iommu_cap,
            iommu_kind,
            common_cfg,
            notify_base,
            notify_mult,
            isr_cfg,
            device_cfg,
            dma_va,
            dma_iova,
            dma_len,
        }
    }

    /// Resets the VirtIO device (`device_status = 0`) and waits until `device_status == 0`.
    ///
    /// # Safety
    /// `common_cfg` must point to a valid mapped `virtio_pci_common_cfg` register block.
    pub unsafe fn reset(&self) -> Result<(), i64> {
        unsafe {
            mmio_write8(self.common_cfg, COMMON_DEVICE_STATUS, 0);
            dma_mb();
        }
        for _ in 0..MAX_RESET_SPINS {
            if unsafe { mmio_read8(self.common_cfg, COMMON_DEVICE_STATUS) } == 0 {
                return Ok(());
            }
            spin_loop();
        }
        Err(errno::ERR_TIMEOUT)
    }

    /// Executes the VirtIO 1.0 modern initialization handshake up to `FEATURES_OK`:
    /// reset -> `ACKNOWLEDGE` -> `DRIVER` -> feature negotiation -> `FEATURES_OK`.
    ///
    /// Always requires `VIRTIO_F_VERSION_1` (bit 32) and accepts `VIRTIO_F_ACCESS_PLATFORM`
    /// (bit 33) whenever offered by the device, in addition to `requested_lo` (bits 0..31)
    /// and `requested_hi` (bits 32..63). Returns the negotiated 64-bit feature mask.
    ///
    /// # Safety
    /// `common_cfg` must point to a valid mapped `virtio_pci_common_cfg` register block.
    pub unsafe fn negotiate_features(
        &self,
        requested_lo: u32,
        requested_hi: u32,
    ) -> Result<u64, i64> {
        unsafe {
            self.reset()?;

            mmio_write8(self.common_cfg, COMMON_DEVICE_STATUS, STATUS_ACKNOWLEDGE);
            dma_mb();
            mmio_write8(
                self.common_cfg,
                COMMON_DEVICE_STATUS,
                STATUS_ACKNOWLEDGE | STATUS_DRIVER,
            );
            dma_mb();

            mmio_write32(self.common_cfg, COMMON_DEVICE_FEATURE_SELECT, 0);
            dma_mb();
            let dev_feat_lo = mmio_read32(self.common_cfg, COMMON_DEVICE_FEATURE);

            mmio_write32(self.common_cfg, COMMON_DEVICE_FEATURE_SELECT, 1);
            dma_mb();
            let dev_feat_hi = mmio_read32(self.common_cfg, COMMON_DEVICE_FEATURE);

            if (dev_feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
                return Err(errno::ERR_INVAL);
            }

            let driver_feat_lo = dev_feat_lo & requested_lo;
            let driver_feat_hi = dev_feat_hi
                & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI | requested_hi);

            mmio_write32(self.common_cfg, COMMON_DRIVER_FEATURE_SELECT, 0);
            mmio_write32(self.common_cfg, COMMON_DRIVER_FEATURE, driver_feat_lo);
            mmio_write32(self.common_cfg, COMMON_DRIVER_FEATURE_SELECT, 1);
            mmio_write32(self.common_cfg, COMMON_DRIVER_FEATURE, driver_feat_hi);
            dma_mb();

            let feat_status = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK;
            mmio_write8(self.common_cfg, COMMON_DEVICE_STATUS, feat_status);
            dma_mb();
            let post_status = mmio_read8(self.common_cfg, COMMON_DEVICE_STATUS);
            if (post_status & STATUS_FEATURES_OK) == 0 {
                return Err(errno::ERR_INVAL);
            }

            Ok((driver_feat_lo as u64) | ((driver_feat_hi as u64) << 32))
        }
    }

    /// Programs VirtIO common-cfg registers for `queue_idx`, enables the queue, and returns
    /// its mapped doorbell notification pointer.
    ///
    /// # Safety
    /// `common_cfg` and `notify_base` must point to valid mapped VirtIO-PCI BAR regions.
    pub unsafe fn configure_queue(
        &self,
        queue_idx: u16,
        queue_size: u16,
        desc_iova: u64,
        avail_iova: u64,
        used_iova: u64,
    ) -> Result<*mut u16, i64> {
        let max_q = unsafe {
            mmio_write16(self.common_cfg, COMMON_QUEUE_SELECT, queue_idx);
            dma_mb();
            mmio_read16(self.common_cfg, COMMON_QUEUE_SIZE)
        };
        if max_q < queue_size {
            return Err(errno::ERR_INVAL);
        }
        let q_notify_off = unsafe {
            mmio_write16(self.common_cfg, COMMON_QUEUE_SIZE, queue_size);
            mmio_read16(self.common_cfg, COMMON_QUEUE_NOTIFY_OFF)
        };
        let notify_off = (q_notify_off as usize)
            .checked_mul(self.notify_mult as usize)
            .ok_or(errno::ERR_OVERFLOW)?;

        unsafe {
            mmio_write64_split(
                self.common_cfg,
                COMMON_QUEUE_DESC_LO,
                COMMON_QUEUE_DESC_HI,
                desc_iova,
            );
            mmio_write64_split(
                self.common_cfg,
                COMMON_QUEUE_DRIVER_LO,
                COMMON_QUEUE_DRIVER_HI,
                avail_iova,
            );
            mmio_write64_split(
                self.common_cfg,
                COMMON_QUEUE_DEVICE_LO,
                COMMON_QUEUE_DEVICE_HI,
                used_iova,
            );
            dma_mb();
            mmio_write16(self.common_cfg, COMMON_QUEUE_ENABLE, 1);
            dma_mb();
            Ok(self.notify_base.add(notify_off) as *mut u16)
        }
    }

    /// Configures and enables split virtqueue `queue_idx` backed by DMA offsets within
    /// this transport's DMA buffer.
    ///
    /// # Safety
    /// Offsets must be valid, aligned, and non-overlapping within `self.dma_len()`.
    #[inline]
    pub unsafe fn setup_queue<const N: usize>(
        &self,
        queue_idx: u16,
        desc_off: usize,
        avail_off: usize,
        used_off: usize,
    ) -> Result<SplitVirtqueue<N>, i64> {
        unsafe { SplitVirtqueue::setup(self, queue_idx, desc_off, avail_off, used_off) }
    }

    /// Transitions the VirtIO device status to `ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK`.
    ///
    /// # Safety
    /// Must only be called after feature negotiation and queue setup succeed.
    #[inline]
    pub unsafe fn set_driver_ok(&self) {
        unsafe {
            mmio_write8(
                self.common_cfg,
                COMMON_DEVICE_STATUS,
                STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
            );
            dma_mb();
        }
    }

    /// Reads an 8-bit value from `device_cfg` at byte `offset`, or `None` if absent.
    ///
    /// # Safety
    /// `offset` must be within the device-specific configuration structure.
    #[inline]
    pub unsafe fn read_device_cfg_u8(&self, offset: usize) -> Option<u8> {
        self.device_cfg.map(|cfg| unsafe { mmio_read8(cfg, offset) })
    }

    /// Reads a 16-bit value from `device_cfg` at byte `offset`, or `None` if absent.
    ///
    /// # Safety
    /// `offset` must be 2-byte aligned and within the device-specific configuration structure.
    #[inline]
    pub unsafe fn read_device_cfg_u16(&self, offset: usize) -> Option<u16> {
        self.device_cfg
            .map(|cfg| unsafe { mmio_read16(cfg, offset) })
    }

    /// Reads a 32-bit value from `device_cfg` at byte `offset`, or `None` if absent.
    ///
    /// # Safety
    /// `offset` must be 4-byte aligned and within the device-specific configuration structure.
    #[inline]
    pub unsafe fn read_device_cfg_u32(&self, offset: usize) -> Option<u32> {
        self.device_cfg
            .map(|cfg| unsafe { mmio_read32(cfg, offset) })
    }

    /// Reads a 64-bit value from `device_cfg` as two 32-bit little-endian MMIO reads.
    ///
    /// # Safety
    /// `offset` must be 4-byte aligned and `offset + 8` within the device configuration space.
    #[inline]
    pub unsafe fn read_device_cfg_u64(&self, offset: usize) -> Option<u64> {
        self.device_cfg.map(|cfg| unsafe {
            let lo = mmio_read32(cfg, offset) as u64;
            let hi = mmio_read32(cfg, offset + 4) as u64;
            lo | (hi << 32)
        })
    }

    /// Reads the VirtIO-PCI ISR status register if mapped.
    ///
    /// # Safety
    /// `isr_cfg`, if present, must point to a valid mapped VirtIO-PCI ISR register.
    #[inline]
    pub unsafe fn read_isr_status(&self) -> Option<u8> {
        self.isr_cfg.map(|isr| unsafe { mmio_read8(isr, 0) })
    }

    /// Returns the discovered PCIe device index.
    #[inline]
    pub const fn pci_dev_idx(&self) -> u32 {
        self.pci_dev_idx
    }

    /// Returns the platform hardware IRQ line for this PCIe device (`0` if unavailable).
    #[inline]
    pub const fn irq_line(&self) -> u8 {
        self.irq_line
    }

    /// Returns the attached IOMMU domain capability ID.
    #[inline]
    pub const fn iommu_cap(&self) -> CapId {
        self.iommu_cap
    }

    /// Returns the native hardware IOMMU backend kind (`cairn_abi::iommu_kind::*`).
    #[inline]
    pub const fn iommu_kind(&self) -> u32 {
        self.iommu_kind
    }

    /// Returns the user virtual address base of the mapped DMA buffer.
    #[inline]
    pub const fn dma_va(&self) -> *mut u8 {
        self.dma_va
    }

    /// Returns the IOMMU-mapped base IOVA of the DMA buffer.
    #[inline]
    pub const fn dma_iova(&self) -> u64 {
        self.dma_iova
    }

    /// Returns the byte length of the mapped DMA buffer.
    #[inline]
    pub const fn dma_len(&self) -> u64 {
        self.dma_len
    }

    /// Resets the device (`device_status = 0`), unmaps its DMA buffer, and closes its
    /// `IommuDomain` capability on an initialization failure path, ignoring secondary errors.
    pub fn abort_and_unmap(self, sys: &mut SystemRing, next_ud: &mut u64) {
        if !self.common_cfg.is_null() {
            unsafe {
                mmio_write8(self.common_cfg, COMMON_DEVICE_STATUS, 0);
                dma_mb();
            }
        }
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_IOMMU_UNMAP,
            cap_or_grant: self.iommu_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [self.dma_iova, self.dma_len, 0, 0],
            ..Sqe::default()
        });
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: self.iommu_cap.raw(),
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        });
    }

    /// Resets the VirtIO device (`device_status = 0`), unmaps its DMA region from the IOMMU,
    /// and closes its `IommuDomain` capability.
    pub fn shutdown_and_unmap(
        self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        let _ = unsafe { self.reset() };

        let unmap_res = sys
            .submit_sync(Sqe {
                opcode: opcode::OP_IOMMU_UNMAP,
                cap_or_grant: self.iommu_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [self.dma_iova, self.dma_len, 0, 0],
                ..Sqe::default()
            })
            .and_then(|cqe| {
                if cqe.result < 0 {
                    Err(cqe.result)
                } else {
                    Ok(())
                }
            });
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: self.iommu_cap.raw(),
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        });
        unmap_res
    }
}
