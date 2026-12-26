//! Userspace VirtIO-PCI 1.0 modern network driver (`VirtioNetDriver`).
//!
//! Uses Cairn's PCIe discovery, BAR mapping, and native hardware IOMMU opcodes
//! (`OP_PCI_ENUM_INFO`, `OP_PCI_BAR_MAP`, `OP_IOMMU_DOMAIN_CREATE`, `OP_IOMMU_MAP`,
//! `OP_IOMMU_UNMAP`) to perform DMA-isolated Ethernet frame transmit and receive
//! over split virtqueues 0 (RX) and 1 (TX), implementing [`NetDevice`].

use core::hint::spin_loop;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{Ordering, fence};

use cairn_abi::{errno, iommu_kind, opcode, pci_query};
use cairn_rt::{CapId, Sqe, SystemRing, enter_flags, ring_enter};

/// Default non-identity IOVA used for VirtIO-Net DMA mappings.
pub const DEFAULT_DMA_IOVA: u64 = 0x0000_0000_2800_0000;

/// Size in bytes of the 16-page (64 KiB) contiguous DMA region required by [`VirtioNetDriver`].
pub const DMA_LEN: u64 = 65536;

/// Virtual address stride per PCI BAR slot mapped via `OP_PCI_BAR_MAP`.
pub const BAR_MAP_STRIDE: u64 = 0x0000_0000_0010_0000;

/// Size in bytes of the VirtIO 1.0+ `virtio_net_hdr` (`VIRTIO_F_VERSION_1`).
pub const VIRTIO_NET_HDR_LEN: usize = 12;

/// Size in bytes of each RX/TX DMA staging buffer slot.
pub const NET_BUF_SIZE: usize = 2048;

/// Maximum Ethernet frame payload accepted by [`VirtioNetDriver`].
pub const MAX_FRAME_LEN: usize = NET_BUF_SIZE - VIRTIO_NET_HDR_LEN;

/// Fallback locally administered QEMU MAC address when `VIRTIO_NET_F_MAC` is absent.
pub const DEFAULT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

const MAX_PCI_DEVICES: u64 = 32;
const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
const VIRTIO_DEV_NET_TRANSITIONAL: u16 = 0x1000;
const VIRTIO_DEV_NET_MODERN: u16 = 0x1041;

const VIRTIO_PCI_CAP_COMMON_CFG: u64 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u64 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u64 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u64 = 4;

// `virtio_pci_common_cfg` byte offsets (VirtIO 1.2 §4.1.4.3).
const COMMON_DEVICE_FEATURE_SELECT: usize = 0x00;
const COMMON_DEVICE_FEATURE: usize = 0x04;
const COMMON_DRIVER_FEATURE_SELECT: usize = 0x08;
const COMMON_DRIVER_FEATURE: usize = 0x0C;
const COMMON_DEVICE_STATUS: usize = 0x14;
const COMMON_QUEUE_SELECT: usize = 0x16;
const COMMON_QUEUE_SIZE: usize = 0x18;
const COMMON_QUEUE_ENABLE: usize = 0x1C;
const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1E;
const COMMON_QUEUE_DESC_LO: usize = 0x20;
const COMMON_QUEUE_DESC_HI: usize = 0x24;
const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
const COMMON_QUEUE_DRIVER_HI: usize = 0x2C;
const COMMON_QUEUE_DEVICE_LO: usize = 0x30;
const COMMON_QUEUE_DEVICE_HI: usize = 0x34;

// VirtIO device status bits.
const STATUS_ACKNOWLEDGE: u8 = 1 << 0;
const STATUS_DRIVER: u8 = 1 << 1;
const STATUS_DRIVER_OK: u8 = 1 << 2;
const STATUS_FEATURES_OK: u8 = 1 << 3;

// Feature word 0 bits (feature bits 0..31).
const VIRTIO_NET_F_MAC_LO: u32 = 1 << 5; // bit 5

// Feature word 1 bits (feature bits 32..63).
const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0; // bit 32
const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1; // bit 33 (QEMU iommu_platform=on)

// Split virtqueue parameters and 16-page (64 KiB) DMA layout offsets.
// Page 0 (0x0000..0x0FFF): RX Virtqueue 0
// Page 1 (0x1000..0x1FFF): TX Virtqueue 1
// Pages 2..10 (0x2000..0x9FFF): 16 RX buffers x 2048 bytes each
// Pages 10..12 (0xA000..0xBFFF): TX staging buffer (2048 bytes)
const QUEUE_SIZE: usize = 16;

const RX_DESC_OFF: usize = 0x0000;
const RX_AVAIL_OFF: usize = 0x0200;
const RX_USED_OFF: usize = 0x0400;

const TX_DESC_OFF: usize = 0x1000;
const TX_AVAIL_OFF: usize = 0x1200;
const TX_USED_OFF: usize = 0x1400;

const RX_BUFS_OFF: usize = 0x2000;
const TX_BUF_OFF: usize = 0xA000;

const VRING_DESC_F_WRITE: u16 = 1 << 1;

const MAX_RESET_SPINS: usize = 1_000_000;
const MAX_IO_SPINS: usize = 10_000_000;
const YIELD_EVERY_SPINS: usize = 100_000;

/// Abstract Layer-2 Ethernet frame network device implemented by hardware drivers
/// (such as [`VirtioNetDriver`]) and in-memory loopback transports.
pub trait NetDevice {
    /// Returns the device's 6-byte Ethernet MAC address.
    fn mac(&self) -> [u8; 6];

    /// Transmits a raw Ethernet II frame (without FCS).
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64>;

    /// Attempts a non-blocking receive of a raw Ethernet II frame into `out`.
    /// Returns `Ok(Some(len))` when a frame was copied, or `Ok(None)` if no frame is pending.
    fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64>;

    /// Returns the native hardware IOMMU backend kind (`cairn_abi::iommu_kind::*`), or `0`.
    fn iommu_kind(&self) -> u32 {
        0
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QUEUE_SIZE],
    avail_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioNetHdr {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
    num_buffers: u16,
}

const _: () = {
    assert!(size_of::<VirtqDesc>() == 16);
    assert!(size_of::<VirtqAvail>() == 38);
    assert!(offset_of!(VirtqAvail, idx) == 2);
    assert!(offset_of!(VirtqAvail, ring) == 4);
    assert!(size_of::<VirtqUsedElem>() == 8);
    assert!(size_of::<VirtqUsed>() == 136);
    assert!(offset_of!(VirtqUsed, idx) == 2);
    assert!(offset_of!(VirtqUsed, ring) == 4);
    assert!(offset_of!(VirtqUsed, avail_event) == 132);
    assert!(size_of::<VirtioNetHdr>() == VIRTIO_NET_HDR_LEN);
    assert!(RX_BUFS_OFF + QUEUE_SIZE * NET_BUF_SIZE == TX_BUF_OFF);
    assert!(TX_BUF_OFF + NET_BUF_SIZE <= DMA_LEN as usize);
};

#[derive(Clone, Copy)]
struct VirtioCapLoc {
    bar: u8,
    offset: u32,
    notify_mult: u32,
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

#[inline]
fn is_virtio_net_identity(packed: u64) -> bool {
    let vendor = ((packed >> 16) & 0xFFFF) as u16;
    let device = (packed & 0xFFFF) as u16;
    vendor == VIRTIO_VENDOR_ID
        && (device == VIRTIO_DEV_NET_TRANSITIONAL || device == VIRTIO_DEV_NET_MODERN)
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
    if cqe.result < 0 || cqe.result >= 6 {
        return None;
    }
    Some(VirtioCapLoc {
        bar: cqe.result as u8,
        offset: cqe.aux32,
        notify_mult: cqe.aux64 as u32,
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

/// Userspace VirtIO-PCI 1.0 modern network device driver with hardware IOMMU DMA isolation.
pub struct VirtioNetDriver {
    pci_dev_idx: u32,
    iommu_cap: CapId,
    iommu_kind: u32,
    mac: [u8; 6],
    common_cfg: *mut u8,
    rx_notify_addr: *mut u16,
    tx_notify_addr: *mut u16,
    dma_va: *mut u8,
    dma_iova: u64,
    rx_next_avail_idx: u16,
    rx_last_used_idx: u16,
    tx_next_avail_idx: u16,
    tx_last_used_idx: u16,
}

impl VirtioNetDriver {
    /// Counts the number of VirtIO network PCIe devices (`0x1AF4:0x1000` or
    /// `0x1AF4:0x1041`) discovered across PCIe device indices `0..32`.
    pub fn count_net_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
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
            if is_virtio_net_identity(cqe.result as u64) {
                count += 1;
            }
        }
        count
    }

    /// Discovers the first `virtio-net-pci` device (ordinal `0`), maps its modern
    /// PCIe BARs, attaches a native hardware `IommuDomain`, maps 64 KiB of DMA memory
    /// (`dma_user_va` -> `dma_iova`), and initializes RX queue 0 and TX queue 1.
    pub fn probe_and_init(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        Self::probe_nth(sys, next_ud, 0, bar_map_base_va, dma_user_va, dma_iova)
    }

    /// Discovers the `net_ordinal`-th `virtio-net-pci` device (`0` = first, `1` = second,
    /// etc.), maps its modern PCIe BARs, attaches a native hardware `IommuDomain`, maps
    /// 64 KiB of DMA memory (`dma_user_va` -> `dma_iova`), and initializes RX/TX queues.
    pub fn probe_nth(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        net_ordinal: usize,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        if bar_map_base_va == 0 || dma_user_va == 0 || dma_iova == 0 {
            return Err(errno::ERR_INVAL);
        }

        // Step 1: Discover the `net_ordinal`-th `virtio-net-pci` via OP_PCI_ENUM_INFO.
        let mut found_dev: Option<u64> = None;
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
            if is_virtio_net_identity(cqe.result as u64) {
                if seen == net_ordinal {
                    found_dev = Some(dev_idx);
                    break;
                }
                seen += 1;
            }
        }
        let dev_idx = found_dev.ok_or(errno::ERR_INVAL)?;

        // Query VirtIO-PCI modern capabilities (1..=4).
        let common_cap = query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_COMMON_CFG)
            .ok_or(errno::ERR_INVAL)?;
        let notify_cap = query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_NOTIFY_CFG)
            .ok_or(errno::ERR_INVAL)?;
        let isr_cap = query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_ISR_CFG);
        let device_cap = query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_DEVICE_CFG);

        // Step 2: Map required BARs via OP_PCI_BAR_MAP.
        let mut bar_mapped = [false; 6];
        ensure_bar_mapped(
            sys,
            next_ud,
            dev_idx,
            common_cap.bar,
            bar_map_base_va,
            &mut bar_mapped,
        )?;
        ensure_bar_mapped(
            sys,
            next_ud,
            dev_idx,
            notify_cap.bar,
            bar_map_base_va,
            &mut bar_mapped,
        )?;
        if let Some(dev_cap) = device_cap {
            ensure_bar_mapped(
                sys,
                next_ud,
                dev_idx,
                dev_cap.bar,
                bar_map_base_va,
                &mut bar_mapped,
            )?;
        }
        if let Some(isr) = isr_cap {
            ensure_bar_mapped(
                sys,
                next_ud,
                dev_idx,
                isr.bar,
                bar_map_base_va,
                &mut bar_mapped,
            )?;
        }

        let common_cfg = (bar_map_base_va
            + (common_cap.bar as u64) * BAR_MAP_STRIDE
            + common_cap.offset as u64) as *mut u8;
        let notify_base = (bar_map_base_va
            + (notify_cap.bar as u64) * BAR_MAP_STRIDE
            + notify_cap.offset as u64) as *mut u8;
        let device_cfg = device_cap.map(|cap| {
            (bar_map_base_va + (cap.bar as u64) * BAR_MAP_STRIDE + cap.offset as u64) as *const u8
        });

        // Step 3: Create and attach a native hardware IommuDomain.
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
        if kind > iommu_kind::RISCV_IOMMU {
            return Err(errno::ERR_INVAL);
        }

        // Step 4: Map 64 KiB (16-page) user DMA memory (`dma_user_va` -> `dma_iova`, writable).
        let map_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_IOMMU_MAP,
            cap_or_grant: iommu_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [dma_iova, dma_user_va, DMA_LEN, 1],
            ..Sqe::default()
        })?;
        if map_cqe.result < 0 {
            return Err(map_cqe.result);
        }

        // Zero the entire 64 KiB DMA region before initializing virtqueue rings.
        let dma_va = dma_user_va as *mut u8;
        for off in 0..(DMA_LEN as usize) {
            unsafe { ptr::write_volatile(dma_va.add(off), 0u8) };
        }

        // Step 5: VirtIO-PCI 1.0 modern device, RX queue 0, and TX queue 1 initialization.
        let init_res = unsafe {
            Self::init_modern_device(
                common_cfg,
                notify_base,
                notify_cap.notify_mult,
                device_cfg,
                dma_va,
                dma_iova,
            )
        };
        let (rx_notify_addr, tx_notify_addr, mac) = match init_res {
            Ok(res) => res,
            Err(err) => {
                unsafe {
                    mmio_write8(common_cfg, COMMON_DEVICE_STATUS, 0);
                    fence(Ordering::SeqCst);
                }
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_IOMMU_UNMAP,
                    cap_or_grant: iommu_cap.raw(),
                    user_data: bump_ud(next_ud),
                    args: [dma_iova, DMA_LEN, 0, 0],
                    ..Sqe::default()
                });
                return Err(err);
            }
        };

        Ok(Self {
            pci_dev_idx: dev_idx as u32,
            iommu_cap,
            iommu_kind: kind,
            mac,
            common_cfg,
            rx_notify_addr,
            tx_notify_addr,
            dma_va,
            dma_iova,
            rx_next_avail_idx: QUEUE_SIZE as u16,
            rx_last_used_idx: 0,
            tx_next_avail_idx: 0,
            tx_last_used_idx: 0,
        })
    }

    unsafe fn configure_queue(
        common_cfg: *mut u8,
        notify_base: *mut u8,
        notify_mult: u32,
        queue_idx: u16,
        desc_iova: u64,
        avail_iova: u64,
        used_iova: u64,
    ) -> Result<*mut u16, i64> {
        let max_q = unsafe {
            mmio_write16(common_cfg, COMMON_QUEUE_SELECT, queue_idx);
            fence(Ordering::SeqCst);
            mmio_read16(common_cfg, COMMON_QUEUE_SIZE)
        };
        if max_q < QUEUE_SIZE as u16 {
            return Err(errno::ERR_INVAL);
        }
        let q_notify_off = unsafe {
            mmio_write16(common_cfg, COMMON_QUEUE_SIZE, QUEUE_SIZE as u16);
            mmio_read16(common_cfg, COMMON_QUEUE_NOTIFY_OFF)
        };
        let notify_off = (q_notify_off as usize)
            .checked_mul(notify_mult as usize)
            .ok_or(errno::ERR_OVERFLOW)?;

        unsafe {
            mmio_write64_split(
                common_cfg,
                COMMON_QUEUE_DESC_LO,
                COMMON_QUEUE_DESC_HI,
                desc_iova,
            );
            mmio_write64_split(
                common_cfg,
                COMMON_QUEUE_DRIVER_LO,
                COMMON_QUEUE_DRIVER_HI,
                avail_iova,
            );
            mmio_write64_split(
                common_cfg,
                COMMON_QUEUE_DEVICE_LO,
                COMMON_QUEUE_DEVICE_HI,
                used_iova,
            );
            fence(Ordering::SeqCst);
            mmio_write16(common_cfg, COMMON_QUEUE_ENABLE, 1);
            fence(Ordering::SeqCst);
            Ok(notify_base.add(notify_off) as *mut u16)
        }
    }

    unsafe fn init_modern_device(
        common_cfg: *mut u8,
        notify_base: *mut u8,
        notify_mult: u32,
        device_cfg: Option<*const u8>,
        dma_va: *mut u8,
        dma_iova: u64,
    ) -> Result<(*mut u16, *mut u16, [u8; 6]), i64> {
        // 5.1 Reset device and wait for device_status == 0.
        unsafe {
            mmio_write8(common_cfg, COMMON_DEVICE_STATUS, 0);
            fence(Ordering::SeqCst);
        }
        let mut reset_ok = false;
        for _ in 0..MAX_RESET_SPINS {
            if unsafe { mmio_read8(common_cfg, COMMON_DEVICE_STATUS) } == 0 {
                reset_ok = true;
                break;
            }
            spin_loop();
        }
        if !reset_ok {
            return Err(errno::ERR_TIMEOUT);
        }

        // 5.2 ACKNOWLEDGE -> ACKNOWLEDGE | DRIVER.
        unsafe {
            mmio_write8(common_cfg, COMMON_DEVICE_STATUS, STATUS_ACKNOWLEDGE);
            fence(Ordering::SeqCst);
            mmio_write8(
                common_cfg,
                COMMON_DEVICE_STATUS,
                STATUS_ACKNOWLEDGE | STATUS_DRIVER,
            );
            fence(Ordering::SeqCst);
        }

        // 5.3 Feature negotiation:
        // - Require VIRTIO_F_VERSION_1 (word 1 bit 0, implies 12-byte virtio_net_hdr).
        // - Accept VIRTIO_F_ACCESS_PLATFORM (word 1 bit 1) whenever offered.
        // - Accept VIRTIO_NET_F_MAC (word 0 bit 5) whenever offered.
        let dev_feat_lo = unsafe {
            mmio_write32(common_cfg, COMMON_DEVICE_FEATURE_SELECT, 0);
            fence(Ordering::SeqCst);
            mmio_read32(common_cfg, COMMON_DEVICE_FEATURE)
        };
        let dev_feat_hi = unsafe {
            mmio_write32(common_cfg, COMMON_DEVICE_FEATURE_SELECT, 1);
            fence(Ordering::SeqCst);
            mmio_read32(common_cfg, COMMON_DEVICE_FEATURE)
        };
        if (dev_feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            return Err(errno::ERR_INVAL);
        }
        let driver_feat_lo = dev_feat_lo & VIRTIO_NET_F_MAC_LO;
        let driver_feat_hi =
            dev_feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
        let has_mac = (driver_feat_lo & VIRTIO_NET_F_MAC_LO) != 0;

        unsafe {
            mmio_write32(common_cfg, COMMON_DRIVER_FEATURE_SELECT, 0);
            mmio_write32(common_cfg, COMMON_DRIVER_FEATURE, driver_feat_lo);
            mmio_write32(common_cfg, COMMON_DRIVER_FEATURE_SELECT, 1);
            mmio_write32(common_cfg, COMMON_DRIVER_FEATURE, driver_feat_hi);
            fence(Ordering::SeqCst);
        }

        // 5.4 FEATURES_OK + verify device kept FEATURES_OK set.
        let feat_status = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK;
        let post_status = unsafe {
            mmio_write8(common_cfg, COMMON_DEVICE_STATUS, feat_status);
            fence(Ordering::SeqCst);
            mmio_read8(common_cfg, COMMON_DEVICE_STATUS)
        };
        if (post_status & STATUS_FEATURES_OK) == 0 {
            return Err(errno::ERR_INVAL);
        }

        // Read 6-byte hardware MAC address if `VIRTIO_NET_F_MAC` was negotiated.
        let mac = match (has_mac, device_cfg) {
            (true, Some(cfg)) => {
                let mut addr = [0u8; 6];
                for (i, slot) in addr.iter_mut().enumerate() {
                    *slot = unsafe { mmio_read8(cfg, i) };
                }
                addr
            }
            _ => DEFAULT_MAC,
        };

        // 5.5 Configure RX Virtqueue 0 and TX Virtqueue 1 with non-identity IOVAs.
        let rx_notify_addr = unsafe {
            Self::configure_queue(
                common_cfg,
                notify_base,
                notify_mult,
                0,
                dma_iova + RX_DESC_OFF as u64,
                dma_iova + RX_AVAIL_OFF as u64,
                dma_iova + RX_USED_OFF as u64,
            )?
        };
        let tx_notify_addr = unsafe {
            Self::configure_queue(
                common_cfg,
                notify_base,
                notify_mult,
                1,
                dma_iova + TX_DESC_OFF as u64,
                dma_iova + TX_AVAIL_OFF as u64,
                dma_iova + TX_USED_OFF as u64,
            )?
        };

        // 5.6 Pre-post all 16 RX buffers (2048 bytes each) with VRING_DESC_F_WRITE.
        unsafe {
            let rx_descs = dma_va.add(RX_DESC_OFF) as *mut VirtqDesc;
            let rx_avail = dma_va.add(RX_AVAIL_OFF) as *mut VirtqAvail;
            ptr::write_volatile(ptr::addr_of_mut!((*rx_avail).flags), 0u16);
            for i in 0..QUEUE_SIZE {
                ptr::write_volatile(
                    rx_descs.add(i),
                    VirtqDesc {
                        addr: dma_iova + (RX_BUFS_OFF + i * NET_BUF_SIZE) as u64,
                        len: NET_BUF_SIZE as u32,
                        flags: VRING_DESC_F_WRITE,
                        next: 0,
                    },
                );
                ptr::write_volatile(ptr::addr_of_mut!((*rx_avail).ring[i]), i as u16);
            }
            fence(Ordering::SeqCst);
            ptr::write_volatile(ptr::addr_of_mut!((*rx_avail).idx), QUEUE_SIZE as u16);
            fence(Ordering::SeqCst);

            // 5.7 DRIVER_OK, then notify RX queue 0 so the NIC starts filling buffers.
            mmio_write8(
                common_cfg,
                COMMON_DEVICE_STATUS,
                feat_status | STATUS_DRIVER_OK,
            );
            fence(Ordering::SeqCst);

            ptr::write_volatile(rx_notify_addr, 0u16);
            fence(Ordering::SeqCst);
        }

        Ok((rx_notify_addr, tx_notify_addr, mac))
    }

    /// Transmits a raw Ethernet II frame via TX Virtqueue 1 and waits for TX completion.
    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        if frame.is_empty() || frame.len() > MAX_FRAME_LEN {
            return Err(errno::ERR_INVAL);
        }

        unsafe {
            // Write zeroed 12-byte VirtIO 1.0 net header followed by Ethernet frame bytes.
            let tx_buf = self.dma_va.add(TX_BUF_OFF);
            ptr::write_volatile(tx_buf as *mut VirtioNetHdr, VirtioNetHdr::default());
            let payload_dst = tx_buf.add(VIRTIO_NET_HDR_LEN);
            for (i, &b) in frame.iter().enumerate() {
                ptr::write_volatile(payload_dst.add(i), b);
            }

            // Submit single TX descriptor (index 0) on TX queue 1.
            let tx_descs = self.dma_va.add(TX_DESC_OFF) as *mut VirtqDesc;
            ptr::write_volatile(
                tx_descs.add(0),
                VirtqDesc {
                    addr: self.dma_iova + TX_BUF_OFF as u64,
                    len: (VIRTIO_NET_HDR_LEN + frame.len()) as u32,
                    flags: 0,
                    next: 0,
                },
            );

            let tx_avail = self.dma_va.add(TX_AVAIL_OFF) as *mut VirtqAvail;
            let ring_slot = (self.tx_next_avail_idx as usize) % QUEUE_SIZE;
            ptr::write_volatile(ptr::addr_of_mut!((*tx_avail).flags), 0u16);
            ptr::write_volatile(ptr::addr_of_mut!((*tx_avail).ring[ring_slot]), 0u16);
            fence(Ordering::SeqCst);

            let new_avail = self.tx_next_avail_idx.wrapping_add(1);
            ptr::write_volatile(ptr::addr_of_mut!((*tx_avail).idx), new_avail);
            self.tx_next_avail_idx = new_avail;
            fence(Ordering::SeqCst);

            // Notify TX queue 1.
            ptr::write_volatile(self.tx_notify_addr, 1u16);
            fence(Ordering::SeqCst);

            // Poll TX used ring until completion.
            let tx_used = self.dma_va.add(TX_USED_OFF) as *const VirtqUsed;
            let mut completed = false;
            let mut cur_used = self.tx_last_used_idx;
            for spin in 0..MAX_IO_SPINS {
                fence(Ordering::Acquire);
                cur_used = ptr::read_volatile(ptr::addr_of!((*tx_used).idx));
                if cur_used != self.tx_last_used_idx {
                    completed = true;
                    break;
                }
                if (spin + 1) % YIELD_EVERY_SPINS == 0 {
                    let _ = ring_enter(enter_flags::YIELD, 0, 0);
                } else {
                    spin_loop();
                }
            }
            if !completed {
                return Err(errno::ERR_TIMEOUT);
            }
            self.tx_last_used_idx = cur_used;
        }

        Ok(())
    }

    /// Polls RX Virtqueue 0 for a completed incoming packet, copies the Ethernet payload
    /// (stripping the 12-byte `virtio_net_hdr`) into `out`, and immediately re-posts the
    /// RX descriptor back to RX queue 0.
    pub fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        unsafe {
            let rx_used = self.dma_va.add(RX_USED_OFF) as *const VirtqUsed;
            fence(Ordering::Acquire);
            let cur_used = ptr::read_volatile(ptr::addr_of!((*rx_used).idx));
            if cur_used == self.rx_last_used_idx {
                return Ok(None);
            }

            let used_slot = (self.rx_last_used_idx as usize) % QUEUE_SIZE;
            let elem = ptr::read_volatile(ptr::addr_of!((*rx_used).ring[used_slot]));
            self.rx_last_used_idx = self.rx_last_used_idx.wrapping_add(1);

            let desc_id = elem.id as usize;
            if desc_id >= QUEUE_SIZE {
                return Err(errno::ERR_INVAL);
            }

            let total_len = (elem.len as usize).min(NET_BUF_SIZE);
            let frame_res = if total_len > VIRTIO_NET_HDR_LEN {
                let frame_len = total_len - VIRTIO_NET_HDR_LEN;
                if frame_len > out.len() {
                    Err(errno::ERR_OVERFLOW)
                } else {
                    let src_ptr = self
                        .dma_va
                        .add(RX_BUFS_OFF + desc_id * NET_BUF_SIZE + VIRTIO_NET_HDR_LEN);
                    for (i, dst) in out[..frame_len].iter_mut().enumerate() {
                        *dst = ptr::read_volatile(src_ptr.add(i));
                    }
                    Ok(Some(frame_len))
                }
            } else {
                Ok(None)
            };

            // Immediately re-post this RX descriptor onto RX avail ring and notify queue 0.
            let rx_descs = self.dma_va.add(RX_DESC_OFF) as *mut VirtqDesc;
            ptr::write_volatile(
                rx_descs.add(desc_id),
                VirtqDesc {
                    addr: self.dma_iova + (RX_BUFS_OFF + desc_id * NET_BUF_SIZE) as u64,
                    len: NET_BUF_SIZE as u32,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            );

            let rx_avail = self.dma_va.add(RX_AVAIL_OFF) as *mut VirtqAvail;
            let avail_slot = (self.rx_next_avail_idx as usize) % QUEUE_SIZE;
            ptr::write_volatile(ptr::addr_of_mut!((*rx_avail).ring[avail_slot]), desc_id as u16);
            fence(Ordering::SeqCst);

            let new_avail = self.rx_next_avail_idx.wrapping_add(1);
            ptr::write_volatile(ptr::addr_of_mut!((*rx_avail).idx), new_avail);
            self.rx_next_avail_idx = new_avail;
            fence(Ordering::SeqCst);

            ptr::write_volatile(self.rx_notify_addr, 0u16);
            fence(Ordering::SeqCst);

            frame_res
        }
    }

    /// Returns the NIC's 6-byte Ethernet MAC address.
    #[inline]
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Returns the native hardware IOMMU backend kind (`cairn_abi::iommu_kind::*`).
    #[inline]
    pub fn iommu_kind(&self) -> u32 {
        self.iommu_kind
    }

    /// Returns the discovered PCIe device index.
    #[inline]
    pub fn pci_dev_idx(&self) -> u32 {
        self.pci_dev_idx
    }

    /// Resets the VirtIO device (`device_status = 0`) and unmaps its 64 KiB DMA region
    /// from the IOMMU (`OP_IOMMU_UNMAP`).
    pub fn shutdown_and_unmap(
        self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        unsafe {
            mmio_write8(self.common_cfg, COMMON_DEVICE_STATUS, 0);
            fence(Ordering::SeqCst);
            for _ in 0..MAX_RESET_SPINS {
                if mmio_read8(self.common_cfg, COMMON_DEVICE_STATUS) == 0 {
                    break;
                }
                spin_loop();
            }
        }

        let unmap_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_IOMMU_UNMAP,
            cap_or_grant: self.iommu_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [self.dma_iova, DMA_LEN, 0, 0],
            ..Sqe::default()
        })?;
        if unmap_cqe.result < 0 {
            Err(unmap_cqe.result)
        } else {
            Ok(())
        }
    }
}

impl NetDevice for VirtioNetDriver {
    #[inline]
    fn mac(&self) -> [u8; 6] {
        VirtioNetDriver::mac(self)
    }

    #[inline]
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), i64> {
        VirtioNetDriver::send_frame(self, frame)
    }

    #[inline]
    fn recv_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        VirtioNetDriver::recv_frame(self, out)
    }

    #[inline]
    fn iommu_kind(&self) -> u32 {
        self.iommu_kind
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;
    use std::thread;

    #[repr(align(4096))]
    struct AlignedDma([u8; DMA_LEN as usize]);

    fn make_test_driver(
        dma: &mut AlignedDma,
        rx_notify: &mut u16,
        tx_notify: &mut u16,
    ) -> VirtioNetDriver {
        // Pre-populate RX descriptors like init_modern_device does.
        unsafe {
            let base = dma.0.as_mut_ptr();
            let rx_descs = base.add(RX_DESC_OFF) as *mut VirtqDesc;
            let rx_avail = base.add(RX_AVAIL_OFF) as *mut VirtqAvail;
            for i in 0..QUEUE_SIZE {
                ptr::write_volatile(
                    rx_descs.add(i),
                    VirtqDesc {
                        addr: DEFAULT_DMA_IOVA + (RX_BUFS_OFF + i * NET_BUF_SIZE) as u64,
                        len: NET_BUF_SIZE as u32,
                        flags: VRING_DESC_F_WRITE,
                        next: 0,
                    },
                );
                ptr::write_volatile(ptr::addr_of_mut!((*rx_avail).ring[i]), i as u16);
            }
            ptr::write_volatile(ptr::addr_of_mut!((*rx_avail).idx), QUEUE_SIZE as u16);
        }

        VirtioNetDriver {
            pci_dev_idx: 1,
            iommu_cap: CapId(7),
            iommu_kind: iommu_kind::ARM_SMMUV3,
            mac: [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC],
            common_cfg: ptr::null_mut(),
            rx_notify_addr: rx_notify as *mut u16,
            tx_notify_addr: tx_notify as *mut u16,
            dma_va: dma.0.as_mut_ptr(),
            dma_iova: DEFAULT_DMA_IOVA,
            rx_next_avail_idx: QUEUE_SIZE as u16,
            rx_last_used_idx: 0,
            tx_next_avail_idx: 0,
            tx_last_used_idx: 0,
        }
    }

    #[test]
    fn virtio_net_identity_matching() {
        assert!(is_virtio_net_identity(0x1AF4_1000));
        assert!(is_virtio_net_identity(0x1AF4_1041));
        assert!(!is_virtio_net_identity(0x1AF4_1001));
        assert!(!is_virtio_net_identity(0x1AF4_1042));
        assert!(!is_virtio_net_identity(0x8086_1000));
    }

    #[test]
    fn virtio_net_tx_and_rx_virtqueue_roundtrip() {
        let mut dma = Box::new(AlignedDma([0u8; DMA_LEN as usize]));
        let mut rx_notify = 0xFFFFu16;
        let mut tx_notify = 0xFFFFu16;
        let dma_addr = dma.0.as_mut_ptr() as usize;

        let dev_thread = thread::spawn(move || {
            let base = dma_addr as *mut u8;
            let tx_avail = unsafe { base.add(TX_AVAIL_OFF) as *const VirtqAvail };
            let tx_used = unsafe { base.add(TX_USED_OFF) as *mut VirtqUsed };
            let tx_descs = unsafe { base.add(TX_DESC_OFF) as *const VirtqDesc };

            for _ in 0..10_000_000 {
                fence(Ordering::Acquire);
                if unsafe { ptr::read_volatile(ptr::addr_of!((*tx_avail).idx)) } == 1 {
                    break;
                }
                spin_loop();
            }

            unsafe {
                let d0 = ptr::read_volatile(tx_descs.add(0));
                assert_eq!(d0.addr, DEFAULT_DMA_IOVA + TX_BUF_OFF as u64);
                assert_eq!(d0.len, (VIRTIO_NET_HDR_LEN + 20) as u32);
                assert_eq!(d0.flags, 0);

                // Verify 12-byte zeroed VirtIO 1.0 header + payload.
                for i in 0..VIRTIO_NET_HDR_LEN {
                    assert_eq!(ptr::read_volatile(base.add(TX_BUF_OFF + i)), 0);
                }
                let mut echoed = [0u8; 20];
                for (i, b) in echoed.iter_mut().enumerate() {
                    *b = ptr::read_volatile(base.add(TX_BUF_OFF + VIRTIO_NET_HDR_LEN + i));
                }

                // Complete TX.
                ptr::write_volatile(
                    ptr::addr_of_mut!((*tx_used).ring[0]),
                    VirtqUsedElem { id: 0, len: 0 },
                );
                fence(Ordering::SeqCst);
                ptr::write_volatile(ptr::addr_of_mut!((*tx_used).idx), 1);
                fence(Ordering::SeqCst);

                // Inject an incoming RX frame into RX buffer slot 0.
                let rx_slot0 = base.add(RX_BUFS_OFF);
                ptr::write_volatile(rx_slot0 as *mut VirtioNetHdr, VirtioNetHdr::default());
                for (i, &b) in echoed.iter().enumerate() {
                    ptr::write_volatile(rx_slot0.add(VIRTIO_NET_HDR_LEN + i), b ^ 0xFF);
                }
                let rx_used = base.add(RX_USED_OFF) as *mut VirtqUsed;
                ptr::write_volatile(
                    ptr::addr_of_mut!((*rx_used).ring[0]),
                    VirtqUsedElem {
                        id: 0,
                        len: (VIRTIO_NET_HDR_LEN + 20) as u32,
                    },
                );
                fence(Ordering::SeqCst);
                ptr::write_volatile(ptr::addr_of_mut!((*rx_used).idx), 1);
                fence(Ordering::SeqCst);
            }
        });

        let mut drv = make_test_driver(&mut dma, &mut rx_notify, &mut tx_notify);
        let mut frame = [0u8; 20];
        for (i, b) in frame.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(drv.send_frame(&[]), Err(errno::ERR_INVAL));
        drv.send_frame(&frame).expect("tx send");

        dev_thread.join().expect("mock virtio-net thread failed");
        assert_eq!(tx_notify, 1);

        let mut out = [0u8; 64];
        let n = drv.recv_frame(&mut out).expect("rx recv").expect("frame");
        assert_eq!(n, 20);
        for (i, &byte) in out.iter().enumerate().take(20) {
            assert_eq!(byte, (i as u8) ^ 0xFF);
        }
        // RX descriptor 0 was immediately re-posted and queue 0 was notified.
        assert_eq!(rx_notify, 0);
        assert_eq!(drv.rx_next_avail_idx, (QUEUE_SIZE + 1) as u16);
        assert_eq!(drv.recv_frame(&mut out), Ok(None));
    }
}
