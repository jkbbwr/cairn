//! Reusable userspace VirtIO-PCI 1.0 modern block driver (`VirtioBlkDriver`).
//!
//! Uses Cairn's PCIe discovery, BAR mapping, and native hardware IOMMU opcodes
//! (`OP_PCI_ENUM_INFO`, `OP_PCI_BAR_MAP`, `OP_IOMMU_DOMAIN_CREATE`, `OP_IOMMU_MAP`,
//! `OP_IOMMU_UNMAP`) to perform DMA-isolated sector reads, writes, and flushes over
//! a split virtqueue, implementing [`BlockReader`] and [`BlockDevice`].

use core::hint::spin_loop;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{Ordering, fence};

use cairn_abi::{errno, iommu_kind, opcode, pci_query};
use cairn_rt::{CapId, Sqe, SystemRing, enter_flags, ring_enter};

use crate::BlockDevice;
use crate::fat::{BlockReader, SECTOR_SIZE};

/// Default non-identity IOVA used for VirtIO DMA mappings.
pub const DEFAULT_DMA_IOVA: u64 = 0x0000_0000_2000_0000;

/// Size in bytes of the 2-page contiguous DMA buffer required by [`VirtioBlkDriver`].
pub const DMA_LEN: u64 = 8192;

/// Virtual address stride per PCI BAR slot mapped via `OP_PCI_BAR_MAP`.
pub const BAR_MAP_STRIDE: u64 = 0x0000_0000_0010_0000;

const MAX_PCI_DEVICES: u64 = 32;
const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
const VIRTIO_DEV_BLK_TRANSITIONAL: u16 = 0x1001;
const VIRTIO_DEV_BLK_MODERN: u16 = 0x1042;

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
const VIRTIO_BLK_F_FLUSH_LO: u32 = 1 << 9; // bit 9

// Feature word 1 bits (feature bits 32..63).
const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0; // bit 32
const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1; // bit 33 (QEMU iommu_platform=on)

// Split virtqueue parameters and 2-page DMA layout offsets.
const QUEUE_SIZE: usize = 16;
const DESC_OFF: usize = 0x0000;
const AVAIL_OFF: usize = 0x0200;
const USED_OFF: usize = 0x0400;
const REQ_HDR_OFF: usize = 0x1000;
const DATA_BUF_OFF: usize = 0x1100;
const STATUS_OFF: usize = 0x1400;

const VRING_DESC_F_NEXT: u16 = 1 << 0;
const VRING_DESC_F_WRITE: u16 = 1 << 1;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_S_OK: u8 = 0;

const MAX_RESET_SPINS: usize = 1_000_000;
const MAX_IO_SPINS: usize = 10_000_000;
const YIELD_EVERY_SPINS: usize = 100_000;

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
#[derive(Clone, Copy)]
struct VirtioBlkReqHeader {
    req_type: u32,
    reserved: u32,
    sector: u64,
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
    assert!(size_of::<VirtioBlkReqHeader>() == 16);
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
fn is_virtio_blk_identity(packed: u64) -> bool {
    let vendor = ((packed >> 16) & 0xFFFF) as u16;
    let device = (packed & 0xFFFF) as u16;
    vendor == VIRTIO_VENDOR_ID
        && (device == VIRTIO_DEV_BLK_TRANSITIONAL || device == VIRTIO_DEV_BLK_MODERN)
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

/// Userspace VirtIO-PCI 1.0 modern block device driver with hardware IOMMU DMA isolation.
pub struct VirtioBlkDriver {
    pci_dev_idx: u32,
    iommu_cap: CapId,
    iommu_kind: u32,
    capacity_sectors: u64,
    supports_flush: bool,
    common_cfg: *mut u8,
    notify_addr: *mut u16,
    dma_va: *mut u8,
    dma_iova: u64,
    next_avail_idx: u16,
    last_used_idx: u16,
}

impl VirtioBlkDriver {
    /// Counts the number of VirtIO block PCIe devices (`0x1AF4:0x1001` or
    /// `0x1AF4:0x1042`) discovered across PCIe device indices `0..32`.
    pub fn count_blk_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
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
            if is_virtio_blk_identity(cqe.result as u64) {
                count += 1;
            }
        }
        count
    }

    /// Discovers the first `virtio-blk-pci` device (ordinal `0`), maps its modern
    /// PCIe BARs, attaches a native hardware `IommuDomain`, maps 8 KiB of DMA memory
    /// (`dma_user_va` -> `dma_iova`), and initializes split virtqueue 0.
    pub fn probe_and_init(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        Self::probe_nth(sys, next_ud, 0, bar_map_base_va, dma_user_va, dma_iova)
    }

    /// Discovers the `blk_ordinal`-th `virtio-blk-pci` device (`0` = first, `1` = second,
    /// etc.), maps its modern PCIe BARs, attaches a native hardware `IommuDomain`, maps
    /// 8 KiB of DMA memory (`dma_user_va` -> `dma_iova`), and initializes split virtqueue 0.
    ///
    /// Returns `Err(errno::ERR_INVAL)` if fewer than `blk_ordinal + 1` VirtIO block
    /// devices exist.
    pub fn probe_nth(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        blk_ordinal: usize,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        if bar_map_base_va == 0 || dma_user_va == 0 || dma_iova == 0 {
            return Err(errno::ERR_INVAL);
        }

        // Step 1: Discover the `blk_ordinal`-th `virtio-blk-pci` via OP_PCI_ENUM_INFO.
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
            if is_virtio_blk_identity(cqe.result as u64) {
                if seen == blk_ordinal {
                    found_dev = Some(dev_idx);
                    break;
                }
                seen += 1;
            }
        }
        let dev_idx = found_dev.ok_or(errno::ERR_INVAL)?;

        // Query VirtIO-PCI modern capabilities (1..=4).
        let common_cap =
            query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_COMMON_CFG)
                .ok_or(errno::ERR_INVAL)?;
        let notify_cap =
            query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_NOTIFY_CFG)
                .ok_or(errno::ERR_INVAL)?;
        let isr_cap = query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_ISR_CFG);
        let device_cap =
            query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_DEVICE_CFG)
                .ok_or(errno::ERR_INVAL)?;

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
        ensure_bar_mapped(
            sys,
            next_ud,
            dev_idx,
            device_cap.bar,
            bar_map_base_va,
            &mut bar_mapped,
        )?;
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
        let device_cfg = (bar_map_base_va
            + (device_cap.bar as u64) * BAR_MAP_STRIDE
            + device_cap.offset as u64) as *const u8;

        // Read device capacity (512-byte sectors) from `virtio_blk_config.capacity`.
        let cap_lo = unsafe { mmio_read32(device_cfg, 0) } as u64;
        let cap_hi = unsafe { mmio_read32(device_cfg, 4) } as u64;
        let capacity_sectors = cap_lo | (cap_hi << 32);
        if capacity_sectors == 0 {
            return Err(errno::ERR_INVAL);
        }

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
        if kind < iommu_kind::ARM_SMMUV3 || kind > iommu_kind::RISCV_IOMMU {
            return Err(errno::ERR_INVAL);
        }

        // Step 4: Map 8 KiB user DMA memory (`dma_user_va` -> `dma_iova`, writable).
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

        // Zero the 2-page DMA buffer region before initializing virtqueue structures.
        let dma_va = dma_user_va as *mut u8;
        for off in 0..(DMA_LEN as usize) {
            unsafe { ptr::write_volatile(dma_va.add(off), 0u8) };
        }

        // Step 5: VirtIO-PCI 1.0 modern device & queue 0 initialization.
        let init_res = unsafe {
            Self::init_modern_device(common_cfg, notify_base, notify_cap.notify_mult, dma_iova)
        };
        let (notify_addr, supports_flush) = match init_res {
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
            capacity_sectors,
            supports_flush,
            common_cfg,
            notify_addr,
            dma_va,
            dma_iova,
            next_avail_idx: 0,
            last_used_idx: 0,
        })
    }

    unsafe fn init_modern_device(
        common_cfg: *mut u8,
        notify_base: *mut u8,
        notify_mult: u32,
        dma_iova: u64,
    ) -> Result<(*mut u16, bool), i64> {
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

        // 5.3 Feature negotiation: require VIRTIO_F_VERSION_1 (bit 32), accept
        // VIRTIO_F_ACCESS_PLATFORM (bit 33) and VIRTIO_BLK_F_FLUSH (bit 9) when advertised.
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
        let driver_feat_lo = dev_feat_lo & VIRTIO_BLK_F_FLUSH_LO;
        let driver_feat_hi =
            dev_feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
        let supports_flush = (driver_feat_lo & VIRTIO_BLK_F_FLUSH_LO) != 0;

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

        // 5.5 Configure split virtqueue 0 with non-identity IOVAs.
        let max_q = unsafe {
            mmio_write16(common_cfg, COMMON_QUEUE_SELECT, 0);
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
                dma_iova + DESC_OFF as u64,
            );
            mmio_write64_split(
                common_cfg,
                COMMON_QUEUE_DRIVER_LO,
                COMMON_QUEUE_DRIVER_HI,
                dma_iova + AVAIL_OFF as u64,
            );
            mmio_write64_split(
                common_cfg,
                COMMON_QUEUE_DEVICE_LO,
                COMMON_QUEUE_DEVICE_HI,
                dma_iova + USED_OFF as u64,
            );
            fence(Ordering::SeqCst);
            mmio_write16(common_cfg, COMMON_QUEUE_ENABLE, 1);
            fence(Ordering::SeqCst);

            // 5.6 DRIVER_OK.
            mmio_write8(
                common_cfg,
                COMMON_DEVICE_STATUS,
                feat_status | STATUS_DRIVER_OK,
            );
            fence(Ordering::SeqCst);

            Ok((notify_base.add(notify_off) as *mut u16, supports_flush))
        }
    }

    /// Submits descriptor chain starting at head `0`, notifies queue 0, polls the
    /// used ring until completion, and validates the VirtIO status byte.
    unsafe fn submit_and_wait(&mut self) -> Result<(), i64> {
        unsafe {
            // Post descriptor head 0 into the next available ring slot.
            let avail = self.dma_va.add(AVAIL_OFF) as *mut VirtqAvail;
            let ring_slot = (self.next_avail_idx as usize) % QUEUE_SIZE;
            ptr::write_volatile(ptr::addr_of_mut!((*avail).flags), 0u16);
            ptr::write_volatile(ptr::addr_of_mut!((*avail).ring[ring_slot]), 0u16);
            fence(Ordering::SeqCst);

            let new_avail = self.next_avail_idx.wrapping_add(1);
            ptr::write_volatile(ptr::addr_of_mut!((*avail).idx), new_avail);
            self.next_avail_idx = new_avail;
            fence(Ordering::SeqCst);

            // Notify queue 0 via VirtIO notify BAR.
            ptr::write_volatile(self.notify_addr, 0u16);
            fence(Ordering::SeqCst);

            // Poll Used Ring until the device advances `used.idx`.
            let used = self.dma_va.add(USED_OFF) as *const VirtqUsed;
            let mut completed = false;
            let mut cur_used = self.last_used_idx;
            for spin in 0..MAX_IO_SPINS {
                fence(Ordering::Acquire);
                cur_used = ptr::read_volatile(ptr::addr_of!((*used).idx));
                if cur_used != self.last_used_idx {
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
            self.last_used_idx = cur_used;

            fence(Ordering::Acquire);
            let status_byte = ptr::read_volatile(self.dma_va.add(STATUS_OFF));
            if status_byte != VIRTIO_BLK_S_OK {
                return Err(errno::ERR_INVAL);
            }
        }
        Ok(())
    }

    /// Reads a single 512-byte sector at logical block address `lba` into `buf`.
    ///
    /// Supports unlimited sequential sector reads, tracking `next_avail_idx` and
    /// `last_used_idx` with wrapping 16-bit ring indices.
    pub fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        if lba >= self.capacity_sectors {
            return Err(errno::ERR_INVAL);
        }

        unsafe {
            // Populate VirtIO block request header and status sentinel.
            ptr::write_volatile(
                self.dma_va.add(REQ_HDR_OFF) as *mut VirtioBlkReqHeader,
                VirtioBlkReqHeader {
                    req_type: VIRTIO_BLK_T_IN,
                    reserved: 0,
                    sector: lba,
                },
            );
            ptr::write_volatile(self.dma_va.add(STATUS_OFF), 0xFFu8);

            // Populate 3-descriptor chain (0 -> 1 -> 2).
            let desc_tbl = self.dma_va.add(DESC_OFF) as *mut VirtqDesc;
            ptr::write_volatile(
                desc_tbl.add(0),
                VirtqDesc {
                    addr: self.dma_iova + REQ_HDR_OFF as u64,
                    len: size_of::<VirtioBlkReqHeader>() as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: 1,
                },
            );
            ptr::write_volatile(
                desc_tbl.add(1),
                VirtqDesc {
                    addr: self.dma_iova + DATA_BUF_OFF as u64,
                    len: SECTOR_SIZE as u32,
                    flags: VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
                    next: 2,
                },
            );
            ptr::write_volatile(
                desc_tbl.add(2),
                VirtqDesc {
                    addr: self.dma_iova + STATUS_OFF as u64,
                    len: 1,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            );

            self.submit_and_wait()?;

            let data_ptr = self.dma_va.add(DATA_BUF_OFF);
            for (i, byte) in buf.iter_mut().enumerate() {
                *byte = ptr::read_volatile(data_ptr.add(i));
            }
        }

        Ok(())
    }

    /// Writes a single 512-byte sector at logical block address `lba` from `buf`.
    pub fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        if lba >= self.capacity_sectors {
            return Err(errno::ERR_INVAL);
        }

        unsafe {
            // Populate VirtIO block write request header, data payload, and status sentinel.
            ptr::write_volatile(
                self.dma_va.add(REQ_HDR_OFF) as *mut VirtioBlkReqHeader,
                VirtioBlkReqHeader {
                    req_type: VIRTIO_BLK_T_OUT,
                    reserved: 0,
                    sector: lba,
                },
            );
            let data_ptr = self.dma_va.add(DATA_BUF_OFF);
            for (i, &byte) in buf.iter().enumerate() {
                ptr::write_volatile(data_ptr.add(i), byte);
            }
            ptr::write_volatile(self.dma_va.add(STATUS_OFF), 0xFFu8);

            // Populate 3-descriptor chain (0 -> 1 -> 2).
            // Desc 1 omits VRING_DESC_F_WRITE because the device reads sector data from guest RAM.
            let desc_tbl = self.dma_va.add(DESC_OFF) as *mut VirtqDesc;
            ptr::write_volatile(
                desc_tbl.add(0),
                VirtqDesc {
                    addr: self.dma_iova + REQ_HDR_OFF as u64,
                    len: size_of::<VirtioBlkReqHeader>() as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: 1,
                },
            );
            ptr::write_volatile(
                desc_tbl.add(1),
                VirtqDesc {
                    addr: self.dma_iova + DATA_BUF_OFF as u64,
                    len: SECTOR_SIZE as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: 2,
                },
            );
            ptr::write_volatile(
                desc_tbl.add(2),
                VirtqDesc {
                    addr: self.dma_iova + STATUS_OFF as u64,
                    len: 1,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            );

            self.submit_and_wait()
        }
    }

    /// Flushes volatile device write caches (`VIRTIO_BLK_T_FLUSH`).
    ///
    /// If the device did not advertise `VIRTIO_BLK_F_FLUSH` (feature bit 9),
    /// returns `Ok(())` without submitting an unsupported command.
    pub fn flush(&mut self) -> Result<(), i64> {
        if !self.supports_flush {
            return Ok(());
        }

        unsafe {
            // Populate VirtIO block flush request header (sector MUST be 0) and status sentinel.
            ptr::write_volatile(
                self.dma_va.add(REQ_HDR_OFF) as *mut VirtioBlkReqHeader,
                VirtioBlkReqHeader {
                    req_type: VIRTIO_BLK_T_FLUSH,
                    reserved: 0,
                    sector: 0,
                },
            );
            ptr::write_volatile(self.dma_va.add(STATUS_OFF), 0xFFu8);

            // Populate 2-descriptor chain (0 -> 1): header -> status.
            let desc_tbl = self.dma_va.add(DESC_OFF) as *mut VirtqDesc;
            ptr::write_volatile(
                desc_tbl.add(0),
                VirtqDesc {
                    addr: self.dma_iova + REQ_HDR_OFF as u64,
                    len: size_of::<VirtioBlkReqHeader>() as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: 1,
                },
            );
            ptr::write_volatile(
                desc_tbl.add(1),
                VirtqDesc {
                    addr: self.dma_iova + STATUS_OFF as u64,
                    len: 1,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            );

            self.submit_and_wait()
        }
    }

    /// Returns the block device capacity in 512-byte sectors.
    #[inline]
    pub fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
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

    /// Resets the VirtIO device (`device_status = 0`) and unmaps its DMA region from the IOMMU.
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

impl BlockReader for VirtioBlkDriver {
    #[inline]
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        VirtioBlkDriver::read_sector(self, lba, buf)
    }
}

impl BlockDevice for VirtioBlkDriver {
    #[inline]
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        VirtioBlkDriver::write_sector(self, lba, buf)
    }

    #[inline]
    fn flush(&mut self) -> Result<(), i64> {
        VirtioBlkDriver::flush(self)
    }

    #[inline]
    fn sector_count(&self) -> u64 {
        self.capacity_sectors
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
        notify: &mut u16,
        capacity_sectors: u64,
        supports_flush: bool,
    ) -> VirtioBlkDriver {
        VirtioBlkDriver {
            pci_dev_idx: 0,
            iommu_cap: CapId(1),
            iommu_kind: iommu_kind::ARM_SMMUV3,
            capacity_sectors,
            supports_flush,
            common_cfg: ptr::null_mut(),
            notify_addr: notify as *mut u16,
            dma_va: dma.0.as_mut_ptr(),
            dma_iova: DEFAULT_DMA_IOVA,
            next_avail_idx: 0,
            last_used_idx: 0,
        }
    }

    #[test]
    fn virtio_blk_identity_matching() {
        assert!(is_virtio_blk_identity(0x1AF4_1001));
        assert!(is_virtio_blk_identity(0x1AF4_1042));
        assert!(!is_virtio_blk_identity(0x1AF4_1000));
        assert!(!is_virtio_blk_identity(0x8086_1001));
        assert!(!is_virtio_blk_identity(0));
    }

    #[test]
    fn write_sector_bounds_and_flush_noop() {
        let mut dma = Box::new(AlignedDma([0u8; DMA_LEN as usize]));
        let mut notify = 0u16;
        let mut drv = make_test_driver(&mut dma, &mut notify, 4, false);

        let payload = [0xA5u8; SECTOR_SIZE];
        assert_eq!(drv.write_sector(4, &payload), Err(errno::ERR_INVAL));
        assert_eq!(drv.write_sector(u64::MAX, &payload), Err(errno::ERR_INVAL));

        // When VIRTIO_BLK_F_FLUSH was not negotiated, flush() returns Ok(()) without touching queues.
        assert_eq!(drv.flush(), Ok(()));
        assert_eq!(drv.next_avail_idx, 0);
        assert_eq!(<VirtioBlkDriver as BlockDevice>::sector_count(&drv), 4);
    }

    #[test]
    fn write_sector_and_flush_descriptor_chains() {
        let mut dma = Box::new(AlignedDma([0u8; DMA_LEN as usize]));
        let mut notify = 0xFFFFu16;
        let dma_addr = dma.0.as_mut_ptr() as usize;

        let dev_thread = thread::spawn(move || {
            let base = dma_addr as *mut u8;
            let avail = unsafe { base.add(AVAIL_OFF) as *const VirtqAvail };
            let used = unsafe { base.add(USED_OFF) as *mut VirtqUsed };
            let descs = unsafe { base.add(DESC_OFF) as *const VirtqDesc };

            // Wait for request 1 (write_sector).
            for _ in 0..10_000_000 {
                fence(Ordering::Acquire);
                if unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) } == 1 {
                    break;
                }
                spin_loop();
            }
            unsafe {
                let hdr = ptr::read_volatile(base.add(REQ_HDR_OFF) as *const VirtioBlkReqHeader);
                assert_eq!(hdr.req_type, VIRTIO_BLK_T_OUT);
                assert_eq!(hdr.reserved, 0);
                assert_eq!(hdr.sector, 3);

                let d0 = ptr::read_volatile(descs.add(0));
                let d1 = ptr::read_volatile(descs.add(1));
                let d2 = ptr::read_volatile(descs.add(2));
                assert_eq!(d0.addr, DEFAULT_DMA_IOVA + REQ_HDR_OFF as u64);
                assert_eq!(d0.len, 16);
                assert_eq!(d0.flags, VRING_DESC_F_NEXT);
                assert_eq!(d0.next, 1);

                assert_eq!(d1.addr, DEFAULT_DMA_IOVA + DATA_BUF_OFF as u64);
                assert_eq!(d1.len, SECTOR_SIZE as u32);
                assert_eq!(d1.flags, VRING_DESC_F_NEXT);
                assert_eq!(d1.flags & VRING_DESC_F_WRITE, 0);
                assert_eq!(d1.next, 2);

                assert_eq!(d2.addr, DEFAULT_DMA_IOVA + STATUS_OFF as u64);
                assert_eq!(d2.len, 1);
                assert_eq!(d2.flags, VRING_DESC_F_WRITE);
                assert_eq!(d2.next, 0);

                for i in 0..SECTOR_SIZE {
                    assert_eq!(ptr::read_volatile(base.add(DATA_BUF_OFF + i)), (i & 0xFF) as u8);
                }

                ptr::write_volatile(base.add(STATUS_OFF), VIRTIO_BLK_S_OK);
                fence(Ordering::SeqCst);
                ptr::write_volatile(ptr::addr_of_mut!((*used).idx), 1);
                fence(Ordering::SeqCst);
            }

            // Wait for request 2 (flush).
            for _ in 0..10_000_000 {
                fence(Ordering::Acquire);
                if unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) } == 2 {
                    break;
                }
                spin_loop();
            }
            unsafe {
                let hdr = ptr::read_volatile(base.add(REQ_HDR_OFF) as *const VirtioBlkReqHeader);
                assert_eq!(hdr.req_type, VIRTIO_BLK_T_FLUSH);
                assert_eq!(hdr.reserved, 0);
                assert_eq!(hdr.sector, 0);

                let d0 = ptr::read_volatile(descs.add(0));
                let d1 = ptr::read_volatile(descs.add(1));
                assert_eq!(d0.addr, DEFAULT_DMA_IOVA + REQ_HDR_OFF as u64);
                assert_eq!(d0.len, 16);
                assert_eq!(d0.flags, VRING_DESC_F_NEXT);
                assert_eq!(d0.next, 1);

                assert_eq!(d1.addr, DEFAULT_DMA_IOVA + STATUS_OFF as u64);
                assert_eq!(d1.len, 1);
                assert_eq!(d1.flags, VRING_DESC_F_WRITE);
                assert_eq!(d1.next, 0);

                ptr::write_volatile(base.add(STATUS_OFF), VIRTIO_BLK_S_OK);
                fence(Ordering::SeqCst);
                ptr::write_volatile(ptr::addr_of_mut!((*used).idx), 2);
                fence(Ordering::SeqCst);
            }
        });

        let mut drv = make_test_driver(&mut dma, &mut notify, 8, true);
        let mut payload = [0u8; SECTOR_SIZE];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }

        let dev: &mut dyn BlockDevice = &mut drv;
        assert_eq!(dev.sector_count(), 8);
        assert_eq!(dev.write_sector(3, &payload), Ok(()));
        assert_eq!(dev.flush(), Ok(()));

        dev_thread.join().expect("mock virtio device thread failed");
        assert_eq!(notify, 0);
    }
}
