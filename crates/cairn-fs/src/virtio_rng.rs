//! Userspace VirtIO-PCI 1.0 modern hardware entropy driver (`VirtioRngDriver`)
//! and [`EntropySource`] abstraction.
//!
//! Uses Cairn's PCIe discovery, BAR mapping, and native hardware IOMMU opcodes
//! (`OP_PCI_ENUM_INFO`, `OP_PCI_BAR_MAP`, `OP_IOMMU_DOMAIN_CREATE`, `OP_IOMMU_MAP`,
//! `OP_IOMMU_UNMAP`) to obtain hardware randomness over `virtio-rng-pci`
//! request virtqueue 0 using an IOMMU-isolated DMA buffer.

use core::hint::spin_loop;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{Ordering, fence};

use cairn_abi::{errno, iommu_kind, opcode, pci_query};
use cairn_rt::{CapId, Sqe, SystemRing, enter_flags, ring_enter};

/// Default non-identity IOVA used for VirtIO-RNG DMA mappings.
pub const DEFAULT_DMA_IOVA: u64 = 0x0000_0000_2400_0000;

/// Size in bytes of the 2-page contiguous DMA buffer required by [`VirtioRngDriver`].
pub const DMA_LEN: u64 = 8192;

/// Virtual address stride per PCI BAR slot mapped via `OP_PCI_BAR_MAP`.
pub const BAR_MAP_STRIDE: u64 = 0x0000_0000_0010_0000;

/// Maximum bytes requested per single VirtIO-RNG virtqueue submission (1 page).
pub const MAX_CHUNK_LEN: usize = 4096;

const MAX_PCI_DEVICES: u64 = 32;
const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
const VIRTIO_DEV_RNG_TRANSITIONAL: u16 = 0x1005;
const VIRTIO_DEV_RNG_MODERN: u16 = 0x1044;

const VIRTIO_PCI_CAP_COMMON_CFG: u64 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u64 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u64 = 3;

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

// Feature word 1 bits (feature bits 32..63).
const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0; // bit 32
const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1; // bit 33 (QEMU iommu_platform=on)

// Split virtqueue parameters and 2-page DMA layout offsets:
// Page 0 (0x0000..0x0FFF): requestq (virtqueue 0) descriptor/avail/used rings.
// Page 1 (0x1000..0x1FFF): 4 KiB device-writable entropy staging buffer.
const QUEUE_SIZE: usize = 16;
const DESC_OFF: usize = 0x0000;
const AVAIL_OFF: usize = 0x0200;
const USED_OFF: usize = 0x0400;
const ENTROPY_BUF_OFF: usize = 0x1000;

const VRING_DESC_F_WRITE: u16 = 1 << 1;

const MAX_RESET_SPINS: usize = 1_000_000;
const MAX_IO_SPINS: usize = 10_000_000;
const YIELD_EVERY_SPINS: usize = 100_000;

/// Hardware or software random byte generator abstraction.
pub trait EntropySource {
    /// Fills `dst` with random bytes, returning the number of bytes written.
    fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64>;

    /// Reads 8 random bytes as a little-endian `u64`.
    fn next_u64(&mut self) -> Result<u64, i64> {
        let mut buf = [0u8; 8];
        let n = self.fill_bytes(&mut buf)?;
        if n < buf.len() {
            return Err(errno::ERR_INVAL);
        }
        Ok(u64::from_le_bytes(buf))
    }
}

/// Deterministic SplitMix64 entropy mixer / PRNG implementing [`EntropySource`].
///
/// Suitable for reproducible host unit tests and fast userspace stream
/// expansion after seeding from hardware entropy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Initializes a new SplitMix64 mixer from `seed`.
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advances the generator and returns the next 64-bit mixed value.
    #[inline]
    pub fn next_word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Mixes an additional 64-bit hardware entropy word into the state.
    #[inline]
    pub fn mix(&mut self, entropy: u64) {
        self.state ^= entropy;
        let _ = self.next_word();
    }
}

impl EntropySource for SplitMix64 {
    fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        let mut off = 0usize;
        while off < dst.len() {
            let word = self.next_word().to_le_bytes();
            let take = (dst.len() - off).min(word.len());
            dst[off..off + take].copy_from_slice(&word[..take]);
            off += take;
        }
        Ok(dst.len())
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
fn is_virtio_rng_identity(packed: u64) -> bool {
    let vendor = ((packed >> 16) & 0xFFFF) as u16;
    let device = (packed & 0xFFFF) as u16;
    vendor == VIRTIO_VENDOR_ID
        && (device == VIRTIO_DEV_RNG_TRANSITIONAL || device == VIRTIO_DEV_RNG_MODERN)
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

/// Userspace VirtIO-PCI 1.0 modern entropy device driver (`virtio-rng-pci`)
/// with hardware IOMMU DMA isolation.
pub struct VirtioRngDriver {
    pci_dev_idx: u32,
    iommu_cap: CapId,
    iommu_kind: u32,
    common_cfg: *mut u8,
    notify_addr: *mut u16,
    dma_va: *mut u8,
    dma_iova: u64,
    next_avail_idx: u16,
    last_used_idx: u16,
}

impl VirtioRngDriver {
    /// Counts the number of VirtIO entropy PCIe devices (`0x1AF4:0x1005` or
    /// `0x1AF4:0x1044`) discovered across PCIe device indices `0..32`.
    pub fn count_rng_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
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
            if is_virtio_rng_identity(cqe.result as u64) {
                count += 1;
            }
        }
        count
    }

    /// Discovers the first `virtio-rng-pci` device (ordinal `0`), maps its modern
    /// PCIe BARs, attaches a native hardware `IommuDomain`, maps 8 KiB of DMA memory
    /// (`dma_user_va` -> `dma_iova`), and initializes request virtqueue 0.
    pub fn probe_and_init(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        Self::probe_nth(sys, next_ud, 0, bar_map_base_va, dma_user_va, dma_iova)
    }

    /// Discovers the `rng_ordinal`-th `virtio-rng-pci` device, maps its modern
    /// PCIe BARs, attaches a native hardware `IommuDomain`, maps 8 KiB of DMA memory
    /// (`dma_user_va` -> `dma_iova`), and initializes request virtqueue 0.
    pub fn probe_nth(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        rng_ordinal: usize,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        if bar_map_base_va == 0 || dma_user_va == 0 || dma_iova == 0 {
            return Err(errno::ERR_INVAL);
        }

        // Step 1: Discover the `rng_ordinal`-th `virtio-rng-pci` via OP_PCI_ENUM_INFO.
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
            if is_virtio_rng_identity(cqe.result as u64) {
                if seen == rng_ordinal {
                    found_dev = Some(dev_idx);
                    break;
                }
                seen += 1;
            }
        }
        let dev_idx = found_dev.ok_or(errno::ERR_INVAL)?;

        // Query VirtIO-PCI modern capabilities (VirtIO entropy devices have no device_cfg).
        let common_cap =
            query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_COMMON_CFG)
                .ok_or(errno::ERR_INVAL)?;
        let notify_cap =
            query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_NOTIFY_CFG)
                .ok_or(errno::ERR_INVAL)?;
        let isr_cap = query_virtio_cap(sys, next_ud, dev_idx, VIRTIO_PCI_CAP_ISR_CFG);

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

        // Zero the 2-page DMA region before initializing virtqueue structures.
        let dma_va = dma_user_va as *mut u8;
        for off in 0..(DMA_LEN as usize) {
            unsafe { ptr::write_volatile(dma_va.add(off), 0u8) };
        }

        // Step 5: VirtIO-PCI 1.0 modern device & request virtqueue 0 initialization.
        let init_res = unsafe {
            Self::init_modern_device(common_cfg, notify_base, notify_cap.notify_mult, dma_iova)
        };
        let notify_addr = match init_res {
            Ok(addr) => addr,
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
    ) -> Result<*mut u16, i64> {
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
        // VIRTIO_F_ACCESS_PLATFORM (bit 33) when advertised.
        let dev_feat_hi = unsafe {
            mmio_write32(common_cfg, COMMON_DEVICE_FEATURE_SELECT, 1);
            fence(Ordering::SeqCst);
            mmio_read32(common_cfg, COMMON_DEVICE_FEATURE)
        };
        if (dev_feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            return Err(errno::ERR_INVAL);
        }
        let driver_feat_hi =
            dev_feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);

        unsafe {
            mmio_write32(common_cfg, COMMON_DRIVER_FEATURE_SELECT, 0);
            mmio_write32(common_cfg, COMMON_DRIVER_FEATURE, 0);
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

        // 5.5 Configure split virtqueue 0 (`requestq`) with non-identity IOVAs.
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

            Ok(notify_base.add(notify_off) as *mut u16)
        }
    }

    /// Submits a single device-writable entropy request of `req_len` bytes (`1..=MAX_CHUNK_LEN`),
    /// polls the used ring, and returns the actual byte count written by the device.
    unsafe fn request_chunk(&mut self, req_len: usize) -> Result<usize, i64> {
        unsafe {
            let desc_tbl = self.dma_va.add(DESC_OFF) as *mut VirtqDesc;
            ptr::write_volatile(
                desc_tbl.add(0),
                VirtqDesc {
                    addr: self.dma_iova + ENTROPY_BUF_OFF as u64,
                    len: req_len as u32,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            );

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

            let used_slot = (self.last_used_idx as usize) % QUEUE_SIZE;
            let elem = ptr::read_volatile(ptr::addr_of!((*used).ring[used_slot]));
            self.last_used_idx = cur_used;

            let written = (elem.len as usize).min(req_len);
            if written == 0 {
                return Err(errno::ERR_INVAL);
            }
            Ok(written)
        }
    }

    /// Fills `dst` with hardware entropy bytes from the `virtio-rng-pci` device.
    ///
    /// Automatically chunks requests larger than [`MAX_CHUNK_LEN`] and handles
    /// partial device completions until all bytes of `dst` are filled.
    pub fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        let mut filled = 0usize;
        while filled < dst.len() {
            let want = (dst.len() - filled).min(MAX_CHUNK_LEN);
            let got = unsafe { self.request_chunk(want)? };
            unsafe {
                fence(Ordering::Acquire);
                let src_ptr = self.dma_va.add(ENTROPY_BUF_OFF);
                for i in 0..got {
                    dst[filled + i] = ptr::read_volatile(src_ptr.add(i));
                }
            }
            filled += got;
        }
        Ok(filled)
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

impl EntropySource for VirtioRngDriver {
    #[inline]
    fn fill_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        VirtioRngDriver::fill_bytes(self, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;
    use std::thread;
    use std::vec;

    #[repr(align(4096))]
    struct AlignedDma([u8; DMA_LEN as usize]);

    fn make_test_driver(dma: &mut AlignedDma, notify: &mut u16) -> VirtioRngDriver {
        VirtioRngDriver {
            pci_dev_idx: 0,
            iommu_cap: CapId(1),
            iommu_kind: iommu_kind::ARM_SMMUV3,
            common_cfg: ptr::null_mut(),
            notify_addr: notify as *mut u16,
            dma_va: dma.0.as_mut_ptr(),
            dma_iova: DEFAULT_DMA_IOVA,
            next_avail_idx: 0,
            last_used_idx: 0,
        }
    }

    #[test]
    fn virtio_rng_identity_matching() {
        assert!(is_virtio_rng_identity(0x1AF4_1005));
        assert!(is_virtio_rng_identity(0x1AF4_1044));
        assert!(!is_virtio_rng_identity(0x1AF4_1001));
        assert!(!is_virtio_rng_identity(0x1AF4_1042));
        assert!(!is_virtio_rng_identity(0x8086_1005));
        assert!(!is_virtio_rng_identity(0));
    }

    #[test]
    fn splitmix64_entropy_source_behaviour() {
        let mut a = SplitMix64::new(0xDEAD_BEEF_CAFE_BABE);
        let mut b = SplitMix64::new(0xDEAD_BEEF_CAFE_BABE);
        let mut c = SplitMix64::new(0x1234_5678_9ABC_DEF0);

        let mut buf_a = [0u8; 37];
        let mut buf_b = [0u8; 37];
        let mut buf_c = [0u8; 37];
        assert_eq!(a.fill_bytes(&mut buf_a), Ok(37));
        assert_eq!(b.fill_bytes(&mut buf_b), Ok(37));
        assert_eq!(c.fill_bytes(&mut buf_c), Ok(37));
        assert_eq!(buf_a, buf_b);
        assert_ne!(buf_a, buf_c);
        assert_eq!(a.fill_bytes(&mut []), Ok(0));

        // Verify next_u64 matches fill_bytes little-endian framing.
        let mut d1 = SplitMix64::new(42);
        let mut d2 = SplitMix64::new(42);
        let word = d1.next_u64().expect("next_u64");
        let mut raw = [0u8; 8];
        assert_eq!(d2.fill_bytes(&mut raw), Ok(8));
        assert_eq!(word, u64::from_le_bytes(raw));

        // Mixing extra entropy diverges the stream.
        d1.mix(0x55AA_55AA_55AA_55AA);
        assert_ne!(d1.next_u64().unwrap(), d2.next_u64().unwrap());
    }

    #[test]
    fn virtio_rng_fill_bytes_single_partial_and_multi_chunk() {
        let mut dma = Box::new(AlignedDma([0u8; DMA_LEN as usize]));
        let mut notify = 0xFFFFu16;
        let dma_addr = dma.0.as_mut_ptr() as usize;

        // Device thread handles 4 requests:
        // 1) 32-byte fill -> completes full 32 bytes.
        // 2..4) 5000-byte fill -> returns 1000 (short), then 3096 (short), then 904 (final).
        let dev_thread = thread::spawn(move || {
            let base = dma_addr as *mut u8;
            let avail = unsafe { base.add(AVAIL_OFF) as *const VirtqAvail };
            let used = unsafe { base.add(USED_OFF) as *mut VirtqUsed };
            let descs = unsafe { base.add(DESC_OFF) as *const VirtqDesc };

            let mut dev_prng = SplitMix64::new(0xCA1A_0000_0000_0001);
            let plan: &[(usize, usize)] = &[
                (32, 32),
                (MAX_CHUNK_LEN, 1000),
                (4000, 3096),
                (904, 904),
            ];

            for (step, &(expected_req_len, reply_len)) in plan.iter().enumerate() {
                let target_avail = (step + 1) as u16;
                for _ in 0..10_000_000 {
                    fence(Ordering::Acquire);
                    if unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) } == target_avail {
                        break;
                    }
                    spin_loop();
                }

                unsafe {
                    let d0 = ptr::read_volatile(descs.add(0));
                    assert_eq!(d0.addr, DEFAULT_DMA_IOVA + ENTROPY_BUF_OFF as u64);
                    assert_eq!(d0.len, expected_req_len as u32);
                    assert_eq!(d0.flags, VRING_DESC_F_WRITE);
                    assert_eq!(d0.next, 0);

                    let mut bytes = vec![0u8; reply_len];
                    dev_prng.fill_bytes(&mut bytes).unwrap();
                    let dst_ptr = base.add(ENTROPY_BUF_OFF);
                    for (i, &b) in bytes.iter().enumerate() {
                        ptr::write_volatile(dst_ptr.add(i), b);
                    }

                    let used_slot = step % QUEUE_SIZE;
                    ptr::write_volatile(
                        ptr::addr_of_mut!((*used).ring[used_slot]),
                        VirtqUsedElem {
                            id: 0,
                            len: reply_len as u32,
                        },
                    );
                    fence(Ordering::SeqCst);
                    ptr::write_volatile(ptr::addr_of_mut!((*used).idx), target_avail);
                    fence(Ordering::SeqCst);
                }
            }
        });

        let mut drv = make_test_driver(&mut dma, &mut notify);
        assert_eq!(drv.fill_bytes(&mut []), Ok(0));
        assert_eq!(drv.next_avail_idx, 0);

        let mut expected_prng = SplitMix64::new(0xCA1A_0000_0000_0001);

        let mut small = [0u8; 32];
        let src: &mut dyn EntropySource = &mut drv;
        assert_eq!(src.fill_bytes(&mut small), Ok(32));
        let mut expected_small = [0u8; 32];
        expected_prng.fill_bytes(&mut expected_small).unwrap();
        assert_eq!(small, expected_small);

        let mut big = vec![0u8; 5000];
        assert_eq!(src.fill_bytes(&mut big), Ok(5000));
        let mut expected_big = vec![0u8; 5000];
        expected_prng.fill_bytes(&mut expected_big[0..1000]).unwrap();
        expected_prng.fill_bytes(&mut expected_big[1000..4096]).unwrap();
        expected_prng.fill_bytes(&mut expected_big[4096..5000]).unwrap();
        assert_eq!(big, expected_big);

        dev_thread.join().expect("mock virtio-rng device thread failed");
        assert_eq!(notify, 0);
    }
}
