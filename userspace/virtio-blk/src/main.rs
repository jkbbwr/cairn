#![no_std]
#![no_main]

//! Cairn OS userspace VirtIO-PCI 1.0 Modern Block Probe (`virtio-blk`).
//!
//! Exercises end-to-end hardware DMA isolation from userspace using [`cairn_rt::pci`]:
//! 1. Enumerates PCIe devices via `OP_PCI_ENUM_INFO` and locates `virtio-blk-pci`.
//! 2. Maps required VirtIO-PCI MMIO BAR(s) via `OP_PCI_BAR_MAP`.
//! 3. Creates and attaches a native hardware `IommuDomain` via `OP_IOMMU_DOMAIN_CREATE`
//!    (requiring ARM SMMUv3, Intel VT-d, or RISC-V IOMMU — never identity fallback).
//! 4. Maps the domain's 2-page DMA `BufferSlab` at non-identity IOVA `0x2000_0000`
//!    via `OP_IOMMU_MAP` so DMA succeeds ONLY through real hardware IOMMU translation.
//! 5. Initializes the VirtIO-PCI 1.0 modern split virtqueue, reads sector 0
//!    (`VIRTIO_BLK_T_IN`), verifies status `VIRTIO_BLK_S_OK` and MBR signature `0x55 0xAA`.
//! 6. Resets the device, unmaps DMA via `OP_IOMMU_UNMAP`, emits
//!    `OP_NOP(0xCAFE_BABE_0000_0005)`, and parks.

use core::hint::spin_loop;
use core::mem::{offset_of, size_of};
use core::panic::PanicInfo;
use core::ptr;

use cairn_abi::{opcode, pci_query};
use cairn_rt::pci::{
    BAR_MAP_STRIDE, MmioRegion, create_iommu_domain, dma_mb, dma_rmb, dma_wmb, find_pci_device,
    iommu_map_range, iommu_unmap_range, map_pci_bar,
};
use cairn_rt::{NullAlloc, Sqe, SystemRing, UserBootstrap, enter_flags, ring_enter};

#[global_allocator]
static ALLOC: NullAlloc = NullAlloc;

const BAR_MAP_VA: u64 = 0x0000_0000_0700_0000;
const DMA_IOVA_BASE: u64 = 0x0000_0000_2000_0000;
const DMA_LEN: u64 = 8192;

const VIRTIO_BLK_SUCCESS_MARKER: u64 = 0xCAFE_BABE_0000_0005;
const VIRTIO_BLK_FAIL_BASE: u64 = 0xDEAD_BEEF_0000_5000;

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
const VIRTIO_BLK_S_OK: u8 = 0;
const SECTOR_BYTES: usize = 512;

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

fn fail_and_park(sys: &mut SystemRing, code: u64) -> ! {
    let _ = sys.nop(VIRTIO_BLK_FAIL_BASE | code);
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[inline]
fn next_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

fn query_virtio_cap(
    sys: &mut SystemRing,
    ud_seq: &mut u64,
    dev_idx: u64,
    cfg_type: u64,
) -> Option<VirtioCapLoc> {
    let cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_PCI_ENUM_INFO,
            user_data: next_ud(ud_seq),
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
    ud_seq: &mut u64,
    dev_idx: u64,
    bar: u8,
    bars: &mut [Option<MmioRegion>; 6],
) -> MmioRegion {
    let idx = bar as usize;
    if idx >= 6 {
        fail_and_park(sys, 0x07);
    }
    if let Some(region) = bars[idx] {
        return region;
    }
    let dst_va = BAR_MAP_VA + (bar as u64) * BAR_MAP_STRIDE;
    let Ok(region) = map_pci_bar(sys, ud_seq, dev_idx, bar, dst_va) else {
        fail_and_park(sys, 0x07);
    };
    bars[idx] = Some(region);
    region
}

#[inline]
fn cap_mmio(bar: MmioRegion, cap: VirtioCapLoc, sys: &mut SystemRing) -> MmioRegion {
    let Some(ptr) = bar.ptr_at(cap.offset as usize) else {
        fail_and_park(sys, 0x07);
    };
    unsafe { MmioRegion::from_raw(ptr, bar.len() - cap.offset as usize) }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let mut ud_seq: u64 = 0x5000;

    let slab_bytes = (boot.slab_slot_size as u64).saturating_mul(boot.slab_slot_count as u64);
    if boot.slab_va == 0 || slab_bytes < DMA_LEN {
        fail_and_park(&mut sys, 0x01);
    }

    // Step 1: Discover `virtio-blk-pci` via OP_PCI_ENUM_INFO.
    let Ok(dev) = find_pci_device(&mut sys, &mut ud_seq, 0, |d| {
        d.vendor_id == VIRTIO_VENDOR_ID
            && (d.device_id == VIRTIO_DEV_BLK_TRANSITIONAL || d.device_id == VIRTIO_DEV_BLK_MODERN)
    }) else {
        fail_and_park(&mut sys, 0x03);
    };
    let dev_idx = dev.dev_idx;

    // Query VirtIO-PCI modern capabilities (common, notify, isr, device).
    let Some(common_cap) =
        query_virtio_cap(&mut sys, &mut ud_seq, dev_idx, VIRTIO_PCI_CAP_COMMON_CFG)
    else {
        fail_and_park(&mut sys, 0x04);
    };
    let Some(notify_cap) =
        query_virtio_cap(&mut sys, &mut ud_seq, dev_idx, VIRTIO_PCI_CAP_NOTIFY_CFG)
    else {
        fail_and_park(&mut sys, 0x05);
    };
    let isr_cap = query_virtio_cap(&mut sys, &mut ud_seq, dev_idx, VIRTIO_PCI_CAP_ISR_CFG);
    let Some(device_cap) =
        query_virtio_cap(&mut sys, &mut ud_seq, dev_idx, VIRTIO_PCI_CAP_DEVICE_CFG)
    else {
        fail_and_park(&mut sys, 0x06);
    };

    // Step 2: Map required VirtIO-PCI MMIO BAR(s) via OP_PCI_BAR_MAP.
    let mut bars: [Option<MmioRegion>; 6] = [None; 6];
    let common_bar = ensure_bar_mapped(&mut sys, &mut ud_seq, dev_idx, common_cap.bar, &mut bars);
    let notify_bar = ensure_bar_mapped(&mut sys, &mut ud_seq, dev_idx, notify_cap.bar, &mut bars);
    let device_bar = ensure_bar_mapped(&mut sys, &mut ud_seq, dev_idx, device_cap.bar, &mut bars);
    if let Some(isr) = isr_cap {
        let _ = ensure_bar_mapped(&mut sys, &mut ud_seq, dev_idx, isr.bar, &mut bars);
    }

    let common_cfg = cap_mmio(common_bar, common_cap, &mut sys);
    let notify_base = cap_mmio(notify_bar, notify_cap, &mut sys);
    let device_cfg = cap_mmio(device_bar, device_cap, &mut sys);

    // Sanity-check block device capacity (> 0 sectors) via device-specific config.
    if unsafe { device_cfg.read64_split(0) } == 0 {
        fail_and_park(&mut sys, 0x08);
    }

    // Step 3: Create and attach a native hardware IommuDomain (no identity fallback).
    let Ok((iommu_cap, _kind)) = create_iommu_domain(&mut sys, &mut ud_seq, dev_idx, true) else {
        fail_and_park(&mut sys, 0x10);
    };

    // Step 4: Map 2-page BufferSlab into the IommuDomain at non-identity IOVA `DMA_IOVA_BASE`.
    if iommu_map_range(
        &mut sys,
        &mut ud_seq,
        iommu_cap,
        boot.slab_va as u64,
        DMA_IOVA_BASE,
        DMA_LEN,
    )
    .is_err()
    {
        fail_and_park(&mut sys, 0x11);
    }

    // Zero the 2-page DMA buffer region before initializing rings and buffers.
    let slab_ptr = boot.slab_va as *mut u8;
    for off in 0..(DMA_LEN as usize) {
        unsafe { ptr::write_volatile(slab_ptr.add(off), 0u8) };
    }

    // Step 5: VirtIO-PCI 1.0 Modern Device Initialization.
    unsafe {
        // 5.1 Reset device and wait for device_status == 0.
        common_cfg.write8(COMMON_DEVICE_STATUS, 0);
        dma_mb();
        let mut reset_ok = false;
        for _ in 0..MAX_RESET_SPINS {
            if common_cfg.read8(COMMON_DEVICE_STATUS) == 0 {
                reset_ok = true;
                break;
            }
            spin_loop();
        }
        if !reset_ok {
            fail_and_park(&mut sys, 0x20);
        }

        // 5.2 ACKNOWLEDGE -> ACKNOWLEDGE | DRIVER.
        common_cfg.write8(COMMON_DEVICE_STATUS, STATUS_ACKNOWLEDGE);
        dma_mb();
        common_cfg.write8(COMMON_DEVICE_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        dma_mb();

        // 5.3 Negotiate features: require VIRTIO_F_VERSION_1 (bit 32), and
        // accept VIRTIO_F_ACCESS_PLATFORM (bit 33) when advertised by QEMU IOMMU devices.
        common_cfg.write32(COMMON_DEVICE_FEATURE_SELECT, 1);
        dma_mb();
        let dev_feat_hi = common_cfg.read32(COMMON_DEVICE_FEATURE);
        if (dev_feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            fail_and_park(&mut sys, 0x21);
        }
        let driver_feat_hi =
            dev_feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);

        common_cfg.write32(COMMON_DRIVER_FEATURE_SELECT, 0);
        common_cfg.write32(COMMON_DRIVER_FEATURE, 0);
        common_cfg.write32(COMMON_DRIVER_FEATURE_SELECT, 1);
        common_cfg.write32(COMMON_DRIVER_FEATURE, driver_feat_hi);
        dma_mb();

        // 5.4 FEATURES_OK + verify device accepted feature set.
        let feat_status = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK;
        common_cfg.write8(COMMON_DEVICE_STATUS, feat_status);
        dma_mb();
        if (common_cfg.read8(COMMON_DEVICE_STATUS) & STATUS_FEATURES_OK) == 0 {
            fail_and_park(&mut sys, 0x22);
        }

        // 5.5 Configure Queue 0 using non-identity IOVAs.
        common_cfg.write16(COMMON_QUEUE_SELECT, 0);
        dma_mb();
        if common_cfg.read16(COMMON_QUEUE_SIZE) < QUEUE_SIZE as u16 {
            fail_and_park(&mut sys, 0x23);
        }
        common_cfg.write16(COMMON_QUEUE_SIZE, QUEUE_SIZE as u16);
        let q_notify_off = common_cfg.read16(COMMON_QUEUE_NOTIFY_OFF);

        common_cfg.write64_split_at(
            COMMON_QUEUE_DESC_LO,
            COMMON_QUEUE_DESC_HI,
            DMA_IOVA_BASE + DESC_OFF as u64,
        );
        common_cfg.write64_split_at(
            COMMON_QUEUE_DRIVER_LO,
            COMMON_QUEUE_DRIVER_HI,
            DMA_IOVA_BASE + AVAIL_OFF as u64,
        );
        common_cfg.write64_split_at(
            COMMON_QUEUE_DEVICE_LO,
            COMMON_QUEUE_DEVICE_HI,
            DMA_IOVA_BASE + USED_OFF as u64,
        );
        dma_mb();
        common_cfg.write16(COMMON_QUEUE_ENABLE, 1);
        dma_mb();

        // 5.6 DRIVER_OK.
        common_cfg.write8(COMMON_DEVICE_STATUS, feat_status | STATUS_DRIVER_OK);
        dma_mb();

        // Step 6: Prepare 3-descriptor VIRTIO_BLK_T_IN sector 0 read request.
        ptr::write_volatile(
            slab_ptr.add(REQ_HDR_OFF) as *mut VirtioBlkReqHeader,
            VirtioBlkReqHeader {
                req_type: VIRTIO_BLK_T_IN,
                reserved: 0,
                sector: 0,
            },
        );
        for i in 0..SECTOR_BYTES {
            ptr::write_volatile(slab_ptr.add(DATA_BUF_OFF + i), 0xAAu8);
        }
        ptr::write_volatile(slab_ptr.add(STATUS_OFF), 0xFFu8);

        let desc_tbl = slab_ptr.add(DESC_OFF) as *mut VirtqDesc;
        ptr::write_volatile(
            desc_tbl.add(0),
            VirtqDesc {
                addr: DMA_IOVA_BASE + REQ_HDR_OFF as u64,
                len: size_of::<VirtioBlkReqHeader>() as u32,
                flags: VRING_DESC_F_NEXT,
                next: 1,
            },
        );
        ptr::write_volatile(
            desc_tbl.add(1),
            VirtqDesc {
                addr: DMA_IOVA_BASE + DATA_BUF_OFF as u64,
                len: SECTOR_BYTES as u32,
                flags: VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
                next: 2,
            },
        );
        ptr::write_volatile(
            desc_tbl.add(2),
            VirtqDesc {
                addr: DMA_IOVA_BASE + STATUS_OFF as u64,
                len: 1,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );

        let avail = slab_ptr.add(AVAIL_OFF) as *mut VirtqAvail;
        ptr::write_volatile(ptr::addr_of_mut!((*avail).flags), 0u16);
        ptr::write_volatile(ptr::addr_of_mut!((*avail).ring[0]), 0u16);
        dma_wmb();
        ptr::write_volatile(ptr::addr_of_mut!((*avail).idx), 1u16);
        dma_mb();

        // Notify Queue 0 via VirtIO notify BAR.
        let Some(notify_off) = (q_notify_off as usize).checked_mul(notify_cap.notify_mult as usize)
        else {
            fail_and_park(&mut sys, 0x24);
        };
        notify_base.write16(notify_off, 0u16);
        dma_mb();

        // Poll Used Ring until device writes completion.
        let used = slab_ptr.add(USED_OFF) as *const VirtqUsed;
        let mut used_idx = 0u16;
        for spin in 0..MAX_IO_SPINS {
            dma_rmb();
            used_idx = ptr::read_volatile(ptr::addr_of!((*used).idx));
            if used_idx >= 1 {
                break;
            }
            if (spin + 1) % YIELD_EVERY_SPINS == 0 {
                let _ = sys.yield_now();
            } else {
                spin_loop();
            }
        }
        if used_idx < 1 {
            fail_and_park(&mut sys, 0x30);
        }

        dma_rmb();
        if ptr::read_volatile(slab_ptr.add(STATUS_OFF)) != VIRTIO_BLK_S_OK {
            fail_and_park(&mut sys, 0x31);
        }

        // Verify QEMU vvfat MBR boot signature (0x55 0xAA at sector bytes 510..511).
        let sig0 = ptr::read_volatile(slab_ptr.add(DATA_BUF_OFF + 510));
        let sig1 = ptr::read_volatile(slab_ptr.add(DATA_BUF_OFF + 511));
        if sig0 != 0x55 || sig1 != 0xAA {
            fail_and_park(&mut sys, 0x32);
        }

        // Step 7: Quiesce device cleanly before unmapping DMA.
        common_cfg.write8(COMMON_DEVICE_STATUS, 0);
        dma_mb();
    }

    // Step 8: Unmap DMA region from hardware IOMMU.
    if iommu_unmap_range(&mut sys, &mut ud_seq, iommu_cap, DMA_IOVA_BASE, DMA_LEN).is_err() {
        fail_and_park(&mut sys, 0x40);
    }

    if sys.nop(VIRTIO_BLK_SUCCESS_MARKER).is_err() {
        fail_and_park(&mut sys, 0x41);
    }

    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}
