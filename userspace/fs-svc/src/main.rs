#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process Filesystem Service (`fs-svc`, protocol `cairn.fs.v1`).
//!
//! Runs in its own isolated `VSpace` and hardware `IommuDomain`, serving capability-attenuated
//! multi-mount VFS requests (`ext4`, `FAT32`, `9P2000.L`, `TmpFs`) over SPSC rings and shared
//! `BufferSlab`s:
//! - Attaches to `CapId::BOOTSTRAP_ENDPOINT` via `OP_RING_CREATE` (or uses pre-mapped bootstrap
//!   ring descriptors when spawned via supervisor pairing).
//! - Always initializes `/tmp` (`TmpFs`) by default and applies declarative `mounts.conf`
//!   (probing optional VirtIO-PCI block devices, VirtIO-9p host shares, or `blk-svc` endpoints).
//! - Serves `cairn.fs.v1` operations through [`FsRouter`] with `DirCap` confinement, monotonic
//!   attenuation, cascading revocation, streaming >4 KiB reads/writes, universal
//!   `SVC_OP_DESCRIBE`, and Dekker `OP_WAIT_ANY` idle parking.

extern crate alloc;

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::panic::PanicInfo;
use core::ptr::{self, NonNull};

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, errno, opcode,
    sqe_flags,
};
use cairn_ext4::Ext4Volume;
use cairn_fs::{
    BlockDevice, BlockReader, DirRights, Fat32Volume, MountFs, NinePFs, NinePTransport,
    SECTOR_SIZE, TmpFs, Virtio9pDevice, VirtioBlkDriver, virtio::DMA_LEN as BLK_DMA_LEN,
    virtio_9p::DMA_LEN as P9_DMA_LEN,
};
use cairn_rt::{SlabView, SystemRing, UserBootstrap, bump_ud};
use cairn_std::DemandZeroHeap;
use cairn_svc::blk::BlkServiceClient;
use cairn_svc::fs::{
    Ext4Mount, FS_SVC_SHUTDOWN_MARKER, FsKind, FsRouter, MountSpec, RIGHTS_RW, fs_op,
};
use cairn_svc::{
    DEFAULT_MAX_BATCH, RpcServer, ServerAction, attach_bootstrap_or_endpoint, park_with_wait_any,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();


/// Virtual address used when attaching to `CapId::BOOTSTRAP_ENDPOINT` via `OP_RING_CREATE`.
const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0400_0000;
/// Base VA for attaching optional out-of-process `blk-svc` endpoint rings (`from=blk-ep:<cap>`).
const BLK_CLIENT_RING_VA_BASE: u64 = 0x0000_0000_0500_0000;
const BLK_CLIENT_RING_STRIDE: u64 = 0x0004_0000; // 256 KiB per blk-svc client ring + slab
const MAX_BLK_CLIENT_SLOTS: usize = 64;

/// Non-overlapping virtual address windows for up to 32 VirtIO-PCI devices.
const BAR_MAP_BASE_VA: u64 = 0x0000_0000_0700_0000;
const BAR_MAP_DEV_STRIDE: u64 = 0x0080_0000;
const DMA_VA_BASE: u64 = 0x0000_0000_2000_0000;
const DMA_VA_STRIDE: u64 = 0x0001_0000; // 64 KiB per device (>= P9_DMA_LEN 36 KiB)
const DMA_IOVA_BASE: u64 = 0x0000_0000_2400_0000;
const DMA_IOVA_STRIDE: u64 = 0x0010_0000;
const MAX_HW_DEVICE_SLOTS: usize = 32;

const _: () = {
    assert!(
        BLK_CLIENT_RING_VA_BASE + (MAX_BLK_CLIENT_SLOTS as u64) * BLK_CLIENT_RING_STRIDE
            <= BAR_MAP_BASE_VA
    );
    assert!(BAR_MAP_BASE_VA + (MAX_HW_DEVICE_SLOTS as u64) * BAR_MAP_DEV_STRIDE <= DMA_VA_BASE);
    assert!(BLK_DMA_LEN <= DMA_VA_STRIDE && P9_DMA_LEN <= DMA_VA_STRIDE);
};

/// Idle `OP_WAIT_ANY` wakeup horizon (`50 ms`) after Dekker `arm_notify_and_check_empty`.
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 50_000_000;

const SYS_UD_DOORBELL_BASE: u64 = 0xF500_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0F00;

/// Default declarative `mounts.conf` applied at startup after `/tmp` is initialized.
/// Optional storage and host-share devices are probed without failing if absent.
const DEFAULT_MOUNTS_CONF: &str = "\
# Cairn fs-svc default mount configuration
mount /fat   from=blk0    fs=fat32  rights=rw  optional=true
mount /ext4  from=blk1    fs=ext4   rights=rw  optional=true
mount /host  from=9p:host fs=9p     rights=rw  optional=true
";

/// Owned `BlockDevice` adapter backed by an out-of-process `blk-svc` SPSC endpoint.
/// Releases its doorbell capability, ring/slab mapping, and VA slot automatically on drop.
struct EndpointBlockDevice {
    client: BlkServiceClient,
    sys: Rc<RefCell<SystemRing>>,
    next_ud: Rc<RefCell<u64>>,
    blk_slots: Rc<RefCell<[bool; MAX_BLK_CLIENT_SLOTS]>>,
    slot: usize,
    db_cap: CapId,
    base_va: u64,
    mapped_len: u64,
}

impl Drop for EndpointBlockDevice {
    fn drop(&mut self) {
        let mut sys = self.sys.borrow_mut();
        let mut ud = self.next_ud.borrow_mut();
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_REVOKE,
            flags: sqe_flags::FORCE_CASCADE,
            cap_or_grant: self.db_cap.raw(),
            user_data: bump_ud(&mut ud),
            ..Sqe::default()
        });
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_UNMAP,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: bump_ud(&mut ud),
            args: [self.base_va, self.mapped_len, 0, 0],
            ..Sqe::default()
        });
        self.blk_slots.borrow_mut()[self.slot] = false;
    }
}

impl BlockReader for EndpointBlockDevice {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        let mut sys = self.sys.borrow_mut();
        self.client.read_sector(&mut sys, lba, buf)
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), i64> {
        let mut sys = self.sys.borrow_mut();
        self.client.read_sectors(&mut sys, lba, buf)
    }
}

impl BlockDevice for EndpointBlockDevice {
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        let mut sys = self.sys.borrow_mut();
        self.client.write_sector(&mut sys, lba, buf)
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), i64> {
        let mut sys = self.sys.borrow_mut();
        self.client.write_sectors(&mut sys, lba, buf)
    }

    fn flush(&mut self) -> Result<(), i64> {
        let mut sys = self.sys.borrow_mut();
        self.client.flush(&mut sys)
    }

    fn sector_count(&self) -> u64 {
        self.client.capacity_sectors()
    }
}

/// Owned `VirtioBlkDriver` wrapper that resets the device, unmaps IOMMU & DMA VA, and
/// frees its hardware window slot automatically on mount failure or unmount.
struct ManagedVirtioBlk {
    drv: Option<VirtioBlkDriver>,
    sys: Rc<RefCell<SystemRing>>,
    next_ud: Rc<RefCell<u64>>,
    hw_slots: Rc<RefCell<[bool; MAX_HW_DEVICE_SLOTS]>>,
    slot: usize,
    dma_va: u64,
    dma_len: u64,
}

impl Drop for ManagedVirtioBlk {
    fn drop(&mut self) {
        let mut sys = self.sys.borrow_mut();
        let mut ud = self.next_ud.borrow_mut();
        if let Some(drv) = self.drv.take() {
            let _ = drv.shutdown_and_unmap(&mut sys, &mut ud);
        }
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_UNMAP,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: bump_ud(&mut ud),
            args: [self.dma_va, self.dma_len, 0, 0],
            ..Sqe::default()
        });
        self.hw_slots.borrow_mut()[self.slot] = false;
    }
}

impl BlockReader for ManagedVirtioBlk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        self.drv.as_mut().ok_or(errno::ERR_INVAL)?.read_sector(lba, buf)
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), i64> {
        self.drv.as_mut().ok_or(errno::ERR_INVAL)?.read_sectors(lba, buf)
    }
}

impl BlockDevice for ManagedVirtioBlk {
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        self.drv.as_mut().ok_or(errno::ERR_INVAL)?.write_sector(lba, buf)
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), i64> {
        self.drv.as_mut().ok_or(errno::ERR_INVAL)?.write_sectors(lba, buf)
    }

    fn flush(&mut self) -> Result<(), i64> {
        self.drv.as_mut().ok_or(errno::ERR_INVAL)?.flush()
    }

    fn sector_count(&self) -> u64 {
        self.drv.as_ref().map_or(0, BlockDevice::sector_count)
    }
}

/// Owned `Virtio9pDevice` wrapper that resets the device, unmaps IOMMU & DMA VA, and
/// frees its hardware window slot automatically on mount failure or unmount.
struct ManagedVirtio9p {
    dev: Option<Virtio9pDevice>,
    sys: Rc<RefCell<SystemRing>>,
    next_ud: Rc<RefCell<u64>>,
    hw_slots: Rc<RefCell<[bool; MAX_HW_DEVICE_SLOTS]>>,
    slot: usize,
    dma_va: u64,
    dma_len: u64,
}

impl Drop for ManagedVirtio9p {
    fn drop(&mut self) {
        let mut sys = self.sys.borrow_mut();
        let mut ud = self.next_ud.borrow_mut();
        if let Some(dev) = self.dev.take() {
            let _ = dev.shutdown_and_unmap(&mut sys, &mut ud);
        }
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_UNMAP,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: bump_ud(&mut ud),
            args: [self.dma_va, self.dma_len, 0, 0],
            ..Sqe::default()
        });
        self.hw_slots.borrow_mut()[self.slot] = false;
    }
}

impl NinePTransport for ManagedVirtio9p {
    fn max_message_size(&self) -> u32 {
        self.dev
            .as_ref()
            .map_or(0, NinePTransport::max_message_size)
    }

    fn transact(&mut self, request: &[u8]) -> Result<Vec<u8>, i64> {
        self.dev.as_mut().ok_or(errno::ERR_INVAL)?.transact(request)
    }
}

/// Device & mount-backend allocator used by `fs-svc` for `mounts.conf` and `MOUNT` RPCs.
struct DeviceMountOpener {
    sys: Rc<RefCell<SystemRing>>,
    next_ud: Rc<RefCell<u64>>,
    hw_slots: Rc<RefCell<[bool; MAX_HW_DEVICE_SLOTS]>>,
    blk_slots: Rc<RefCell<[bool; MAX_BLK_CLIENT_SLOTS]>>,
}

impl DeviceMountOpener {
    fn new(sys: Rc<RefCell<SystemRing>>, next_ud: u64) -> Self {
        Self {
            sys,
            next_ud: Rc::new(RefCell::new(next_ud)),
            hw_slots: Rc::new(RefCell::new([false; MAX_HW_DEVICE_SLOTS])),
            blk_slots: Rc::new(RefCell::new([false; MAX_BLK_CLIENT_SLOTS])),
        }
    }

    fn alloc_hw_window(&mut self, dma_len: u64) -> Result<(usize, u64, u64, u64), i64> {
        if dma_len > DMA_VA_STRIDE {
            return Err(errno::ERR_NOMEM);
        }
        let slot = {
            let mut slots = self.hw_slots.borrow_mut();
            let Some(idx) = slots.iter().position(|&used| !used) else {
                return Err(errno::ERR_NOMEM);
            };
            slots[idx] = true;
            idx
        };

        let bar_va = BAR_MAP_BASE_VA + (slot as u64) * BAR_MAP_DEV_STRIDE;
        let dma_va = DMA_VA_BASE + (slot as u64) * DMA_VA_STRIDE;
        let dma_iova = DMA_IOVA_BASE + (slot as u64) * DMA_IOVA_STRIDE;

        let map_res = {
            let mut sys = self.sys.borrow_mut();
            let mut ud = self.next_ud.borrow_mut();
            sys.submit_sync(Sqe {
                opcode: opcode::OP_ANON_RANGE_ADD,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: bump_ud(&mut ud),
                args: [dma_va, dma_len, 0, 0],
                ..Sqe::default()
            })
        };
        match map_res {
            Ok(cqe) if cqe.result >= 0 => {}
            Ok(cqe) => {
                self.hw_slots.borrow_mut()[slot] = false;
                return Err(cqe.result);
            }
            Err(e) => {
                self.hw_slots.borrow_mut()[slot] = false;
                return Err(e);
            }
        }

        // Touch every DMA page so physical frames are faulted in prior to OP_IOMMU_MAP.
        let pages = (dma_len as usize).div_ceil(PAGE_SIZE);
        for p in 0..pages {
            unsafe {
                ptr::write_volatile((dma_va + (p * PAGE_SIZE) as u64) as *mut u64, 0);
            }
        }

        Ok((slot, bar_va, dma_va, dma_iova))
    }

    fn release_hw_window(&mut self, slot: usize, dma_va: u64, dma_len: u64) {
        {
            let mut sys = self.sys.borrow_mut();
            let mut ud = self.next_ud.borrow_mut();
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: bump_ud(&mut ud),
                args: [dma_va, dma_len, 0, 0],
                ..Sqe::default()
            });
        }
        self.hw_slots.borrow_mut()[slot] = false;
    }

    fn open_virtio_blk(&mut self, ordinal: usize) -> Result<ManagedVirtioBlk, i64> {
        let (slot, bar_va, dma_va, dma_iova) = self.alloc_hw_window(BLK_DMA_LEN)?;
        let probe_res = {
            let mut sys = self.sys.borrow_mut();
            let mut ud = self.next_ud.borrow_mut();
            VirtioBlkDriver::probe_nth(&mut sys, &mut ud, ordinal, bar_va, dma_va, dma_iova)
        };
        match probe_res {
            Ok(drv) => Ok(ManagedVirtioBlk {
                drv: Some(drv),
                sys: Rc::clone(&self.sys),
                next_ud: Rc::clone(&self.next_ud),
                hw_slots: Rc::clone(&self.hw_slots),
                slot,
                dma_va,
                dma_len: BLK_DMA_LEN,
            }),
            Err(e) => {
                self.release_hw_window(slot, dma_va, BLK_DMA_LEN);
                Err(e)
            }
        }
    }

    fn open_blk_endpoint(&mut self, ep_cap_raw: u32) -> Result<EndpointBlockDevice, i64> {
        if ep_cap_raw == 0 || ep_cap_raw == CapId::INVALID.raw() {
            return Err(errno::ERR_BADCAP);
        }
        let slot = {
            let mut slots = self.blk_slots.borrow_mut();
            let Some(idx) = slots.iter().position(|&used| !used) else {
                return Err(errno::ERR_NOMEM);
            };
            slots[idx] = true;
            idx
        };
        let base_va = BLK_CLIENT_RING_VA_BASE + (slot as u64) * BLK_CLIENT_RING_STRIDE;
        let ring_cqe = {
            let mut sys = self.sys.borrow_mut();
            let mut ud = self.next_ud.borrow_mut();
            sys.submit_sync(Sqe {
                opcode: opcode::OP_RING_CREATE,
                flags: 0,
                cap_or_grant: ep_cap_raw,
                user_data: bump_ud(&mut ud),
                args: [base_va, 1, 0, 0], // producer role
                ..Sqe::default()
            })
        };
        let ring_cqe = match ring_cqe {
            Ok(cqe) if cqe.result >= 0 => cqe,
            Ok(cqe) => {
                self.blk_slots.borrow_mut()[slot] = false;
                return Err(cqe.result);
            }
            Err(e) => {
                self.blk_slots.borrow_mut()[slot] = false;
                return Err(e);
            }
        };

        let db_cap = CapId(ring_cqe.result as u32);
        let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
        let slab_gen = (ring_cqe.aux32 >> 16) as u16;
        let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
        let slot_size = (ring_cqe.aux64 >> 32) as u32;
        let slab_slots: u32 = if slot_size <= PAGE_SIZE as u32 { 16 } else { 8 };
        let mapped_len = (2u64 * PAGE_SIZE as u64).saturating_add(
            (slot_size as u64).saturating_mul(slab_slots as u64),
        );

        if ring_len < 16 || slot_size < PAGE_SIZE as u32 || mapped_len > BLK_CLIENT_RING_STRIDE {
            let unmap_len = mapped_len
                .max((2 + slab_slots as u64) * PAGE_SIZE as u64)
                .min(BLK_CLIENT_RING_STRIDE);
            {
                let mut sys = self.sys.borrow_mut();
                let mut ud = self.next_ud.borrow_mut();
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    flags: sqe_flags::FORCE_CASCADE,
                    cap_or_grant: db_cap.raw(),
                    user_data: bump_ud(&mut ud),
                    ..Sqe::default()
                });
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_MEM_UNMAP,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: bump_ud(&mut ud),
                    args: [base_va, unmap_len, 0, 0],
                    ..Sqe::default()
                });
            }
            self.blk_slots.borrow_mut()[slot] = false;
            return Err(errno::ERR_INVAL);
        }

        let prod = unsafe {
            RingProducer::new(
                NonNull::new_unchecked(base_va as *mut ProducerControl),
                NonNull::new_unchecked((base_va + PAGE_SIZE as u64) as *mut ConsumerControl),
                NonNull::new_unchecked((base_va + 64) as *mut Sqe),
                ring_len,
                NonNull::new_unchecked((base_va + PAGE_SIZE as u64 + 64) as *mut Cqe),
                ring_len,
            )
        };
        let slab = unsafe {
            SlabView::new(
                (base_va + (2 * PAGE_SIZE) as u64) as *mut u8,
                slab_slot,
                slab_gen,
                slot_size,
                slab_slots,
            )
        };
        let mut dev = EndpointBlockDevice {
            client: BlkServiceClient::new(prod, slab, db_cap),
            sys: Rc::clone(&self.sys),
            next_ud: Rc::clone(&self.next_ud),
            blk_slots: Rc::clone(&self.blk_slots),
            slot,
            db_cap,
            base_va,
            mapped_len,
        };
        let info_res = {
            let mut sys = self.sys.borrow_mut();
            dev.client.info(&mut sys)
        };
        if let Err(e) = info_res {
            // Dropping `dev` revokes `db_cap`, unmaps `(base_va, mapped_len)`, and frees `slot`.
            return Err(e);
        }
        Ok(dev)
    }

    fn open_virtio_9p(&mut self, desired_tag: &str) -> Result<NinePFs<ManagedVirtio9p>, i64> {
        let count = {
            let mut sys = self.sys.borrow_mut();
            let mut ud = self.next_ud.borrow_mut();
            Virtio9pDevice::count_9p_devices(&mut sys, &mut ud)
        };
        if count == 0 {
            return Err(errno::ERR_INVAL);
        }
        for ordinal in 0..count {
            let (slot, bar_va, dma_va, dma_iova) = self.alloc_hw_window(P9_DMA_LEN)?;
            let probe_res = {
                let mut sys = self.sys.borrow_mut();
                let mut ud = self.next_ud.borrow_mut();
                Virtio9pDevice::probe_nth(
                    &mut sys,
                    &mut ud,
                    ordinal,
                    bar_va,
                    dma_va,
                    dma_iova,
                )
            };
            match probe_res {
                Ok(dev) => {
                    let matches = desired_tag.is_empty() || dev.mount_tag() == desired_tag;
                    let managed = ManagedVirtio9p {
                        dev: Some(dev),
                        sys: Rc::clone(&self.sys),
                        next_ud: Rc::clone(&self.next_ud),
                        hw_slots: Rc::clone(&self.hw_slots),
                        slot,
                        dma_va,
                        dma_len: P9_DMA_LEN,
                    };
                    if matches {
                        return NinePFs::mount(managed, "");
                    }
                    // Dropping `managed` resets the device, unmaps IOMMU + DMA VA, and frees `slot`.
                }
                Err(_) => {
                    self.release_hw_window(slot, dma_va, P9_DMA_LEN);
                }
            }
        }
        Err(errno::ERR_INVAL)
    }

    fn open(&mut self, spec: &MountSpec) -> Result<Box<dyn MountFs>, i64> {
        match spec.fs {
            FsKind::TmpFs => Ok(Box::new(TmpFs::new())),

            FsKind::Ext4 => {
                let writable = spec.rights.contains(DirRights::WRITE);
                if let Some(ord_str) = spec.source.strip_prefix("blk")
                    && let Ok(ord) = ord_str.parse::<usize>()
                {
                    let drv = self.open_virtio_blk(ord)?;
                    let vol = if writable {
                        Ext4Volume::open_or_format(drv, "cairn-ext4")?
                    } else {
                        Ext4Volume::mount(drv)?
                    };
                    return Ok(Box::new(Ext4Mount::new(vol)));
                }
                if let Some(ep_str) = spec.source.strip_prefix("blk-ep:")
                    && let Ok(cap_raw) = ep_str.parse::<u32>()
                {
                    let dev = self.open_blk_endpoint(cap_raw)?;
                    let vol = if writable {
                        Ext4Volume::open_or_format(dev, "cairn-ext4")?
                    } else {
                        Ext4Volume::mount(dev)?
                    };
                    return Ok(Box::new(Ext4Mount::new(vol)));
                }
                Err(errno::ERR_INVAL)
            }

            FsKind::Fat32 => {
                if let Some(ord_str) = spec.source.strip_prefix("blk")
                    && let Ok(ord) = ord_str.parse::<usize>()
                {
                    let drv = self.open_virtio_blk(ord)?;
                    let vol = Fat32Volume::mount(drv)?;
                    return Ok(Box::new(vol));
                }
                if let Some(ep_str) = spec.source.strip_prefix("blk-ep:")
                    && let Ok(cap_raw) = ep_str.parse::<u32>()
                {
                    let dev = self.open_blk_endpoint(cap_raw)?;
                    let vol = Fat32Volume::mount(dev)?;
                    return Ok(Box::new(vol));
                }
                Err(errno::ERR_INVAL)
            }

            FsKind::NineP => {
                let tag = spec
                    .source
                    .strip_prefix("9p:")
                    .or_else(|| (spec.source == "9p").then_some(""))
                    .ok_or(errno::ERR_INVAL)?;
                let ninep = self.open_virtio_9p(tag)?;
                Ok(Box::new(ninep))
            }
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys_raw = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut next_ud: u64 = 1;

    if HEAP.init_default(&mut sys_raw).is_err() {
        RpcServer::shutdown_and_park(&mut sys_raw, FAIL_MARKER_BASE | 1);
    }

    let Some(mut server) = attach_bootstrap_or_endpoint(
        &boot,
        &mut sys_raw,
        &mut next_ud,
        BOOTSTRAP_RING_VA,
        SYS_UD_DOORBELL_BASE,
    ) else {
        RpcServer::shutdown_and_park(&mut sys_raw, FAIL_MARKER_BASE | 2);
    };

    let sys = Rc::new(RefCell::new(sys_raw));
    let mut opener = DeviceMountOpener::new(Rc::clone(&sys), next_ud);
    let mut router = FsRouter::new();

    // Always mount `/tmp` (`TmpFs`) before applying declarative `mounts.conf`.
    let _ = router.mount_fs(
        MountSpec {
            mount_point: String::from("/tmp"),
            source: String::from("mem:8M"),
            fs: FsKind::TmpFs,
            rights: RIGHTS_RW,
            optional: false,
        },
        Box::new(TmpFs::new()),
    );
    let _ = router.load_mounts_conf(DEFAULT_MOUNTS_CONF, &mut |spec| opener.open(spec));

    // Bootstrap channel is paired with the system supervisor (`init`, Admin privilege).
    let is_admin = true;
    loop {
        {
            let mut s = sys.borrow_mut();
            server.drain_wakeups(&mut s, active_bitmap, |_| {});
        }

        let (batch, batch_len) =
            server.poll_batch::<DEFAULT_MAX_BATCH>(|op| op == fs_op::SHUTDOWN, FsRouter::prepare_sqe);

        if batch_len > 0 {
            let mut should_shutdown = false;
            for &(sqe, err) in &batch[..batch_len] {
                let action =
                    router.handle_sqe(&mut server, &sqe, err, is_admin, &mut |spec| {
                        opener.open(spec)
                    });
                let reply = match action {
                    ServerAction::Reply(cqe) => cqe,
                    ServerAction::Shutdown(cqe) => {
                        should_shutdown = true;
                        cqe
                    }
                };
                server.push_cqe_retry(reply);
            }

            {
                let mut s = sys.borrow_mut();
                server.commit_and_notify(&mut s);
            }
            if should_shutdown {
                break;
            }
            continue;
        }

        let mut s = sys.borrow_mut();
        let mut ud = opener.next_ud.borrow_mut();
        park_with_wait_any(
            &mut server,
            &mut s,
            active_bitmap,
            &mut ud,
            IDLE_WAIT_ANY_TIMEOUT_NS,
        );
    }

    let mut s = sys.borrow_mut();
    RpcServer::shutdown_and_park(&mut s, FS_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
