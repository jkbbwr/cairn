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
use core::cell::RefCell;
use core::panic::PanicInfo;
use core::ptr::{self, NonNull};

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingConsumer, RingProducer, Sqe,
    errno, opcode,
};
use cairn_ext4::Ext4Volume;
use cairn_fs::{
    BlockDevice, BlockReader, DirRights, Fat32Volume, MountFs, NinePFs, SECTOR_SIZE, TmpFs,
    Virtio9pDevice, VirtioBlkDriver, virtio::DMA_LEN as BLK_DMA_LEN,
    virtio_9p::DMA_LEN as P9_DMA_LEN,
};
use cairn_rt::{SlabView, SystemRing, UserBootstrap};
use cairn_std::DemandZeroHeap;
use cairn_svc::blk::BlkServiceClient;
use cairn_svc::fs::{
    Ext4Mount, FS_SVC_SHUTDOWN_MARKER, FsKind, FsRouter, MountSpec, RIGHTS_RW, fs_op,
};
use cairn_svc::{DEFAULT_MAX_BATCH, RpcServer, ServerAction};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 16 * 1024 * 1024;

/// Virtual address used when attaching to `CapId::BOOTSTRAP_ENDPOINT` via `OP_RING_CREATE`.
const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0400_0000;
/// Base VA for attaching optional out-of-process `blk-svc` endpoint rings (`from=blk-ep:<cap>`).
const BLK_CLIENT_RING_VA_BASE: u64 = 0x0000_0000_0500_0000;
const BLK_CLIENT_RING_STRIDE: u64 = 0x0002_0000;
const DEFAULT_SLAB_SLOTS: u32 = 16;

/// Non-overlapping virtual address windows for up to 8 VirtIO-PCI devices.
const BAR_MAP_BASE_VA: u64 = 0x0000_0000_0700_0000;
const BAR_MAP_DEV_STRIDE: u64 = 0x0080_0000;
const DMA_VA_BASE: u64 = 0x0000_0000_0C00_0000;
const DMA_VA_STRIDE: u64 = 0x0001_0000; // 64 KiB per device (>= P9_DMA_LEN 36 KiB)
const DMA_IOVA_BASE: u64 = 0x0000_0000_2400_0000;
const DMA_IOVA_STRIDE: u64 = 0x0010_0000;
const MAX_HW_DEVICE_SLOTS: usize = 8;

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

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

/// Owned `BlockDevice` adapter backed by an out-of-process `blk-svc` SPSC endpoint.
struct EndpointBlockDevice {
    client: BlkServiceClient,
    sys: Rc<RefCell<SystemRing>>,
}

impl BlockReader for EndpointBlockDevice {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        let mut sys = self.sys.borrow_mut();
        self.client.read_sector(&mut sys, lba, buf)
    }
}

impl BlockDevice for EndpointBlockDevice {
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        let mut sys = self.sys.borrow_mut();
        self.client.write_sector(&mut sys, lba, buf)
    }

    fn flush(&mut self) -> Result<(), i64> {
        let mut sys = self.sys.borrow_mut();
        self.client.flush(&mut sys)
    }

    fn sector_count(&self) -> u64 {
        self.client.capacity_sectors()
    }
}

/// Device & mount-backend allocator used by `fs-svc` for `mounts.conf` and `MOUNT` RPCs.
struct DeviceMountOpener {
    sys: Rc<RefCell<SystemRing>>,
    next_ud: u64,
    next_hw_slot: usize,
    next_blk_client_slot: usize,
}

impl DeviceMountOpener {
    fn new(sys: Rc<RefCell<SystemRing>>, next_ud: u64) -> Self {
        Self {
            sys,
            next_ud,
            next_hw_slot: 0,
            next_blk_client_slot: 0,
        }
    }

    fn alloc_hw_window(&mut self, dma_len: u64) -> Result<(u64, u64, u64), i64> {
        if self.next_hw_slot >= MAX_HW_DEVICE_SLOTS || dma_len > DMA_VA_STRIDE {
            return Err(errno::ERR_NOMEM);
        }
        let slot = self.next_hw_slot;
        let bar_va = BAR_MAP_BASE_VA + (slot as u64) * BAR_MAP_DEV_STRIDE;
        let dma_va = DMA_VA_BASE + (slot as u64) * DMA_VA_STRIDE;
        let dma_iova = DMA_IOVA_BASE + (slot as u64) * DMA_IOVA_STRIDE;

        {
            let mut sys = self.sys.borrow_mut();
            let cqe = sys.submit_sync(Sqe {
                opcode: opcode::OP_ANON_RANGE_ADD,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: bump_ud(&mut self.next_ud),
                args: [dma_va, dma_len, 0, 0],
                ..Sqe::default()
            })?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
        }

        // Touch every DMA page so physical frames are faulted in prior to OP_IOMMU_MAP.
        let pages = (dma_len as usize).div_ceil(PAGE_SIZE);
        for p in 0..pages {
            unsafe {
                ptr::write_volatile((dma_va + (p * PAGE_SIZE) as u64) as *mut u64, 0);
            }
        }

        self.next_hw_slot += 1;
        Ok((bar_va, dma_va, dma_iova))
    }

    fn open_virtio_blk(&mut self, ordinal: usize) -> Result<VirtioBlkDriver, i64> {
        let (bar_va, dma_va, dma_iova) = self.alloc_hw_window(BLK_DMA_LEN)?;
        let mut sys = self.sys.borrow_mut();
        VirtioBlkDriver::probe_nth(&mut sys, &mut self.next_ud, ordinal, bar_va, dma_va, dma_iova)
    }

    fn open_blk_endpoint(&mut self, ep_cap_raw: u32) -> Result<EndpointBlockDevice, i64> {
        if ep_cap_raw == 0 || ep_cap_raw == CapId::INVALID.raw() {
            return Err(errno::ERR_BADCAP);
        }
        let base_va =
            BLK_CLIENT_RING_VA_BASE + (self.next_blk_client_slot as u64) * BLK_CLIENT_RING_STRIDE;
        let ring_cqe = {
            let mut sys = self.sys.borrow_mut();
            sys.submit_sync(Sqe {
                opcode: opcode::OP_RING_CREATE,
                flags: 0,
                cap_or_grant: ep_cap_raw,
                user_data: bump_ud(&mut self.next_ud),
                args: [base_va, 1, 0, 0], // producer role
                ..Sqe::default()
            })?
        };
        if ring_cqe.result < 0 {
            return Err(ring_cqe.result);
        }
        let db_cap = CapId(ring_cqe.result as u32);
        let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
        let slab_gen = (ring_cqe.aux32 >> 16) as u16;
        let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
        let slot_size = (ring_cqe.aux64 >> 32) as u32;
        if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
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
                DEFAULT_SLAB_SLOTS,
            )
        };
        let mut client = BlkServiceClient::new(prod, slab, db_cap);
        {
            let mut sys = self.sys.borrow_mut();
            client.info(&mut sys)?;
        }
        self.next_blk_client_slot += 1;
        Ok(EndpointBlockDevice {
            client,
            sys: Rc::clone(&self.sys),
        })
    }

    fn open_virtio_9p(&mut self, desired_tag: &str) -> Result<NinePFs<Virtio9pDevice>, i64> {
        let count = {
            let mut sys = self.sys.borrow_mut();
            Virtio9pDevice::count_9p_devices(&mut sys, &mut self.next_ud)
        };
        if count == 0 {
            return Err(errno::ERR_INVAL);
        }
        for ordinal in 0..count {
            let (bar_va, dma_va, dma_iova) = self.alloc_hw_window(P9_DMA_LEN)?;
            let probe_res = {
                let mut sys = self.sys.borrow_mut();
                Virtio9pDevice::probe_nth(
                    &mut sys,
                    &mut self.next_ud,
                    ordinal,
                    bar_va,
                    dma_va,
                    dma_iova,
                )
            };
            if let Ok(dev) = probe_res {
                if desired_tag.is_empty() || dev.mount_tag() == desired_tag {
                    return NinePFs::mount(dev, "");
                }
                let mut sys = self.sys.borrow_mut();
                let _ = dev.shutdown_and_unmap(&mut sys, &mut self.next_ud);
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

/// Attaches the consumer SPSC ring either from pre-mapped `UserBootstrap` descriptors
/// or dynamically via `OP_RING_CREATE` on `CapId::BOOTSTRAP_ENDPOINT`.
fn attach_bootstrap_server(
    boot: &UserBootstrap,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Option<RpcServer> {
    if boot.peer_prod_va != 0
        && boot.peer_cons_va != 0
        && boot.peer_sq_va != 0
        && boot.peer_cq_va != 0
        && boot.peer_ring_len > 0
        && boot.slab_va != 0
        && boot.slab_slot_size > 0
        && boot.slab_slot_count >= 2
    {
        return Some(
            unsafe { RpcServer::from_bootstrap(boot, 0) }.with_doorbell_tag(SYS_UD_DOORBELL_BASE),
        );
    }

    let ep_cap = if boot.cap_endpoint_cap != 0 && boot.cap_endpoint_cap != CapId::INVALID.raw() {
        CapId(boot.cap_endpoint_cap)
    } else {
        CapId::BOOTSTRAP_ENDPOINT
    };

    let ring_cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_RING_CREATE,
            flags: 0,
            cap_or_grant: ep_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [BOOTSTRAP_RING_VA, 0, 0, 0], // consumer role
            ..Sqe::default()
        })
        .ok()?;
    if ring_cqe.result < 0 {
        return None;
    }

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
        return None;
    }

    let cons = unsafe {
        RingConsumer::new(
            NonNull::new_unchecked(BOOTSTRAP_RING_VA as *mut ProducerControl),
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + PAGE_SIZE as u64) as *mut ConsumerControl),
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + 64) as *mut Sqe),
            ring_len,
            NonNull::new_unchecked((BOOTSTRAP_RING_VA + PAGE_SIZE as u64 + 64) as *mut Cqe),
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (BOOTSTRAP_RING_VA + (2 * PAGE_SIZE) as u64) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            DEFAULT_SLAB_SLOTS,
        )
    };
    Some(RpcServer::new(cons, slab, db_cap, 1).with_doorbell_tag(SYS_UD_DOORBELL_BASE))
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys_raw = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut next_ud: u64 = 1;

    // 1. Initialize lazy demand-zero heap before any `alloc` structures are created.
    if HEAP
        .init_via_system_ring(
            &mut sys_raw,
            HEAP_BASE_VA,
            HEAP_SIZE_BYTES,
            bump_ud(&mut next_ud),
        )
        .is_err()
    {
        RpcServer::shutdown_and_park(&mut sys_raw, FAIL_MARKER_BASE | 1);
    }

    // 2. Attach bootstrap SPSC ring (pre-mapped or via OP_RING_CREATE on BOOTSTRAP_ENDPOINT).
    let Some(mut server) = attach_bootstrap_server(&boot, &mut sys_raw, &mut next_ud) else {
        RpcServer::shutdown_and_park(&mut sys_raw, FAIL_MARKER_BASE | 2);
    };

    let sys = Rc::new(RefCell::new(sys_raw));
    let mut opener = DeviceMountOpener::new(Rc::clone(&sys), next_ud);
    let mut router = FsRouter::new();

    // 3. Always initialize `/tmp` (`TmpFs`) by default, then apply declarative `mounts.conf`.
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

    // 4. Serve `cairn.fs.v1` SPSC requests with Dekker + `OP_WAIT_ANY` idle parking.
    //    The bootstrap channel is paired with the system supervisor (`init`, Admin privilege).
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

        // Race-free Dekker idle park using Ring-0 `OP_WAIT_ANY`.
        if server.peer_mut().arm_notify_and_check_empty()
            && !active_bitmap.any_pending(server.watch_words())
        {
            let wait_ud = bump_ud(&mut opener.next_ud);
            let mut s = sys.borrow_mut();
            let _ = s.wait_any(
                [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                IDLE_WAIT_ANY_TIMEOUT_NS,
                wait_ud,
            );
        }
    }

    let mut s = sys.borrow_mut();
    RpcServer::shutdown_and_park(&mut s, FS_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
