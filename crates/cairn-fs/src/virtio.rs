//! Reusable userspace VirtIO-PCI 1.0 modern block driver (`VirtioBlkDriver`).
//!
//! Uses [`cairn_virtio`] for PCIe discovery, BAR mapping, native hardware IOMMU DMA
//! isolation, and split virtqueue management to perform sector reads, writes, and
//! flushes, implementing [`BlockReader`] and [`BlockDevice`].

use core::mem::size_of;
use core::ptr;

use cairn_abi::errno;
use cairn_rt::SystemRing;
use cairn_virtio::{
    DEFAULT_QUEUE_SIZE, DeviceCfgMode, ProbeConfig, SplitVirtqueue, VIRTQ_DESC_F_WRITE,
    VIRTIO_DEV_BLK_MODERN, VIRTIO_DEV_BLK_TRANSITIONAL, VirtioPciTransport,
    count_virtio_pci_devices, dma_rmb,
};

use crate::BlockDevice;
use crate::fat::{BlockReader, SECTOR_SIZE};

/// Default non-identity IOVA used for VirtIO DMA mappings.
pub const DEFAULT_DMA_IOVA: u64 = 0x0000_0000_2000_0000;

/// Size in bytes of the 16-page (64 KiB) contiguous DMA buffer required by [`VirtioBlkDriver`].
///
/// Layout:
/// - Page 0 (`0x0000..0x0FFF`): split virtqueue rings (`DESC`/`AVAIL`/`USED`) + header/status
/// - Pages 1..15 (`0x1000..0xFFFF`): 60 KiB contiguous multi-sector bounce buffer (120 sectors)
pub const DMA_LEN: u64 = 65536;

/// Virtual address stride per PCI BAR slot mapped via `OP_PCI_BAR_MAP`.
pub const BAR_MAP_STRIDE: u64 = cairn_virtio::BAR_MAP_STRIDE;

// Feature word 0 bits (feature bits 0..31).
const VIRTIO_BLK_F_FLUSH_LO: u32 = 1 << 9; // bit 9

// Split virtqueue parameters and 64 KiB DMA layout offsets.
const QUEUE_SIZE: usize = DEFAULT_QUEUE_SIZE;
const DESC_OFF: usize = 0x0000;
const AVAIL_OFF: usize = 0x0200;
const USED_OFF: usize = 0x0400;
const REQ_HDR_OFF: usize = 0x0800;
const STATUS_OFF: usize = 0x0840;
const DATA_BUF_OFF: usize = 0x1000;
/// Maximum bytes per single VirtIO-blk multi-sector request (60 KiB = 120 × 512B sectors).
const MAX_DATA_BYTES: usize = (DMA_LEN as usize) - DATA_BUF_OFF;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_S_OK: u8 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioBlkReqHeader {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

const _: () = {
    assert!(size_of::<VirtioBlkReqHeader>() == 16);
};

/// Userspace VirtIO-PCI 1.0 modern block device driver with hardware IOMMU DMA isolation.
pub struct VirtioBlkDriver {
    transport: VirtioPciTransport,
    queue: SplitVirtqueue<QUEUE_SIZE>,
    capacity_sectors: u64,
    supports_flush: bool,
}

impl VirtioBlkDriver {
    /// Counts the number of VirtIO block PCIe devices (`0x1AF4:0x1001` or
    /// `0x1AF4:0x1042`) discovered across PCIe device indices `0..32`.
    pub fn count_blk_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
        count_virtio_pci_devices(
            sys,
            next_ud,
            VIRTIO_DEV_BLK_TRANSITIONAL,
            VIRTIO_DEV_BLK_MODERN,
        )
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
        let transport = VirtioPciTransport::probe_and_attach(
            sys,
            next_ud,
            ProbeConfig {
                transitional_id: VIRTIO_DEV_BLK_TRANSITIONAL,
                modern_id: VIRTIO_DEV_BLK_MODERN,
                ordinal: blk_ordinal,
                bar_map_base_va,
                dma_user_va,
                dma_iova,
                dma_len: DMA_LEN,
                device_cfg: DeviceCfgMode::Required,
                require_hw_iommu: true,
            },
        )?;

        // Read device capacity (512-byte sectors) from `virtio_blk_config.capacity`.
        let capacity_sectors = unsafe { transport.read_device_cfg_u64(0) }.unwrap_or(0);
        if capacity_sectors == 0 {
            transport.abort_and_unmap(sys, next_ud);
            return Err(errno::ERR_INVAL);
        }

        let init_res = unsafe { Self::init_device(&transport) };
        let (queue, supports_flush) = match init_res {
            Ok(res) => res,
            Err(err) => {
                transport.abort_and_unmap(sys, next_ud);
                return Err(err);
            }
        };

        Ok(Self {
            transport,
            queue,
            capacity_sectors,
            supports_flush,
        })
    }

    unsafe fn init_device(
        transport: &VirtioPciTransport,
    ) -> Result<(SplitVirtqueue<QUEUE_SIZE>, bool), i64> {
        let negotiated = unsafe { transport.negotiate_features(VIRTIO_BLK_F_FLUSH_LO, 0)? };
        let supports_flush = (negotiated as u32 & VIRTIO_BLK_F_FLUSH_LO) != 0;
        let queue = unsafe { transport.setup_queue(0, DESC_OFF, AVAIL_OFF, USED_OFF)? };
        // Polled synchronous driver: suppress device completion IRQs to avoid per-IO traps.
        unsafe { queue.set_interrupts_enabled(false) };
        unsafe { transport.set_driver_ok() };
        Ok((queue, supports_flush))
    }

    /// Submits descriptor chain starting at head `0`, notifies queue 0, polls the
    /// used ring until completion, and validates the VirtIO status byte.
    unsafe fn submit_and_wait(&mut self) -> Result<(), i64> {
        unsafe {
            self.queue.submit_and_wait(0)?;
            dma_rmb();
            let status_byte = ptr::read_volatile(self.transport.dma_va().add(STATUS_OFF));
            if status_byte != VIRTIO_BLK_S_OK {
                return Err(errno::ERR_INVAL);
            }
        }
        Ok(())
    }

    /// Reads one or more contiguous 512-byte sectors starting at `lba` into `buf`.
    ///
    /// Automatically batches up to 60 KiB (120 sectors) per VirtIO-blk command.
    pub fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), i64> {
        if (buf.len() % SECTOR_SIZE) != 0 {
            return Err(errno::ERR_INVAL);
        }
        if buf.is_empty() {
            return Ok(());
        }
        let total_sectors = (buf.len() / SECTOR_SIZE) as u64;
        if lba
            .checked_add(total_sectors)
            .is_none_or(|end| end > self.capacity_sectors)
        {
            return Err(errno::ERR_INVAL);
        }

        let dma_va = self.transport.dma_va();
        let dma_iova = self.transport.dma_iova();
        let mut cur_lba = lba;
        let mut offset = 0usize;

        while offset < buf.len() {
            let chunk_bytes = (buf.len() - offset).min(MAX_DATA_BYTES);
            let chunk_sectors = (chunk_bytes / SECTOR_SIZE) as u64;

            unsafe {
                ptr::write_volatile(
                    dma_va.add(REQ_HDR_OFF) as *mut VirtioBlkReqHeader,
                    VirtioBlkReqHeader {
                        req_type: VIRTIO_BLK_T_IN,
                        reserved: 0,
                        sector: cur_lba,
                    },
                );
                ptr::write_volatile(dma_va.add(STATUS_OFF), 0xFFu8);

                self.queue.write_chain(
                    0,
                    &[
                        (
                            dma_iova + REQ_HDR_OFF as u64,
                            size_of::<VirtioBlkReqHeader>() as u32,
                            0,
                        ),
                        (
                            dma_iova + DATA_BUF_OFF as u64,
                            chunk_bytes as u32,
                            VIRTQ_DESC_F_WRITE,
                        ),
                        (dma_iova + STATUS_OFF as u64, 1, VIRTQ_DESC_F_WRITE),
                    ],
                );

                self.submit_and_wait()?;
                ptr::copy_nonoverlapping(
                    dma_va.add(DATA_BUF_OFF),
                    buf.as_mut_ptr().add(offset),
                    chunk_bytes,
                );
            }

            cur_lba += chunk_sectors;
            offset += chunk_bytes;
        }

        Ok(())
    }

    /// Reads a single 512-byte sector at logical block address `lba` into `buf`.
    #[inline]
    pub fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        self.read_sectors(lba, buf)
    }

    /// Writes one or more contiguous 512-byte sectors starting at `lba` from `buf`.
    ///
    /// Automatically batches up to 60 KiB (120 sectors) per VirtIO-blk command.
    pub fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), i64> {
        if (buf.len() % SECTOR_SIZE) != 0 {
            return Err(errno::ERR_INVAL);
        }
        if buf.is_empty() {
            return Ok(());
        }
        let total_sectors = (buf.len() / SECTOR_SIZE) as u64;
        if lba
            .checked_add(total_sectors)
            .is_none_or(|end| end > self.capacity_sectors)
        {
            return Err(errno::ERR_INVAL);
        }

        let dma_va = self.transport.dma_va();
        let dma_iova = self.transport.dma_iova();
        let mut cur_lba = lba;
        let mut offset = 0usize;

        while offset < buf.len() {
            let chunk_bytes = (buf.len() - offset).min(MAX_DATA_BYTES);
            let chunk_sectors = (chunk_bytes / SECTOR_SIZE) as u64;

            unsafe {
                ptr::write_volatile(
                    dma_va.add(REQ_HDR_OFF) as *mut VirtioBlkReqHeader,
                    VirtioBlkReqHeader {
                        req_type: VIRTIO_BLK_T_OUT,
                        reserved: 0,
                        sector: cur_lba,
                    },
                );
                ptr::copy_nonoverlapping(
                    buf.as_ptr().add(offset),
                    dma_va.add(DATA_BUF_OFF),
                    chunk_bytes,
                );
                ptr::write_volatile(dma_va.add(STATUS_OFF), 0xFFu8);

                self.queue.write_chain(
                    0,
                    &[
                        (
                            dma_iova + REQ_HDR_OFF as u64,
                            size_of::<VirtioBlkReqHeader>() as u32,
                            0,
                        ),
                        (dma_iova + DATA_BUF_OFF as u64, chunk_bytes as u32, 0),
                        (dma_iova + STATUS_OFF as u64, 1, VIRTQ_DESC_F_WRITE),
                    ],
                );

                self.submit_and_wait()?;
            }

            cur_lba += chunk_sectors;
            offset += chunk_bytes;
        }

        Ok(())
    }

    /// Writes a single 512-byte sector at logical block address `lba` from `buf`.
    #[inline]
    pub fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        self.write_sectors(lba, buf)
    }

    /// Flushes volatile device write caches (`VIRTIO_BLK_T_FLUSH`).
    ///
    /// If the device did not advertise `VIRTIO_BLK_F_FLUSH` (feature bit 9),
    /// returns `Ok(())` without submitting an unsupported command.
    pub fn flush(&mut self) -> Result<(), i64> {
        if !self.supports_flush {
            return Ok(());
        }

        let dma_va = self.transport.dma_va();
        let dma_iova = self.transport.dma_iova();

        unsafe {
            // VirtIO block flush request header (sector MUST be 0) and status sentinel.
            ptr::write_volatile(
                dma_va.add(REQ_HDR_OFF) as *mut VirtioBlkReqHeader,
                VirtioBlkReqHeader {
                    req_type: VIRTIO_BLK_T_FLUSH,
                    reserved: 0,
                    sector: 0,
                },
            );
            ptr::write_volatile(dma_va.add(STATUS_OFF), 0xFFu8);

            // 2-descriptor chain (0 -> 1): header -> writable status.
            self.queue.write_chain(
                0,
                &[
                    (
                        dma_iova + REQ_HDR_OFF as u64,
                        size_of::<VirtioBlkReqHeader>() as u32,
                        0,
                    ),
                    (dma_iova + STATUS_OFF as u64, 1, VIRTQ_DESC_F_WRITE),
                ],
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
        self.transport.iommu_kind()
    }

    /// Returns the discovered PCIe device index.
    #[inline]
    pub fn pci_dev_idx(&self) -> u32 {
        self.transport.pci_dev_idx()
    }

    /// Flushes volatile write caches, resets the VirtIO device (`device_status = 0`),
    /// and unmaps its DMA region from the IOMMU.
    pub fn shutdown_and_unmap(
        mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        let _ = self.flush();
        self.transport.shutdown_and_unmap(sys, next_ud)
    }
}

impl BlockReader for VirtioBlkDriver {
    #[inline]
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        VirtioBlkDriver::read_sector(self, lba, buf)
    }

    #[inline]
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), i64> {
        VirtioBlkDriver::read_sectors(self, lba, buf)
    }
}

impl BlockDevice for VirtioBlkDriver {
    #[inline]
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        VirtioBlkDriver::write_sector(self, lba, buf)
    }

    #[inline]
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), i64> {
        VirtioBlkDriver::write_sectors(self, lba, buf)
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
    use core::hint::spin_loop;
    use core::sync::atomic::{Ordering, fence};
    use std::boxed::Box;
    use std::thread;

    use cairn_abi::iommu_kind;
    use cairn_rt::CapId;
    use cairn_virtio::{
        VIRTQ_DESC_F_NEXT, VirtqAvail, VirtqDesc, VirtqUsed, is_virtio_device_identity,
    };

    use super::*;

    #[repr(align(4096))]
    struct AlignedDma([u8; DMA_LEN as usize]);

    fn make_test_driver(
        dma: &mut AlignedDma,
        notify: &mut u16,
        capacity_sectors: u64,
        supports_flush: bool,
    ) -> VirtioBlkDriver {
        let base = dma.0.as_mut_ptr();
        let transport = unsafe {
            VirtioPciTransport::from_raw(
                0,
                CapId(1),
                iommu_kind::ARM_SMMUV3,
                ptr::null_mut(),
                notify as *mut u16 as *mut u8,
                0,
                None,
                None,
                base,
                DEFAULT_DMA_IOVA,
                DMA_LEN,
            )
        };
        let queue = unsafe {
            SplitVirtqueue::from_raw(
                0,
                base.add(DESC_OFF) as *mut VirtqDesc,
                base.add(AVAIL_OFF) as *mut VirtqAvail<QUEUE_SIZE>,
                base.add(USED_OFF) as *const VirtqUsed<QUEUE_SIZE>,
                notify as *mut u16,
            )
        };
        VirtioBlkDriver {
            transport,
            queue,
            capacity_sectors,
            supports_flush,
        }
    }

    #[test]
    fn virtio_blk_identity_matching() {
        let is_blk = |id| {
            is_virtio_device_identity(id, VIRTIO_DEV_BLK_TRANSITIONAL, VIRTIO_DEV_BLK_MODERN)
        };
        assert!(is_blk(0x1AF4_1001));
        assert!(is_blk(0x1AF4_1042));
        assert!(!is_blk(0x1AF4_1000));
        assert!(!is_blk(0x8086_1001));
        assert!(!is_blk(0));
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
        assert_eq!(drv.queue.next_avail_idx(), 0);
        assert_eq!(<VirtioBlkDriver as BlockDevice>::sector_count(&drv), 4);
    }

    #[test]
    fn write_sector_and_flush_descriptor_chains() {
        let mut dma = Box::new(AlignedDma([0u8; DMA_LEN as usize]));
        let mut notify = 0xFFFFu16;
        let dma_addr = dma.0.as_mut_ptr() as usize;

        let dev_thread = thread::spawn(move || {
            let base = dma_addr as *mut u8;
            let avail = unsafe { base.add(AVAIL_OFF) as *const VirtqAvail<QUEUE_SIZE> };
            let used = unsafe { base.add(USED_OFF) as *mut VirtqUsed<QUEUE_SIZE> };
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
                assert_eq!(d0.flags, VIRTQ_DESC_F_NEXT);
                assert_eq!(d0.next, 1);

                assert_eq!(d1.addr, DEFAULT_DMA_IOVA + DATA_BUF_OFF as u64);
                assert_eq!(d1.len, SECTOR_SIZE as u32);
                assert_eq!(d1.flags, VIRTQ_DESC_F_NEXT);
                assert_eq!(d1.flags & VIRTQ_DESC_F_WRITE, 0);
                assert_eq!(d1.next, 2);

                assert_eq!(d2.addr, DEFAULT_DMA_IOVA + STATUS_OFF as u64);
                assert_eq!(d2.len, 1);
                assert_eq!(d2.flags, VIRTQ_DESC_F_WRITE);
                assert_eq!(d2.next, 0);

                for i in 0..SECTOR_SIZE {
                    assert_eq!(
                        ptr::read_volatile(base.add(DATA_BUF_OFF + i)),
                        (i & 0xFF) as u8
                    );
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
                assert_eq!(d0.flags, VIRTQ_DESC_F_NEXT);
                assert_eq!(d0.next, 1);

                assert_eq!(d1.addr, DEFAULT_DMA_IOVA + STATUS_OFF as u64);
                assert_eq!(d1.len, 1);
                assert_eq!(d1.flags, VIRTQ_DESC_F_WRITE);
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
