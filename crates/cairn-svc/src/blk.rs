//! Zero-copy SPSC block driver service protocol (`blk-svc`).
//!
//! Connects a client domain to an isolated out-of-process VirtIO-PCI block driver
//! domain (`blk-svc`) running in its own `VSpace` and hardware `IommuDomain` over
//! a direct SPSC `RingProducer`/`RingConsumer` pair and shared `BufferSlab`.

use cairn_abi::{CapId, RingProducer, Sqe, errno};
use cairn_fs::{BlockDevice, BlockReader, SECTOR_SIZE};
use cairn_rt::{SlabView, SystemRing};

use crate::rpc::RpcClient;

/// Completion marker emitted via `OP_NOP` by `blk-svc` after cleanly shutting down
/// its VirtIO-PCI device and unmapping its hardware IOMMU DMA region.
pub const BLK_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0006;

/// Default shared `BufferSlab` slot index used by synchronous [`BlkServiceClient`] I/O.
pub const DEFAULT_IO_SLOT_IDX: u32 = 0;

/// Default byte offset within the shared `BufferSlab` slot for sector transfers.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0xB10C_0000_0000_0000;

/// Wire opcodes for the Cairn out-of-process block service (`blk-svc`).
pub mod blk_op {
    /// Bind `blk-svc` to the `args[0]`-th VirtIO-PCI block device (ordinal 0/1/2)
    /// behind its own isolated hardware `IommuDomain`.
    ///
    /// Completion: `Cqe.result = capacity_sectors as i64`, `Cqe.aux32 = iommu_kind`.
    pub const ATTACH: u16 = 1;

    /// Query currently attached device geometry and IOMMU backend.
    ///
    /// Completion: `Cqe.result = capacity_sectors as i64`, `Cqe.aux32 = iommu_kind`.
    pub const INFO: u16 = 2;

    /// Read one 512-byte sector (`args[0] = lba`) into shared `BufferSlab`
    /// `(slab_slot, slab_gen, slot_idx, slab_offset, len = 512)`.
    ///
    /// Completion: `Cqe::slab(user_data, 512, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const READ_SECTOR: u16 = 3;

    /// Write one 512-byte sector (`args[0] = lba`) from shared `BufferSlab`
    /// `(slab_slot, slab_gen, slot_idx, slab_offset, len = 512)`.
    ///
    /// Completion: `Cqe::slab(user_data, 512, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const WRITE_SECTOR: u16 = 4;

    /// Flush volatile device write caches (`VIRTIO_BLK_T_FLUSH`).
    ///
    /// Completion: `Cqe::simple(user_data, 0, 0)`.
    pub const FLUSH: u16 = 5;

    /// Quiesce the VirtIO-PCI device, unmap its IOMMU DMA region, reply `0`,
    /// emit `BLK_SVC_SHUTDOWN_MARKER`, and park cleanly.
    pub const SHUTDOWN: u16 = 6;
}

/// Client handle for an out-of-process Cairn block service (`blk-svc`).
pub struct BlkServiceClient {
    rpc: RpcClient,
    capacity_sectors: u64,
    iommu_kind: u32,
}

impl BlkServiceClient {
    /// Creates a new [`BlkServiceClient`] over an established peer SPSC ring,
    /// shared `BufferSlab`, and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
            capacity_sectors: 0,
            iommu_kind: 0,
        }
    }

    /// Returns the attached device's hardware IOMMU kind (`cairn_abi::iommu_kind::*`).
    #[inline]
    pub fn iommu_kind(&self) -> u32 {
        self.iommu_kind
    }

    /// Returns the attached device's total capacity in 512-byte sectors.
    #[inline]
    pub fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    /// Borrows this client alongside `sys` as a [`RemoteBlockDevice`] implementing
    /// `cairn_fs::BlockReader` and `cairn_fs::BlockDevice`.
    #[inline]
    pub fn as_block_device<'a>(&'a mut self, sys: &'a mut SystemRing) -> RemoteBlockDevice<'a> {
        RemoteBlockDevice::new(self, sys)
    }

    /// Instructs `blk-svc` to probe and bind the `blk_ordinal`-th VirtIO-PCI block
    /// device behind its own isolated hardware `IommuDomain`.
    ///
    /// Returns `(capacity_sectors, iommu_kind)` on success.
    pub fn attach(
        &mut self,
        sys: &mut SystemRing,
        blk_ordinal: usize,
    ) -> Result<(u64, u32), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: blk_op::ATTACH,
                user_data: ud,
                args: [blk_ordinal as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if cqe.result == 0 {
            return Err(errno::ERR_INVAL);
        }
        self.capacity_sectors = cqe.result as u64;
        self.iommu_kind = cqe.aux32;
        Ok((self.capacity_sectors, self.iommu_kind))
    }

    /// Queries the attached device's `(capacity_sectors, iommu_kind)` from `blk-svc`.
    pub fn info(&mut self, sys: &mut SystemRing) -> Result<(u64, u32), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: blk_op::INFO,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if cqe.result == 0 {
            return Err(errno::ERR_INVAL);
        }
        self.capacity_sectors = cqe.result as u64;
        self.iommu_kind = cqe.aux32;
        Ok((self.capacity_sectors, self.iommu_kind))
    }

    /// Reads one 512-byte sector at `lba` via shared `BufferSlab` slot 0.
    pub fn read_sector(
        &mut self,
        sys: &mut SystemRing,
        lba: u64,
        buf: &mut [u8; SECTOR_SIZE],
    ) -> Result<(), i64> {
        if self
            .rpc
            .slab()
            .validate_range(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, SECTOR_SIZE as u32)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            blk_op::READ_SECTOR,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            SECTOR_SIZE as u32,
            [lba, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if cqe.result != SECTOR_SIZE as i64 {
            return Err(errno::ERR_INVAL);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;

        if !self
            .rpc
            .slab()
            .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, buf)
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(())
    }

    /// Writes one 512-byte sector at `lba` via shared `BufferSlab` slot 0.
    pub fn write_sector(
        &mut self,
        sys: &mut SystemRing,
        lba: u64,
        buf: &[u8; SECTOR_SIZE],
    ) -> Result<(), i64> {
        if !self
            .rpc
            .slab_mut()
            .write_from(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, buf)
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            blk_op::WRITE_SECTOR,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            SECTOR_SIZE as u32,
            [lba, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if cqe.result != SECTOR_SIZE as i64 {
            return Err(errno::ERR_INVAL);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(())
    }

    /// Reads `buf.len()` bytes (must be a non-zero multiple of 512) starting at `lba`
    /// in maximal slab-sized multi-sector RPCs (8x-30x fewer IPCs and hardware commands).
    pub fn read_sectors(
        &mut self,
        sys: &mut SystemRing,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), i64> {
        if buf.is_empty() {
            return Ok(());
        }
        if !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(errno::ERR_INVAL);
        }
        let max_bytes = (self.rpc.slab().slot_size() as usize / SECTOR_SIZE) * SECTOR_SIZE;
        if max_bytes == 0 {
            return Err(errno::ERR_INVAL);
        }

        let mut off = 0usize;
        let mut cur_lba = lba;
        while off < buf.len() {
            let chunk = (buf.len() - off).min(max_bytes);
            if self
                .rpc
                .slab()
                .validate_range(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, chunk as u32)
                .is_none()
            {
                return Err(errno::ERR_INVAL);
            }
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                blk_op::READ_SECTOR,
                ud,
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                chunk as u32,
                [cur_lba, 0, 0, 0],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            if cqe.result != chunk as i64 {
                return Err(errno::ERR_INVAL);
            }
            self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
            if !self.rpc.slab().read_into(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                &mut buf[off..off + chunk],
            ) {
                return Err(errno::ERR_INVAL);
            }
            off += chunk;
            cur_lba = cur_lba
                .checked_add((chunk / SECTOR_SIZE) as u64)
                .ok_or(errno::ERR_OVERFLOW)?;
        }
        Ok(())
    }

    /// Writes `buf.len()` bytes (must be a non-zero multiple of 512) starting at `lba`
    /// in maximal slab-sized multi-sector RPCs.
    pub fn write_sectors(
        &mut self,
        sys: &mut SystemRing,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), i64> {
        if buf.is_empty() {
            return Ok(());
        }
        if !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(errno::ERR_INVAL);
        }
        let max_bytes = (self.rpc.slab().slot_size() as usize / SECTOR_SIZE) * SECTOR_SIZE;
        if max_bytes == 0 {
            return Err(errno::ERR_INVAL);
        }

        let mut off = 0usize;
        let mut cur_lba = lba;
        while off < buf.len() {
            let chunk = (buf.len() - off).min(max_bytes);
            if !self.rpc.slab_mut().write_from(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                &buf[off..off + chunk],
            ) {
                return Err(errno::ERR_INVAL);
            }
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                blk_op::WRITE_SECTOR,
                ud,
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                chunk as u32,
                [cur_lba, 0, 0, 0],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            if cqe.result != chunk as i64 {
                return Err(errno::ERR_INVAL);
            }
            self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
            off += chunk;
            cur_lba = cur_lba
                .checked_add((chunk / SECTOR_SIZE) as u64)
                .ok_or(errno::ERR_OVERFLOW)?;
        }
        Ok(())
    }

    /// Queries the service's universal self-description (`SVC_OP_DESCRIBE`) into
    /// `out` via shared `BufferSlab` slot 0, returning the number of UTF-8 bytes written.
    pub fn describe(&mut self, sys: &mut SystemRing, out: &mut [u8; 512]) -> Result<usize, i64> {
        if self
            .rpc
            .slab()
            .validate_range(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                out.len() as u32,
            )
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        self.rpc.describe_slot(sys, DEFAULT_IO_SLOT_IDX, out)
    }

    /// Flushes volatile write caches on the remote block device.
    pub fn flush(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: blk_op::FLUSH,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Quiesces the remote VirtIO-PCI device, unmaps its IOMMU DMA region, and parks `blk-svc`.
    pub fn shutdown_service(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: blk_op::SHUTDOWN,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

/// Adapter exposing an out-of-process [`BlkServiceClient`] as a standard
/// `cairn_fs::BlockReader` + `cairn_fs::BlockDevice`.
///
/// Allows `cairn-fs`, `cairn-ext4`, and `cairn-store` to mount directly over an
/// isolated out-of-process `blk-svc` driver domain with zero filesystem changes.
pub struct RemoteBlockDevice<'a> {
    client: &'a mut BlkServiceClient,
    sys: &'a mut SystemRing,
}

impl<'a> RemoteBlockDevice<'a> {
    /// Wraps `client` and `sys` as a [`RemoteBlockDevice`].
    #[inline]
    pub fn new(client: &'a mut BlkServiceClient, sys: &'a mut SystemRing) -> Self {
        Self { client, sys }
    }

    /// Returns a shared reference to the underlying [`BlkServiceClient`].
    #[inline]
    pub fn client(&self) -> &BlkServiceClient {
        self.client
    }

    /// Returns a mutable reference to the underlying [`BlkServiceClient`].
    #[inline]
    pub fn client_mut(&mut self) -> &mut BlkServiceClient {
        self.client
    }
}

impl BlockReader for RemoteBlockDevice<'_> {
    #[inline]
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        self.client.read_sector(self.sys, lba, buf)
    }

    #[inline]
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), i64> {
        self.client.read_sectors(self.sys, lba, buf)
    }
}

impl BlockDevice for RemoteBlockDevice<'_> {
    #[inline]
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        self.client.write_sector(self.sys, lba, buf)
    }

    #[inline]
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), i64> {
        self.client.write_sectors(self.sys, lba, buf)
    }

    #[inline]
    fn flush(&mut self) -> Result<(), i64> {
        self.client.flush(self.sys)
    }

    #[inline]
    fn sector_count(&self) -> u64 {
        self.client.capacity_sectors()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, Cqe, ProducerControl, RingConsumer, iommu_kind};
    use cairn_rt::InflightSlotSet;
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 3;
    const SLAB_GEN: u16 = 9;
    const SLAB_SLOT_SIZE: u32 = 4096;
    const SLAB_SLOT_COUNT: u32 = 4;
    const DISK_SECTORS: usize = 16;

    struct RingBacking {
        prod: *mut ProducerControl,
        cons: *mut ConsumerControl,
        sq: Box<[Sqe]>,
        cq: Box<[Cqe]>,
    }

    impl RingBacking {
        fn new() -> Self {
            Self {
                prod: Box::into_raw(Box::new(ProducerControl::new())),
                cons: Box::into_raw(Box::new(ConsumerControl::new())),
                sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
                cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            let prod_nn = NonNull::new(self.prod).unwrap();
            let cons_nn = NonNull::new(self.cons).unwrap();
            let sq_nn = NonNull::new(self.sq.as_mut_ptr()).unwrap();
            let cq_nn = NonNull::new(self.cq.as_mut_ptr()).unwrap();
            unsafe {
                (
                    RingProducer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                    RingConsumer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                )
            }
        }
    }

    impl Drop for RingBacking {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.prod));
                drop(Box::from_raw(self.cons));
            }
        }
    }

    #[test]
    fn blk_service_client_and_remote_block_device_loopback() {
        let mut sys_backing = RingBacking::new();
        let (sys_prod, mut sys_cons) = sys_backing.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, mut peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };
        let flush_count = Arc::new(AtomicUsize::new(0));
        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let flush_srv = Arc::clone(&flush_count);
        let shutdown_srv = Arc::clone(&shutdown_seen);

        let server_thread = thread::spawn(move || {
            let mut server_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let mut disk = [[0u8; SECTOR_SIZE]; DISK_SECTORS];
            for (lba, sector) in disk.iter_mut().enumerate() {
                for (i, b) in sector.iter_mut().enumerate() {
                    *b = ((lba * 31 + i) & 0xFF) as u8;
                }
            }

            let mut attached_ordinal: Option<u64> = None;
            let mut inflight = InflightSlotSet::new();

            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut done = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let reply = match sqe.opcode {
                        blk_op::ATTACH => {
                            attached_ordinal = Some(sqe.args[0]);
                            Cqe {
                                user_data: sqe.user_data,
                                result: DISK_SECTORS as i64,
                                flags: 0,
                                aux32: iommu_kind::ARM_SMMUV3,
                                aux64: 0,
                            }
                        }
                        blk_op::INFO => {
                            if attached_ordinal.is_some() {
                                Cqe {
                                    user_data: sqe.user_data,
                                    result: DISK_SECTORS as i64,
                                    flags: 0,
                                    aux32: iommu_kind::ARM_SMMUV3,
                                    aux64: 0,
                                }
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        blk_op::READ_SECTOR => {
                            let lba = sqe.args[0] as usize;
                            if attached_ordinal.is_none()
                                || sqe.slab_slot != SLAB_SLOT
                                || sqe.slab_gen != SLAB_GEN
                                || sqe.len != SECTOR_SIZE as u32
                                || lba >= DISK_SECTORS
                            {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_INVAL,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else if !inflight.acquire(sqe.slot_idx) {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_DUP_SLOT,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                let res = match server_slab.slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    sqe.len,
                                ) {
                                    Some(dst) => {
                                        dst.copy_from_slice(&disk[lba]);
                                        SECTOR_SIZE as i64
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                let _ = inflight.release(sqe.slot_idx);
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                        }
                        blk_op::WRITE_SECTOR => {
                            let lba = sqe.args[0] as usize;
                            if attached_ordinal.is_none()
                                || sqe.slab_slot != SLAB_SLOT
                                || sqe.slab_gen != SLAB_GEN
                                || sqe.len != SECTOR_SIZE as u32
                                || lba >= DISK_SECTORS
                            {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_INVAL,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else if !inflight.acquire(sqe.slot_idx) {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_DUP_SLOT,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                let res = match server_slab.slot_slice(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    sqe.len,
                                ) {
                                    Some(src) => {
                                        disk[lba].copy_from_slice(src);
                                        SECTOR_SIZE as i64
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                let _ = inflight.release(sqe.slot_idx);
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                        }
                        blk_op::FLUSH => {
                            flush_srv.fetch_add(1, Ordering::SeqCst);
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        crate::SVC_OP_DESCRIBE => {
                            let max_len = sqe.len.min(512);
                            if sqe.slab_slot != SLAB_SLOT
                                || sqe.slab_gen != SLAB_GEN
                                || max_len == 0
                                || server_slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_none()
                            {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_INVAL,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else if !inflight.acquire(sqe.slot_idx) {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_DUP_SLOT,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                let desc = b"service  : blk-svc\nprotocol : cairn.blk.v1\nops      : ATTACH(1) INFO(2) READ_SECTOR(3) WRITE_SECTOR(4) FLUSH(5) SHUTDOWN(6) DESCRIBE(65535)\nsectors  : 16\niommu    : SMMUv3\nrequests : 5\n";
                                let res = match server_slab.slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    max_len,
                                ) {
                                    Some(dst) => {
                                        let n = desc.len().min(dst.len());
                                        dst[..n].copy_from_slice(&desc[..n]);
                                        n as i64
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                let _ = inflight.release(sqe.slot_idx);
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                        }
                        blk_op::SHUTDOWN => {
                            shutdown_srv.store(true, Ordering::SeqCst);
                            done = true;
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                    };

                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                    if done {
                        break;
                    }
                }

                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                    if done {
                        break;
                    }
                    continue;
                }

                if peer_cons.arm_notify_and_check_empty() {
                    thread::yield_now();
                }
            }
            assert_eq!(attached_ordinal, Some(2));
        });

        let mut client = BlkServiceClient::new(peer_prod, client_slab, CapId(42));
        let (cap, kind) = client.attach(&mut sys, 2).expect("attach failed");
        assert_eq!(cap, DISK_SECTORS as u64);
        assert_eq!(kind, iommu_kind::ARM_SMMUV3);
        assert_eq!(client.capacity_sectors(), DISK_SECTORS as u64);
        assert_eq!(client.iommu_kind(), iommu_kind::ARM_SMMUV3);

        let (info_cap, info_kind) = client.info(&mut sys).expect("info failed");
        assert_eq!((info_cap, info_kind), (DISK_SECTORS as u64, iommu_kind::ARM_SMMUV3));

        // Mount RemoteBlockDevice via trait object to prove BlockReader + BlockDevice compatibility.
        {
            let mut remote = client.as_block_device(&mut sys);
            let dev: &mut dyn BlockDevice = &mut remote;
            assert_eq!(dev.sector_count(), DISK_SECTORS as u64);

            // Read initial sector 3.
            let mut read_buf = [0u8; SECTOR_SIZE];
            dev.read_sector(3, &mut read_buf).expect("read_sector(3) failed");
            for (i, &b) in read_buf.iter().enumerate() {
                assert_eq!(b, ((3 * 31 + i) & 0xFF) as u8);
            }

            // Write sector 7, flush, and read back.
            let mut write_buf = [0u8; SECTOR_SIZE];
            for (i, b) in write_buf.iter_mut().enumerate() {
                *b = ((i ^ 0xA5) & 0xFF) as u8;
            }
            dev.write_sector(7, &write_buf)
                .expect("write_sector(7) failed");
            dev.flush().expect("flush failed");

            let mut verify_buf = [0u8; SECTOR_SIZE];
            dev.read_sector(7, &mut verify_buf)
                .expect("read_sector(7) failed");
            assert_eq!(verify_buf, write_buf);

            // Out-of-range LBA returns ERR_INVAL cleanly.
            assert_eq!(
                dev.read_sector(DISK_SECTORS as u64, &mut verify_buf),
                Err(errno::ERR_INVAL)
            );
        }

        let mut desc_buf = [0u8; 512];
        let desc_len = client.describe(&mut sys, &mut desc_buf).expect("describe failed");
        let desc_str = core::str::from_utf8(&desc_buf[..desc_len]).expect("describe non-utf8");
        assert!(desc_str.contains("service  : blk-svc\n"));
        assert!(desc_str.contains("protocol : cairn.blk.v1\n"));
        assert!(desc_str.contains("DESCRIBE(65535)\n"));
        assert!(desc_str.contains("iommu    : SMMUv3\n"));

        client
            .shutdown_service(&mut sys)
            .expect("shutdown_service failed");

        server_thread.join().expect("mock blk-svc panicked");
        assert_eq!(flush_count.load(Ordering::SeqCst), 1);
        assert!(shutdown_seen.load(Ordering::SeqCst));

        // Drain any doorbell notifications staged on the System SQ when consumer armed notify.
        while let Some(sqe) = sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 42);
        }
        sys_cons.commit_sq();
    }

    #[test]
    fn duplicate_inflight_slot_rejected_with_err_dup_slot() {
        let mut peer_backing = RingBacking::new();
        let (mut prod, mut cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab = unsafe {
            SlabView::new(
                slab_mem.as_mut_ptr(),
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        // Stage 3 concurrent READ_SECTOR SQEs in a single burst:
        // slot 0 (valid), slot 0 (duplicate -> ERR_DUP_SLOT), slot 1 (valid).
        let mk_read = |ud: u64, slot_idx: u32, lba: u64| Sqe {
            opcode: blk_op::READ_SECTOR,
            user_data: ud,
            slab_slot: SLAB_SLOT,
            slab_gen: SLAB_GEN,
            slot_idx,
            slab_offset: 0,
            len: SECTOR_SIZE as u32,
            args: [lba, 0, 0, 0],
            ..Sqe::default()
        };

        prod.push_sqe(mk_read(10, 0, 0)).unwrap();
        prod.push_sqe(mk_read(11, 0, 1)).unwrap();
        prod.push_sqe(mk_read(12, 1, 2)).unwrap();
        let _ = prod.flush_sq();

        // Consumer pops the burst up-front and enforces private InflightSlotSet ownership.
        let mut inflight = InflightSlotSet::new();
        let mut batch = [Sqe::default(); 4];
        let mut batch_err = [errno::OK; 4];
        let mut batch_len = 0usize;

        while let Some(sqe) = cons.pop_sqe() {
            let err = if sqe.slab_slot != SLAB_SLOT
                || sqe.slab_gen != SLAB_GEN
                || sqe.len != SECTOR_SIZE as u32
                || slab
                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .is_none()
            {
                errno::ERR_INVAL
            } else if !inflight.acquire(sqe.slot_idx) {
                errno::ERR_DUP_SLOT
            } else {
                errno::OK
            };
            batch[batch_len] = sqe;
            batch_err[batch_len] = err;
            batch_len += 1;
        }
        assert_eq!(batch_len, 3);
        assert!(inflight.is_inflight(0));
        assert!(inflight.is_inflight(1));

        for i in 0..batch_len {
            let sqe = batch[i];
            let err = batch_err[i];
            let res = if err != errno::OK {
                err
            } else {
                assert!(inflight.release(sqe.slot_idx));
                SECTOR_SIZE as i64
            };
            cons.push_cqe(Cqe::slab(
                sqe.user_data,
                res,
                0,
                sqe.slab_slot,
                sqe.slab_gen,
                sqe.slot_idx,
                0,
            ))
            .unwrap();
        }
        cons.commit_sq();
        cons.flush_cq();

        assert!(!inflight.is_inflight(0));
        assert!(!inflight.is_inflight(1));

        let c0 = prod.pop_cqe().unwrap();
        let c1 = prod.pop_cqe().unwrap();
        let c2 = prod.pop_cqe().unwrap();
        prod.commit_cq();

        assert_eq!(c0.user_data, 10);
        assert_eq!(c0.result, SECTOR_SIZE as i64);
        assert_eq!(c1.user_data, 11);
        assert_eq!(c1.result, errno::ERR_DUP_SLOT);
        assert_eq!(c2.user_data, 12);
        assert_eq!(c2.result, SECTOR_SIZE as i64);
    }
}
