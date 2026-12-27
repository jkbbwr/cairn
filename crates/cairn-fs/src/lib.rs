#![no_std]

//! Cairn OS userspace filesystem, VirtIO storage/host-share drivers, and capability-attenuated VFS (`cairn-fs`).
//!
//! Zero external dependencies, `#![no_std]` + `alloc`, stable Rust 2024:
//! - [`fat`]: Zero-allocation read-only FAT12/FAT16/FAT32 + MBR filesystem with VFAT LFN support.
//! - [`fat32`]: Full read/write FAT32 filesystem with cluster allocation and UTF-16LE VFAT LFN generation.
//! - [`virtio`]: Userspace VirtIO-PCI 1.0 modern block driver backed by native hardware IOMMU DMA.
//! - [`virtio_rng`]: Userspace VirtIO-PCI 1.0 modern hardware entropy driver and [`EntropySource`].
//! - [`virtio_9p`]: VirtIO-9p (`9P2000.L`) host-share wire protocol, VirtIO-PCI driver, and [`NinePFs`] client.
//! - [`vfs`]: Capability-attenuated [`DirCap`] path confinement, [`MountTable`], and in-memory [`TmpFs`].

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod fat;
pub mod fat32;
pub mod vfs;
pub mod virtio;
pub mod virtio_9p;
pub mod virtio_rng;

pub use fat::{BlockReader, DirEntry, FatKind, FatVolume, SECTOR_SIZE};
pub use fat32::{Fat32Bpb, Fat32DirEntry, Fat32Stat, Fat32Volume, format_fat32_image};
pub use vfs::{DirCap, DirRights, MountFs, MountTable, TmpFs, VfsDirEntry, VfsStat};
pub use virtio::VirtioBlkDriver;
pub use virtio_9p::{
    NinePDirEntry, NinePFs, NinePStat, NinePTransport, Qid, RMessage, TMessage, Virtio9pDevice,
};
pub use virtio_rng::{EntropySource, SplitMix64, VirtioRngDriver};

/// Read/write 512-byte sector block device abstraction used by `cairn-ext4`,
/// `cairn-store`, and `VirtioBlkDriver`.
pub trait BlockDevice: BlockReader {
    /// Writes a single 512-byte sector at logical block address `lba`.
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64>;

    /// Writes one or more contiguous 512-byte sectors starting at `lba` from `buf`.
    ///
    /// `buf.len()` must be a multiple of [`SECTOR_SIZE`]. Implementations backed by
    /// DMA-capable hardware drivers (e.g. `VirtioBlkDriver`, `NvmeDriver`) should override
    /// this to issue batched multi-sector commands instead of 512B sector-at-a-time I/O.
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), i64> {
        if (buf.len() % SECTOR_SIZE) != 0 {
            return Err(cairn_abi::errno::ERR_INVAL);
        }
        let mut sec = [0u8; SECTOR_SIZE];
        for (i, chunk) in buf.chunks_exact(SECTOR_SIZE).enumerate() {
            let cur_lba = lba
                .checked_add(i as u64)
                .ok_or(cairn_abi::errno::ERR_OVERFLOW)?;
            sec.copy_from_slice(chunk);
            self.write_sector(cur_lba, &sec)?;
        }
        Ok(())
    }

    /// Flushes any volatile device write caches to stable storage.
    fn flush(&mut self) -> Result<(), i64> {
        Ok(())
    }

    /// Returns total device capacity in 512-byte sectors.
    fn sector_count(&self) -> u64;
}
