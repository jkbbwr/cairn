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

    /// Flushes any volatile device write caches to stable storage.
    fn flush(&mut self) -> Result<(), i64> {
        Ok(())
    }

    /// Returns total device capacity in 512-byte sectors.
    fn sector_count(&self) -> u64;
}
