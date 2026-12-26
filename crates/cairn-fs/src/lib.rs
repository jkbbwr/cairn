#![no_std]

//! Cairn OS userspace filesystem & VirtIO-PCI block driver library (`cairn-fs`).
//!
//! Zero external dependencies, `#![no_std]`, stable Rust 2024:
//! - [`fat`]: Read-only FAT12/FAT16/FAT32 + MBR filesystem with VFAT Long File Name (LFN) support.
//! - [`virtio`]: Userspace VirtIO-PCI 1.0 modern block driver backed by native hardware IOMMU DMA.
//! - [`virtio_rng`]: Userspace VirtIO-PCI 1.0 modern hardware entropy driver and [`EntropySource`].

#[cfg(test)]
extern crate std;

pub mod fat;
pub mod virtio;
pub mod virtio_rng;

pub use fat::{BlockReader, DirEntry, FatKind, FatVolume, SECTOR_SIZE};
pub use virtio::VirtioBlkDriver;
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
