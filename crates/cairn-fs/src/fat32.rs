//! Pure `#![no_std]` + `alloc` read/write FAT32 filesystem driver over [`BlockDevice`].
//!
//! Features:
//! - Strict FAT32 BIOS Parameter Block (BPB) parser and validator (superfloppy & MBR).
//! - Full cluster chain traversal, allocation, growth, truncation, and reclamation with FAT mirroring.
//! - 8.3 short filenames and full VFAT Long File Name (LFN) UTF-16LE decoding & generation
//!   with automatic collision-free numeric tail (`~1`, `~2`, ...) synthesis.
//! - Complete file & directory operations: `list_dir`, `stat`, `read_file`, `write_file`,
//!   `mkdir`, `remove`, `rename`, and `sync` (including FSInfo updates).
//! - Implements [`MountFs`] for seamless mounting into [`crate::vfs::MountTable`].

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::errno;

use crate::BlockDevice;
use crate::fat::SECTOR_SIZE;
use crate::vfs::{MountFs, VfsDirEntry, VfsStat};

const ATTR_READ_ONLY: u8 = 0x01;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LFN: u8 = 0x0F;
const ATTR_LFN_MASK: u8 = 0x3F;

const FAT32_MASK: u32 = 0x0FFF_FFFF;
const FAT32_FREE: u32 = 0x0000_0000;
const FAT32_BAD: u32 = 0x0FFF_FFF7;
const FAT32_MAX_CLUSTERS: u32 = FAT32_BAD - 2; // 0x0FFF_FFF5 (max valid cluster index is 0x0FFF_FFF6)
const FAT32_EOC_MIN: u32 = 0x0FFF_FFF8;
const FAT32_EOC: u32 = 0x0FFF_FFFF;

const MBR_PART_TABLE_OFF: usize = 446;
const MBR_PART_ENTRY_LEN: usize = 16;
const MBR_PART_COUNT: usize = 4;

const FSINFO_LEAD_SIG: u32 = 0x4161_5252;
const FSINFO_STRUCT_SIG: u32 = 0x6141_7272;
const FSINFO_TRAIL_SIG: u32 = 0xAA55_0000;

const LFN_CHAR_OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn is_fat32_partition_type(part_type: u8) -> bool {
    matches!(part_type, 0x0B | 0x0C | 0xEF)
}

/// Parsed and validated FAT32 BIOS Parameter Block (BPB).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fat32Bpb {
    pub partition_lba: u64,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u32,
    pub reserved_sectors: u32,
    pub num_fats: u8,
    pub fat_size_sectors: u32,
    pub total_sectors: u32,
    pub root_cluster: u32,
    pub fsinfo_sector: u16,
    pub ext_flags: u16,
    pub fat_start_lba: u64,
    pub data_start_lba: u64,
    pub total_clusters: u32,
    pub volume_label: String,
}

impl Fat32Bpb {
    /// Parses and validates a 512-byte FAT32 boot sector located at `partition_lba`.
    pub fn parse(partition_lba: u64, bpb: &[u8; SECTOR_SIZE]) -> Result<Self, i64> {
        if bpb[510] != 0x55 || bpb[511] != 0xAA {
            return Err(errno::ERR_INVAL);
        }
        let valid_jmp = (bpb[0] == 0xEB && bpb[2] == 0x90) || bpb[0] == 0xE9;
        if !valid_jmp {
            return Err(errno::ERR_INVAL);
        }

        let bytes_per_sector = read_u16_le(bpb, 11);
        if bytes_per_sector != SECTOR_SIZE as u16 {
            return Err(errno::ERR_INVAL);
        }

        let spc = bpb[13];
        if spc == 0 || !spc.is_power_of_two() {
            return Err(errno::ERR_INVAL);
        }
        let sectors_per_cluster = spc as u32;

        let reserved_sectors = read_u16_le(bpb, 14) as u32;
        let num_fats = bpb[16];
        if reserved_sectors == 0 || num_fats == 0 {
            return Err(errno::ERR_INVAL);
        }

        // FAT32 requires root_entry_count == 0 and fat_size_16 == 0.
        let root_entry_count = read_u16_le(bpb, 17);
        let fat_size_16 = read_u16_le(bpb, 22);
        if root_entry_count != 0 || fat_size_16 != 0 {
            return Err(errno::ERR_INVAL);
        }

        let total_sectors_16 = read_u16_le(bpb, 19) as u32;
        let total_sectors_32 = read_u32_le(bpb, 32);
        let total_sectors = if total_sectors_32 != 0 {
            total_sectors_32
        } else {
            total_sectors_16
        };
        let fat_size_sectors = read_u32_le(bpb, 36);
        if total_sectors == 0 || fat_size_sectors == 0 {
            return Err(errno::ERR_INVAL);
        }

        let ext_flags = read_u16_le(bpb, 40);
        if (ext_flags & 0x0080) != 0 && ((ext_flags & 0x000F) as u8) >= num_fats {
            return Err(errno::ERR_INVAL);
        }
        let fs_version = read_u16_le(bpb, 42);
        if fs_version != 0 {
            return Err(errno::ERR_NOSYS);
        }

        let root_cluster = read_u32_le(bpb, 44) & FAT32_MASK;
        let fsinfo_sector = read_u16_le(bpb, 48);

        let fat_region_sectors = (num_fats as u32)
            .checked_mul(fat_size_sectors)
            .ok_or(errno::ERR_OVERFLOW)?;
        let first_data_sector = reserved_sectors
            .checked_add(fat_region_sectors)
            .ok_or(errno::ERR_OVERFLOW)?;
        if total_sectors <= first_data_sector {
            return Err(errno::ERR_INVAL);
        }

        let data_sectors = total_sectors - first_data_sector;
        let total_clusters = data_sectors / sectors_per_cluster;
        if total_clusters < 2 || total_clusters > FAT32_MAX_CLUSTERS {
            return Err(errno::ERR_INVAL);
        }

        // For standard volumes with < 65525 clusters (e.g. compact synthetic images),
        // require the explicit FAT32 extended boot signature & "FAT32" filesystem type tag.
        let has_fat32_sig = bpb[66] == 0x29 && &bpb[82..87] == b"FAT32";
        if total_clusters < 65525 && !has_fat32_sig {
            return Err(errno::ERR_INVAL);
        }

        let max_cluster_excl = total_clusters
            .checked_add(2)
            .ok_or(errno::ERR_OVERFLOW)?;
        if root_cluster < 2 || root_cluster >= max_cluster_excl {
            return Err(errno::ERR_INVAL);
        }

        // Ensure FAT table is large enough to index all clusters.
        let fat_entries_capacity = (fat_size_sectors as u64)
            .checked_mul((SECTOR_SIZE / 4) as u64)
            .ok_or(errno::ERR_OVERFLOW)?;
        if fat_entries_capacity < max_cluster_excl as u64 {
            return Err(errno::ERR_INVAL);
        }

        let fat_start_lba = partition_lba
            .checked_add(reserved_sectors as u64)
            .ok_or(errno::ERR_OVERFLOW)?;
        let data_start_lba = fat_start_lba
            .checked_add(fat_region_sectors as u64)
            .ok_or(errno::ERR_OVERFLOW)?;

        let volume_label = if bpb[66] == 0x29 {
            let raw = &bpb[71..82];
            let mut s = String::new();
            for &b in raw {
                if b.is_ascii() && b >= 0x20 {
                    s.push(b as char);
                }
            }
            s.trim_end().to_string()
        } else {
            String::new()
        };

        Ok(Self {
            partition_lba,
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors,
            num_fats,
            fat_size_sectors,
            total_sectors,
            root_cluster,
            fsinfo_sector,
            ext_flags,
            fat_start_lba,
            data_start_lba,
            total_clusters,
            volume_label,
        })
    }

    /// Size of a single cluster in bytes.
    #[inline]
    pub const fn cluster_size(&self) -> usize {
        (self.sectors_per_cluster as usize) * SECTOR_SIZE
    }

    /// Exclusive upper bound on valid cluster indices (`total_clusters + 2`).
    #[inline]
    pub const fn max_cluster_excl(&self) -> u32 {
        self.total_clusters + 2
    }

    /// Returns the active FAT table index (clamped to `< num_fats` when mirroring is disabled).
    #[inline]
    pub const fn active_fat(&self) -> u8 {
        if (self.ext_flags & 0x0080) != 0 {
            let idx = (self.ext_flags & 0x000F) as u8;
            if idx < self.num_fats { idx } else { 0 }
        } else {
            0
        }
    }

    /// First sector LBA of data cluster `cluster` (`cluster >= 2`).
    #[inline]
    pub fn cluster_to_lba(&self, cluster: u32) -> Result<u64, i64> {
        if cluster < 2 || cluster >= self.max_cluster_excl() {
            return Err(errno::ERR_INVAL);
        }
        let rel = (cluster - 2) as u64;
        rel.checked_mul(self.sectors_per_cluster as u64)
            .and_then(|off| self.data_start_lba.checked_add(off))
            .ok_or(errno::ERR_OVERFLOW)
    }
}

/// Metadata summary for a FAT32 file or directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fat32Stat {
    pub size: u32,
    pub first_cluster: u32,
    pub is_dir: bool,
    pub attrs: u8,
}

/// Directory entry returned by [`Fat32Volume::list_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fat32DirEntry {
    pub name: String,
    pub short_name: [u8; 11],
    pub size: u32,
    pub first_cluster: u32,
    pub is_dir: bool,
    pub attrs: u8,
}

#[derive(Clone, Debug)]
struct DirRecord {
    name: String,
    short_name: [u8; 11],
    size: u32,
    first_cluster: u32,
    attrs: u8,
    first_slot: usize,
    slot_count: usize,
}

impl DirRecord {
    #[inline]
    fn is_dir(&self) -> bool {
        (self.attrs & ATTR_DIRECTORY) != 0
    }

    #[inline]
    fn short_slot(&self) -> usize {
        self.first_slot + self.slot_count - 1
    }
}

/// Formats a clean FAT32 filesystem image onto `blk` starting at LBA 0.
///
/// Writes the boot sector (BPB), FSInfo sector (LBA 1), backup boot sector (LBA 6),
/// both FAT tables with reserved entries 0..=2 (marking root cluster 2 as EOC),
/// zeroes the root directory cluster, and flushes the device.
pub fn format_fat32_image<B: BlockDevice>(
    blk: &mut B,
    sectors_per_cluster: u8,
    label: &str,
) -> Result<(), i64> {
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return Err(errno::ERR_INVAL);
    }

    let total_sectors_u64 = blk.sector_count();
    let total_sectors = u32::try_from(total_sectors_u64).map_err(|_| errno::ERR_OVERFLOW)?;
    let reserved_sectors: u32 = 32;
    let num_fats: u32 = 2;
    let spc = sectors_per_cluster as u32;

    if total_sectors <= reserved_sectors + num_fats + 4 * spc {
        return Err(errno::ERR_INVAL);
    }

    let avail = total_sectors - reserved_sectors;
    // Upper-bound FAT size guaranteeing 128 * fat_size_sectors >= total_clusters + 2.
    let fat_size_sectors = ((avail / spc) + 2).div_ceil(128).max(1);
    let fat_region = num_fats
        .checked_mul(fat_size_sectors)
        .ok_or(errno::ERR_OVERFLOW)?;
    let first_data = reserved_sectors
        .checked_add(fat_region)
        .ok_or(errno::ERR_OVERFLOW)?;
    if total_sectors <= first_data {
        return Err(errno::ERR_INVAL);
    }
    let data_sectors = total_sectors - first_data;
    let total_clusters = data_sectors / spc;
    if total_clusters < 4 || total_clusters > FAT32_MAX_CLUSTERS {
        return Err(errno::ERR_INVAL);
    }

    let mut bpb = [0u8; SECTOR_SIZE];
    bpb[0] = 0xEB;
    bpb[1] = 0x58;
    bpb[2] = 0x90;
    bpb[3..11].copy_from_slice(b"CAIRN32 ");
    write_u16_le(&mut bpb, 11, SECTOR_SIZE as u16);
    bpb[13] = sectors_per_cluster;
    write_u16_le(&mut bpb, 14, reserved_sectors as u16);
    bpb[16] = num_fats as u8;
    write_u16_le(&mut bpb, 17, 0); // root_entry_count = 0 for FAT32
    write_u16_le(&mut bpb, 19, 0); // total_sectors_16 = 0
    bpb[21] = 0xF8; // fixed disk media descriptor
    write_u16_le(&mut bpb, 22, 0); // fat_size_16 = 0
    write_u16_le(&mut bpb, 24, 63); // sectors per track
    write_u16_le(&mut bpb, 26, 255); // heads
    write_u32_le(&mut bpb, 28, 0); // hidden sectors
    write_u32_le(&mut bpb, 32, total_sectors);
    write_u32_le(&mut bpb, 36, fat_size_sectors);
    write_u16_le(&mut bpb, 40, 0); // ext_flags (mirroring enabled)
    write_u16_le(&mut bpb, 42, 0); // fs_version 0.0
    write_u32_le(&mut bpb, 44, 2); // root_cluster = 2
    write_u16_le(&mut bpb, 48, 1); // fsinfo_sector = 1
    write_u16_le(&mut bpb, 50, 6); // backup_boot_sector = 6
    bpb[64] = 0x80; // drive number
    bpb[66] = 0x29; // extended boot signature
    write_u32_le(&mut bpb, 67, 0xCA1A_FA32); // volume serial
    let mut vol_lbl = [b' '; 11];
    for (i, b) in label
        .bytes()
        .filter(|b| b.is_ascii() && *b >= 0x20)
        .take(11)
        .enumerate()
    {
        vol_lbl[i] = b.to_ascii_uppercase();
    }
    bpb[71..82].copy_from_slice(&vol_lbl);
    bpb[82..90].copy_from_slice(b"FAT32   ");
    bpb[510] = 0x55;
    bpb[511] = 0xAA;

    let mut fsinfo = [0u8; SECTOR_SIZE];
    write_u32_le(&mut fsinfo, 0, FSINFO_LEAD_SIG);
    write_u32_le(&mut fsinfo, 484, FSINFO_STRUCT_SIG);
    write_u32_le(&mut fsinfo, 488, total_clusters.saturating_sub(1));
    write_u32_le(&mut fsinfo, 492, 3);
    write_u32_le(&mut fsinfo, 508, FSINFO_TRAIL_SIG);

    let zero = [0u8; SECTOR_SIZE];
    for sec in 0..reserved_sectors as u64 {
        if sec == 0 || sec == 6 {
            blk.write_sector(sec, &bpb)?;
        } else if sec == 1 || sec == 7 {
            blk.write_sector(sec, &fsinfo)?;
        } else {
            blk.write_sector(sec, &zero)?;
        }
    }

    // Initialize FAT0 and FAT1.
    let mut fat_sec0 = [0u8; SECTOR_SIZE];
    write_u32_le(&mut fat_sec0, 0, 0x0FFF_FFF8); // media byte
    write_u32_le(&mut fat_sec0, 4, FAT32_EOC); // clean state
    write_u32_le(&mut fat_sec0, 8, FAT32_EOC); // cluster 2 (root dir)

    for fat_idx in 0..num_fats as u64 {
        let base = reserved_sectors as u64 + fat_idx * (fat_size_sectors as u64);
        blk.write_sector(base, &fat_sec0)?;
        for s in 1..fat_size_sectors as u64 {
            blk.write_sector(base + s, &zero)?;
        }
    }

    // Zero the root directory cluster (cluster 2).
    let root_lba = first_data as u64;
    for s in 0..spc as u64 {
        blk.write_sector(root_lba + s, &zero)?;
    }

    blk.flush()
}

/// Mounted read/write FAT32 volume backed by a [`BlockDevice`].
pub struct Fat32Volume<B: BlockDevice> {
    blk: B,
    bpb: Fat32Bpb,
    next_free_hint: u32,
    /// Single-sector write-through cache for the active FAT table (`lba -> 512B sector`).
    fat_cache_lba: Option<u64>,
    fat_cache_buf: [u8; SECTOR_SIZE],
    /// Tracks whether any sectors were modified since mount or last `sync()`.
    dirty: bool,
}

impl<B: BlockDevice> Fat32Volume<B> {
    /// Mounts an existing FAT32 volume from `blk` (supporting both MBR-partitioned
    /// disks and superfloppy FAT32 images at LBA 0).
    pub fn mount(mut blk: B) -> Result<Self, i64> {
        let mut sec0 = [0u8; SECTOR_SIZE];
        blk.read_sector(0, &mut sec0)?;

        if sec0[510] != 0x55 || sec0[511] != 0xAA {
            return Err(errno::ERR_INVAL);
        }

        // First try MBR partition table entries with FAT32 partition types.
        for i in 0..MBR_PART_COUNT {
            let off = MBR_PART_TABLE_OFF + i * MBR_PART_ENTRY_LEN;
            let boot_flag = sec0[off];
            let part_type = sec0[off + 4];
            let part_lba = read_u32_le(&sec0, off + 8) as u64;
            if (boot_flag == 0x00 || boot_flag == 0x80)
                && is_fat32_partition_type(part_type)
                && part_lba > 0
                && part_lba < blk.sector_count()
            {
                let mut bpb_sec = [0u8; SECTOR_SIZE];
                if blk.read_sector(part_lba, &mut bpb_sec).is_ok()
                    && let Ok(bpb) = Fat32Bpb::parse(part_lba, &bpb_sec)
                    && bpb
                        .partition_lba
                        .checked_add(bpb.total_sectors as u64)
                        .is_some_and(|end| end <= blk.sector_count())
                {
                    let hint = Self::read_fsinfo_hint(&mut blk, &bpb).unwrap_or(2);
                    return Ok(Self {
                        blk,
                        bpb,
                        next_free_hint: hint,
                        fat_cache_lba: None,
                        fat_cache_buf: [0u8; SECTOR_SIZE],
                        dirty: false,
                    });
                }
            }
        }

        // Fallback: superfloppy FAT32 starting directly at LBA 0.
        let bpb = Fat32Bpb::parse(0, &sec0)?;
        if (bpb.total_sectors as u64) > blk.sector_count() {
            return Err(errno::ERR_INVAL);
        }
        let hint = Self::read_fsinfo_hint(&mut blk, &bpb).unwrap_or(2);
        Ok(Self {
            blk,
            bpb,
            next_free_hint: hint,
            fat_cache_lba: None,
            fat_cache_buf: [0u8; SECTOR_SIZE],
            dirty: false,
        })
    }

    /// Formats `blk` with a clean FAT32 volume (default 1 sector/cluster for small disks,
    /// 8 sectors/cluster for larger disks) and mounts it.
    pub fn format(blk: B, label: &str) -> Result<Self, i64> {
        let spc = if blk.sector_count() >= 65536 { 8 } else { 1 };
        Self::format_with_spc(blk, spc, label)
    }

    /// Formats `blk` with a clean FAT32 volume using `sectors_per_cluster` and mounts it.
    pub fn format_with_spc(
        mut blk: B,
        sectors_per_cluster: u8,
        label: &str,
    ) -> Result<Self, i64> {
        format_fat32_image(&mut blk, sectors_per_cluster, label)?;
        Self::mount(blk)
    }

    fn read_fsinfo_hint(blk: &mut B, bpb: &Fat32Bpb) -> Option<u32> {
        let sec = bpb.fsinfo_sector as u32;
        if sec == 0 || sec >= bpb.reserved_sectors {
            return None;
        }
        let mut buf = [0u8; SECTOR_SIZE];
        blk.read_sector(bpb.partition_lba + sec as u64, &mut buf).ok()?;
        if read_u32_le(&buf, 0) != FSINFO_LEAD_SIG
            || read_u32_le(&buf, 484) != FSINFO_STRUCT_SIG
            || read_u32_le(&buf, 508) != FSINFO_TRAIL_SIG
        {
            return None;
        }
        let hint = read_u32_le(&buf, 492);
        if hint >= 2 && hint < bpb.max_cluster_excl() {
            Some(hint)
        } else {
            None
        }
    }

    /// Returns the parsed BPB metadata.
    #[inline]
    pub fn bpb(&self) -> &Fat32Bpb {
        &self.bpb
    }

    /// Returns the volume label from the BPB.
    #[inline]
    pub fn volume_label(&self) -> &str {
        &self.bpb.volume_label
    }

    /// Returns the cluster size in bytes.
    #[inline]
    pub const fn cluster_size(&self) -> usize {
        self.bpb.cluster_size()
    }

    /// Returns the total number of data clusters on this volume.
    #[inline]
    pub const fn total_clusters(&self) -> u32 {
        self.bpb.total_clusters
    }

    /// Borrows the underlying [`BlockDevice`].
    #[inline]
    pub fn device(&self) -> &B {
        &self.blk
    }

    /// Mutably borrows the underlying [`BlockDevice`].
    #[inline]
    pub fn device_mut(&mut self) -> &mut B {
        &mut self.blk
    }

    /// Consumes the volume and returns the underlying [`BlockDevice`].
    #[inline]
    pub fn into_inner(self) -> B {
        self.blk
    }

    // ========================================================================
    // Low-level FAT table & cluster I/O
    // ========================================================================

    fn read_fat_entry(&mut self, cluster: u32) -> Result<u32, i64> {
        if cluster < 2 || cluster >= self.bpb.max_cluster_excl() {
            return Err(errno::ERR_INVAL);
        }
        let active_fat = self.bpb.active_fat() as u64;

        let byte_off = (cluster as u64) * 4;
        let sec_idx = byte_off / (SECTOR_SIZE as u64);
        let in_sec = (byte_off % (SECTOR_SIZE as u64)) as usize;
        let lba = self.bpb.fat_start_lba
            + active_fat * (self.bpb.fat_size_sectors as u64)
            + sec_idx;

        if self.fat_cache_lba != Some(lba) {
            self.blk.read_sector(lba, &mut self.fat_cache_buf)?;
            self.fat_cache_lba = Some(lba);
        }
        Ok(read_u32_le(&self.fat_cache_buf, in_sec) & FAT32_MASK)
    }

    fn write_fat_entry(&mut self, cluster: u32, value: u32) -> Result<(), i64> {
        if cluster < 2 || cluster >= self.bpb.max_cluster_excl() {
            return Err(errno::ERR_INVAL);
        }
        let byte_off = (cluster as u64) * 4;
        let sec_idx = byte_off / (SECTOR_SIZE as u64);
        let in_sec = (byte_off % (SECTOR_SIZE as u64)) as usize;

        let mirroring_disabled = (self.bpb.ext_flags & 0x0080) != 0;
        let active_fat = self.bpb.active_fat();
        let mut sec = [0u8; SECTOR_SIZE];

        for fat_idx in 0..self.bpb.num_fats {
            if mirroring_disabled && fat_idx != active_fat {
                continue;
            }
            let lba = self.bpb.fat_start_lba
                + (fat_idx as u64) * (self.bpb.fat_size_sectors as u64)
                + sec_idx;
            if self.fat_cache_lba == Some(lba) {
                sec = self.fat_cache_buf;
            } else {
                self.blk.read_sector(lba, &mut sec)?;
            }
            let old = read_u32_le(&sec, in_sec);
            // Preserve the top 4 reserved bits per FAT32 specification.
            let merged = (old & !FAT32_MASK) | (value & FAT32_MASK);
            write_u32_le(&mut sec, in_sec, merged);
            self.blk.write_sector(lba, &sec)?;
            self.dirty = true;
            if self.fat_cache_lba == Some(lba) || fat_idx == active_fat {
                self.fat_cache_buf = sec;
                self.fat_cache_lba = Some(lba);
            }
        }
        Ok(())
    }

    fn follow_chain(&mut self, first_cluster: u32) -> Result<Vec<u32>, i64> {
        if first_cluster == 0 {
            return Ok(Vec::new());
        }
        let max_excl = self.bpb.max_cluster_excl();
        if first_cluster < 2 || first_cluster >= max_excl {
            return Err(errno::ERR_INVAL);
        }

        let mut chain = Vec::new();
        let mut cur = first_cluster;
        let limit = self.bpb.total_clusters as usize;

        for _ in 0..limit {
            chain.push(cur);
            let next = self.read_fat_entry(cur)?;
            if next >= FAT32_EOC_MIN {
                return Ok(chain);
            }
            if next < 2 || next == FAT32_BAD || next >= max_excl {
                return Err(errno::ERR_INVAL);
            }
            cur = next;
        }
        // Cycle detected in FAT chain.
        Err(errno::ERR_INVAL)
    }

    fn zero_cluster(&mut self, cluster: u32) -> Result<(), i64> {
        let base_lba = self.bpb.cluster_to_lba(cluster)?;
        let zero = [0u8; SECTOR_SIZE];
        for s in 0..self.bpb.sectors_per_cluster as u64 {
            self.blk.write_sector(base_lba + s, &zero)?;
        }
        self.dirty = true;
        Ok(())
    }

    fn alloc_cluster(&mut self, zero_data: bool) -> Result<u32, i64> {
        let max_excl = self.bpb.max_cluster_excl();
        let total = self.bpb.total_clusters;
        let start = self.next_free_hint.clamp(2, max_excl - 1);

        for offset in 0..total {
            let candidate =
                2 + ((((start - 2) as u64 + offset as u64) % (total as u64)) as u32);
            if self.read_fat_entry(candidate)? == FAT32_FREE {
                self.write_fat_entry(candidate, FAT32_EOC)?;
                if zero_data {
                    self.zero_cluster(candidate)?;
                }
                self.next_free_hint = if candidate + 1 < max_excl {
                    candidate + 1
                } else {
                    2
                };
                return Ok(candidate);
            }
        }
        Err(errno::ERR_NOMEM)
    }

    fn free_chain(&mut self, first_cluster: u32) -> Result<(), i64> {
        if first_cluster == 0 {
            return Ok(());
        }
        let chain = self.follow_chain(first_cluster)?;
        for &c in &chain {
            self.write_fat_entry(c, FAT32_FREE)?;
            if c < self.next_free_hint {
                self.next_free_hint = c;
            }
        }
        Ok(())
    }

    fn read_cluster(&mut self, cluster: u32, dst: &mut [u8]) -> Result<(), i64> {
        let csize = self.cluster_size();
        if dst.len() != csize {
            return Err(errno::ERR_INVAL);
        }
        let base_lba = self.bpb.cluster_to_lba(cluster)?;
        self.blk.read_sectors(base_lba, dst)
    }

    fn write_cluster(&mut self, cluster: u32, src: &[u8]) -> Result<(), i64> {
        let csize = self.cluster_size();
        if src.len() != csize {
            return Err(errno::ERR_INVAL);
        }
        let base_lba = self.bpb.cluster_to_lba(cluster)?;
        self.blk.write_sectors(base_lba, src)?;
        self.dirty = true;
        Ok(())
    }

    /// Reads the 32-byte directory slot at index `slot_idx` within `chain`.
    fn read_dir_slot(&mut self, chain: &[u32], slot_idx: usize) -> Result<[u8; 32], i64> {
        let slots_per_cluster = self.cluster_size() / 32;
        let cluster_pos = slot_idx / slots_per_cluster;
        let in_cluster = slot_idx % slots_per_cluster;
        let cluster = *chain.get(cluster_pos).ok_or(errno::ERR_INVAL)?;
        let byte_off = in_cluster * 32;
        let sec_in_cluster = byte_off / SECTOR_SIZE;
        let off_in_sec = byte_off % SECTOR_SIZE;

        let lba = self.bpb.cluster_to_lba(cluster)? + sec_in_cluster as u64;
        let mut sec = [0u8; SECTOR_SIZE];
        self.blk.read_sector(lba, &mut sec)?;
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&sec[off_in_sec..off_in_sec + 32]);
        Ok(raw)
    }

    /// Writes a 32-byte directory slot at index `slot_idx` within `chain`.
    fn write_dir_slot(
        &mut self,
        chain: &[u32],
        slot_idx: usize,
        raw: &[u8; 32],
    ) -> Result<(), i64> {
        let slots_per_cluster = self.cluster_size() / 32;
        let cluster_pos = slot_idx / slots_per_cluster;
        let in_cluster = slot_idx % slots_per_cluster;
        let cluster = *chain.get(cluster_pos).ok_or(errno::ERR_INVAL)?;
        let byte_off = in_cluster * 32;
        let sec_in_cluster = byte_off / SECTOR_SIZE;
        let off_in_sec = byte_off % SECTOR_SIZE;

        let lba = self.bpb.cluster_to_lba(cluster)? + sec_in_cluster as u64;
        let mut sec = [0u8; SECTOR_SIZE];
        self.blk.read_sector(lba, &mut sec)?;
        sec[off_in_sec..off_in_sec + 32].copy_from_slice(raw);
        self.blk.write_sector(lba, &sec)?;
        self.dirty = true;
        Ok(())
    }

    // ========================================================================
    // Directory parsing, lookup, entry allocation & deletion
    // ========================================================================

    fn scan_dir(&mut self, dir_cluster: u32) -> Result<Vec<DirRecord>, i64> {
        let chain = self.follow_chain(dir_cluster)?;
        let csize = self.cluster_size();
        let slots_per_cluster = csize / 32;
        let mut cbuf = vec![0u8; csize];

        let mut records = Vec::new();
        let mut lfn = LfnBuilder::new();

        'outer: for (c_idx, &cluster) in chain.iter().enumerate() {
            self.read_cluster(cluster, &mut cbuf)?;
            for s in 0..slots_per_cluster {
                let global_slot = c_idx * slots_per_cluster + s;
                let mut raw = [0u8; 32];
                raw.copy_from_slice(&cbuf[s * 32..(s + 1) * 32]);

                if raw[0] == 0x00 {
                    break 'outer;
                }
                if raw[0] == 0xE5 {
                    lfn.reset();
                    continue;
                }

                let attrs = raw[11];
                if (attrs & ATTR_LFN_MASK) == ATTR_LFN {
                    lfn.push(&raw, global_slot);
                    continue;
                }
                if (attrs & ATTR_VOLUME_ID) != 0 {
                    lfn.reset();
                    continue;
                }

                let mut short_name = [0u8; 11];
                short_name.copy_from_slice(&raw[0..11]);

                let (name, first_slot, slot_count) =
                    if let Some((long_name, start_slot, lfn_count)) = lfn.finish(&short_name) {
                        (long_name, start_slot, lfn_count + 1)
                    } else {
                        (format_short_name(&raw), global_slot, 1)
                    };

                let hi = read_u16_le(&raw, 20) as u32;
                let lo = read_u16_le(&raw, 26) as u32;
                let first_cluster = ((hi << 16) | lo) & FAT32_MASK;
                let size = read_u32_le(&raw, 28);

                records.push(DirRecord {
                    name,
                    short_name,
                    size,
                    first_cluster,
                    attrs,
                    first_slot,
                    slot_count,
                });
            }
        }
        Ok(records)
    }

    fn find_in_dir(&mut self, dir_cluster: u32, target: &str) -> Result<Option<DirRecord>, i64> {
        let records = self.scan_dir(dir_cluster)?;
        for rec in records {
            if rec.name == "." || rec.name == ".." {
                continue;
            }
            if names_equal_fat(&rec.name, target) {
                return Ok(Some(rec));
            }
        }
        Ok(None)
    }

    fn split_path(path: &str) -> Result<Vec<&str>, i64> {
        if path.contains('\0') || path.contains('\\') {
            return Err(errno::ERR_INVAL);
        }
        let mut parts = Vec::new();
        for comp in path.split('/') {
            match comp {
                "" | "." => {}
                ".." => return Err(errno::ERR_INVAL),
                name => parts.push(name),
            }
        }
        Ok(parts)
    }

    fn resolve_dir(&mut self, components: &[&str]) -> Result<u32, i64> {
        let mut cur_cluster = self.bpb.root_cluster;
        for &comp in components {
            let rec = self
                .find_in_dir(cur_cluster, comp)?
                .ok_or(errno::ERR_INVAL)?;
            if !rec.is_dir() || rec.first_cluster < 2 {
                return Err(errno::ERR_INVAL);
            }
            cur_cluster = rec.first_cluster;
        }
        Ok(cur_cluster)
    }

    fn delete_dir_slots(
        &mut self,
        dir_cluster: u32,
        first_slot: usize,
        slot_count: usize,
    ) -> Result<(), i64> {
        let chain = self.follow_chain(dir_cluster)?;
        for s in first_slot..first_slot + slot_count {
            let mut raw = self.read_dir_slot(&chain, s)?;
            raw[0] = 0xE5;
            self.write_dir_slot(&chain, s, &raw)?;
        }
        Ok(())
    }

    fn insert_dir_entry(
        &mut self,
        dir_cluster: u32,
        name: &str,
        attrs: u8,
        first_cluster: u32,
        size: u32,
    ) -> Result<(), i64> {
        validate_fat_name(name)?;
        let existing = self.scan_dir(dir_cluster)?;
        let existing_shorts: Vec<[u8; 11]> = existing.iter().map(|r| r.short_name).collect();

        let raw_entries = build_dir_entries(name, attrs, first_cluster, size, &existing_shorts)?;
        let needed = raw_entries.len();

        let mut chain = self.follow_chain(dir_cluster)?;
        let csize = self.cluster_size();
        let slots_per_cluster = csize / 32;
        let mut cbuf = vec![0u8; csize];

        // Find `needed` contiguous free slots (`0x00` or `0xE5`).
        // Once `0x00` is seen, every remaining slot in the cluster chain is free.
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        let mut hit_end = false;
        let mut chosen_start: Option<usize> = None;

        'search: for (c_idx, &cluster) in chain.iter().enumerate() {
            if !hit_end {
                self.read_cluster(cluster, &mut cbuf)?;
            }
            for s in 0..slots_per_cluster {
                let global_slot = c_idx * slots_per_cluster + s;
                let is_free = if hit_end {
                    true
                } else {
                    let b0 = cbuf[s * 32];
                    if b0 == 0x00 {
                        hit_end = true;
                        true
                    } else {
                        b0 == 0xE5
                    }
                };

                if is_free {
                    if run_len == 0 {
                        run_start = global_slot;
                    }
                    run_len += 1;
                    if run_len == needed {
                        chosen_start = Some(run_start);
                        break 'search;
                    }
                } else {
                    run_len = 0;
                }
            }
        }

        let start_slot = match chosen_start {
            Some(slot) => slot,
            None => {
                // Allocate as many new zeroed clusters as required to satisfy `needed` slots.
                let start = if run_len > 0 {
                    run_start
                } else {
                    chain.len() * slots_per_cluster
                };
                let missing = needed.saturating_sub(run_len);
                let extra_clusters = missing.div_ceil(slots_per_cluster).max(1);
                let mut prev = *chain.last().ok_or(errno::ERR_INVAL)?;
                for _ in 0..extra_clusters {
                    let new_cluster = self.alloc_cluster(true)?;
                    self.write_fat_entry(prev, new_cluster)?;
                    chain.push(new_cluster);
                    prev = new_cluster;
                }
                start
            }
        };

        for (i, entry) in raw_entries.iter().enumerate() {
            self.write_dir_slot(&chain, start_slot + i, entry)?;
        }
        Ok(())
    }

    fn update_short_entry(
        &mut self,
        dir_cluster: u32,
        short_slot: usize,
        first_cluster: u32,
        size: u32,
    ) -> Result<(), i64> {
        let chain = self.follow_chain(dir_cluster)?;
        let mut raw = self.read_dir_slot(&chain, short_slot)?;
        write_u16_le(&mut raw, 20, ((first_cluster >> 16) & 0x0FFF) as u16);
        write_u16_le(&mut raw, 26, (first_cluster & 0xFFFF) as u16);
        write_u32_le(&mut raw, 28, size);
        self.write_dir_slot(&chain, short_slot, &raw)
    }

    fn update_short_entry_with_attrs(
        &mut self,
        dir_cluster: u32,
        short_slot: usize,
        attrs: u8,
        first_cluster: u32,
        size: u32,
    ) -> Result<(), i64> {
        let chain = self.follow_chain(dir_cluster)?;
        let mut raw = self.read_dir_slot(&chain, short_slot)?;
        raw[11] = attrs;
        write_u16_le(&mut raw, 20, ((first_cluster >> 16) & 0x0FFF) as u16);
        write_u16_le(&mut raw, 26, (first_cluster & 0xFFFF) as u16);
        write_u32_le(&mut raw, 28, size);
        self.write_dir_slot(&chain, short_slot, &raw)
    }

    fn write_data_chain(&mut self, old_first: u32, data: &[u8]) -> Result<u32, i64> {
        let csize = self.cluster_size();
        let needed_clusters = if data.is_empty() {
            0
        } else {
            data.len().div_ceil(csize)
        };

        if needed_clusters == 0 {
            self.free_chain(old_first)?;
            return Ok(0);
        }

        let mut chain = if old_first >= 2 {
            self.follow_chain(old_first)?
        } else {
            Vec::new()
        };

        // Grow chain if more clusters are needed.
        if chain.len() < needed_clusters {
            let to_add = needed_clusters - chain.len();
            let mut newly_allocated = Vec::with_capacity(to_add);
            for _ in 0..to_add {
                match self.alloc_cluster(false) {
                    Ok(c) => newly_allocated.push(c),
                    Err(e) => {
                        // Roll back any newly allocated clusters on ENOSPC.
                        for c in newly_allocated {
                            let _ = self.write_fat_entry(c, FAT32_FREE);
                        }
                        return Err(e);
                    }
                }
            }
            for &c in &newly_allocated {
                if let Some(&prev) = chain.last() {
                    self.write_fat_entry(prev, c)?;
                }
                chain.push(c);
            }
            if let Some(&last) = chain.last() {
                self.write_fat_entry(last, FAT32_EOC)?;
            }
        } else if chain.len() > needed_clusters {
            // Shrink chain and free excess tail clusters.
            let new_last = chain[needed_clusters - 1];
            self.write_fat_entry(new_last, FAT32_EOC)?;
            for &c in &chain[needed_clusters..] {
                self.write_fat_entry(c, FAT32_FREE)?;
                if c < self.next_free_hint {
                    self.next_free_hint = c;
                }
            }
            chain.truncate(needed_clusters);
        }

        // Write payload cluster by cluster (zero-padding trailing bytes in last cluster).
        let mut cbuf = vec![0u8; csize];
        for (i, &cluster) in chain.iter().enumerate() {
            let start = i * csize;
            let end = (start + csize).min(data.len());
            let len = end - start;
            cbuf[..len].copy_from_slice(&data[start..end]);
            if len < csize {
                cbuf[len..].fill(0);
            }
            self.write_cluster(cluster, &cbuf)?;
        }

        Ok(chain[0])
    }

    // ========================================================================
    // High-level FAT32 filesystem API
    // ========================================================================

    /// Lists entries in the directory at `path` (excluding `.` and `..`).
    pub fn list_dir(&mut self, path: &str) -> Result<Vec<Fat32DirEntry>, i64> {
        let parts = Self::split_path(path)?;
        let dir_cluster = self.resolve_dir(&parts)?;
        let records = self.scan_dir(dir_cluster)?;
        let mut out = Vec::new();
        for rec in records {
            if rec.name == "." || rec.name == ".." {
                continue;
            }
            let is_dir = rec.is_dir();
            out.push(Fat32DirEntry {
                name: rec.name,
                short_name: rec.short_name,
                size: rec.size,
                first_cluster: rec.first_cluster,
                is_dir,
                attrs: rec.attrs,
            });
        }
        Ok(out)
    }

    /// Returns metadata for the file or directory at `path`.
    pub fn stat(&mut self, path: &str) -> Result<Fat32Stat, i64> {
        let parts = Self::split_path(path)?;
        if parts.is_empty() {
            return Ok(Fat32Stat {
                size: 0,
                first_cluster: self.bpb.root_cluster,
                is_dir: true,
                attrs: ATTR_DIRECTORY,
            });
        }
        let (name, parent) = parts.split_last().ok_or(errno::ERR_INVAL)?;
        let parent_cluster = self.resolve_dir(parent)?;
        let rec = self
            .find_in_dir(parent_cluster, name)?
            .ok_or(errno::ERR_INVAL)?;
        Ok(Fat32Stat {
            size: rec.size,
            first_cluster: rec.first_cluster,
            is_dir: rec.is_dir(),
            attrs: rec.attrs,
        })
    }

    /// Reads the complete contents of the regular file at `path`.
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, i64> {
        let st = self.stat(path)?;
        if st.is_dir {
            return Err(errno::ERR_INVAL);
        }
        let total_size = st.size as usize;
        if total_size == 0 {
            return Ok(Vec::new());
        }
        let chain = self.follow_chain(st.first_cluster)?;
        let csize = self.cluster_size();
        if chain.len().saturating_mul(csize) < total_size {
            return Err(errno::ERR_INVAL);
        }

        let mut out = Vec::with_capacity(total_size);
        let mut cbuf = vec![0u8; csize];
        let mut remaining = total_size;

        for &cluster in &chain {
            if remaining == 0 {
                break;
            }
            self.read_cluster(cluster, &mut cbuf)?;
            let take = remaining.min(csize);
            out.extend_from_slice(&cbuf[..take]);
            remaining -= take;
        }
        Ok(out)
    }

    /// Creates or overwrites the regular file at `path` with `data`.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        let size_u32 = u32::try_from(data.len()).map_err(|_| errno::ERR_OVERFLOW)?;
        let parts = Self::split_path(path)?;
        let (name, parent) = parts.split_last().ok_or(errno::ERR_INVAL)?;
        validate_fat_name(name)?;
        let parent_cluster = self.resolve_dir(parent)?;

        if let Some(existing) = self.find_in_dir(parent_cluster, name)? {
            if existing.is_dir() {
                return Err(errno::ERR_INVAL);
            }
            if (existing.attrs & ATTR_READ_ONLY) != 0 {
                return Err(errno::ERR_PERM);
            }
            let new_first = self.write_data_chain(existing.first_cluster, data)?;
            self.update_short_entry(parent_cluster, existing.short_slot(), new_first, size_u32)?;
        } else {
            let new_first = self.write_data_chain(0, data)?;
            if let Err(e) = self.insert_dir_entry(
                parent_cluster,
                name,
                ATTR_ARCHIVE,
                new_first,
                size_u32,
            ) {
                let _ = self.free_chain(new_first);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Creates a new directory at `path` (parent must already exist).
    pub fn mkdir(&mut self, path: &str) -> Result<(), i64> {
        let parts = Self::split_path(path)?;
        let (name, parent) = parts.split_last().ok_or(errno::ERR_INVAL)?;
        validate_fat_name(name)?;
        let parent_cluster = self.resolve_dir(parent)?;

        if self.find_in_dir(parent_cluster, name)?.is_some() {
            return Err(errno::ERR_DUP_SLOT);
        }

        let dir_cluster = self.alloc_cluster(true)?;

        // Write standard "." and ".." entries inside the new directory cluster.
        // Per FAT32 spec, ".." pointing to the root directory stores cluster 0.
        let dot_entry = make_short_raw(*b".          ", ATTR_DIRECTORY, dir_cluster, 0);
        let dotdot_cluster = if parent_cluster == self.bpb.root_cluster {
            0
        } else {
            parent_cluster
        };
        let dotdot_entry = make_short_raw(*b"..         ", ATTR_DIRECTORY, dotdot_cluster, 0);

        let chain = [dir_cluster];
        if let Err(e) = self
            .write_dir_slot(&chain, 0, &dot_entry)
            .and_then(|()| self.write_dir_slot(&chain, 1, &dotdot_entry))
            .and_then(|()| {
                self.insert_dir_entry(parent_cluster, name, ATTR_DIRECTORY, dir_cluster, 0)
            })
        {
            let _ = self.free_chain(dir_cluster);
            return Err(e);
        }
        Ok(())
    }

    /// Removes a regular file or an empty directory at `path`.
    pub fn remove(&mut self, path: &str) -> Result<(), i64> {
        let parts = Self::split_path(path)?;
        let (name, parent) = parts.split_last().ok_or(errno::ERR_INVAL)?;
        let parent_cluster = self.resolve_dir(parent)?;
        let rec = self
            .find_in_dir(parent_cluster, name)?
            .ok_or(errno::ERR_INVAL)?;

        if rec.is_dir() {
            let children = self.scan_dir(rec.first_cluster)?;
            if children.iter().any(|c| c.name != "." && c.name != "..") {
                return Err(errno::ERR_BUSY);
            }
        }

        self.delete_dir_slots(parent_cluster, rec.first_slot, rec.slot_count)?;
        self.free_chain(rec.first_cluster)?;
        Ok(())
    }

    /// Renames or moves `old` to `new` within the same FAT32 volume.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<(), i64> {
        let old_parts = Self::split_path(old)?;
        let new_parts = Self::split_path(new)?;
        let (old_name, old_parent) = old_parts.split_last().ok_or(errno::ERR_INVAL)?;
        let (new_name, new_parent) = new_parts.split_last().ok_or(errno::ERR_INVAL)?;
        validate_fat_name(new_name)?;

        let old_parent_cluster = self.resolve_dir(old_parent)?;
        let new_parent_cluster = self.resolve_dir(new_parent)?;

        let src = self
            .find_in_dir(old_parent_cluster, old_name)?
            .ok_or(errno::ERR_INVAL)?;

        // Prevent moving a directory into itself or any of its descendants.
        if src.is_dir() && new_parts.len() > old_parts.len() {
            let is_descendant = old_parts
                .iter()
                .zip(new_parts.iter())
                .all(|(a, b)| names_equal_fat(a, b));
            if is_descendant {
                return Err(errno::ERR_INVAL);
            }
        }

        // Case-only or identical rename within the same directory:
        // insert the new entry BEFORE deleting the old slots so ERR_NOMEM / I/O errors
        // never destroy the source file or leak its clusters.
        if old_parent_cluster == new_parent_cluster && names_equal_fat(&src.name, new_name) {
            if src.name == *new_name {
                return Ok(());
            }
            self.insert_dir_entry(
                new_parent_cluster,
                new_name,
                src.attrs,
                src.first_cluster,
                src.size,
            )?;
            self.delete_dir_slots(old_parent_cluster, src.first_slot, src.slot_count)?;
            return Ok(());
        }

        // Validate destination collision without deleting or freeing it before the new
        // mapping is safely persisted.
        let overwritten_dst = self.find_in_dir(new_parent_cluster, new_name)?;
        if let Some(ref dst) = overwritten_dst {
            if src.is_dir() != dst.is_dir() {
                return Err(errno::ERR_INVAL);
            }
            if dst.is_dir() {
                let children = self.scan_dir(dst.first_cluster)?;
                if children.iter().any(|c| c.name != "." && c.name != "..") {
                    return Err(errno::ERR_BUSY);
                }
            }
        }

        // Persist the destination entry first; only remove old slots and free an
        // overwritten destination's chain after the new entry is in place.
        match overwritten_dst {
            Some(ref dst) if dst.name == *new_name => {
                // Exact-name overwrite: update the existing destination short entry in place
                // so no extra directory slots or clusters are required.
                self.update_short_entry_with_attrs(
                    new_parent_cluster,
                    dst.short_slot(),
                    src.attrs,
                    src.first_cluster,
                    src.size,
                )?;
                self.delete_dir_slots(old_parent_cluster, src.first_slot, src.slot_count)?;
                self.free_chain(dst.first_cluster)?;
            }
            Some(ref dst) => {
                self.insert_dir_entry(
                    new_parent_cluster,
                    new_name,
                    src.attrs,
                    src.first_cluster,
                    src.size,
                )?;
                self.delete_dir_slots(new_parent_cluster, dst.first_slot, dst.slot_count)?;
                self.delete_dir_slots(old_parent_cluster, src.first_slot, src.slot_count)?;
                self.free_chain(dst.first_cluster)?;
            }
            None => {
                self.insert_dir_entry(
                    new_parent_cluster,
                    new_name,
                    src.attrs,
                    src.first_cluster,
                    src.size,
                )?;
                self.delete_dir_slots(old_parent_cluster, src.first_slot, src.slot_count)?;
            }
        }

        // If moving a directory across parents, update its ".." entry.
        if src.is_dir() && old_parent_cluster != new_parent_cluster && src.first_cluster >= 2 {
            let new_dotdot = if new_parent_cluster == self.bpb.root_cluster {
                0
            } else {
                new_parent_cluster
            };
            let dir_records = self.scan_dir(src.first_cluster)?;
            if let Some(dotdot) = dir_records.iter().find(|r| r.name == "..") {
                self.update_short_entry(src.first_cluster, dotdot.short_slot(), new_dotdot, 0)?;
            }
        }
        Ok(())
    }

    /// Updates the FSInfo sector (if present and dirty) and flushes the underlying block device.
    pub fn sync(&mut self) -> Result<(), i64> {
        if self.dirty {
            let sec_idx = self.bpb.fsinfo_sector as u32;
            if sec_idx > 0 && sec_idx < self.bpb.reserved_sectors {
                let lba = self.bpb.partition_lba + sec_idx as u64;
                let mut buf = [0u8; SECTOR_SIZE];
                if self.blk.read_sector(lba, &mut buf).is_ok()
                    && read_u32_le(&buf, 0) == FSINFO_LEAD_SIG
                    && read_u32_le(&buf, 484) == FSINFO_STRUCT_SIG
                    && read_u32_le(&buf, 508) == FSINFO_TRAIL_SIG
                {
                    let mut free_count = 0u32;
                    for c in 2..self.bpb.max_cluster_excl() {
                        if self.read_fat_entry(c)? == FAT32_FREE {
                            free_count += 1;
                        }
                    }
                    write_u32_le(&mut buf, 488, free_count);
                    write_u32_le(&mut buf, 492, self.next_free_hint);
                    self.blk.write_sector(lba, &buf)?;
                }
            }
            self.dirty = false;
        }
        self.blk.flush()
    }
}

impl<B: BlockDevice> MountFs for Fat32Volume<B> {
    fn list_dir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, i64> {
        let entries = Fat32Volume::list_dir(self, path)?;
        Ok(entries
            .into_iter()
            .map(|e| VfsDirEntry {
                name: e.name,
                size: e.size as u64,
                is_dir: e.is_dir,
            })
            .collect())
    }

    fn stat(&mut self, path: &str) -> Result<VfsStat, i64> {
        let st = Fat32Volume::stat(self, path)?;
        Ok(VfsStat {
            size: st.size as u64,
            is_dir: st.is_dir,
            mode: if st.is_dir { 0o040755 } else { 0o100644 },
        })
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, i64> {
        Fat32Volume::read_file(self, path)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        Fat32Volume::write_file(self, path, data)
    }

    fn mkdir(&mut self, path: &str) -> Result<(), i64> {
        Fat32Volume::mkdir(self, path)
    }

    fn remove(&mut self, path: &str) -> Result<(), i64> {
        Fat32Volume::remove(self, path)
    }

    fn rename(&mut self, old: &str, new: &str) -> Result<(), i64> {
        Fat32Volume::rename(self, old, new)
    }

    fn sync(&mut self) -> Result<(), i64> {
        Fat32Volume::sync(self)
    }
}

// ============================================================================
// 8.3 Short Name & VFAT Long File Name (LFN) UTF-16LE helpers
// ============================================================================

fn lfn_checksum(short_name: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in short_name {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

fn names_equal_fat(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(b);
    }
    a.to_lowercase() == b.to_lowercase()
}

fn validate_fat_name(name: &str) -> Result<(), i64> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(errno::ERR_INVAL);
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(errno::ERR_INVAL);
    }
    let mut utf16_len = 0usize;
    for ch in name.chars() {
        if matches!(
            ch,
            '\0' | '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
        ) || (ch as u32) < 0x20
        {
            return Err(errno::ERR_INVAL);
        }
        utf16_len += ch.len_utf16();
    }
    if utf16_len == 0 || utf16_len > 255 {
        return Err(errno::ERR_INVAL);
    }
    Ok(())
}

fn is_valid_83_char(b: u8) -> bool {
    b.is_ascii_uppercase()
        || b.is_ascii_digit()
        || matches!(
            b,
            b'$' | b'%' | b'\'' | b'-' | b'_' | b'@' | b'~' | b'`' | b'!' | b'(' | b')' | b'{'
                | b'}' | b'^' | b'#' | b'&'
        )
}

/// Returns `Some([u8; 11])` if `name` is an exact uppercase 8.3 filename needing no LFN entries.
fn try_exact_upper_83(name: &str) -> Option<[u8; 11]> {
    if !name.is_ascii() {
        return None;
    }
    let bytes = name.as_bytes();
    let dot_count = bytes.iter().filter(|&&b| b == b'.').count();
    if dot_count > 1 {
        return None;
    }
    let (base, ext) = match bytes.iter().position(|&b| b == b'.') {
        Some(pos) => (&bytes[..pos], &bytes[pos + 1..]),
        None => (bytes, &[][..]),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return None;
    }
    if dot_count == 1 && ext.is_empty() {
        return None;
    }
    if !base.iter().all(|&b| is_valid_83_char(b)) || !ext.iter().all(|&b| is_valid_83_char(b)) {
        return None;
    }

    let mut out = [b' '; 11];
    out[..base.len()].copy_from_slice(base);
    out[8..8 + ext.len()].copy_from_slice(ext);
    Some(out)
}

/// Synthesizes a unique 8.3 short name with numeric tail `~N` against `existing`.
fn generate_unique_short_name(name: &str, existing: &[[u8; 11]]) -> Result<[u8; 11], i64> {
    let trimmed = name.trim_start_matches(['.', ' ']);
    let (raw_base, raw_ext) = match trimmed.rfind('.') {
        Some(pos) if pos > 0 => (&trimmed[..pos], &trimmed[pos + 1..]),
        _ => (trimmed, ""),
    };

    let mut clean_base = Vec::with_capacity(8);
    for ch in raw_base.chars() {
        if ch == ' ' || ch == '.' {
            continue;
        }
        let b = if ch.is_ascii() {
            let up = (ch as u8).to_ascii_uppercase();
            if is_valid_83_char(up) { up } else { b'_' }
        } else {
            b'_'
        };
        clean_base.push(b);
        if clean_base.len() == 8 {
            break;
        }
    }
    if clean_base.is_empty() {
        clean_base.push(b'_');
    }

    let mut clean_ext = [b' '; 3];
    let mut ext_len = 0usize;
    for ch in raw_ext.chars() {
        if ch == ' ' || ch == '.' {
            continue;
        }
        let b = if ch.is_ascii() {
            let up = (ch as u8).to_ascii_uppercase();
            if is_valid_83_char(up) { up } else { b'_' }
        } else {
            b'_'
        };
        clean_ext[ext_len] = b;
        ext_len += 1;
        if ext_len == 3 {
            break;
        }
    }

    for n in 1u32..=999_999 {
        let mut tail_buf = [0u8; 8];
        tail_buf[0] = b'~';
        let mut tmp = n;
        let mut digits = [0u8; 7];
        let mut dlen = 0usize;
        while tmp > 0 {
            digits[dlen] = b'0' + (tmp % 10) as u8;
            tmp /= 10;
            dlen += 1;
        }
        for i in 0..dlen {
            tail_buf[1 + i] = digits[dlen - 1 - i];
        }
        let tail_len = 1 + dlen;
        let prefix_len = clean_base.len().min(8 - tail_len);

        let mut cand = [b' '; 11];
        cand[..prefix_len].copy_from_slice(&clean_base[..prefix_len]);
        cand[prefix_len..prefix_len + tail_len].copy_from_slice(&tail_buf[..tail_len]);
        cand[8..11].copy_from_slice(&clean_ext);

        if !existing.contains(&cand) {
            return Ok(cand);
        }
    }
    Err(errno::ERR_NOMEM)
}

fn make_short_raw(short_name: [u8; 11], attrs: u8, first_cluster: u32, size: u32) -> [u8; 32] {
    let mut raw = [0u8; 32];
    raw[0..11].copy_from_slice(&short_name);
    if raw[0] == 0xE5 {
        raw[0] = 0x05;
    }
    raw[11] = attrs;
    write_u16_le(&mut raw, 20, ((first_cluster >> 16) & 0x0FFF) as u16);
    write_u16_le(&mut raw, 26, (first_cluster & 0xFFFF) as u16);
    write_u32_le(&mut raw, 28, size);
    raw
}

fn build_dir_entries(
    name: &str,
    attrs: u8,
    first_cluster: u32,
    size: u32,
    existing_shorts: &[[u8; 11]],
) -> Result<Vec<[u8; 32]>, i64> {
    if let Some(short_name) = try_exact_upper_83(name)
        && !existing_shorts.contains(&short_name)
    {
        return Ok(vec![make_short_raw(short_name, attrs, first_cluster, size)]);
    }

    let short_name = generate_unique_short_name(name, existing_shorts)?;
    let checksum = lfn_checksum(&short_name);
    let units: Vec<u16> = name.encode_utf16().collect();
    let lfn_count = units.len().div_ceil(13);
    if lfn_count == 0 || lfn_count > 20 {
        return Err(errno::ERR_INVAL);
    }

    let mut out = Vec::with_capacity(lfn_count + 1);
    for seq in (1..=lfn_count).rev() {
        let mut entry = [0u8; 32];
        entry[0] = (seq as u8) | if seq == lfn_count { 0x40 } else { 0x00 };
        entry[11] = ATTR_LFN;
        entry[12] = 0;
        entry[13] = checksum;
        entry[26] = 0;
        entry[27] = 0;

        let base = (seq - 1) * 13;
        for (i, &off) in LFN_CHAR_OFFSETS.iter().enumerate() {
            let idx = base + i;
            let code = if idx < units.len() {
                units[idx]
            } else if idx == units.len() {
                0x0000
            } else {
                0xFFFF
            };
            write_u16_le(&mut entry, off, code);
        }
        out.push(entry);
    }
    out.push(make_short_raw(short_name, attrs, first_cluster, size));
    Ok(out)
}

fn format_short_name(raw: &[u8; 32]) -> String {
    let mut base_raw = [0u8; 8];
    base_raw.copy_from_slice(&raw[0..8]);
    if base_raw[0] == 0x05 {
        base_raw[0] = 0xE5;
    }
    let ext_raw = &raw[8..11];
    let nt_flags = raw[12];
    let lower_base = (nt_flags & 0x08) != 0;
    let lower_ext = (nt_flags & 0x10) != 0;

    let mut base_len = 8;
    while base_len > 0 && base_raw[base_len - 1] == b' ' {
        base_len -= 1;
    }
    let mut ext_len = 3;
    while ext_len > 0 && ext_raw[ext_len - 1] == b' ' {
        ext_len -= 1;
    }

    let mut out = String::with_capacity(base_len + ext_len + 1);
    for &b in &base_raw[..base_len] {
        let ch = if b.is_ascii() && b >= 0x20 {
            if lower_base {
                b.to_ascii_lowercase() as char
            } else {
                b as char
            }
        } else {
            '?'
        };
        out.push(ch);
    }
    if ext_len > 0 {
        out.push('.');
        for &b in &ext_raw[..ext_len] {
            let ch = if b.is_ascii() && b >= 0x20 {
                if lower_ext {
                    b.to_ascii_lowercase() as char
                } else {
                    b as char
                }
            } else {
                '?'
            };
            out.push(ch);
        }
    }
    out
}

struct LfnBuilder {
    units: [u16; 260],
    total_entries: usize,
    expected_seq: u8,
    checksum: u8,
    start_slot: usize,
    valid: bool,
}

impl LfnBuilder {
    const fn new() -> Self {
        Self {
            units: [0; 260],
            total_entries: 0,
            expected_seq: 0,
            checksum: 0,
            start_slot: 0,
            valid: false,
        }
    }

    fn reset(&mut self) {
        self.valid = false;
        self.total_entries = 0;
        self.expected_seq = 0;
        self.checksum = 0;
        self.start_slot = 0;
    }

    fn push(&mut self, raw: &[u8; 32], slot_idx: usize) {
        let ord = raw[0];
        let is_last = (ord & 0x40) != 0;
        let seq = ord & 0x1F;
        if seq == 0 || seq > 20 || raw[12] != 0 || raw[26] != 0 || raw[27] != 0 {
            self.reset();
            return;
        }
        let checksum = raw[13];
        if is_last {
            self.units = [0; 260];
            self.total_entries = seq as usize;
            self.checksum = checksum;
            self.expected_seq = seq - 1;
            self.start_slot = slot_idx;
            self.valid = true;
        } else if !self.valid || seq != self.expected_seq || checksum != self.checksum {
            self.reset();
            return;
        } else {
            self.expected_seq = seq - 1;
        }

        let base = ((seq - 1) as usize) * 13;
        for (i, &off) in LFN_CHAR_OFFSETS.iter().enumerate() {
            self.units[base + i] = read_u16_le(raw, off);
        }
    }

    fn finish(&mut self, short_name: &[u8; 11]) -> Option<(String, usize, usize)> {
        let ok = self.valid && self.expected_seq == 0 && lfn_checksum(short_name) == self.checksum;
        let start = self.start_slot;
        let count = self.total_entries;
        if !ok {
            self.reset();
            return None;
        }

        let max_units = count * 13;
        let mut end = max_units;
        for i in 0..max_units {
            if self.units[i] == 0x0000 || self.units[i] == 0xFFFF {
                end = i;
                break;
            }
        }

        let mut name = String::new();
        for decoded in core::char::decode_utf16(self.units[..end].iter().copied()) {
            name.push(decoded.unwrap_or('\u{FFFD}'));
        }
        self.reset();
        if name.is_empty() {
            None
        } else {
            Some((name, start, count))
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::format;

    use crate::fat::BlockReader;
    use crate::vfs::{DirRights, MountTable};

    use super::*;

    struct MemDisk {
        sectors: Vec<[u8; SECTOR_SIZE]>,
        flushes: usize,
    }

    impl MemDisk {
        fn new(sector_count: usize) -> Self {
            Self {
                sectors: vec![[0u8; SECTOR_SIZE]; sector_count],
                flushes: 0,
            }
        }
    }

    impl BlockReader for MemDisk {
        fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
            let idx = usize::try_from(lba).map_err(|_| errno::ERR_INVAL)?;
            let sec = self.sectors.get(idx).ok_or(errno::ERR_INVAL)?;
            *buf = *sec;
            Ok(())
        }
    }

    impl BlockDevice for MemDisk {
        fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
            let idx = usize::try_from(lba).map_err(|_| errno::ERR_INVAL)?;
            let sec = self.sectors.get_mut(idx).ok_or(errno::ERR_INVAL)?;
            *sec = *buf;
            Ok(())
        }

        fn flush(&mut self) -> Result<(), i64> {
            self.flushes += 1;
            Ok(())
        }

        fn sector_count(&self) -> u64 {
            self.sectors.len() as u64
        }
    }

    fn make_fat32(sectors: usize, spc: u8) -> Fat32Volume<MemDisk> {
        let mut disk = MemDisk::new(sectors);
        format_fat32_image(&mut disk, spc, "CAIRNTEST").expect("format_fat32_image");
        Fat32Volume::mount(disk).expect("mount formatted FAT32")
    }

    #[test]
    fn bpb_validation_and_mbr_mount() {
        // Blank disk rejected.
        assert!(Fat32Volume::mount(MemDisk::new(256)).is_err());

        // FAT16-style BPB (non-zero root_entry_count) rejected.
        let mut bad_disk = MemDisk::new(256);
        format_fat32_image(&mut bad_disk, 1, "BAD").unwrap();
        write_u16_le(&mut bad_disk.sectors[0], 17, 512);
        assert!(Fat32Volume::mount(bad_disk).is_err());

        // Superfloppy FAT32 mounts cleanly and validates label/metadata.
        let vol = make_fat32(512, 1);
        assert_eq!(vol.volume_label(), "CAIRNTEST");
        assert_eq!(vol.bpb().root_cluster, 2);
        assert_eq!(vol.cluster_size(), 512);

        // Wrap a formatted FAT32 volume inside an MBR partition at LBA 63.
        let mut part = MemDisk::new(256);
        format_fat32_image(&mut part, 1, "MBRFAT32").unwrap();
        let mut mbr_disk = MemDisk::new(63 + 256);
        mbr_disk.sectors[0][510] = 0x55;
        mbr_disk.sectors[0][511] = 0xAA;
        mbr_disk.sectors[0][MBR_PART_TABLE_OFF] = 0x80;
        mbr_disk.sectors[0][MBR_PART_TABLE_OFF + 4] = 0x0C; // FAT32 LBA
        write_u32_le(&mut mbr_disk.sectors[0], MBR_PART_TABLE_OFF + 8, 63);
        write_u32_le(&mut mbr_disk.sectors[0], MBR_PART_TABLE_OFF + 12, 256);
        for (i, sec) in part.sectors.iter().enumerate() {
            mbr_disk.sectors[63 + i] = *sec;
        }

        let mut mbr_vol = Fat32Volume::mount(mbr_disk).expect("mount MBR FAT32");
        assert_eq!(mbr_vol.bpb().partition_lba, 63);
        assert_eq!(mbr_vol.volume_label(), "MBRFAT32");
        mbr_vol.write_file("/HELLO.TXT", b"from-mbr").unwrap();
        assert_eq!(mbr_vol.read_file("/HELLO.TXT").unwrap(), b"from-mbr");
    }

    #[test]
    fn create_read_overwrite_and_cluster_chain_growth() {
        let mut vol = make_fat32(256, 1); // 512-byte clusters -> easy multi-cluster tests

        // 0-byte file creation and stat.
        vol.write_file("/EMPTY.BIN", b"").unwrap();
        let st0 = vol.stat("/EMPTY.BIN").unwrap();
        assert_eq!(st0.size, 0);
        assert_eq!(st0.first_cluster, 0);
        assert!(!st0.is_dir);
        assert_eq!(vol.read_file("/EMPTY.BIN").unwrap(), b"");

        // Grow from 0 bytes to 10 clusters (~4.7 KiB).
        let big_payload: Vec<u8> = (0..4800).map(|i| ((i * 31) & 0xFF) as u8).collect();
        vol.write_file("/EMPTY.BIN", &big_payload).unwrap();
        let st1 = vol.stat("/EMPTY.BIN").unwrap();
        assert_eq!(st1.size, 4800);
        assert!(st1.first_cluster >= 2);
        assert_eq!(vol.read_file("/EMPTY.BIN").unwrap(), big_payload);

        // Shrink back to 200 bytes (must free trailing 9 clusters).
        let small_payload = vec![0x5Au8; 200];
        vol.write_file("/EMPTY.BIN", &small_payload).unwrap();
        assert_eq!(vol.stat("/EMPTY.BIN").unwrap().size, 200);
        assert_eq!(vol.read_file("/EMPTY.BIN").unwrap(), small_payload);

        // Overwrite with even larger data (20 clusters = 10 KiB) after remount.
        vol.sync().unwrap();
        assert!(vol.device().flushes >= 1);
        let disk = vol.into_inner();
        let mut remounted = Fat32Volume::mount(disk).unwrap();
        assert_eq!(remounted.read_file("/EMPTY.BIN").unwrap(), small_payload);

        let huge: Vec<u8> = (0..10_240).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
        remounted.write_file("/EMPTY.BIN", &huge).unwrap();
        assert_eq!(remounted.read_file("/EMPTY.BIN").unwrap(), huge);
    }

    #[test]
    fn vfat_lfn_unicode_exact_multiples_and_short_name_collisions() {
        let mut vol = make_fat32(512, 1);

        let names = [
            "README.TXT",                              // pure 8.3 uppercase (no LFN)
            "hello.txt",                               // lowercase (LFN)
            "exact13_chars",                           // exact 13 UTF-16 units
            "twenty_six_character_name!",              // exact 26 UTF-16 units
            "This is a very long filename with spaces and MixedCase (v2).tar.gz",
            "café_résumé_日本語.txt",                  // non-ASCII UTF-16LE
        ];

        for (i, &name) in names.iter().enumerate() {
            let path = format!("/{name}");
            let data = format!("payload-{i}-{name}");
            vol.write_file(&path, data.as_bytes()).unwrap();
        }

        // Create 15 files sharing the same 6-char 8.3 prefix to test ~1..~15 disambiguation.
        for i in 1..=15 {
            let path = format!("/long_prefix_document_number_{i}.txt");
            vol.write_file(&path, format!("doc-{i}").as_bytes()).unwrap();
        }

        // Remount from raw sectors to prove full on-disk persistence & LFN round-trip.
        let disk = vol.into_inner();
        let mut vol = Fat32Volume::mount(disk).unwrap();

        let entries = vol.list_dir("/").unwrap();
        assert_eq!(entries.len(), names.len() + 15);

        for (i, &name) in names.iter().enumerate() {
            let path = format!("/{name}");
            let expected = format!("payload-{i}-{name}");
            assert_eq!(vol.read_file(&path).unwrap(), expected.as_bytes());
            // FAT lookup is case-insensitive.
            if name.is_ascii() {
                assert_eq!(
                    vol.read_file(&format!("/{}", name.to_uppercase())).unwrap(),
                    expected.as_bytes()
                );
            }
        }
        for i in 1..=15 {
            let path = format!("/long_prefix_document_number_{i}.txt");
            assert_eq!(vol.read_file(&path).unwrap(), format!("doc-{i}").as_bytes());
        }
    }

    #[test]
    fn nested_dirs_delete_cluster_reclaim_and_rename() {
        let mut vol = make_fat32(256, 1);

        vol.mkdir("/alpha").unwrap();
        vol.mkdir("/alpha/beta").unwrap();
        vol.mkdir("/gamma").unwrap();
        assert_eq!(vol.mkdir("/alpha/beta"), Err(errno::ERR_DUP_SLOT));

        vol.write_file("/alpha/beta/Long Document.txt", b"original")
            .unwrap();
        assert_eq!(
            vol.read_file("/alpha/beta/Long Document.txt").unwrap(),
            b"original"
        );

        // Non-empty directory cannot be removed.
        assert_eq!(vol.remove("/alpha/beta"), Err(errno::ERR_BUSY));
        assert_eq!(vol.remove("/"), Err(errno::ERR_INVAL));

        // Case-only rename preserves file contents.
        vol.rename(
            "/alpha/beta/Long Document.txt",
            "/alpha/beta/long document.TXT",
        )
        .unwrap();
        let entries = vol.list_dir("/alpha/beta").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "long document.TXT");
        assert_eq!(
            vol.read_file("/alpha/beta/long document.TXT").unwrap(),
            b"original"
        );

        // Cross-directory file move.
        vol.rename("/alpha/beta/long document.TXT", "/gamma/moved_file.txt")
            .unwrap();
        assert!(vol.stat("/alpha/beta/long document.TXT").is_err());
        assert_eq!(vol.read_file("/gamma/moved_file.txt").unwrap(), b"original");

        // Cross-directory move of a directory + cycle rejection.
        assert_eq!(vol.rename("/alpha", "/alpha/beta/sub"), Err(errno::ERR_INVAL));
        vol.rename("/alpha/beta", "/gamma/beta_moved").unwrap();
        assert!(vol.stat("/gamma/beta_moved").unwrap().is_dir);
        vol.write_file("/gamma/beta_moved/inside.txt", b"ok")
            .unwrap();
        assert_eq!(
            vol.read_file("/gamma/beta_moved/inside.txt").unwrap(),
            b"ok"
        );

        // Overwrite existing file via rename.
        vol.write_file("/gamma/target.txt", b"old-target").unwrap();
        vol.rename("/gamma/moved_file.txt", "/gamma/target.txt")
            .unwrap();
        assert_eq!(vol.read_file("/gamma/target.txt").unwrap(), b"original");

        // Delete files and empty directories cleanly.
        vol.remove("/gamma/beta_moved/inside.txt").unwrap();
        vol.remove("/gamma/beta_moved").unwrap();
        vol.remove("/gamma/target.txt").unwrap();
        vol.remove("/gamma").unwrap();
        vol.remove("/alpha").unwrap();
        assert!(vol.list_dir("/").unwrap().is_empty());

        // Verify cluster reclamation: repeatedly write and delete a 60 KiB file on a ~100 KiB disk.
        let chunk = vec![0xABu8; 60 * 1024];
        for round in 0..5 {
            let p = format!("/reclaim_{round}.bin");
            vol.write_file(&p, &chunk).unwrap();
            assert_eq!(vol.read_file(&p).unwrap().len(), chunk.len());
            vol.remove(&p).unwrap();
        }
    }

    #[test]
    fn fat32_mounts_cleanly_in_vfs_mount_table() {
        let fat = make_fat32(256, 1);
        let mut table = MountTable::new();
        let fat_cap = table.mount("/fat", Box::new(fat)).unwrap();

        table.mkdir(&fat_cap, "efi").unwrap();
        table
            .write_file(&fat_cap, "efi/boot.cfg", b"timeout=0")
            .unwrap();

        let ro_efi = fat_cap.attenuate("efi", DirRights::READ | DirRights::LIST).unwrap();
        assert_eq!(table.read_file(&ro_efi, "boot.cfg").unwrap(), b"timeout=0");
        assert_eq!(
            table.write_file(&ro_efi, "boot.cfg", b"hack"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(table.read_file(&ro_efi, "../efi/boot.cfg"), Err(errno::ERR_PERM));
    }

    #[test]
    fn multicluster_dir_lfn_boundary_fat_mirroring_and_enospc_rollback() {
        let mut vol = make_fat32(256, 1);
        vol.mkdir("/many").unwrap();

        // Create 20 long-named files in /many (each takes 3-4 slots -> >60 slots > 16 slots/cluster),
        // guaranteeing directory cluster chain expansion and LFN entries straddling cluster boundaries.
        for i in 0..20 {
            let p = format!("/many/boundary_test_long_filename_{i:02}.dat");
            vol.write_file(&p, format!("item-{i}").as_bytes()).unwrap();
        }
        assert_eq!(vol.list_dir("/many").unwrap().len(), 20);

        // Delete odd entries and insert new long-named entries to test 0xE5 slot reuse.
        for i in (1..20).step_by(2) {
            vol.remove(&format!("/many/boundary_test_long_filename_{i:02}.dat"))
                .unwrap();
        }
        for i in 0..5 {
            let p = format!("/many/reused_slot_extra_long_entry_{i:02}.bin");
            vol.write_file(&p, format!("reused-{i}").as_bytes()).unwrap();
        }
        assert_eq!(vol.list_dir("/many").unwrap().len(), 15);
        for i in 0..5 {
            assert_eq!(
                vol.read_file(&format!("/many/reused_slot_extra_long_entry_{i:02}.bin"))
                    .unwrap(),
                format!("reused-{i}").as_bytes()
            );
        }

        // Verify ENOSPC rolls back cleanly without corrupting an existing file.
        vol.write_file("/keep.txt", b"untouched").unwrap();
        let too_big = vec![0xEEu8; 512 * 1024];
        assert_eq!(vol.write_file("/keep.txt", &too_big), Err(errno::ERR_NOMEM));
        assert_eq!(vol.read_file("/keep.txt").unwrap(), b"untouched");

        // Sync updates FSInfo and both FAT copies remain byte-for-byte identical.
        vol.sync().unwrap();
        let fat0_start = vol.bpb().fat_start_lba as usize;
        let fat_sz = vol.bpb().fat_size_sectors as usize;
        let fat1_start = fat0_start + fat_sz;
        let disk = vol.into_inner();
        for s in 0..fat_sz {
            assert_eq!(
                disk.sectors[fat0_start + s],
                disk.sectors[fat1_start + s],
                "FAT0 and FAT1 diverged at sector {s}"
            );
        }
    }
}
