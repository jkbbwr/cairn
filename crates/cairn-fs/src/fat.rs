//! Zero-dependency, `#![no_std]` read-only FAT12/FAT16/FAT32 + MBR filesystem.
//!
//! Supports:
//! - MBR partition table detection (including QEMU `vvfat` partitions at LBA 63) as well as
//!   superfloppy (unpartitioned) FAT volumes starting at LBA 0.
//! - FAT12, FAT16, and FAT32 cluster chains per the Microsoft FAT specification.
//! - 8.3 short filenames and VFAT Long File Names (LFN, `attr == 0x0F`, UTF-16LE -> ASCII).
//! - Zero heap allocation: directory entries use a fixed inline 64-byte name buffer.

use cairn_abi::errno;

/// Sector size in bytes supported by this FAT implementation.
pub const SECTOR_SIZE: usize = 512;

/// Maximum inline filename length stored in [`DirEntry`].
pub const MAX_NAME_LEN: usize = 64;

const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LFN: u8 = 0x0F;
const ATTR_LFN_MASK: u8 = 0x3F;

const MBR_PART_TABLE_OFF: usize = 446;
const MBR_PART_ENTRY_LEN: usize = 16;
const MBR_PART_COUNT: usize = 4;

/// Block device sector reader abstraction.
pub trait BlockReader {
    /// Reads a single 512-byte sector at logical block address `lba` into `buf`.
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64>;

    /// Reads one or more contiguous 512-byte sectors starting at `lba` into `buf`.
    ///
    /// `buf.len()` must be a multiple of [`SECTOR_SIZE`]. Implementations backed by
    /// DMA-capable hardware drivers (e.g. `VirtioBlkDriver`, `NvmeDriver`) should override
    /// this to issue batched multi-sector commands instead of 512B sector-at-a-time I/O.
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), i64> {
        if (buf.len() % SECTOR_SIZE) != 0 {
            return Err(errno::ERR_INVAL);
        }
        let mut sec = [0u8; SECTOR_SIZE];
        for (i, chunk) in buf.chunks_exact_mut(SECTOR_SIZE).enumerate() {
            let cur_lba = lba.checked_add(i as u64).ok_or(errno::ERR_OVERFLOW)?;
            self.read_sector(cur_lba, &mut sec)?;
            chunk.copy_from_slice(&sec);
        }
        Ok(())
    }
}

/// FAT filesystem variant determined by total data cluster count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatKind {
    Fat12,
    Fat16,
    Fat32,
}

/// A FAT directory entry with an inline zero-allocation name buffer.
#[derive(Clone, Copy, Debug)]
pub struct DirEntry {
    name: [u8; MAX_NAME_LEN],
    name_len: u8,
    pub size: u32,
    pub first_cluster: u32,
    pub is_dir: bool,
    pub attrs: u8,
}

impl DirEntry {
    /// Returns the entry's filename as a UTF-8 string slice.
    #[inline]
    pub fn name_str(&self) -> &str {
        let len = (self.name_len as usize).min(MAX_NAME_LEN);
        core::str::from_utf8(&self.name[..len]).unwrap_or("")
    }

    fn from_bytes(
        name_bytes: &[u8],
        size: u32,
        first_cluster: u32,
        is_dir: bool,
        attrs: u8,
    ) -> Self {
        let mut name = [0u8; MAX_NAME_LEN];
        let len = name_bytes.len().min(MAX_NAME_LEN);
        name[..len].copy_from_slice(&name_bytes[..len]);
        Self {
            name,
            name_len: len as u8,
            size,
            first_cluster,
            is_dir,
            attrs,
        }
    }
}

/// Mounted read-only FAT12/FAT16/FAT32 volume metadata.
#[derive(Clone, Copy, Debug)]
pub struct FatVolume {
    kind: FatKind,
    partition_lba: u64,
    sectors_per_cluster: u32,
    fat_start_lba: u64,
    root_dir_lba: u64,
    root_dir_sectors: u32,
    root_cluster: u32,
    data_start_lba: u64,
    total_clusters: u32,
    volume_label: [u8; 11],
    volume_label_len: u8,
}

#[derive(Clone, Copy)]
enum DirLocation {
    FixedRoot { start_lba: u64, sectors: u32 },
    ClusterChain { first_cluster: u32 },
}

struct LfnAccumulator {
    units: [u16; 260],
    expected_seq: u8,
    checksum: u8,
    valid: bool,
}

impl LfnAccumulator {
    const fn new() -> Self {
        Self {
            units: [0; 260],
            expected_seq: 0,
            checksum: 0,
            valid: false,
        }
    }

    fn reset(&mut self) {
        self.valid = false;
        self.expected_seq = 0;
        self.checksum = 0;
    }

    fn push_lfn(&mut self, raw: &[u8; 32]) {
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
            self.checksum = checksum;
            self.expected_seq = seq - 1;
            self.valid = true;
        } else if !self.valid || seq != self.expected_seq || checksum != self.checksum {
            self.reset();
            return;
        } else {
            self.expected_seq = seq - 1;
        }

        let base = ((seq - 1) as usize) * 13;
        const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (i, &off) in OFFSETS.iter().enumerate() {
            self.units[base + i] = u16::from_le_bytes([raw[off], raw[off + 1]]);
        }
    }

    fn take_ascii(&mut self, short_name: &[u8; 11], out: &mut [u8; MAX_NAME_LEN]) -> Option<usize> {
        let ok = self.valid && self.expected_seq == 0 && lfn_checksum(short_name) == self.checksum;
        if !ok {
            self.reset();
            return None;
        }

        let mut len = 0usize;
        for &u in &self.units {
            if u == 0x0000 || u == 0xFFFF {
                break;
            }
            if len < MAX_NAME_LEN {
                out[len] = if u < 0x80 && u >= 0x20 {
                    u as u8
                } else {
                    b'?'
                };
                len += 1;
            } else {
                break;
            }
        }
        self.reset();
        if len > 0 { Some(len) } else { None }
    }
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn is_fat_partition_type(part_type: u8) -> bool {
    matches!(part_type, 0x01 | 0x04 | 0x06 | 0x0B | 0x0C | 0x0E | 0xEF)
}

fn lfn_checksum(short_name: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in short_name {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

fn format_short_name(raw: &[u8; 32], out: &mut [u8; MAX_NAME_LEN]) -> usize {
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

    let mut pos = 0;
    for &b in &base_raw[..base_len] {
        let ch = if b.is_ascii() && b >= 0x20 { b } else { b'?' };
        out[pos] = if lower_base { ch.to_ascii_lowercase() } else { ch };
        pos += 1;
    }
    if ext_len > 0 {
        out[pos] = b'.';
        pos += 1;
        for &b in &ext_raw[..ext_len] {
            let ch = if b.is_ascii() && b >= 0x20 { b } else { b'?' };
            out[pos] = if lower_ext { ch.to_ascii_lowercase() } else { ch };
            pos += 1;
        }
    }
    pos
}

fn looks_like_fat_bpb(sec: &[u8; SECTOR_SIZE]) -> bool {
    if sec[510] != 0x55 || sec[511] != 0xAA {
        return false;
    }
    let valid_jmp = (sec[0] == 0xEB && sec[2] == 0x90) || sec[0] == 0xE9;
    if !valid_jmp {
        return false;
    }
    let bytes_per_sector = read_u16_le(sec, 11);
    let spc = sec[13];
    let reserved = read_u16_le(sec, 14);
    let num_fats = sec[16];
    let tot16 = read_u16_le(sec, 19);
    let tot32 = read_u32_le(sec, 32);
    let fatsz16 = read_u16_le(sec, 22);
    let fatsz32 = read_u32_le(sec, 36);
    bytes_per_sector == SECTOR_SIZE as u16
        && spc != 0
        && spc.is_power_of_two()
        && reserved != 0
        && num_fats >= 1
        && (tot16 != 0 || tot32 != 0)
        && (fatsz16 != 0 || fatsz32 != 0)
}

fn parse_bpb(partition_lba: u64, bpb: &[u8; SECTOR_SIZE]) -> Result<FatVolume, i64> {
    if bpb[510] != 0x55 || bpb[511] != 0xAA {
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

    let root_entry_count = read_u16_le(bpb, 17) as u32;
    let total_sectors_16 = read_u16_le(bpb, 19) as u32;
    let fat_size_16 = read_u16_le(bpb, 22) as u32;
    let total_sectors_32 = read_u32_le(bpb, 32);
    let fat_size_32 = read_u32_le(bpb, 36);

    let fat_size_sectors = if fat_size_16 != 0 {
        fat_size_16
    } else {
        fat_size_32
    };
    let total_sectors = if total_sectors_16 != 0 {
        total_sectors_16
    } else {
        total_sectors_32
    };
    if fat_size_sectors == 0 || total_sectors == 0 {
        return Err(errno::ERR_INVAL);
    }

    let root_dir_sectors = root_entry_count
        .checked_mul(32)
        .and_then(|v| v.checked_add(SECTOR_SIZE as u32 - 1))
        .map(|v| v / SECTOR_SIZE as u32)
        .ok_or(errno::ERR_OVERFLOW)?;

    let fat_region_sectors = (num_fats as u32)
        .checked_mul(fat_size_sectors)
        .ok_or(errno::ERR_OVERFLOW)?;
    let first_data_sector = reserved_sectors
        .checked_add(fat_region_sectors)
        .and_then(|v| v.checked_add(root_dir_sectors))
        .ok_or(errno::ERR_OVERFLOW)?;
    if total_sectors <= first_data_sector {
        return Err(errno::ERR_INVAL);
    }

    let data_sectors = total_sectors - first_data_sector;
    let count_of_clusters = data_sectors / sectors_per_cluster;
    if count_of_clusters == 0 {
        return Err(errno::ERR_INVAL);
    }

    let kind = if count_of_clusters < 4085 {
        FatKind::Fat12
    } else if count_of_clusters < 65525 {
        FatKind::Fat16
    } else {
        FatKind::Fat32
    };

    let root_cluster = if kind == FatKind::Fat32 {
        let rc = read_u32_le(bpb, 44) & 0x0FFF_FFFF;
        if rc < 2 {
            return Err(errno::ERR_INVAL);
        }
        rc
    } else {
        if root_dir_sectors == 0 {
            return Err(errno::ERR_INVAL);
        }
        0
    };

    let fat_start_lba = partition_lba
        .checked_add(reserved_sectors as u64)
        .ok_or(errno::ERR_OVERFLOW)?;
    let root_dir_lba = fat_start_lba
        .checked_add(fat_region_sectors as u64)
        .ok_or(errno::ERR_OVERFLOW)?;
    let data_start_lba = root_dir_lba
        .checked_add(root_dir_sectors as u64)
        .ok_or(errno::ERR_OVERFLOW)?;

    let mut volume_label = [0u8; 11];
    let label_slice: Option<&[u8]> = if kind == FatKind::Fat32 {
        if bpb[66] == 0x29 {
            Some(&bpb[71..82])
        } else {
            None
        }
    } else if bpb[38] == 0x29 {
        Some(&bpb[43..54])
    } else {
        None
    };

    let mut volume_label_len = 0usize;
    if let Some(raw_lbl) = label_slice {
        for (i, &b) in raw_lbl.iter().enumerate() {
            volume_label[i] = if b.is_ascii() && b >= 0x20 { b } else { b' ' };
        }
        volume_label_len = 11;
        while volume_label_len > 0 && volume_label[volume_label_len - 1] == b' ' {
            volume_label_len -= 1;
        }
    }

    Ok(FatVolume {
        kind,
        partition_lba,
        sectors_per_cluster,
        fat_start_lba,
        root_dir_lba,
        root_dir_sectors,
        root_cluster,
        data_start_lba,
        total_clusters: count_of_clusters,
        volume_label,
        volume_label_len: volume_label_len as u8,
    })
}

impl FatVolume {
    /// Probes LBA 0 (handling MBR partition tables as well as superfloppy FAT volumes)
    /// and mounts the FAT12/FAT16/FAT32 volume.
    pub fn mount<B: BlockReader>(blk: &mut B) -> Result<Self, i64> {
        let mut sec0 = [0u8; SECTOR_SIZE];
        blk.read_sector(0, &mut sec0)?;

        if sec0[510] != 0x55 || sec0[511] != 0xAA {
            return Err(errno::ERR_INVAL);
        }

        // First check MBR partition entry 0 for an explicit FAT partition type with lba_start > 0.
        // QEMU's `fat:rw:` (`vvfat`) creates an MBR with partition 1 at LBA 63.
        let p0_boot = sec0[MBR_PART_TABLE_OFF];
        let p0_type = sec0[MBR_PART_TABLE_OFF + 4];
        let p0_lba = read_u32_le(&sec0, MBR_PART_TABLE_OFF + 8) as u64;
        if (p0_boot == 0x00 || p0_boot == 0x80) && is_fat_partition_type(p0_type) && p0_lba > 0 {
            let mut bpb = [0u8; SECTOR_SIZE];
            blk.read_sector(p0_lba, &mut bpb)?;
            if let Ok(vol) = parse_bpb(p0_lba, &bpb) {
                return Ok(vol);
            }
        }

        // If LBA 0 is not itself a valid FAT BPB, scan MBR partition entries 0..4 for any
        // non-zero partition entry with lba_start > 0 containing a valid FAT BPB.
        if !looks_like_fat_bpb(&sec0) {
            for idx in 0..MBR_PART_COUNT {
                let off = MBR_PART_TABLE_OFF + idx * MBR_PART_ENTRY_LEN;
                let boot = sec0[off];
                let ptype = sec0[off + 4];
                let lba = read_u32_le(&sec0, off + 8) as u64;
                if (boot == 0x00 || boot == 0x80) && ptype != 0 && lba > 0 {
                    let mut bpb = [0u8; SECTOR_SIZE];
                    blk.read_sector(lba, &mut bpb)?;
                    if let Ok(vol) = parse_bpb(lba, &bpb) {
                        return Ok(vol);
                    }
                }
            }
            return Err(errno::ERR_INVAL);
        }

        // Superfloppy: FAT BPB directly at LBA 0.
        parse_bpb(0, &sec0)
    }

    /// Returns the detected FAT variant (`Fat12`, `Fat16`, or `Fat32`).
    #[inline]
    pub fn kind(&self) -> FatKind {
        self.kind
    }

    /// Returns the volume's starting LBA (0 for superfloppy, partition start LBA for MBR).
    #[inline]
    pub fn partition_lba(&self) -> u64 {
        self.partition_lba
    }

    /// Returns the trimmed ASCII volume label from the BPB (empty if unset).
    #[inline]
    pub fn label(&self) -> &str {
        let len = (self.volume_label_len as usize).min(11);
        core::str::from_utf8(&self.volume_label[..len]).unwrap_or("")
    }

    #[inline]
    fn root_location(&self) -> DirLocation {
        match self.kind {
            FatKind::Fat32 => DirLocation::ClusterChain {
                first_cluster: self.root_cluster,
            },
            FatKind::Fat12 | FatKind::Fat16 => DirLocation::FixedRoot {
                start_lba: self.root_dir_lba,
                sectors: self.root_dir_sectors,
            },
        }
    }

    #[inline]
    fn cluster_to_lba(&self, cluster: u32) -> Result<u64, i64> {
        let max_cluster = self
            .total_clusters
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;
        if cluster < 2 || cluster > max_cluster {
            return Err(errno::ERR_INVAL);
        }
        let rel = (cluster - 2) as u64;
        rel.checked_mul(self.sectors_per_cluster as u64)
            .and_then(|s| self.data_start_lba.checked_add(s))
            .ok_or(errno::ERR_OVERFLOW)
    }

    fn next_cluster<B: BlockReader>(&self, blk: &mut B, cluster: u32) -> Result<Option<u32>, i64> {
        if cluster < 2 {
            return Err(errno::ERR_INVAL);
        }
        let mut sec = [0u8; SECTOR_SIZE];
        match self.kind {
            FatKind::Fat12 => {
                let fat_offset = (cluster as u64) + (cluster as u64 / 2);
                let fat_sec = self.fat_start_lba + (fat_offset / SECTOR_SIZE as u64);
                let ent_off = (fat_offset % SECTOR_SIZE as u64) as usize;
                blk.read_sector(fat_sec, &mut sec)?;
                let raw_val = if ent_off == SECTOR_SIZE - 1 {
                    let lo = sec[SECTOR_SIZE - 1];
                    let mut sec2 = [0u8; SECTOR_SIZE];
                    blk.read_sector(fat_sec + 1, &mut sec2)?;
                    u16::from_le_bytes([lo, sec2[0]])
                } else {
                    read_u16_le(&sec, ent_off)
                };
                let val = if (cluster & 1) != 0 {
                    (raw_val >> 4) as u32
                } else {
                    (raw_val & 0x0FFF) as u32
                };
                if val >= 0xFF8 {
                    Ok(None)
                } else if val < 2 || val == 0xFF7 {
                    Err(errno::ERR_INVAL)
                } else {
                    Ok(Some(val))
                }
            }
            FatKind::Fat16 => {
                let fat_offset = (cluster as u64) * 2;
                let fat_sec = self.fat_start_lba + (fat_offset / SECTOR_SIZE as u64);
                let ent_off = (fat_offset % SECTOR_SIZE as u64) as usize;
                blk.read_sector(fat_sec, &mut sec)?;
                let val = read_u16_le(&sec, ent_off) as u32;
                if val >= 0xFFF8 {
                    Ok(None)
                } else if val < 2 || val == 0xFFF7 {
                    Err(errno::ERR_INVAL)
                } else {
                    Ok(Some(val))
                }
            }
            FatKind::Fat32 => {
                let fat_offset = (cluster as u64) * 4;
                let fat_sec = self.fat_start_lba + (fat_offset / SECTOR_SIZE as u64);
                let ent_off = (fat_offset % SECTOR_SIZE as u64) as usize;
                blk.read_sector(fat_sec, &mut sec)?;
                let val = read_u32_le(&sec, ent_off) & 0x0FFF_FFFF;
                if val >= 0x0FFF_FFF8 {
                    Ok(None)
                } else if val < 2 || val == 0x0FFF_FFF7 {
                    Err(errno::ERR_INVAL)
                } else {
                    Ok(Some(val))
                }
            }
        }
    }

    fn scan_dir_sector(
        &self,
        sector: &[u8; SECTOR_SIZE],
        lfn: &mut LfnAccumulator,
        cb: &mut impl FnMut(DirEntry, &[u8]) -> bool,
    ) -> bool {
        for chunk in sector.chunks_exact(32) {
            let raw: &[u8; 32] = chunk.try_into().unwrap();
            let first = raw[0];
            if first == 0x00 {
                // End of directory table.
                lfn.reset();
                return false;
            }
            if first == 0xE5 {
                // Deleted entry.
                lfn.reset();
                continue;
            }
            let attr = raw[11];
            if (attr & ATTR_LFN_MASK) == ATTR_LFN {
                lfn.push_lfn(raw);
                continue;
            }
            if (attr & ATTR_VOLUME_ID) != 0 {
                // Volume label entry, not a file or subdirectory.
                lfn.reset();
                continue;
            }

            let short_raw: &[u8; 11] = raw[0..11].try_into().unwrap();
            let mut short_buf = [0u8; MAX_NAME_LEN];
            let short_len = format_short_name(raw, &mut short_buf);

            let mut lfn_buf = [0u8; MAX_NAME_LEN];
            let display_slice: &[u8] = if let Some(lfn_len) = lfn.take_ascii(short_raw, &mut lfn_buf)
            {
                &lfn_buf[..lfn_len]
            } else {
                &short_buf[..short_len]
            };

            // Skip "." and ".." entries when enumerating directories.
            if display_slice == b"." || display_slice == b".." {
                continue;
            }

            let lo = read_u16_le(raw, 26) as u32;
            let hi = if self.kind == FatKind::Fat32 {
                read_u16_le(raw, 20) as u32
            } else {
                0
            };
            let first_cluster = (hi << 16) | lo;
            let size = read_u32_le(raw, 28);
            let is_dir = (attr & ATTR_DIRECTORY) != 0;

            let entry = DirEntry::from_bytes(display_slice, size, first_cluster, is_dir, attr);
            if !cb(entry, &short_buf[..short_len]) {
                return false;
            }
        }
        true
    }

    fn walk_dir<B: BlockReader>(
        &self,
        blk: &mut B,
        loc: DirLocation,
        mut cb: impl FnMut(DirEntry, &[u8]) -> bool,
    ) -> Result<(), i64> {
        let mut lfn = LfnAccumulator::new();
        let mut sec = [0u8; SECTOR_SIZE];
        match loc {
            DirLocation::FixedRoot { start_lba, sectors } => {
                for s in 0..sectors {
                    blk.read_sector(start_lba + s as u64, &mut sec)?;
                    if !self.scan_dir_sector(&sec, &mut lfn, &mut cb) {
                        break;
                    }
                }
            }
            DirLocation::ClusterChain { first_cluster } => {
                if first_cluster < 2 {
                    return Ok(());
                }
                let mut cur = first_cluster;
                let max_steps = self.total_clusters.min(65536).max(1);
                for _ in 0..max_steps {
                    let base_lba = self.cluster_to_lba(cur)?;
                    for s in 0..self.sectors_per_cluster {
                        blk.read_sector(base_lba + s as u64, &mut sec)?;
                        if !self.scan_dir_sector(&sec, &mut lfn, &mut cb) {
                            return Ok(());
                        }
                    }
                    match self.next_cluster(blk, cur)? {
                        Some(next) => cur = next,
                        None => break,
                    }
                }
            }
        }
        Ok(())
    }

    fn find_in_dir<B: BlockReader>(
        &self,
        blk: &mut B,
        loc: DirLocation,
        target: &str,
    ) -> Result<Option<DirEntry>, i64> {
        let mut found = None;
        self.walk_dir(blk, loc, |entry, short_bytes| {
            let short_str = core::str::from_utf8(short_bytes).unwrap_or("");
            if entry.name_str().eq_ignore_ascii_case(target)
                || short_str.eq_ignore_ascii_case(target)
            {
                found = Some(entry);
                false
            } else {
                true
            }
        })?;
        Ok(found)
    }

    /// Looks up a file or directory by path (case-insensitive ASCII, `/` separated).
    pub fn stat<B: BlockReader>(&self, blk: &mut B, path: &str) -> Result<DirEntry, i64> {
        let trimmed = path.trim_matches('/');
        if trimmed.is_empty() {
            return Ok(DirEntry::from_bytes(
                b"/",
                0,
                self.root_cluster,
                true,
                ATTR_DIRECTORY,
            ));
        }

        let mut dir_loc = self.root_location();
        let mut current: Option<DirEntry> = None;

        for comp in trimmed.split('/').filter(|c| !c.is_empty()) {
            if let Some(prev) = current {
                if !prev.is_dir {
                    return Err(errno::ERR_INVAL);
                }
                dir_loc = DirLocation::ClusterChain {
                    first_cluster: prev.first_cluster,
                };
            }
            let next = self
                .find_in_dir(blk, dir_loc, comp)?
                .ok_or(errno::ERR_INVAL)?;
            current = Some(next);
        }

        current.ok_or(errno::ERR_INVAL)
    }

    /// Lists entries in the directory at `path`, invoking `cb` for each entry and
    /// returning the total number of entries visited.
    pub fn list_dir<B: BlockReader>(
        &self,
        blk: &mut B,
        path: &str,
        mut cb: impl FnMut(DirEntry),
    ) -> Result<usize, i64> {
        let trimmed = path.trim_matches('/');
        let loc = if trimmed.is_empty() {
            self.root_location()
        } else {
            let entry = self.stat(blk, path)?;
            if !entry.is_dir {
                return Err(errno::ERR_INVAL);
            }
            DirLocation::ClusterChain {
                first_cluster: entry.first_cluster,
            }
        };

        let mut count = 0usize;
        self.walk_dir(blk, loc, |entry, _| {
            cb(entry);
            count += 1;
            true
        })?;
        Ok(count)
    }

    /// Reads up to `min(entry.size, out.len())` bytes from the file at `path` into `out`,
    /// returning the number of bytes read.
    pub fn read_file<B: BlockReader>(
        &self,
        blk: &mut B,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let entry = self.stat(blk, path)?;
        if entry.is_dir {
            return Err(errno::ERR_INVAL);
        }

        let to_read = (entry.size as usize).min(out.len());
        if to_read == 0 {
            return Ok(0);
        }
        if entry.first_cluster < 2 {
            return Err(errno::ERR_INVAL);
        }

        let mut copied = 0usize;
        let mut cur = entry.first_cluster;
        let mut sec = [0u8; SECTOR_SIZE];
        let max_clusters = (to_read / (self.sectors_per_cluster as usize * SECTOR_SIZE)) + 2;

        for _ in 0..max_clusters {
            let base_lba = self.cluster_to_lba(cur)?;
            for s in 0..self.sectors_per_cluster {
                blk.read_sector(base_lba + s as u64, &mut sec)?;
                let rem = to_read - copied;
                let chunk = rem.min(SECTOR_SIZE);
                out[copied..copied + chunk].copy_from_slice(&sec[..chunk]);
                copied += chunk;
                if copied == to_read {
                    return Ok(copied);
                }
            }
            match self.next_cluster(blk, cur)? {
                Some(next) => cur = next,
                None => return Err(errno::ERR_INVAL),
            }
        }

        Err(errno::ERR_INVAL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    struct MemDisk {
        sectors: Vec<[u8; SECTOR_SIZE]>,
    }

    impl MemDisk {
        fn new(num_sectors: usize) -> Self {
            Self {
                sectors: vec![[0u8; SECTOR_SIZE]; num_sectors],
            }
        }

        fn write_bytes(&mut self, lba: usize, offset: usize, data: &[u8]) {
            let mut cur_lba = lba + offset / SECTOR_SIZE;
            let mut cur_off = offset % SECTOR_SIZE;
            let mut rem = data;
            while !rem.is_empty() {
                let take = rem.len().min(SECTOR_SIZE - cur_off);
                self.sectors[cur_lba][cur_off..cur_off + take].copy_from_slice(&rem[..take]);
                rem = &rem[take..];
                cur_lba += 1;
                cur_off = 0;
            }
        }
    }

    impl BlockReader for MemDisk {
        fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
            let idx = lba as usize;
            if idx >= self.sectors.len() {
                return Err(errno::ERR_INVAL);
            }
            buf.copy_from_slice(&self.sectors[idx]);
            Ok(())
        }
    }

    fn write_u16(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn make_83_entry(
        short_name: &[u8; 11],
        attr: u8,
        first_cluster: u32,
        size: u32,
    ) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0..11].copy_from_slice(short_name);
        e[11] = attr;
        write_u16(&mut e, 20, ((first_cluster >> 16) & 0xFFFF) as u16);
        write_u16(&mut e, 26, (first_cluster & 0xFFFF) as u16);
        write_u32(&mut e, 28, size);
        e
    }

    fn make_lfn_entries(long_name: &str, short_name: &[u8; 11]) -> Vec<[u8; 32]> {
        let checksum = lfn_checksum(short_name);
        let utf16: Vec<u16> = long_name.encode_utf16().collect();
        let num_entries = utf16.len().div_ceil(13);
        let mut out = Vec::new();
        const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

        // Emit in reverse order (highest sequence with 0x40 bit first).
        for seq in (1..=num_entries).rev() {
            let mut e = [0u8; 32];
            e[0] = (seq as u8) | if seq == num_entries { 0x40 } else { 0 };
            e[11] = ATTR_LFN;
            e[12] = 0;
            e[13] = checksum;
            e[26] = 0;
            e[27] = 0;

            let base = (seq - 1) * 13;
            for (j, &off) in OFFSETS.iter().enumerate() {
                let idx = base + j;
                let code = if idx < utf16.len() {
                    utf16[idx]
                } else if idx == utf16.len() {
                    0x0000
                } else {
                    0xFFFF
                };
                write_u16(&mut e, off, code);
            }
            out.push(e);
        }
        out
    }

    fn write_dir_entries(disk: &mut MemDisk, start_lba: usize, entries: &[[u8; 32]]) {
        for (i, entry) in entries.iter().enumerate() {
            disk.write_bytes(start_lba, i * 32, entry);
        }
    }

    /// Builds a realistic MBR (partition 0 at LBA 63, type 0x06) + FAT16 image
    /// with 8.3 files, LFN files, subdirectories, and multi-cluster files.
    fn build_mbr_fat16_image() -> MemDisk {
        let part_lba = 63usize;
        let reserved = 1usize;
        let num_fats = 2usize;
        let fat_sectors = 20usize; // 20 * 256 = 5120 FAT16 entries (>= 4085 -> FAT16)
        let root_entries = 512usize;
        let root_sectors = (root_entries * 32) / SECTOR_SIZE; // 32
        let spc = 2usize; // 1024 bytes per cluster
        let data_clusters = 4200usize; // >= 4085 and < 65525 -> Fat16
        let total_part_sectors =
            reserved + num_fats * fat_sectors + root_sectors + data_clusters * spc;

        let mut disk = MemDisk::new(part_lba + total_part_sectors + 16);

        // MBR at LBA 0 (mimics QEMU vvfat layout).
        {
            let mbr = &mut disk.sectors[0];
            mbr[MBR_PART_TABLE_OFF] = 0x80; // bootable
            mbr[MBR_PART_TABLE_OFF + 4] = 0x06; // FAT16B
            write_u32(mbr, MBR_PART_TABLE_OFF + 8, part_lba as u32);
            write_u32(mbr, MBR_PART_TABLE_OFF + 12, total_part_sectors as u32);
            mbr[510] = 0x55;
            mbr[511] = 0xAA;
        }

        // FAT16 BPB at LBA 63.
        {
            let bpb = &mut disk.sectors[part_lba];
            bpb[0] = 0xEB;
            bpb[1] = 0x3C;
            bpb[2] = 0x90;
            bpb[3..11].copy_from_slice(b"CAIRNF16");
            write_u16(bpb, 11, SECTOR_SIZE as u16);
            bpb[13] = spc as u8;
            write_u16(bpb, 14, reserved as u16);
            bpb[16] = num_fats as u8;
            write_u16(bpb, 17, root_entries as u16);
            write_u16(bpb, 19, total_part_sectors as u16);
            bpb[21] = 0xF8;
            write_u16(bpb, 22, fat_sectors as u16);
            bpb[38] = 0x29;
            bpb[43..54].copy_from_slice(b"CAIRN_BOOT ");
            bpb[54..62].copy_from_slice(b"FAT16   ");
            bpb[510] = 0x55;
            bpb[511] = 0xAA;
        }

        let fat_lba = part_lba + reserved;
        let root_lba = fat_lba + num_fats * fat_sectors;
        let data_lba = root_lba + root_sectors;

        let set_fat16 = |d: &mut MemDisk, cluster: u32, val: u16| {
            let off = (cluster as usize) * 2;
            d.write_bytes(fat_lba, off, &val.to_le_bytes());
        };
        let cluster_lba = |cluster: u32| data_lba + ((cluster as usize) - 2) * spc;

        // Reserved FAT entries 0 and 1.
        set_fat16(&mut disk, 0, 0xFFF8);
        set_fat16(&mut disk, 1, 0xFFFF);

        // Cluster 2: README.TXT (single cluster, 8.3).
        let readme = b"Welcome to Cairn OS FAT16!";
        set_fat16(&mut disk, 2, 0xFFFF);
        disk.write_bytes(cluster_lba(2), 0, readme);

        // Cluster 3: /BOOT directory.
        set_fat16(&mut disk, 3, 0xFFFF);

        // Clusters 4 -> 7 -> 5 (non-contiguous multi-cluster LFN file: /boot/cairn-kernel.elf).
        let mut kernel_payload = Vec::with_capacity(2500);
        for i in 0..2500usize {
            kernel_payload.push(((i * 31 + 7) & 0xFF) as u8);
        }
        set_fat16(&mut disk, 4, 7);
        set_fat16(&mut disk, 7, 5);
        set_fat16(&mut disk, 5, 0xFFFF);
        disk.write_bytes(cluster_lba(4), 0, &kernel_payload[0..1024]);
        disk.write_bytes(cluster_lba(7), 0, &kernel_payload[1024..2048]);
        disk.write_bytes(cluster_lba(5), 0, &kernel_payload[2048..2500]);

        // Cluster 6: /boot/limine subdirectory.
        set_fat16(&mut disk, 6, 0xFFFF);

        // Cluster 8: /boot/limine/limine.conf (LFN).
        let limine_conf = b"timeout: 0\n/Cairn OS\n  protocol: limine\n";
        set_fat16(&mut disk, 8, 0xFFFF);
        disk.write_bytes(cluster_lba(8), 0, limine_conf);

        // Root directory entries (including a deleted entry & volume ID entry).
        let mut deleted = make_83_entry(b"OLDFILE TXT", 0x20, 2, 10);
        deleted[0] = 0xE5;
        let vol_entry = make_83_entry(b"CAIRN_BOOT ", ATTR_VOLUME_ID, 0, 0);
        let root_dir = vec![
            vol_entry,
            deleted,
            make_83_entry(b"README  TXT", 0x20, 2, readme.len() as u32),
            make_83_entry(b"BOOT       ", ATTR_DIRECTORY, 3, 0),
        ];
        write_dir_entries(&mut disk, root_lba, &root_dir);

        // /boot directory entries (with `.`, `..`, LFN `cairn-kernel.elf`, and subdir `limine`).
        let mut boot_dir = vec![
            make_83_entry(b".          ", ATTR_DIRECTORY, 3, 0),
            make_83_entry(b"..         ", ATTR_DIRECTORY, 0, 0),
        ];
        let k_short = b"CAIRN-~1ELF";
        boot_dir.extend(make_lfn_entries("cairn-kernel.elf", k_short));
        boot_dir.push(make_83_entry(
            k_short,
            0x20,
            4,
            kernel_payload.len() as u32,
        ));
        boot_dir.push(make_83_entry(b"LIMINE     ", ATTR_DIRECTORY, 6, 0));
        write_dir_entries(&mut disk, cluster_lba(3), &boot_dir);

        // /boot/limine directory entries (LFN `limine.conf`).
        let mut limine_dir = vec![
            make_83_entry(b".          ", ATTR_DIRECTORY, 6, 0),
            make_83_entry(b"..         ", ATTR_DIRECTORY, 3, 0),
        ];
        let l_short = b"LIMINE~1CON";
        limine_dir.extend(make_lfn_entries("limine.conf", l_short));
        limine_dir.push(make_83_entry(l_short, 0x20, 8, limine_conf.len() as u32));
        write_dir_entries(&mut disk, cluster_lba(6), &limine_dir);

        disk
    }

    /// Builds a superfloppy FAT32 image with subdirectories, LFN files, and multi-cluster files.
    fn build_fat32_image() -> MemDisk {
        let reserved = 32usize;
        let num_fats = 1usize;
        let fat_sectors = 520usize; // 520 * 128 = 66560 entries
        let spc = 1usize; // 512 bytes per cluster
        let data_clusters = 66000usize; // >= 65525 -> Fat32
        let total_sectors = reserved + num_fats * fat_sectors + data_clusters * spc;

        // Allocate only the sectors we actually need to touch (first 1024 sectors),
        // while advertising `total_sectors` in the BPB so cluster count classifies as FAT32.
        let mut disk = MemDisk::new(1024);

        // FAT32 BPB at LBA 0.
        {
            let bpb = &mut disk.sectors[0];
            bpb[0] = 0xEB;
            bpb[1] = 0x58;
            bpb[2] = 0x90;
            bpb[3..11].copy_from_slice(b"CAIRNF32");
            write_u16(bpb, 11, SECTOR_SIZE as u16);
            bpb[13] = spc as u8;
            write_u16(bpb, 14, reserved as u16);
            bpb[16] = num_fats as u8;
            write_u16(bpb, 17, 0); // root_entry_count = 0 for FAT32
            write_u16(bpb, 19, 0);
            bpb[21] = 0xF8;
            write_u16(bpb, 22, 0); // fat_size_16 = 0 for FAT32
            write_u32(bpb, 32, total_sectors as u32);
            write_u32(bpb, 36, fat_sectors as u32);
            write_u32(bpb, 44, 2); // root_cluster = 2
            bpb[66] = 0x29;
            bpb[71..82].copy_from_slice(b"CAIRN_EFI  ");
            bpb[82..90].copy_from_slice(b"FAT32   ");
            bpb[510] = 0x55;
            bpb[511] = 0xAA;
        }

        let fat_lba = reserved;
        let data_lba = reserved + num_fats * fat_sectors;

        let set_fat32 = |d: &mut MemDisk, cluster: u32, val: u32| {
            let off = (cluster as usize) * 4;
            d.write_bytes(fat_lba, off, &val.to_le_bytes());
        };
        let cluster_lba = |cluster: u32| data_lba + ((cluster as usize) - 2) * spc;

        set_fat32(&mut disk, 0, 0x0FFF_FFF8);
        set_fat32(&mut disk, 1, 0x0FFF_FFFF);
        // Root dir spans 2 clusters: 2 -> 3.
        set_fat32(&mut disk, 2, 3);
        set_fat32(&mut disk, 3, 0x0FFF_FFFF);
        // /EFI dir at cluster 4.
        set_fat32(&mut disk, 4, 0x0FFF_FFFF);
        // /EFI/BOOT dir at cluster 5.
        set_fat32(&mut disk, 5, 0x0FFF_FFFF);
        // /EFI/BOOT/initrd.tar across clusters 6 -> 9 -> 10 (1200 bytes across 3 x 512B clusters).
        set_fat32(&mut disk, 6, 9);
        set_fat32(&mut disk, 9, 10);
        set_fat32(&mut disk, 10, 0x0FFF_FFFF);

        let mut initrd = Vec::with_capacity(1200);
        for i in 0..1200usize {
            initrd.push(((i ^ 0x5A) & 0xFF) as u8);
        }
        disk.write_bytes(cluster_lba(6), 0, &initrd[0..512]);
        disk.write_bytes(cluster_lba(9), 0, &initrd[512..1024]);
        disk.write_bytes(cluster_lba(10), 0, &initrd[1024..1200]);

        // /VERSION.TXT at cluster 11 (empty 0-byte file at cluster 0 also tested).
        let ver = b"cairn-0.4.0\n";
        set_fat32(&mut disk, 11, 0x0FFF_FFFF);
        disk.write_bytes(cluster_lba(11), 0, ver);

        // Root dir cluster 2: EFI subdir + empty file.
        let root_c2 = vec![
            make_83_entry(b"EFI        ", ATTR_DIRECTORY, 4, 0),
            make_83_entry(b"EMPTY   DAT", 0x20, 0, 0),
        ];
        // Fill remaining 14 slots of cluster 2 with deleted markers so scan continues to cluster 3!
        let mut c2_full = root_c2;
        while c2_full.len() < 16 {
            let mut del = [0u8; 32];
            del[0] = 0xE5;
            c2_full.push(del);
        }
        write_dir_entries(&mut disk, cluster_lba(2), &c2_full);

        // Root dir cluster 3: VERSION.TXT (tests multi-cluster root directory!).
        let root_c3 = vec![make_83_entry(b"VERSION TXT", 0x20, 11, ver.len() as u32)];
        write_dir_entries(&mut disk, cluster_lba(3), &root_c3);

        // /EFI directory.
        let efi_dir = vec![
            make_83_entry(b".          ", ATTR_DIRECTORY, 4, 0),
            make_83_entry(b"..         ", ATTR_DIRECTORY, 0, 0),
            make_83_entry(b"BOOT       ", ATTR_DIRECTORY, 5, 0),
        ];
        write_dir_entries(&mut disk, cluster_lba(4), &efi_dir);

        // /EFI/BOOT directory with LFN `initrd.tar` and long 2-entry LFN `cairn-very-long-filename.txt`.
        let mut efi_boot_dir = vec![
            make_83_entry(b".          ", ATTR_DIRECTORY, 5, 0),
            make_83_entry(b"..         ", ATTR_DIRECTORY, 4, 0),
        ];
        let initrd_short = b"INITRD~1TAR";
        efi_boot_dir.extend(make_lfn_entries("initrd.tar", initrd_short));
        efi_boot_dir.push(make_83_entry(
            initrd_short,
            0x20,
            6,
            initrd.len() as u32,
        ));
        let long_short = b"CAIRN-~1TXT";
        efi_boot_dir.extend(make_lfn_entries("cairn-very-long-filename.txt", long_short));
        efi_boot_dir.push(make_83_entry(long_short, 0x20, 11, ver.len() as u32));
        write_dir_entries(&mut disk, cluster_lba(5), &efi_boot_dir);

        disk
    }

    #[test]
    fn mbr_fat16_mount_list_stat_and_multicluster_read() {
        let mut disk = build_mbr_fat16_image();
        let vol = FatVolume::mount(&mut disk).expect("mount MBR FAT16");

        assert_eq!(vol.kind(), FatKind::Fat16);
        assert_eq!(vol.partition_lba(), 63);
        assert_eq!(vol.label(), "CAIRN_BOOT");

        // List root directory via "/" and "".
        let mut root_names = Vec::new();
        let count = vol
            .list_dir(&mut disk, "/", |e| {
                root_names.push(String::from(e.name_str()));
            })
            .expect("list root");
        assert_eq!(count, 2);
        assert_eq!(root_names, vec!["README.TXT", "BOOT"]);

        // Read 8.3 file (case-insensitive).
        let mut buf = [0u8; 64];
        let n = vol
            .read_file(&mut disk, "/readme.txt", &mut buf)
            .expect("read readme");
        assert_eq!(&buf[..n], b"Welcome to Cairn OS FAT16!");

        // List /boot subdirectory.
        let mut boot_names = Vec::new();
        let bcount = vol
            .list_dir(&mut disk, "/boot", |e| {
                boot_names.push(String::from(e.name_str()));
            })
            .expect("list /boot");
        assert_eq!(bcount, 2);
        assert_eq!(boot_names, vec!["cairn-kernel.elf", "LIMINE"]);

        // Stat and read multi-cluster LFN file across non-contiguous clusters 4 -> 7 -> 5.
        let st = vol
            .stat(&mut disk, "/BOOT/CAIRN-KERNEL.ELF")
            .expect("stat kernel");
        assert!(!st.is_dir);
        assert_eq!(st.size, 2500);
        assert_eq!(st.name_str(), "cairn-kernel.elf");

        let mut kbuf = vec![0u8; 3000];
        let kn = vol
            .read_file(&mut disk, "/boot/cairn-kernel.elf", &mut kbuf)
            .expect("read kernel");
        assert_eq!(kn, 2500);
        for (i, &b) in kbuf[..kn].iter().enumerate() {
            assert_eq!(b, ((i * 31 + 7) & 0xFF) as u8);
        }

        // Truncated buffer read returns min(size, out.len()).
        let mut short_buf = [0u8; 100];
        let sn = vol
            .read_file(&mut disk, "/boot/cairn-kernel.elf", &mut short_buf)
            .expect("short read");
        assert_eq!(sn, 100);
        assert_eq!(&short_buf[..], &kbuf[..100]);

        // Nested LFN file in /boot/limine/limine.conf.
        let mut lbuf = [0u8; 64];
        let ln = vol
            .read_file(&mut disk, "/boot/limine/limine.conf", &mut lbuf)
            .expect("read limine.conf");
        assert_eq!(&lbuf[..ln], b"timeout: 0\n/Cairn OS\n  protocol: limine\n");

        // Non-existent path returns error.
        assert!(vol.stat(&mut disk, "/boot/missing.bin").is_err());
        assert!(vol.read_file(&mut disk, "/boot", &mut buf).is_err());
    }

    #[test]
    fn fat32_superfloppy_multicluster_root_lfn_and_read() {
        let mut disk = build_fat32_image();
        let vol = FatVolume::mount(&mut disk).expect("mount FAT32");

        assert_eq!(vol.kind(), FatKind::Fat32);
        assert_eq!(vol.partition_lba(), 0);
        assert_eq!(vol.label(), "CAIRN_EFI");

        // Multi-cluster root directory lists entries from both cluster 2 and cluster 3.
        let mut root_names = Vec::new();
        let count = vol
            .list_dir(&mut disk, "", |e| {
                root_names.push(String::from(e.name_str()));
            })
            .expect("list FAT32 root");
        assert_eq!(count, 3);
        assert_eq!(root_names, vec!["EFI", "EMPTY.DAT", "VERSION.TXT"]);

        // Empty file reads 0 bytes cleanly.
        let mut buf = [0xAAu8; 16];
        let en = vol
            .read_file(&mut disk, "/EMPTY.DAT", &mut buf)
            .expect("read empty file");
        assert_eq!(en, 0);

        // List /EFI/BOOT (multi-entry LFN + single-entry LFN).
        let mut efi_names = Vec::new();
        let ecount = vol
            .list_dir(&mut disk, "/efi/boot/", |e| {
                efi_names.push(String::from(e.name_str()));
            })
            .expect("list /EFI/BOOT");
        assert_eq!(ecount, 2);
        assert_eq!(
            efi_names,
            vec!["initrd.tar", "cairn-very-long-filename.txt"]
        );

        // Multi-cluster read of /EFI/BOOT/initrd.tar across clusters 6 -> 9 -> 10.
        let mut ibuf = vec![0u8; 1500];
        let in_bytes = vol
            .read_file(&mut disk, "/EFI/BOOT/initrd.tar", &mut ibuf)
            .expect("read initrd.tar");
        assert_eq!(in_bytes, 1200);
        for (i, &b) in ibuf[..in_bytes].iter().enumerate() {
            assert_eq!(b, ((i ^ 0x5A) & 0xFF) as u8);
        }

        // Read via multi-entry LFN name.
        let mut vbuf = [0u8; 32];
        let vn = vol
            .read_file(&mut disk, "/efi/boot/cairn-very-long-filename.txt", &mut vbuf)
            .expect("read long LFN");
        assert_eq!(&vbuf[..vn], b"cairn-0.4.0\n");
    }

    #[test]
    fn fat12_cluster_chain_across_sector_boundary() {
        // Small FAT12 superfloppy (< 4085 clusters) with 3-cluster file including odd/even entries.
        let reserved = 1usize;
        let num_fats = 1usize;
        let fat_sectors = 3usize;
        let root_entries = 16usize;
        let root_sectors = 1usize;
        let spc = 1usize;
        let data_clusters = 400usize; // < 4085 -> Fat12
        let total_sectors = reserved + num_fats * fat_sectors + root_sectors + data_clusters;

        let mut disk = MemDisk::new(total_sectors + 4);
        {
            let bpb = &mut disk.sectors[0];
            bpb[0] = 0xEB;
            bpb[1] = 0x3C;
            bpb[2] = 0x90;
            write_u16(bpb, 11, SECTOR_SIZE as u16);
            bpb[13] = spc as u8;
            write_u16(bpb, 14, reserved as u16);
            bpb[16] = num_fats as u8;
            write_u16(bpb, 17, root_entries as u16);
            write_u16(bpb, 19, total_sectors as u16);
            bpb[21] = 0xF0;
            write_u16(bpb, 22, fat_sectors as u16);
            bpb[38] = 0x29;
            bpb[43..54].copy_from_slice(b"FLOPPY12   ");
            bpb[510] = 0x55;
            bpb[511] = 0xAA;
        }

        let fat_lba = reserved;
        let root_lba = fat_lba + fat_sectors;
        let data_lba = root_lba + root_sectors;

        let set_fat12 = |d: &mut MemDisk, cluster: u32, val: u16| {
            let off = (cluster as usize) + (cluster as usize) / 2;
            let sec = fat_lba + off / SECTOR_SIZE;
            let idx = off % SECTOR_SIZE;
            let cur = if idx == SECTOR_SIZE - 1 {
                u16::from_le_bytes([d.sectors[sec][SECTOR_SIZE - 1], d.sectors[sec + 1][0]])
            } else {
                u16::from_le_bytes([d.sectors[sec][idx], d.sectors[sec][idx + 1]])
            };
            let next = if (cluster & 1) != 0 {
                (cur & 0x000F) | ((val & 0x0FFF) << 4)
            } else {
                (cur & 0xF000) | (val & 0x0FFF)
            };
            let bytes = next.to_le_bytes();
            if idx == SECTOR_SIZE - 1 {
                d.sectors[sec][SECTOR_SIZE - 1] = bytes[0];
                d.sectors[sec + 1][0] = bytes[1];
            } else {
                d.sectors[sec][idx] = bytes[0];
                d.sectors[sec][idx + 1] = bytes[1];
            }
        };

        // Cluster 341 has FAT12 byte offset 341 + 170 = 511 -> straddles FAT sector boundary!
        set_fat12(&mut disk, 0, 0xFF0);
        set_fat12(&mut disk, 1, 0xFFF);
        set_fat12(&mut disk, 2, 341);
        set_fat12(&mut disk, 341, 342);
        set_fat12(&mut disk, 342, 0xFFF);

        let payload: Vec<u8> = (0..1100usize).map(|i| (i % 251) as u8).collect();
        disk.write_bytes(data_lba + (2 - 2), 0, &payload[0..512]);
        disk.write_bytes(data_lba + (341 - 2), 0, &payload[512..1024]);
        disk.write_bytes(data_lba + (342 - 2), 0, &payload[1024..1100]);

        let root_dir = vec![make_83_entry(b"CHAIN   BIN", 0x20, 2, payload.len() as u32)];
        write_dir_entries(&mut disk, root_lba, &root_dir);

        let vol = FatVolume::mount(&mut disk).expect("mount FAT12");
        assert_eq!(vol.kind(), FatKind::Fat12);
        assert_eq!(vol.label(), "FLOPPY12");

        let mut out = vec![0u8; 1200];
        let n = vol
            .read_file(&mut disk, "/chain.bin", &mut out)
            .expect("read FAT12 boundary chain");
        assert_eq!(n, payload.len());
        assert_eq!(&out[..n], &payload[..]);
    }

    #[test]
    fn reject_invalid_signature_disk() {
        let mut disk = MemDisk::new(8);
        assert_eq!(FatVolume::mount(&mut disk).unwrap_err(), errno::ERR_INVAL);
    }

    #[test]
    fn mbr_fat32_lba63_and_orphaned_lfn_fallback() {
        let part_lba = 63usize;
        let reserved = 32usize;
        let num_fats = 1usize;
        let fat_sectors = 520usize;
        let spc = 1usize;
        let data_clusters = 66000usize;
        let total_part_sectors = reserved + num_fats * fat_sectors + data_clusters * spc;

        let mut disk = MemDisk::new(part_lba + reserved + fat_sectors + 32);

        // MBR at LBA 0 with FAT32 LBA (0x0C) at LBA 63.
        {
            let mbr = &mut disk.sectors[0];
            mbr[MBR_PART_TABLE_OFF] = 0x00;
            mbr[MBR_PART_TABLE_OFF + 4] = 0x0C;
            write_u32(mbr, MBR_PART_TABLE_OFF + 8, part_lba as u32);
            write_u32(mbr, MBR_PART_TABLE_OFF + 12, total_part_sectors as u32);
            mbr[510] = 0x55;
            mbr[511] = 0xAA;
        }

        // FAT32 BPB at LBA 63.
        {
            let bpb = &mut disk.sectors[part_lba];
            bpb[0] = 0xEB;
            bpb[1] = 0x58;
            bpb[2] = 0x90;
            write_u16(bpb, 11, SECTOR_SIZE as u16);
            bpb[13] = spc as u8;
            write_u16(bpb, 14, reserved as u16);
            bpb[16] = num_fats as u8;
            write_u32(bpb, 32, total_part_sectors as u32);
            write_u32(bpb, 36, fat_sectors as u32);
            write_u32(bpb, 44, 2);
            bpb[66] = 0x29;
            bpb[71..82].copy_from_slice(b"VVFAT32    ");
            bpb[510] = 0x55;
            bpb[511] = 0xAA;
        }

        let fat_lba = part_lba + reserved;
        let data_lba = fat_lba + num_fats * fat_sectors;
        let set_fat32 = |d: &mut MemDisk, cluster: u32, val: u32| {
            d.write_bytes(fat_lba, (cluster as usize) * 4, &val.to_le_bytes());
        };
        let cluster_lba = |cluster: u32| data_lba + ((cluster as usize) - 2) * spc;

        set_fat32(&mut disk, 0, 0x0FFF_FFF8);
        set_fat32(&mut disk, 1, 0x0FFF_FFFF);
        set_fat32(&mut disk, 2, 0x0FFF_FFFF);
        // Exact 2-cluster (1024-byte) file across clusters 3 -> 4.
        set_fat32(&mut disk, 3, 4);
        set_fat32(&mut disk, 4, 0x0FFF_FFFF);

        let exact_payload: Vec<u8> = (0..1024usize).map(|i| (i & 0xFF) as u8).collect();
        disk.write_bytes(cluster_lba(3), 0, &exact_payload[0..512]);
        disk.write_bytes(cluster_lba(4), 0, &exact_payload[512..1024]);

        // Prepend an LFN entry with a mismatched checksum; parser must fall back to 8.3 name.
        let mut root_entries = make_lfn_entries("wrong-name.bin", b"OTHER   BIN");
        root_entries.push(make_83_entry(
            b"EXACT   BIN",
            0x20,
            3,
            exact_payload.len() as u32,
        ));
        write_dir_entries(&mut disk, cluster_lba(2), &root_entries);

        let vol = FatVolume::mount(&mut disk).expect("mount MBR FAT32");
        assert_eq!(vol.kind(), FatKind::Fat32);
        assert_eq!(vol.partition_lba(), 63);
        assert_eq!(vol.label(), "VVFAT32");

        let mut names = Vec::new();
        assert_eq!(
            vol.list_dir(&mut disk, "/", |e| names.push(String::from(e.name_str())))
                .expect("list root"),
            1
        );
        assert_eq!(names, vec!["EXACT.BIN"]);

        let mut out = vec![0u8; 1024];
        assert_eq!(
            vol.read_file(&mut disk, "/exact.bin", &mut out)
                .expect("read exact boundary file"),
            1024
        );
        assert_eq!(out, exact_payload);
    }
}
