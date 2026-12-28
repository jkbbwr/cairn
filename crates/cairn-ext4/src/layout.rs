//! On-disk Linux `ext4` data structures, constants, and little-endian codecs.
//!
//! Covers:
//! - Superblock (byte offset 1024, 1024 bytes)
//! - Block Group Descriptor Table (32-byte and 64-byte descriptors)
//! - Inodes (128-byte rev0 / 256-byte ext4 inodes)
//! - Ext4 extent trees (`eh_magic = 0xF30A`, leaf & index nodes)
//! - Linear directory entries (`ext4_dir_entry_2`)

use cairn_abi::errno;

/// Ext2/3/4 superblock magic (`s_magic` at offset 56).
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;
/// Byte offset of the primary superblock on disk.
pub const EXT4_SUPER_OFFSET: usize = 1024;
/// Byte length of the superblock structure.
pub const EXT4_SUPER_SIZE: usize = 1024;
/// First LBA of the superblock (byte offset 1024 / 512).
pub const EXT4_SUPER_LBA: u64 = 2;

/// Root directory inode number (1-indexed).
pub const EXT4_ROOT_INO: u32 = 2;
/// First non-reserved inode number for dynamic rev filesystems.
pub const EXT4_FIRST_INO: u32 = 11;

/// Default formatted block size (4 KiB).
pub const EXT4_DEFAULT_BLOCK_SIZE: usize = 4096;
/// `s_log_block_size` for 4 KiB blocks (`1024 << 2`).
pub const EXT4_LOG_BLOCK_SIZE_4K: u32 = 2;
/// Default formatted inode size (256 bytes).
pub const EXT4_INODE_SIZE: u16 = 256;
/// Standard 32-bit block group descriptor size.
pub const EXT4_DESC_SIZE_32: u16 = 32;
/// 64-bit block group descriptor size.
pub const EXT4_DESC_SIZE_64: u16 = 64;
/// Default blocks per block group for 4 KiB blocks (32768 bits = 1 bitmap block).
pub const EXT4_BLOCKS_PER_GROUP_4K: u32 = 32768;

/// Filesystem cleanly unmounted (`s_state`).
pub const EXT4_VALID_FS: u16 = 0x0001;
/// Continue on errors (`s_errors`).
pub const EXT4_ERRORS_CONTINUE: u16 = 0x0001;
/// Dynamic revision (`s_rev_level`).
pub const EXT4_DYNAMIC_REV: u32 = 1;

// Incompatible feature flags (`s_feature_incompat`).
pub const EXT4_FEATURE_INCOMPAT_COMPRESSION: u32 = 0x0001;
pub const EXT4_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
pub const EXT4_FEATURE_INCOMPAT_RECOVER: u32 = 0x0004;
pub const EXT4_FEATURE_INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
pub const EXT4_FEATURE_INCOMPAT_META_BG: u32 = 0x0010;
pub const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
pub const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
pub const EXT4_FEATURE_INCOMPAT_MMP: u32 = 0x0100;
pub const EXT4_FEATURE_INCOMPAT_FLEX_BG: u32 = 0x0200;
pub const EXT4_FEATURE_INCOMPAT_EA_INODE: u32 = 0x0400;
pub const EXT4_FEATURE_INCOMPAT_DIRDATA: u32 = 0x1000;
pub const EXT4_FEATURE_INCOMPAT_CSUM_SEED: u32 = 0x2000;
pub const EXT4_FEATURE_INCOMPAT_LARGEDIR: u32 = 0x4000;
pub const EXT4_FEATURE_INCOMPAT_INLINE_DATA: u32 = 0x8000;
pub const EXT4_FEATURE_INCOMPAT_ENCRYPT: u32 = 0x0001_0000;
pub const EXT4_FEATURE_INCOMPAT_CASEFOLD: u32 = 0x0002_0000;

/// Bitmask of `s_feature_incompat` flags supported by Cairn's ext4 driver.
pub const EXT4_FEATURE_INCOMPAT_SUPPORTED: u32 = EXT4_FEATURE_INCOMPAT_FILETYPE
    | EXT4_FEATURE_INCOMPAT_EXTENTS
    | EXT4_FEATURE_INCOMPAT_64BIT
    | EXT4_FEATURE_INCOMPAT_FLEX_BG;

/// Bitmask of explicitly unsupported incompatible feature flags that would corrupt
/// or misinterpret foreign Linux volumes if mounted.
pub const EXT4_FEATURE_INCOMPAT_UNSUPPORTED: u32 = EXT4_FEATURE_INCOMPAT_COMPRESSION
    | EXT4_FEATURE_INCOMPAT_JOURNAL_DEV
    | EXT4_FEATURE_INCOMPAT_META_BG
    | EXT4_FEATURE_INCOMPAT_INLINE_DATA
    | EXT4_FEATURE_INCOMPAT_ENCRYPT
    | EXT4_FEATURE_INCOMPAT_CASEFOLD;

// Read-only compatible feature flags (`s_feature_ro_compat`).
pub const EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
pub const EXT4_FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;
pub const EXT4_FEATURE_RO_COMPAT_HUGE_FILE: u32 = 0x0008;
pub const EXT4_FEATURE_RO_COMPAT_GDT_CSUM: u32 = 0x0010;
pub const EXT4_FEATURE_RO_COMPAT_DIR_NLINK: u32 = 0x0020;
pub const EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
pub const EXT4_FEATURE_RO_COMPAT_QUOTA: u32 = 0x0100;
pub const EXT4_FEATURE_RO_COMPAT_BIGALLOC: u32 = 0x0200;
pub const EXT4_FEATURE_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
pub const EXT4_FEATURE_RO_COMPAT_READONLY: u32 = 0x1000;
pub const EXT4_FEATURE_RO_COMPAT_VERITY: u32 = 0x8000;

/// Bitmask of `s_feature_ro_compat` flags safely maintained by Cairn's read-write ext4 driver.
pub const EXT4_FEATURE_RO_COMPAT_SUPPORTED: u32 =
    EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER | EXT4_FEATURE_RO_COMPAT_LARGE_FILE;

// Inode mode type bits (`i_mode & S_IFMT`).
pub const S_IFMT: u16 = 0xF000;
pub const S_IFDIR: u16 = 0x4000;
pub const S_IFREG: u16 = 0x8000;
pub const S_IFLNK: u16 = 0xA000;

/// Default permissions for directories (`0o755`).
pub const DEFAULT_DIR_PERM: u16 = 0o755;
/// Default permissions for regular files (`0o644`).
pub const DEFAULT_FILE_PERM: u16 = 0o644;
/// Default permissions for symbolic links (`0o777`).
pub const DEFAULT_SYMLINK_PERM: u16 = 0o777;

/// Inode uses ext4 extent trees (`i_flags`).
pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;

/// Maximum target length stored inline inside `i_block[60]` for fast symlinks.
pub const EXT4_FAST_SYMLINK_MAX: usize = 60;

/// Ext4 extent tree header magic (`eh_magic`).
pub const EXT4_EXT_MAGIC: u16 = 0xF30A;
/// Size in bytes of `ExtentHeader`, `ExtentLeaf`, and `ExtentIdx`.
pub const EXT4_EXT_ENTRY_SIZE: usize = 12;
/// Maximum inline extent entries inside `i_block[60]` (`(60 - 12) / 12 = 4`).
pub const EXT4_INLINE_EXTENT_MAX: u16 = 4;
/// Maximum initialized extent length in blocks (`<= 32768`).
pub const EXT4_MAX_INIT_EXTENT_LEN: u16 = 32768;

// Directory entry `file_type` constants (`ext4_dir_entry_2`).
pub const EXT4_FT_UNKNOWN: u8 = 0;
pub const EXT4_FT_REG_FILE: u8 = 1;
pub const EXT4_FT_DIR: u8 = 2;
pub const EXT4_FT_SYMLINK: u8 = 7;

/// Minimum directory entry header size (`inode` + `rec_len` + `name_len` + `file_type`).
pub const EXT4_DIR_ENTRY_HEADER_SIZE: usize = 8;
/// Maximum directory entry filename length.
pub const EXT4_NAME_MAX: usize = 255;

#[inline]
pub fn read_le16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
pub fn read_le32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
pub fn write_le16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

#[inline]
pub fn write_le32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

/// Computes the 4-byte aligned minimum `rec_len` for a directory entry of `name_len` bytes.
#[inline]
pub const fn dir_entry_min_len(name_len: usize) -> usize {
    (EXT4_DIR_ENTRY_HEADER_SIZE + name_len + 3) & !3
}

/// Parsed Linux `ext4` superblock.
#[derive(Clone, Debug)]
pub struct Superblock {
    pub inodes_count: u32,
    pub blocks_count: u64,
    pub r_blocks_count: u64,
    pub free_blocks_count: u64,
    pub free_inodes_count: u32,
    pub first_data_block: u32,
    pub log_block_size: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub magic: u16,
    pub state: u16,
    pub rev_level: u32,
    pub first_ino: u32,
    pub inode_size: u16,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub volume_name: [u8; 16],
    pub desc_size: u16,
    /// Raw 1024-byte superblock image preserved so untouched fields survive updates.
    pub raw: [u8; EXT4_SUPER_SIZE],
}

impl Superblock {
    /// Parses and validates a 1024-byte superblock image.
    pub fn from_bytes(raw: &[u8; EXT4_SUPER_SIZE]) -> Result<Self, i64> {
        let magic = read_le16(raw, 56);
        if magic != EXT4_SUPER_MAGIC {
            return Err(errno::ERR_INVAL);
        }

        let log_block_size = read_le32(raw, 24);
        if log_block_size > 2 {
            // Only 1024, 2048, and 4096 byte blocks are supported.
            return Err(errno::ERR_INVAL);
        }

        let inodes_count = read_le32(raw, 0);
        let blocks_count_lo = read_le32(raw, 4);
        let r_blocks_count_lo = read_le32(raw, 8);
        let free_blocks_count_lo = read_le32(raw, 12);
        let free_inodes_count = read_le32(raw, 16);
        let first_data_block = read_le32(raw, 20);
        let blocks_per_group = read_le32(raw, 32);
        let inodes_per_group = read_le32(raw, 40);
        let state = read_le16(raw, 58);
        let rev_level = read_le32(raw, 76);

        let first_ino = if rev_level == 0 {
            EXT4_FIRST_INO
        } else {
            read_le32(raw, 84).max(EXT4_FIRST_INO)
        };
        let inode_size = if rev_level == 0 {
            128
        } else {
            let sz = read_le16(raw, 88);
            if sz < 128 { 128 } else { sz }
        };

        let feature_compat = read_le32(raw, 92);
        let feature_incompat = read_le32(raw, 96);
        let feature_ro_compat = read_le32(raw, 100);

        let mut volume_name = [0u8; 16];
        volume_name.copy_from_slice(&raw[120..136]);

        let is_64bit = (feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0;
        let raw_desc_size = read_le16(raw, 254);
        let desc_size = if is_64bit && raw_desc_size >= EXT4_DESC_SIZE_64 {
            raw_desc_size
        } else {
            EXT4_DESC_SIZE_32
        };

        let blocks_count = if is_64bit {
            ((read_le32(raw, 336) as u64) << 32) | (blocks_count_lo as u64)
        } else {
            blocks_count_lo as u64
        };
        let r_blocks_count = if is_64bit {
            ((read_le32(raw, 340) as u64) << 32) | (r_blocks_count_lo as u64)
        } else {
            r_blocks_count_lo as u64
        };
        let free_blocks_count = if is_64bit {
            ((read_le32(raw, 344) as u64) << 32) | (free_blocks_count_lo as u64)
        } else {
            free_blocks_count_lo as u64
        };

        if blocks_count == 0
            || inodes_count < EXT4_ROOT_INO
            || blocks_per_group == 0
            || inodes_per_group == 0
        {
            return Err(errno::ERR_INVAL);
        }

        let block_size = 1024usize << log_block_size;
        if (inode_size as usize) > block_size || !inode_size.is_power_of_two() {
            return Err(errno::ERR_INVAL);
        }
        let max_bitmap_bits = block_size * 8;
        if (blocks_per_group as usize) > max_bitmap_bits
            || (inodes_per_group as usize) > max_bitmap_bits
        {
            return Err(errno::ERR_INVAL);
        }
        if (desc_size as usize) > block_size || !desc_size.is_power_of_two() {
            return Err(errno::ERR_INVAL);
        }

        Ok(Self {
            inodes_count,
            blocks_count,
            r_blocks_count,
            free_blocks_count,
            free_inodes_count,
            first_data_block,
            log_block_size,
            blocks_per_group,
            inodes_per_group,
            magic,
            state,
            rev_level,
            first_ino,
            inode_size,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            volume_name,
            desc_size,
            raw: *raw,
        })
    }

    /// Serializes current fields back into a 1024-byte superblock image.
    pub fn to_bytes(&self) -> [u8; EXT4_SUPER_SIZE] {
        let mut buf = self.raw;
        write_le32(&mut buf, 0, self.inodes_count);
        write_le32(&mut buf, 4, self.blocks_count as u32);
        write_le32(&mut buf, 8, self.r_blocks_count as u32);
        write_le32(&mut buf, 12, self.free_blocks_count as u32);
        write_le32(&mut buf, 16, self.free_inodes_count);
        write_le32(&mut buf, 20, self.first_data_block);
        write_le32(&mut buf, 24, self.log_block_size);
        if (self.feature_ro_compat & EXT4_FEATURE_RO_COMPAT_BIGALLOC) == 0 {
            write_le32(&mut buf, 28, self.log_block_size); // s_log_cluster_size
        }
        write_le32(&mut buf, 32, self.blocks_per_group);
        if (self.feature_ro_compat & EXT4_FEATURE_RO_COMPAT_BIGALLOC) == 0 {
            write_le32(&mut buf, 36, self.blocks_per_group); // s_clusters_per_group
        }
        write_le32(&mut buf, 40, self.inodes_per_group);
        write_le16(&mut buf, 56, self.magic);
        write_le16(&mut buf, 58, self.state);
        write_le16(&mut buf, 60, EXT4_ERRORS_CONTINUE);
        write_le32(&mut buf, 76, self.rev_level);
        write_le32(&mut buf, 84, self.first_ino);
        write_le16(&mut buf, 88, self.inode_size);
        write_le32(&mut buf, 92, self.feature_compat);
        write_le32(&mut buf, 96, self.feature_incompat);
        write_le32(&mut buf, 100, self.feature_ro_compat);
        buf[120..136].copy_from_slice(&self.volume_name);
        write_le16(&mut buf, 254, self.desc_size);

        if (self.feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0 {
            write_le32(&mut buf, 336, (self.blocks_count >> 32) as u32);
            write_le32(&mut buf, 340, (self.r_blocks_count >> 32) as u32);
            write_le32(&mut buf, 344, (self.free_blocks_count >> 32) as u32);
        }
        buf
    }

    #[inline]
    pub fn block_size(&self) -> usize {
        1024usize << self.log_block_size
    }

    #[inline]
    pub fn sectors_per_block(&self) -> u64 {
        (self.block_size() / 512) as u64
    }

    #[inline]
    pub fn group_count(&self) -> u32 {
        let data_blocks = self.blocks_count.saturating_sub(self.first_data_block as u64);
        data_blocks.div_ceil(self.blocks_per_group as u64) as u32
    }

    #[inline]
    pub fn bgdt_start_block(&self) -> u64 {
        (self.first_data_block as u64) + 1
    }

    #[inline]
    pub fn is_64bit(&self) -> bool {
        (self.feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0
            && self.desc_size >= EXT4_DESC_SIZE_64
    }

    /// Returns the number of blocks belonging to block group `group`.
    pub fn blocks_in_group(&self, group: u32) -> u32 {
        let start = (self.first_data_block as u64)
            + (group as u64) * (self.blocks_per_group as u64);
        let rem = self.blocks_count.saturating_sub(start);
        rem.min(self.blocks_per_group as u64) as u32
    }

    /// Validates that `s_feature_incompat` and `s_feature_ro_compat` contain only flags
    /// safely supported by Cairn's read-write ext4 driver.
    ///
    /// Rejects unsupported incompatible features (`COMPRESSION`, `JOURNAL_DEV`, `META_BG`,
    /// `INLINE_DATA`, `ENCRYPT`, `CASEFOLD`, etc.) and unsupported read-only compatible
    /// features (`METADATA_CSUM`, `GDT_CSUM`, `BIGALLOC`, `HUGE_FILE`, `QUOTA`, `VERITY`,
    /// etc.) with `errno::ERR_NOSYS`.
    pub fn validate_supported_features(&self) -> Result<(), i64> {
        if (self.feature_incompat & !EXT4_FEATURE_INCOMPAT_SUPPORTED) != 0 {
            return Err(errno::ERR_NOSYS);
        }
        if (self.feature_ro_compat & !EXT4_FEATURE_RO_COMPAT_SUPPORTED) != 0 {
            return Err(errno::ERR_NOSYS);
        }
        Ok(())
    }

    /// Decodes the NUL-terminated volume label.
    pub fn label_str(&self) -> &str {
        let end = self
            .volume_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.volume_name.len());
        core::str::from_utf8(&self.volume_name[..end]).unwrap_or("")
    }
}

/// Block Group Descriptor (supports both 32-byte and 64-byte descriptors).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockGroupDesc {
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub free_blocks_count: u32,
    pub free_inodes_count: u32,
    pub used_dirs_count: u32,
    pub flags: u16,
}

impl BlockGroupDesc {
    /// Decodes a block group descriptor from `buf[..desc_size]`.
    pub fn from_bytes(buf: &[u8], is_64bit: bool) -> Self {
        let bb_lo = read_le32(buf, 0) as u64;
        let ib_lo = read_le32(buf, 4) as u64;
        let it_lo = read_le32(buf, 8) as u64;
        let fb_lo = read_le16(buf, 12) as u32;
        let fi_lo = read_le16(buf, 14) as u32;
        let ud_lo = read_le16(buf, 16) as u32;
        let flags = read_le16(buf, 18);

        if is_64bit && buf.len() >= 64 {
            let bb_hi = read_le32(buf, 32) as u64;
            let ib_hi = read_le32(buf, 36) as u64;
            let it_hi = read_le32(buf, 40) as u64;
            let fb_hi = read_le16(buf, 44) as u32;
            let fi_hi = read_le16(buf, 46) as u32;
            let ud_hi = read_le16(buf, 48) as u32;
            Self {
                block_bitmap: (bb_hi << 32) | bb_lo,
                inode_bitmap: (ib_hi << 32) | ib_lo,
                inode_table: (it_hi << 32) | it_lo,
                free_blocks_count: (fb_hi << 16) | fb_lo,
                free_inodes_count: (fi_hi << 16) | fi_lo,
                used_dirs_count: (ud_hi << 16) | ud_lo,
                flags,
            }
        } else {
            Self {
                block_bitmap: bb_lo,
                inode_bitmap: ib_lo,
                inode_table: it_lo,
                free_blocks_count: fb_lo,
                free_inodes_count: fi_lo,
                used_dirs_count: ud_lo,
                flags,
            }
        }
    }

    /// Writes this descriptor into `buf[..desc_size]`.
    pub fn write_to(&self, buf: &mut [u8], is_64bit: bool) {
        write_le32(buf, 0, self.block_bitmap as u32);
        write_le32(buf, 4, self.inode_bitmap as u32);
        write_le32(buf, 8, self.inode_table as u32);
        write_le16(buf, 12, self.free_blocks_count as u16);
        write_le16(buf, 14, self.free_inodes_count as u16);
        write_le16(buf, 16, self.used_dirs_count as u16);
        write_le16(buf, 18, self.flags);

        if is_64bit && buf.len() >= 64 {
            write_le32(buf, 32, (self.block_bitmap >> 32) as u32);
            write_le32(buf, 36, (self.inode_bitmap >> 32) as u32);
            write_le32(buf, 40, (self.inode_table >> 32) as u32);
            write_le16(buf, 44, (self.free_blocks_count >> 16) as u16);
            write_le16(buf, 46, (self.free_inodes_count >> 16) as u16);
            write_le16(buf, 48, (self.used_dirs_count >> 16) as u16);
        }
    }
}

/// On-disk ext4 inode (supports 128-byte and 256-byte on-disk layouts).
#[derive(Clone, Copy, Debug)]
pub struct Inode {
    pub mode: u16,
    pub uid: u16,
    pub size_lo: u32,
    pub atime: u32,
    pub ctime: u32,
    pub mtime: u32,
    pub dtime: u32,
    pub gid: u16,
    pub links_count: u16,
    /// Number of 512-byte sectors allocated for this inode (data + extent tree blocks).
    pub blocks_lo: u32,
    pub flags: u32,
    /// Inline block pointers (60 bytes): extent tree root, classic direct/indirect pointers,
    /// or inline fast symlink target bytes.
    pub block: [u8; 60],
    pub size_high: u32,
    pub extra_isize: u16,
}

impl Default for Inode {
    fn default() -> Self {
        Self {
            mode: 0,
            uid: 0,
            size_lo: 0,
            atime: 0,
            ctime: 0,
            mtime: 0,
            dtime: 0,
            gid: 0,
            links_count: 0,
            blocks_lo: 0,
            flags: 0,
            block: [0u8; 60],
            size_high: 0,
            extra_isize: 32,
        }
    }
}

impl Inode {
    /// Parses an inode from a slice of at least 128 bytes.
    pub fn from_bytes(buf: &[u8]) -> Self {
        let mut block = [0u8; 60];
        block.copy_from_slice(&buf[40..100]);
        let extra_isize = if buf.len() >= 130 {
            read_le16(buf, 128)
        } else {
            0
        };
        Self {
            mode: read_le16(buf, 0),
            uid: read_le16(buf, 2),
            size_lo: read_le32(buf, 4),
            atime: read_le32(buf, 8),
            ctime: read_le32(buf, 12),
            mtime: read_le32(buf, 16),
            dtime: read_le32(buf, 20),
            gid: read_le16(buf, 24),
            links_count: read_le16(buf, 26),
            blocks_lo: read_le32(buf, 28),
            flags: read_le32(buf, 32),
            block,
            size_high: read_le32(buf, 108),
            extra_isize,
        }
    }

    /// Writes this inode into `buf[..inode_size]`.
    pub fn write_to(&self, buf: &mut [u8]) {
        write_le16(buf, 0, self.mode);
        write_le16(buf, 2, self.uid);
        write_le32(buf, 4, self.size_lo);
        write_le32(buf, 8, self.atime);
        write_le32(buf, 12, self.ctime);
        write_le32(buf, 16, self.mtime);
        write_le32(buf, 20, self.dtime);
        write_le16(buf, 24, self.gid);
        write_le16(buf, 26, self.links_count);
        write_le32(buf, 28, self.blocks_lo);
        write_le32(buf, 32, self.flags);
        buf[40..100].copy_from_slice(&self.block);
        write_le32(buf, 108, self.size_high);
        if buf.len() >= 130 {
            write_le16(buf, 128, self.extra_isize);
        }
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    #[inline]
    pub fn is_reg(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    #[inline]
    pub fn has_extents(&self) -> bool {
        (self.flags & EXT4_EXTENTS_FL) != 0
    }

    #[inline]
    pub fn is_fast_symlink(&self) -> bool {
        self.is_symlink() && self.blocks_lo == 0 && (self.size_lo as usize) <= EXT4_FAST_SYMLINK_MAX
    }

    #[inline]
    pub fn size(&self) -> u64 {
        if self.is_reg() {
            ((self.size_high as u64) << 32) | (self.size_lo as u64)
        } else {
            self.size_lo as u64
        }
    }

    #[inline]
    pub fn set_size(&mut self, sz: u64) {
        self.size_lo = sz as u32;
        if self.is_reg() {
            self.size_high = (sz >> 32) as u32;
        } else {
            self.size_high = 0;
        }
    }

    /// Initializes `i_block` with an empty depth-0 ext4 extent tree header.
    pub fn init_empty_extent_tree(&mut self) {
        self.block.fill(0);
        self.flags |= EXT4_EXTENTS_FL;
        let hdr = ExtentHeader {
            magic: EXT4_EXT_MAGIC,
            entries: 0,
            max: EXT4_INLINE_EXTENT_MAX,
            depth: 0,
            generation: 0,
        };
        hdr.write_to(&mut self.block[..EXT4_EXT_ENTRY_SIZE]);
    }

    /// Returns the classic `i_block[idx]` 32-bit block pointer (`idx` in `0..15`).
    #[inline]
    pub fn direct_ptr(&self, idx: usize) -> u32 {
        read_le32(&self.block, idx * 4)
    }

    /// Returns the directory `file_type` byte corresponding to this inode's mode.
    #[inline]
    pub fn dir_file_type(&self) -> u8 {
        match self.mode & S_IFMT {
            S_IFREG => EXT4_FT_REG_FILE,
            S_IFDIR => EXT4_FT_DIR,
            S_IFLNK => EXT4_FT_SYMLINK,
            _ => EXT4_FT_UNKNOWN,
        }
    }
}

/// Ext4 extent tree node header (`ext4_extent_header`, 12 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentHeader {
    pub magic: u16,
    pub entries: u16,
    pub max: u16,
    pub depth: u16,
    pub generation: u32,
}

impl ExtentHeader {
    pub fn from_bytes(buf: &[u8]) -> Result<Self, i64> {
        if buf.len() < EXT4_EXT_ENTRY_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let magic = read_le16(buf, 0);
        if magic != EXT4_EXT_MAGIC {
            return Err(errno::ERR_INVAL);
        }
        let entries = read_le16(buf, 2);
        let max = read_le16(buf, 4);
        let depth = read_le16(buf, 6);
        let generation = read_le32(buf, 8);
        let max_cap = (buf.len() - EXT4_EXT_ENTRY_SIZE) / EXT4_EXT_ENTRY_SIZE;
        if (max as usize) > max_cap || entries > max {
            return Err(errno::ERR_INVAL);
        }
        Ok(Self {
            magic,
            entries,
            max,
            depth,
            generation,
        })
    }

    pub fn write_to(&self, buf: &mut [u8]) {
        write_le16(buf, 0, self.magic);
        write_le16(buf, 2, self.entries);
        write_le16(buf, 4, self.max);
        write_le16(buf, 6, self.depth);
        write_le32(buf, 8, self.generation);
    }
}

/// Ext4 extent leaf entry (`ext4_extent`, 12 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentLeaf {
    pub ee_block: u32,
    pub ee_len: u16,
    pub ee_start_hi: u16,
    pub ee_start_lo: u32,
}

impl ExtentLeaf {
    pub fn new(logical_block: u32, len: u16, start_phys: u64) -> Self {
        Self {
            ee_block: logical_block,
            ee_len: len,
            ee_start_hi: (start_phys >> 32) as u16,
            ee_start_lo: start_phys as u32,
        }
    }

    pub fn new_unwritten(logical_block: u32, len: u16, start_phys: u64) -> Self {
        Self {
            ee_block: logical_block,
            ee_len: len + EXT4_MAX_INIT_EXTENT_LEN,
            ee_start_hi: (start_phys >> 32) as u16,
            ee_start_lo: start_phys as u32,
        }
    }

    pub fn from_bytes(buf: &[u8]) -> Self {
        Self {
            ee_block: read_le32(buf, 0),
            ee_len: read_le16(buf, 4),
            ee_start_hi: read_le16(buf, 6),
            ee_start_lo: read_le32(buf, 8),
        }
    }

    pub fn write_to(&self, buf: &mut [u8]) {
        write_le32(buf, 0, self.ee_block);
        write_le16(buf, 4, self.ee_len);
        write_le16(buf, 6, self.ee_start_hi);
        write_le32(buf, 8, self.ee_start_lo);
    }

    #[inline]
    pub fn start_phys(&self) -> u64 {
        ((self.ee_start_hi as u64) << 32) | (self.ee_start_lo as u64)
    }

    /// True if this extent is marked unwritten/preallocated (`ee_len > 32768`).
    #[inline]
    pub fn is_unwritten(&self) -> bool {
        self.ee_len > EXT4_MAX_INIT_EXTENT_LEN
    }

    /// Logical block length covered by this extent.
    #[inline]
    pub fn block_len(&self) -> u32 {
        if self.ee_len > EXT4_MAX_INIT_EXTENT_LEN {
            (self.ee_len - EXT4_MAX_INIT_EXTENT_LEN) as u32
        } else {
            self.ee_len as u32
        }
    }
}

/// Ext4 extent internal index entry (`ext4_extent_idx`, 12 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentIdx {
    pub ei_block: u32,
    pub ei_leaf_lo: u32,
    pub ei_leaf_hi: u16,
}

impl ExtentIdx {
    pub fn new(logical_block: u32, leaf_phys: u64) -> Self {
        Self {
            ei_block: logical_block,
            ei_leaf_lo: leaf_phys as u32,
            ei_leaf_hi: (leaf_phys >> 32) as u16,
        }
    }

    pub fn from_bytes(buf: &[u8]) -> Self {
        Self {
            ei_block: read_le32(buf, 0),
            ei_leaf_lo: read_le32(buf, 4),
            ei_leaf_hi: read_le16(buf, 8),
        }
    }

    pub fn write_to(&self, buf: &mut [u8]) {
        write_le32(buf, 0, self.ei_block);
        write_le32(buf, 4, self.ei_leaf_lo);
        write_le16(buf, 8, self.ei_leaf_hi);
        write_le16(buf, 10, 0);
    }

    #[inline]
    pub fn leaf_phys(&self) -> u64 {
        ((self.ei_leaf_hi as u64) << 32) | (self.ei_leaf_lo as u64)
    }
}
