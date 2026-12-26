//! Read/write Linux-interop `ext4` filesystem implementation over [`cairn_fs::BlockDevice`].

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::errno;
use cairn_fs::{BlockDevice, SECTOR_SIZE};

use crate::layout::{
    BlockGroupDesc, DEFAULT_DIR_PERM, DEFAULT_FILE_PERM, DEFAULT_SYMLINK_PERM,
    EXT4_BLOCKS_PER_GROUP_4K, EXT4_DEFAULT_BLOCK_SIZE, EXT4_DESC_SIZE_32,
    EXT4_DIR_ENTRY_HEADER_SIZE, EXT4_DYNAMIC_REV, EXT4_EXTENTS_FL, EXT4_EXT_ENTRY_SIZE,
    EXT4_EXT_MAGIC, EXT4_FAST_SYMLINK_MAX, EXT4_FEATURE_INCOMPAT_EXTENTS,
    EXT4_FEATURE_INCOMPAT_FILETYPE, EXT4_FEATURE_RO_COMPAT_LARGE_FILE, EXT4_FIRST_INO,
    EXT4_FT_DIR, EXT4_FT_REG_FILE, EXT4_FT_SYMLINK, EXT4_FT_UNKNOWN, EXT4_INLINE_EXTENT_MAX,
    EXT4_INODE_SIZE, EXT4_LOG_BLOCK_SIZE_4K, EXT4_MAX_INIT_EXTENT_LEN, EXT4_NAME_MAX,
    EXT4_ROOT_INO, EXT4_SUPER_LBA, EXT4_SUPER_MAGIC, EXT4_SUPER_SIZE, EXT4_VALID_FS,
    ExtentHeader, ExtentIdx, ExtentLeaf, Inode, S_IFDIR, S_IFLNK, S_IFREG, Superblock,
    dir_entry_min_len, read_le16, read_le32, write_le16, write_le32,
};

/// Maximum symlink indirection depth during path traversal.
const MAX_SYMLINK_DEPTH: usize = 8;

/// Metadata summary for an `ext4` inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ext4Stat {
    pub ino: u32,
    pub mode: u16,
    pub size: u64,
    pub links: u16,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// Directory entry returned by [`Ext4Volume::list_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ext4DirEntry {
    pub ino: u32,
    pub name: String,
    pub file_type: u8,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// Mounted read/write Linux `ext4` filesystem over a [`BlockDevice`].
pub struct Ext4Volume<B: BlockDevice> {
    blk: B,
    sb: Superblock,
    groups: Vec<BlockGroupDesc>,
    label: String,
}

impl<B: BlockDevice> Ext4Volume<B> {
    /// Formats a clean 4 KiB-block Linux `ext4` filesystem across `blk.sector_count()`,
    /// flushes all metadata, and returns the mounted volume.
    pub fn format(mut blk: B, label: &str) -> Result<Self, i64> {
        let block_size = EXT4_DEFAULT_BLOCK_SIZE;
        let sectors_per_block = (block_size / SECTOR_SIZE) as u64;
        let mut total_blocks = blk.sector_count() / sectors_per_block;

        // Need enough blocks for group 0 metadata + root directory block.
        if total_blocks < 32 {
            return Err(errno::ERR_INVAL);
        }

        let blocks_per_group = EXT4_BLOCKS_PER_GROUP_4K;
        let mut group_count = total_blocks.div_ceil(blocks_per_group as u64) as u32;

        // Avoid a tiny trailing group that cannot hold its own metadata.
        if group_count > 1 {
            let rem = total_blocks - ((group_count - 1) as u64) * (blocks_per_group as u64);
            if rem < 16 {
                group_count -= 1;
                total_blocks = (group_count as u64) * (blocks_per_group as u64);
            }
        }

        let bgdt_bytes = (group_count as usize) * (EXT4_DESC_SIZE_32 as usize);
        let bgdt_blocks = bgdt_bytes.div_ceil(block_size) as u64;

        let last_group_blocks =
            total_blocks - ((group_count - 1) as u64) * (blocks_per_group as u64);
        let min_group_blocks = if group_count == 1 {
            total_blocks
        } else {
            last_group_blocks.min(blocks_per_group as u64)
        };

        // 16 inodes per 4 KiB block (256-byte inodes).
        let inodes_per_block = (block_size / (EXT4_INODE_SIZE as usize)) as u64;
        let max_itable_blocks = min_group_blocks.saturating_sub(8 + bgdt_blocks) / 4;
        if max_itable_blocks == 0 {
            return Err(errno::ERR_INVAL);
        }
        let desired_inodes = ((blocks_per_group as u64).min(total_blocks) / 4).clamp(64, 8192);
        let itable_blocks = (desired_inodes / inodes_per_block)
            .min(max_itable_blocks)
            .max(1);
        let inodes_per_group = (itable_blocks * inodes_per_block) as u32;
        let total_inodes = inodes_per_group
            .checked_mul(group_count)
            .ok_or(errno::ERR_OVERFLOW)?;

        // Prepare block group descriptors and initialize bitmaps + inode tables.
        let mut groups = Vec::with_capacity(group_count as usize);
        let mut total_free_blocks: u64 = 0;
        let mut root_dir_block: u64 = 0;

        let zero_block = vec![0u8; block_size];

        // Zero block 0 (boot area + superblock block) and BGDT blocks.
        write_block_raw(&mut blk, block_size, 0, &zero_block)?;
        for b in 0..bgdt_blocks {
            write_block_raw(&mut blk, block_size, 1 + b, &zero_block)?;
        }

        for g in 0..group_count {
            let g_start = (g as u64) * (blocks_per_group as u64);
            let g_blocks = if g + 1 == group_count {
                (total_blocks - g_start) as u32
            } else {
                blocks_per_group
            };

            let (bb_blk, ib_blk, it_blk, used_in_group) = if g == 0 {
                // Block 0: superblock, Blocks 1..1+bgdt_blocks: BGDT.
                let bb = 1 + bgdt_blocks;
                let ib = bb + 1;
                let it = ib + 1;
                let meta_end = it + itable_blocks;
                // Reserve one data block for the root directory inode (ino 2).
                root_dir_block = meta_end;
                (bb, ib, it, (meta_end + 1) as u32)
            } else {
                let bb = g_start;
                let ib = g_start + 1;
                let it = g_start + 2;
                let used = (2 + itable_blocks) as u32;
                (bb, ib, it, used)
            };

            if used_in_group > g_blocks {
                return Err(errno::ERR_INVAL);
            }

            // Build block bitmap: mark metadata blocks (and root dir block in group 0)
            // plus padding bits beyond `g_blocks` up to `block_size * 8` as allocated.
            let mut bbm = vec![0u8; block_size];
            for bit in 0..used_in_group {
                bitmap_set(&mut bbm, bit as usize);
            }
            for bit in (g_blocks as usize)..(block_size * 8) {
                bitmap_set(&mut bbm, bit);
            }
            write_block_raw(&mut blk, block_size, bb_blk, &bbm)?;

            // Build inode bitmap: reserve inodes 1..=10 in group 0, and mark padding bits
            // beyond `inodes_per_group` as allocated.
            let mut ibm = vec![0u8; block_size];
            let used_inodes = if g == 0 {
                let reserved = (EXT4_FIRST_INO - 1) as usize; // 10 reserved inodes (1..=10)
                for bit in 0..reserved {
                    bitmap_set(&mut ibm, bit);
                }
                reserved as u32
            } else {
                0
            };
            for bit in (inodes_per_group as usize)..(block_size * 8) {
                bitmap_set(&mut ibm, bit);
            }
            write_block_raw(&mut blk, block_size, ib_blk, &ibm)?;

            // Zero inode table blocks for this group.
            for b in 0..itable_blocks {
                write_block_raw(&mut blk, block_size, it_blk + b, &zero_block)?;
            }

            // Account for exact free blocks and inodes in this group.
            let free_blocks_g = g_blocks - used_in_group;
            let free_inodes_g = inodes_per_group - used_inodes;
            total_free_blocks += free_blocks_g as u64;

            groups.push(BlockGroupDesc {
                block_bitmap: bb_blk,
                inode_bitmap: ib_blk,
                inode_table: it_blk,
                free_blocks_count: free_blocks_g,
                free_inodes_count: free_inodes_g,
                used_dirs_count: if g == 0 { 1 } else { 0 },
                flags: 0,
            });
        }

        // Write BGDT blocks starting at block 1.
        let mut bgdt_buf = vec![0u8; (bgdt_blocks as usize) * block_size];
        for (i, desc) in groups.iter().enumerate() {
            let off = i * (EXT4_DESC_SIZE_32 as usize);
            desc.write_to(&mut bgdt_buf[off..off + 32], false);
        }
        for b in 0..bgdt_blocks {
            let start = (b as usize) * block_size;
            write_block_raw(&mut blk, block_size, 1 + b, &bgdt_buf[start..start + block_size])?;
        }

        // Initialize root directory data block with `.` and `..`.
        let mut root_blk = vec![0u8; block_size];
        write_dir_entry(&mut root_blk, 0, EXT4_ROOT_INO, 12, EXT4_FT_DIR, b".");
        write_dir_entry(
            &mut root_blk,
            12,
            EXT4_ROOT_INO,
            (block_size - 12) as u16,
            EXT4_FT_DIR,
            b"..",
        );
        write_block_raw(&mut blk, block_size, root_dir_block, &root_blk)?;

        // Write root inode (inode 2 -> index 1 in group 0's inode table).
        let mut root_inode = Inode {
            mode: S_IFDIR | DEFAULT_DIR_PERM,
            size_lo: block_size as u32,
            links_count: 2,
            blocks_lo: sectors_per_block as u32,
            flags: EXT4_EXTENTS_FL,
            extra_isize: 32,
            ..Inode::default()
        };
        root_inode.init_empty_extent_tree();
        let hdr = ExtentHeader {
            magic: EXT4_EXT_MAGIC,
            entries: 1,
            max: EXT4_INLINE_EXTENT_MAX,
            depth: 0,
            generation: 0,
        };
        hdr.write_to(&mut root_inode.block[0..EXT4_EXT_ENTRY_SIZE]);
        let leaf = ExtentLeaf::new(0, 1, root_dir_block);
        leaf.write_to(&mut root_inode.block[EXT4_EXT_ENTRY_SIZE..2 * EXT4_EXT_ENTRY_SIZE]);

        let mut it0_blk = vec![0u8; block_size];
        let ino2_off = (EXT4_ROOT_INO as usize - 1) * (EXT4_INODE_SIZE as usize);
        root_inode.write_to(&mut it0_blk[ino2_off..ino2_off + (EXT4_INODE_SIZE as usize)]);
        write_block_raw(&mut blk, block_size, groups[0].inode_table, &it0_blk)?;

        // Build and write superblock at byte offset 1024 (LBA 2..4).
        let mut volume_name = [0u8; 16];
        let label_bytes = label.as_bytes();
        let copy_len = label_bytes.len().min(16);
        volume_name[..copy_len].copy_from_slice(&label_bytes[..copy_len]);

        let mut raw_sb = [0u8; EXT4_SUPER_SIZE];
        // Set s_min_extra_isize and s_want_extra_isize = 32 for 256-byte ext4 inodes.
        write_le16(&mut raw_sb, 348, 32);
        write_le16(&mut raw_sb, 350, 32);

        let sb = Superblock {
            inodes_count: total_inodes,
            blocks_count: total_blocks,
            r_blocks_count: 0,
            free_blocks_count: total_free_blocks,
            free_inodes_count: total_inodes - (EXT4_FIRST_INO - 1),
            first_data_block: 0,
            log_block_size: EXT4_LOG_BLOCK_SIZE_4K,
            blocks_per_group,
            inodes_per_group,
            magic: EXT4_SUPER_MAGIC,
            state: EXT4_VALID_FS,
            rev_level: EXT4_DYNAMIC_REV,
            first_ino: EXT4_FIRST_INO,
            inode_size: EXT4_INODE_SIZE,
            feature_compat: 0,
            feature_incompat: EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS,
            feature_ro_compat: EXT4_FEATURE_RO_COMPAT_LARGE_FILE,
            volume_name,
            desc_size: EXT4_DESC_SIZE_32,
            raw: raw_sb,
        };
        let sb_bytes = sb.to_bytes();
        write_superblock_raw(&mut blk, &sb_bytes)?;
        blk.flush()?;

        Self::mount(blk)
    }

    /// Mounts an existing `ext4` (or compatible `ext2`/`ext3`) filesystem, validating
    /// superblock magic, block size, BGDT, and root inode 2.
    pub fn mount(blk: B) -> Result<Self, i64> {
        Self::mount_inner(blk).map_err(|(_, err)| err)
    }

    /// Mounts an existing filesystem, or formats a fresh `ext4` volume if none is present.
    pub fn open_or_format(blk: B, label: &str) -> Result<Self, i64> {
        match Self::mount_inner(blk) {
            Ok(vol) => Ok(vol),
            Err((blk, _)) => Self::format(blk, label),
        }
    }

    fn mount_inner(mut blk: B) -> Result<Self, (B, i64)> {
        let mut sb_bytes = [0u8; EXT4_SUPER_SIZE];
        if let Err(e) = read_superblock_raw(&mut blk, &mut sb_bytes) {
            return Err((blk, e));
        }
        let sb = match Superblock::from_bytes(&sb_bytes) {
            Ok(sb) => sb,
            Err(e) => return Err((blk, e)),
        };

        let block_size = sb.block_size();
        let sectors_per_block = sb.sectors_per_block();
        let dev_blocks = blk.sector_count() / sectors_per_block;
        if sb.blocks_count > dev_blocks {
            return Err((blk, errno::ERR_INVAL));
        }

        let group_count = sb.group_count();
        if group_count == 0 {
            return Err((blk, errno::ERR_INVAL));
        }

        let desc_size = sb.desc_size as usize;
        let is_64bit = sb.is_64bit();
        let bgdt_bytes = (group_count as usize) * desc_size;
        let bgdt_blocks = bgdt_bytes.div_ceil(block_size) as u64;
        let bgdt_start = sb.bgdt_start_block();
        if bgdt_start + bgdt_blocks > sb.blocks_count {
            return Err((blk, errno::ERR_INVAL));
        }

        let mut bgdt_raw = vec![0u8; (bgdt_blocks as usize) * block_size];
        for b in 0..bgdt_blocks {
            let off = (b as usize) * block_size;
            if let Err(e) = read_block_raw(
                &mut blk,
                block_size,
                bgdt_start + b,
                &mut bgdt_raw[off..off + block_size],
            ) {
                return Err((blk, e));
            }
        }

        let mut groups = Vec::with_capacity(group_count as usize);
        for g in 0..(group_count as usize) {
            let off = g * desc_size;
            let desc = BlockGroupDesc::from_bytes(&bgdt_raw[off..off + desc_size], is_64bit);
            if desc.block_bitmap >= sb.blocks_count
                || desc.inode_bitmap >= sb.blocks_count
                || desc.inode_table >= sb.blocks_count
            {
                return Err((blk, errno::ERR_INVAL));
            }
            groups.push(desc);
        }

        let label = String::from(sb.label_str());
        let mut vol = Self {
            blk,
            sb,
            groups,
            label,
        };

        // Validate root inode (inode 2) is a directory.
        match vol.read_inode(EXT4_ROOT_INO) {
            Ok(root) if root.is_dir() && root.links_count > 0 => Ok(vol),
            Ok(_) => Err((vol.blk, errno::ERR_INVAL)),
            Err(e) => Err((vol.blk, e)),
        }
    }

    /// Consumes the mounted volume and returns the underlying block device.
    pub fn into_inner(self) -> B {
        self.blk
    }

    /// Returns the volume label.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns the filesystem block size in bytes.
    pub fn block_size(&self) -> usize {
        self.sb.block_size()
    }

    /// Returns the total number of filesystem blocks.
    pub fn total_blocks(&self) -> u64 {
        self.sb.blocks_count
    }

    /// Returns the number of free filesystem blocks.
    pub fn free_blocks(&self) -> u64 {
        self.sb.free_blocks_count
    }

    /// Returns the number of free inodes.
    pub fn free_inodes(&self) -> u32 {
        self.sb.free_inodes_count
    }

    /// Returns metadata for `path` (does not follow a final symlink so `is_symlink` is observable).
    pub fn stat(&mut self, path: &str) -> Result<Ext4Stat, i64> {
        let ino = self.resolve_path(path)?;
        self.stat_ino(ino)
    }

    /// Returns metadata for inode number `ino`.
    pub fn stat_ino(&mut self, ino: u32) -> Result<Ext4Stat, i64> {
        let inode = self.read_inode(ino)?;
        Ok(Ext4Stat {
            ino,
            mode: inode.mode,
            size: inode.size(),
            links: inode.links_count,
            is_dir: inode.is_dir(),
            is_symlink: inode.is_symlink(),
        })
    }

    /// Resolves `path` to an inode number. Intermediate symlinks are followed; a final symlink
    /// returns the symlink's own inode number.
    pub fn resolve_path(&mut self, path: &str) -> Result<u32, i64> {
        self.resolve_path_opts(EXT4_ROOT_INO, path, false, 0)
    }

    /// Lists all directory entries inside the directory at `path`.
    pub fn list_dir(&mut self, path: &str) -> Result<Vec<Ext4DirEntry>, i64> {
        let dir_ino = self.resolve_path_opts(EXT4_ROOT_INO, path, true, 0)?;
        let dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(errno::ERR_INVAL);
        }

        let block_size = self.block_size();
        let total_blocks = dir_inode.size().div_ceil(block_size as u64) as u32;
        let mut blk_buf = vec![0u8; block_size];
        let mut entries = Vec::new();

        for lblk in 0..total_blocks {
            let Some(pblk) = self.map_logical_block(&dir_inode, lblk)? else {
                continue;
            };
            self.read_block(pblk, &mut blk_buf)?;

            let mut off = 0usize;
            while off + EXT4_DIR_ENTRY_HEADER_SIZE <= block_size {
                let ino = read_le32(&blk_buf, off);
                let rec_len = read_le16(&blk_buf, off + 4) as usize;
                let name_len = blk_buf[off + 6] as usize;
                let mut file_type = blk_buf[off + 7];

                if rec_len < EXT4_DIR_ENTRY_HEADER_SIZE || off + rec_len > block_size {
                    return Err(errno::ERR_INVAL);
                }

                if ino != 0 && name_len > 0 && off + EXT4_DIR_ENTRY_HEADER_SIZE + name_len <= block_size {
                    let name_bytes =
                        &blk_buf[off + EXT4_DIR_ENTRY_HEADER_SIZE..off + EXT4_DIR_ENTRY_HEADER_SIZE + name_len];
                    let name = String::from_utf8(name_bytes.to_vec())
                        .map_err(|_| errno::ERR_INVAL)?;

                    if file_type == EXT4_FT_UNKNOWN {
                        if let Ok(target) = self.read_inode(ino) {
                            file_type = target.dir_file_type();
                        }
                    }

                    entries.push(Ext4DirEntry {
                        ino,
                        name,
                        file_type,
                        is_dir: file_type == EXT4_FT_DIR,
                        is_symlink: file_type == EXT4_FT_SYMLINK,
                    });
                }

                off += rec_len;
            }
        }

        Ok(entries)
    }

    /// Reads the entire contents of the regular file at `path` (following symlinks).
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, i64> {
        let ino = self.resolve_path_opts(EXT4_ROOT_INO, path, true, 0)?;
        let inode = self.read_inode(ino)?;
        if !inode.is_reg() {
            return Err(errno::ERR_INVAL);
        }
        let size = usize::try_from(inode.size()).map_err(|_| errno::ERR_OVERFLOW)?;
        let mut out = vec![0u8; size];
        let mut pos = 0usize;
        while pos < size {
            let n = self.read_at(ino, pos as u64, &mut out[pos..])?;
            if n == 0 {
                break;
            }
            pos += n;
        }
        out.truncate(pos);
        Ok(out)
    }

    /// Reads up to `dst.len()` bytes from inode `ino` starting at byte `offset`.
    /// Sparse holes return zero bytes.
    pub fn read_at(&mut self, ino: u32, offset: u64, dst: &mut [u8]) -> Result<usize, i64> {
        let inode = self.read_inode(ino)?;
        let size = inode.size();
        if offset >= size || dst.is_empty() {
            return Ok(0);
        }

        let to_read = dst
            .len()
            .min(usize::try_from(size - offset).unwrap_or(usize::MAX));
        let block_size = self.block_size();
        let mut blk_buf = vec![0u8; block_size];
        let mut copied = 0usize;

        while copied < to_read {
            let file_pos = offset + (copied as u64);
            let lblk = u32::try_from(file_pos / (block_size as u64))
                .map_err(|_| errno::ERR_OVERFLOW)?;
            let in_blk = (file_pos % (block_size as u64)) as usize;
            let chunk = (block_size - in_blk).min(to_read - copied);

            match self.map_logical_block(&inode, lblk)? {
                Some(pblk) => {
                    self.read_block(pblk, &mut blk_buf)?;
                    dst[copied..copied + chunk].copy_from_slice(&blk_buf[in_blk..in_blk + chunk]);
                }
                None => {
                    dst[copied..copied + chunk].fill(0);
                }
            }

            copied += chunk;
        }

        Ok(copied)
    }

    /// Creates a new empty regular file at `path` and returns its inode number.
    pub fn create_file(&mut self, path: &str) -> Result<u32, i64> {
        let (parent_ino, name) = self.resolve_parent_and_name(path)?;
        if self.dir_lookup(parent_ino, name)?.is_some() {
            return Err(errno::ERR_DUP_SLOT);
        }

        let ino = self.alloc_inode(false)?;
        let mut inode = Inode {
            mode: S_IFREG | DEFAULT_FILE_PERM,
            links_count: 1,
            flags: EXT4_EXTENTS_FL,
            extra_isize: 32,
            ..Inode::default()
        };
        inode.init_empty_extent_tree();
        self.write_inode(ino, &inode)?;
        self.dir_add_entry(parent_ino, name, ino, EXT4_FT_REG_FILE)?;
        self.blk.flush()?;
        Ok(ino)
    }

    /// Writes `data` to `path`, creating the file if missing or truncating it if it exists.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        let (parent_ino, name) = self.resolve_parent_and_name(path)?;
        let ino = match self.dir_lookup(parent_ino, name)? {
            Some(existing) => {
                let target_ino = self.follow_if_symlink(parent_ino, existing, 0)?;
                let inode = self.read_inode(target_ino)?;
                if !inode.is_reg() {
                    return Err(errno::ERR_INVAL);
                }
                self.truncate(target_ino, 0)?;
                target_ino
            }
            None => {
                let new_ino = self.alloc_inode(false)?;
                let mut inode = Inode {
                    mode: S_IFREG | DEFAULT_FILE_PERM,
                    links_count: 1,
                    flags: EXT4_EXTENTS_FL,
                    extra_isize: 32,
                    ..Inode::default()
                };
                inode.init_empty_extent_tree();
                self.write_inode(new_ino, &inode)?;
                self.dir_add_entry(parent_ino, name, new_ino, EXT4_FT_REG_FILE)?;
                new_ino
            }
        };

        if !data.is_empty() {
            let written = self.write_at(ino, 0, data)?;
            if written != data.len() {
                return Err(errno::ERR_NOMEM);
            }
        } else {
            self.blk.flush()?;
        }
        Ok(())
    }

    /// Writes `src` to inode `ino` at byte `offset`, allocating blocks via ext4 extents
    /// and growing the file size if `offset + src.len()` exceeds the current size.
    pub fn write_at(&mut self, ino: u32, offset: u64, src: &[u8]) -> Result<usize, i64> {
        let mut inode = self.read_inode(ino)?;
        if inode.is_dir() {
            return Err(errno::ERR_INVAL);
        }
        if !inode.has_extents() {
            return Err(errno::ERR_NOSYS);
        }
        if src.is_empty() {
            return Ok(0);
        }

        let end = offset
            .checked_add(src.len() as u64)
            .ok_or(errno::ERR_OVERFLOW)?;
        let block_size = self.block_size();
        let sectors_per_block = self.sb.sectors_per_block() as u32;
        let mut blk_buf = vec![0u8; block_size];
        let mut written = 0usize;
        let mut prev_pblk_hint: Option<u64> = None;

        while written < src.len() {
            let file_pos = offset + (written as u64);
            let lblk = u32::try_from(file_pos / (block_size as u64))
                .map_err(|_| errno::ERR_OVERFLOW)?;
            let in_blk = (file_pos % (block_size as u64)) as usize;
            let chunk = (block_size - in_blk).min(src.len() - written);

            let pblk = match self.map_logical_block(&inode, lblk)? {
                Some(existing) => {
                    if in_blk != 0 || chunk != block_size {
                        self.read_block(existing, &mut blk_buf)?;
                    }
                    blk_buf[in_blk..in_blk + chunk]
                        .copy_from_slice(&src[written..written + chunk]);
                    self.write_block(existing, &blk_buf)?;
                    existing
                }
                None => {
                    let hint = prev_pblk_hint.or_else(|| {
                        if lblk > 0 {
                            self.map_logical_block(&inode, lblk - 1)
                                .ok()
                                .flatten()
                                .map(|b| b + 1)
                        } else {
                            None
                        }
                    });
                    let new_pblk = self.alloc_block(hint)?;
                    if in_blk != 0 || chunk != block_size {
                        blk_buf.fill(0);
                    }
                    blk_buf[in_blk..in_blk + chunk]
                        .copy_from_slice(&src[written..written + chunk]);
                    self.write_block(new_pblk, &blk_buf)?;
                    self.insert_extent_mapping(&mut inode, lblk, new_pblk)?;
                    inode.blocks_lo = inode
                        .blocks_lo
                        .checked_add(sectors_per_block)
                        .ok_or(errno::ERR_OVERFLOW)?;
                    new_pblk
                }
            };

            prev_pblk_hint = Some(pblk + 1);
            written += chunk;
        }

        if end > inode.size() {
            inode.set_size(end);
        }
        self.write_inode(ino, &inode)?;
        self.blk.flush()?;
        Ok(written)
    }

    /// Truncates or sparsely extends inode `ino` to `new_size` bytes.
    pub fn truncate(&mut self, ino: u32, new_size: u64) -> Result<(), i64> {
        let mut inode = self.read_inode(ino)?;
        if inode.is_dir() {
            return Err(errno::ERR_INVAL);
        }
        let old_size = inode.size();
        if new_size == old_size {
            return Ok(());
        }

        if new_size < old_size {
            let block_size = self.block_size();
            let keep_blocks = u32::try_from(new_size.div_ceil(block_size as u64))
                .map_err(|_| errno::ERR_OVERFLOW)?;

            if inode.has_extents() {
                self.truncate_extents(&mut inode, keep_blocks)?;
            } else if new_size == 0 {
                // Allow resetting a non-extent file to 0 if needed.
                inode.init_empty_extent_tree();
                inode.blocks_lo = 0;
            } else {
                return Err(errno::ERR_NOSYS);
            }

            // Zero out the unused tail of the final retained block so subsequent sparse
            // growth observes zero bytes rather than stale data.
            let rem = (new_size % (block_size as u64)) as usize;
            if rem != 0 {
                let last_lblk = (new_size / (block_size as u64)) as u32;
                if let Some(pblk) = self.map_logical_block(&inode, last_lblk)? {
                    let mut blk_buf = vec![0u8; block_size];
                    self.read_block(pblk, &mut blk_buf)?;
                    blk_buf[rem..].fill(0);
                    self.write_block(pblk, &blk_buf)?;
                }
            }
        }

        inode.set_size(new_size);
        self.write_inode(ino, &inode)?;
        self.blk.flush()?;
        Ok(())
    }

    /// Creates a new directory at `path` (with `.` and `..` entries) and returns its inode number.
    pub fn mkdir(&mut self, path: &str) -> Result<u32, i64> {
        let (parent_ino, name) = self.resolve_parent_and_name(path)?;
        if self.dir_lookup(parent_ino, name)?.is_some() {
            return Err(errno::ERR_DUP_SLOT);
        }

        let ino = self.alloc_inode(true)?;
        let dir_pblk = self.alloc_block(None)?;
        let block_size = self.block_size();
        let sectors_per_block = self.sb.sectors_per_block() as u32;

        let mut dir_buf = vec![0u8; block_size];
        write_dir_entry(&mut dir_buf, 0, ino, 12, EXT4_FT_DIR, b".");
        write_dir_entry(
            &mut dir_buf,
            12,
            parent_ino,
            (block_size - 12) as u16,
            EXT4_FT_DIR,
            b"..",
        );
        self.write_block(dir_pblk, &dir_buf)?;

        let mut dir_inode = Inode {
            mode: S_IFDIR | DEFAULT_DIR_PERM,
            size_lo: block_size as u32,
            links_count: 2,
            blocks_lo: sectors_per_block,
            flags: EXT4_EXTENTS_FL,
            extra_isize: 32,
            ..Inode::default()
        };
        dir_inode.init_empty_extent_tree();
        self.insert_extent_mapping(&mut dir_inode, 0, dir_pblk)?;
        self.write_inode(ino, &dir_inode)?;

        self.dir_add_entry(parent_ino, name, ino, EXT4_FT_DIR)?;

        // Child's `..` increases parent's link count.
        let mut parent_inode = self.read_inode(parent_ino)?;
        parent_inode.links_count = parent_inode.links_count.saturating_add(1);
        self.write_inode(parent_ino, &parent_inode)?;

        self.blk.flush()?;
        Ok(ino)
    }

    /// Removes a file, symlink, or empty directory at `path`, reclaiming its blocks and
    /// inode once `links_count` drops to zero.
    pub fn unlink(&mut self, path: &str) -> Result<(), i64> {
        let (parent_ino, name) = self.resolve_parent_and_name(path)?;
        if name == "." || name == ".." {
            return Err(errno::ERR_PERM);
        }

        let target_ino = self.dir_lookup(parent_ino, name)?.ok_or(errno::ERR_INVAL)?;
        if target_ino == EXT4_ROOT_INO {
            return Err(errno::ERR_PERM);
        }

        let mut target = self.read_inode(target_ino)?;
        if target.is_dir() {
            if !self.is_dir_empty(&target)? {
                return Err(errno::ERR_BUSY);
            }
            self.dir_remove_entry(parent_ino, name)?;

            let mut parent = self.read_inode(parent_ino)?;
            parent.links_count = parent.links_count.saturating_sub(1);
            self.write_inode(parent_ino, &parent)?;

            if target.has_extents() {
                self.truncate_extents(&mut target, 0)?;
            }
            target.links_count = 0;
            target.set_size(0);
            target.dtime = 1;
            self.write_inode(target_ino, &target)?;
            self.free_inode(target_ino, true)?;
        } else {
            self.dir_remove_entry(parent_ino, name)?;

            target.links_count = target.links_count.saturating_sub(1);
            if target.links_count == 0 {
                if !target.is_fast_symlink() && target.has_extents() {
                    self.truncate_extents(&mut target, 0)?;
                }
                target.set_size(0);
                target.dtime = 1;
                self.write_inode(target_ino, &target)?;
                self.free_inode(target_ino, false)?;
            } else {
                self.write_inode(target_ino, &target)?;
            }
        }

        self.blk.flush()?;
        Ok(())
    }

    /// Creates a symbolic link at `link_path` pointing to `target`.
    /// Uses an inline fast symlink (`i_block[60]`) when `target.len() <= 60`,
    /// or allocates extent data block(s) for longer targets.
    pub fn symlink(&mut self, target: &str, link_path: &str) -> Result<u32, i64> {
        if target.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let (parent_ino, name) = self.resolve_parent_and_name(link_path)?;
        if self.dir_lookup(parent_ino, name)?.is_some() {
            return Err(errno::ERR_DUP_SLOT);
        }

        let ino = self.alloc_inode(false)?;
        let target_bytes = target.as_bytes();

        if target_bytes.len() <= EXT4_FAST_SYMLINK_MAX {
            let mut inode = Inode {
                mode: S_IFLNK | DEFAULT_SYMLINK_PERM,
                size_lo: target_bytes.len() as u32,
                links_count: 1,
                blocks_lo: 0,
                flags: 0, // Fast symlinks store raw target bytes directly in `i_block`.
                extra_isize: 32,
                ..Inode::default()
            };
            inode.block[..target_bytes.len()].copy_from_slice(target_bytes);
            self.write_inode(ino, &inode)?;
            self.dir_add_entry(parent_ino, name, ino, EXT4_FT_SYMLINK)?;
            self.blk.flush()?;
        } else {
            let mut inode = Inode {
                mode: S_IFLNK | DEFAULT_SYMLINK_PERM,
                links_count: 1,
                flags: EXT4_EXTENTS_FL,
                extra_isize: 32,
                ..Inode::default()
            };
            inode.init_empty_extent_tree();
            self.write_inode(ino, &inode)?;
            self.dir_add_entry(parent_ino, name, ino, EXT4_FT_SYMLINK)?;
            let written = self.write_at(ino, 0, target_bytes)?;
            if written != target_bytes.len() {
                return Err(errno::ERR_NOMEM);
            }
        }

        Ok(ino)
    }

    /// Reads the target string of the symbolic link at `path`.
    pub fn readlink(&mut self, path: &str) -> Result<String, i64> {
        let ino = self.resolve_path(path)?;
        self.readlink_ino(ino)
    }

    // -------------------------------------------------------------------------
    // Internal path & symlink helpers
    // -------------------------------------------------------------------------

    fn readlink_ino(&mut self, ino: u32) -> Result<String, i64> {
        let inode = self.read_inode(ino)?;
        if !inode.is_symlink() {
            return Err(errno::ERR_INVAL);
        }
        let len = usize::try_from(inode.size()).map_err(|_| errno::ERR_OVERFLOW)?;
        let bytes = if inode.is_fast_symlink() {
            inode.block[..len].to_vec()
        } else {
            let mut buf = vec![0u8; len];
            let n = self.read_at(ino, 0, &mut buf)?;
            buf.truncate(n);
            buf
        };
        String::from_utf8(bytes).map_err(|_| errno::ERR_INVAL)
    }

    fn follow_if_symlink(&mut self, parent_ino: u32, ino: u32, depth: usize) -> Result<u32, i64> {
        let inode = self.read_inode(ino)?;
        if !inode.is_symlink() {
            return Ok(ino);
        }
        if depth >= MAX_SYMLINK_DEPTH {
            return Err(errno::ERR_INVAL);
        }
        let target = self.readlink_ino(ino)?;
        let base = if target.starts_with('/') {
            EXT4_ROOT_INO
        } else {
            parent_ino
        };
        self.resolve_path_opts(base, &target, true, depth + 1)
    }

    fn resolve_path_opts(
        &mut self,
        start_ino: u32,
        path: &str,
        follow_final: bool,
        depth: usize,
    ) -> Result<u32, i64> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(errno::ERR_INVAL);
        }

        let mut cur = if path.starts_with('/') {
            EXT4_ROOT_INO
        } else {
            start_ino
        };

        let components: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if components.is_empty() {
            return Ok(cur);
        }

        for (idx, comp) in components.iter().enumerate() {
            let cur_inode = self.read_inode(cur)?;
            if !cur_inode.is_dir() {
                return Err(errno::ERR_INVAL);
            }
            let next = self.dir_lookup(cur, comp)?.ok_or(errno::ERR_INVAL)?;
            let is_last = idx + 1 == components.len();
            if !is_last || follow_final {
                cur = self.follow_if_symlink(cur, next, depth)?;
            } else {
                cur = next;
            }
        }

        Ok(cur)
    }

    fn resolve_parent_and_name<'a>(&mut self, path: &'a str) -> Result<(u32, &'a str), i64> {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let (parent_path, name) = match trimmed.rfind('/') {
            Some(pos) => {
                let p = &trimmed[..pos];
                (if p.is_empty() { "/" } else { p }, &trimmed[pos + 1..])
            }
            None => ("/", trimmed),
        };

        if name.is_empty() || name.len() > EXT4_NAME_MAX || name.contains('\0') {
            return Err(errno::ERR_INVAL);
        }

        let parent_ino = self.resolve_path_opts(EXT4_ROOT_INO, parent_path, true, 0)?;
        let parent_inode = self.read_inode(parent_ino)?;
        if !parent_inode.is_dir() {
            return Err(errno::ERR_INVAL);
        }
        Ok((parent_ino, name))
    }

    // -------------------------------------------------------------------------
    // Directory helpers
    // -------------------------------------------------------------------------

    fn dir_lookup(&mut self, dir_ino: u32, name: &str) -> Result<Option<u32>, i64> {
        let dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(errno::ERR_INVAL);
        }

        let target_bytes = name.as_bytes();
        let block_size = self.block_size();
        let total_blocks = dir_inode.size().div_ceil(block_size as u64) as u32;
        let mut blk_buf = vec![0u8; block_size];

        for lblk in 0..total_blocks {
            let Some(pblk) = self.map_logical_block(&dir_inode, lblk)? else {
                continue;
            };
            self.read_block(pblk, &mut blk_buf)?;

            let mut off = 0usize;
            while off + EXT4_DIR_ENTRY_HEADER_SIZE <= block_size {
                let ino = read_le32(&blk_buf, off);
                let rec_len = read_le16(&blk_buf, off + 4) as usize;
                let name_len = blk_buf[off + 6] as usize;

                if rec_len < EXT4_DIR_ENTRY_HEADER_SIZE || off + rec_len > block_size {
                    return Err(errno::ERR_INVAL);
                }
                if ino != 0
                    && name_len == target_bytes.len()
                    && off + EXT4_DIR_ENTRY_HEADER_SIZE + name_len <= block_size
                    && &blk_buf[off + EXT4_DIR_ENTRY_HEADER_SIZE
                        ..off + EXT4_DIR_ENTRY_HEADER_SIZE + name_len]
                        == target_bytes
                {
                    return Ok(Some(ino));
                }
                off += rec_len;
            }
        }

        Ok(None)
    }

    fn is_dir_empty(&mut self, dir_inode: &Inode) -> Result<bool, i64> {
        let block_size = self.block_size();
        let total_blocks = dir_inode.size().div_ceil(block_size as u64) as u32;
        let mut blk_buf = vec![0u8; block_size];

        for lblk in 0..total_blocks {
            let Some(pblk) = self.map_logical_block(dir_inode, lblk)? else {
                continue;
            };
            self.read_block(pblk, &mut blk_buf)?;

            let mut off = 0usize;
            while off + EXT4_DIR_ENTRY_HEADER_SIZE <= block_size {
                let ino = read_le32(&blk_buf, off);
                let rec_len = read_le16(&blk_buf, off + 4) as usize;
                let name_len = blk_buf[off + 6] as usize;
                if rec_len < EXT4_DIR_ENTRY_HEADER_SIZE || off + rec_len > block_size {
                    return Err(errno::ERR_INVAL);
                }
                if ino != 0 && off + EXT4_DIR_ENTRY_HEADER_SIZE + name_len <= block_size {
                    let n = &blk_buf[off + EXT4_DIR_ENTRY_HEADER_SIZE
                        ..off + EXT4_DIR_ENTRY_HEADER_SIZE + name_len];
                    if n != b"." && n != b".." {
                        return Ok(false);
                    }
                }
                off += rec_len;
            }
        }

        Ok(true)
    }

    fn dir_add_entry(
        &mut self,
        dir_ino: u32,
        name: &str,
        target_ino: u32,
        file_type: u8,
    ) -> Result<(), i64> {
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > EXT4_NAME_MAX {
            return Err(errno::ERR_INVAL);
        }

        let needed = dir_entry_min_len(name_bytes.len());
        let mut dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(errno::ERR_INVAL);
        }

        let block_size = self.block_size();
        let total_blocks = dir_inode.size().div_ceil(block_size as u64) as u32;
        let mut blk_buf = vec![0u8; block_size];

        for lblk in 0..total_blocks {
            let Some(pblk) = self.map_logical_block(&dir_inode, lblk)? else {
                continue;
            };
            self.read_block(pblk, &mut blk_buf)?;

            let mut off = 0usize;
            while off + EXT4_DIR_ENTRY_HEADER_SIZE <= block_size {
                let ino = read_le32(&blk_buf, off);
                let rec_len = read_le16(&blk_buf, off + 4) as usize;
                let cur_name_len = blk_buf[off + 6] as usize;

                if rec_len < EXT4_DIR_ENTRY_HEADER_SIZE || off + rec_len > block_size {
                    return Err(errno::ERR_INVAL);
                }

                // Reuse an unused slot if large enough.
                if ino == 0 && rec_len >= needed {
                    write_dir_entry(
                        &mut blk_buf,
                        off,
                        target_ino,
                        rec_len as u16,
                        file_type,
                        name_bytes,
                    );
                    self.write_block(pblk, &blk_buf)?;
                    return Ok(());
                }

                // Split trailing slack of an existing active entry.
                if ino != 0 {
                    let actual = dir_entry_min_len(cur_name_len);
                    if rec_len >= actual + needed {
                        write_le16(&mut blk_buf, off + 4, actual as u16);
                        let new_off = off + actual;
                        let new_rec_len = (rec_len - actual) as u16;
                        write_dir_entry(
                            &mut blk_buf,
                            new_off,
                            target_ino,
                            new_rec_len,
                            file_type,
                            name_bytes,
                        );
                        self.write_block(pblk, &blk_buf)?;
                        return Ok(());
                    }
                }

                off += rec_len;
            }
        }

        // No space in existing blocks: allocate a new block for this directory.
        let new_pblk = self.alloc_block(None)?;
        blk_buf.fill(0);
        write_dir_entry(
            &mut blk_buf,
            0,
            target_ino,
            block_size as u16,
            file_type,
            name_bytes,
        );
        self.write_block(new_pblk, &blk_buf)?;

        self.insert_extent_mapping(&mut dir_inode, total_blocks, new_pblk)?;
        let new_size = ((total_blocks as u64) + 1) * (block_size as u64);
        dir_inode.set_size(new_size);
        dir_inode.blocks_lo = dir_inode
            .blocks_lo
            .checked_add(self.sb.sectors_per_block() as u32)
            .ok_or(errno::ERR_OVERFLOW)?;
        self.write_inode(dir_ino, &dir_inode)?;
        Ok(())
    }

    fn dir_remove_entry(&mut self, dir_ino: u32, name: &str) -> Result<u32, i64> {
        let target_bytes = name.as_bytes();
        let dir_inode = self.read_inode(dir_ino)?;
        if !dir_inode.is_dir() {
            return Err(errno::ERR_INVAL);
        }

        let block_size = self.block_size();
        let total_blocks = dir_inode.size().div_ceil(block_size as u64) as u32;
        let mut blk_buf = vec![0u8; block_size];

        for lblk in 0..total_blocks {
            let Some(pblk) = self.map_logical_block(&dir_inode, lblk)? else {
                continue;
            };
            self.read_block(pblk, &mut blk_buf)?;

            let mut off = 0usize;
            let mut prev_off: Option<usize> = None;

            while off + EXT4_DIR_ENTRY_HEADER_SIZE <= block_size {
                let ino = read_le32(&blk_buf, off);
                let rec_len = read_le16(&blk_buf, off + 4) as usize;
                let name_len = blk_buf[off + 6] as usize;

                if rec_len < EXT4_DIR_ENTRY_HEADER_SIZE || off + rec_len > block_size {
                    return Err(errno::ERR_INVAL);
                }

                if ino != 0
                    && name_len == target_bytes.len()
                    && off + EXT4_DIR_ENTRY_HEADER_SIZE + name_len <= block_size
                    && &blk_buf[off + EXT4_DIR_ENTRY_HEADER_SIZE
                        ..off + EXT4_DIR_ENTRY_HEADER_SIZE + name_len]
                        == target_bytes
                {
                    if let Some(poff) = prev_off {
                        // Coalesce removed slot into previous entry's `rec_len`.
                        let prev_len = read_le16(&blk_buf, poff + 4) as usize;
                        write_le16(&mut blk_buf, poff + 4, (prev_len + rec_len) as u16);
                    } else {
                        // First entry in block: mark inode as 0, retaining `rec_len`.
                        write_le32(&mut blk_buf, off, 0);
                    }
                    self.write_block(pblk, &blk_buf)?;
                    return Ok(ino);
                }

                prev_off = Some(off);
                off += rec_len;
            }
        }

        Err(errno::ERR_INVAL)
    }

    // -------------------------------------------------------------------------
    // Extent tree & classic direct/indirect block mapping
    // -------------------------------------------------------------------------

    fn map_logical_block(&mut self, inode: &Inode, lblk: u32) -> Result<Option<u64>, i64> {
        if inode.has_extents() {
            self.map_extent_block(&inode.block, lblk)
        } else {
            self.map_classic_block(inode, lblk)
        }
    }

    fn map_extent_block(&mut self, root_buf: &[u8], lblk: u32) -> Result<Option<u64>, i64> {
        let mut hdr = ExtentHeader::from_bytes(root_buf)?;
        let mut node_buf = root_buf.to_vec();
        let block_size = self.block_size();

        // Walk down internal index levels (`eh_depth > 0`).
        let mut guard = 8u8;
        while hdr.depth > 0 {
            if guard == 0 {
                return Err(errno::ERR_INVAL);
            }
            guard -= 1;

            let entries = hdr.entries as usize;
            if entries == 0 {
                return Ok(None);
            }

            let mut chosen: Option<ExtentIdx> = None;
            for i in 0..entries {
                let off = EXT4_EXT_ENTRY_SIZE + i * EXT4_EXT_ENTRY_SIZE;
                if off + EXT4_EXT_ENTRY_SIZE > node_buf.len() {
                    return Err(errno::ERR_INVAL);
                }
                let idx = ExtentIdx::from_bytes(&node_buf[off..off + EXT4_EXT_ENTRY_SIZE]);
                if idx.ei_block <= lblk {
                    chosen = Some(idx);
                } else {
                    break;
                }
            }

            let Some(idx) = chosen else {
                return Ok(None);
            };
            let child_phys = idx.leaf_phys();
            node_buf.resize(block_size, 0);
            self.read_block(child_phys, &mut node_buf)?;
            let next_hdr = ExtentHeader::from_bytes(&node_buf)?;
            if next_hdr.depth >= hdr.depth {
                return Err(errno::ERR_INVAL);
            }
            hdr = next_hdr;
        }

        // Leaf level (`eh_depth == 0`).
        let entries = hdr.entries as usize;
        for i in 0..entries {
            let off = EXT4_EXT_ENTRY_SIZE + i * EXT4_EXT_ENTRY_SIZE;
            if off + EXT4_EXT_ENTRY_SIZE > node_buf.len() {
                return Err(errno::ERR_INVAL);
            }
            let leaf = ExtentLeaf::from_bytes(&node_buf[off..off + EXT4_EXT_ENTRY_SIZE]);
            let len = leaf.block_len();
            if lblk >= leaf.ee_block && lblk < leaf.ee_block.saturating_add(len) {
                if leaf.is_unwritten() {
                    return Ok(None);
                }
                return Ok(Some(leaf.start_phys() + (lblk - leaf.ee_block) as u64));
            }
        }

        Ok(None)
    }

    /// Classic ext2/ext3 direct + single/double indirect block lookup (read fallback).
    fn map_classic_block(&mut self, inode: &Inode, lblk: u32) -> Result<Option<u64>, i64> {
        let ptrs_per_block = (self.block_size() / 4) as u32;
        if lblk < 12 {
            let p = inode.direct_ptr(lblk as usize);
            return Ok(if p == 0 { None } else { Some(p as u64) });
        }

        let mut rel = lblk - 12;
        if rel < ptrs_per_block {
            let ind = inode.direct_ptr(12);
            if ind == 0 {
                return Ok(None);
            }
            let mut buf = vec![0u8; self.block_size()];
            self.read_block(ind as u64, &mut buf)?;
            let p = read_le32(&buf, (rel as usize) * 4);
            return Ok(if p == 0 { None } else { Some(p as u64) });
        }

        rel -= ptrs_per_block;
        let dbl_cap = ptrs_per_block.saturating_mul(ptrs_per_block);
        if rel < dbl_cap {
            let dind = inode.direct_ptr(13);
            if dind == 0 {
                return Ok(None);
            }
            let mut buf = vec![0u8; self.block_size()];
            self.read_block(dind as u64, &mut buf)?;
            let l1_idx = (rel / ptrs_per_block) as usize;
            let l2_idx = (rel % ptrs_per_block) as usize;
            let ind = read_le32(&buf, l1_idx * 4);
            if ind == 0 {
                return Ok(None);
            }
            self.read_block(ind as u64, &mut buf)?;
            let p = read_le32(&buf, l2_idx * 4);
            return Ok(if p == 0 { None } else { Some(p as u64) });
        }

        Err(errno::ERR_NOSYS)
    }

    /// Inserts a single-block mapping `(lblk -> pblk)` into an extent-tree inode,
    /// coalescing contiguous extents and automatically promoting depth-0 -> depth-1
    /// (and splitting full depth-1 leaf blocks) when needed.
    fn insert_extent_mapping(
        &mut self,
        inode: &mut Inode,
        lblk: u32,
        pblk: u64,
    ) -> Result<(), i64> {
        let hdr = ExtentHeader::from_bytes(&inode.block)?;
        let block_size = self.block_size();
        let leaf_max = ((block_size - EXT4_EXT_ENTRY_SIZE) / EXT4_EXT_ENTRY_SIZE) as u16;
        let sectors_per_block = self.sb.sectors_per_block() as u32;

        if hdr.depth == 0 {
            let mut leaves = read_extent_leaves(&inode.block, hdr.entries as usize);
            insert_or_coalesce_leaf(&mut leaves, lblk, pblk);

            if leaves.len() <= (EXT4_INLINE_EXTENT_MAX as usize) {
                write_extent_leaves(&mut inode.block, &leaves, EXT4_INLINE_EXTENT_MAX, hdr.generation);
                return Ok(());
            }

            // Exceeded 4 inline extents -> promote to depth-1 extent tree!
            let leaf_pblk = self.alloc_block(Some(pblk + 1))?;
            let mut leaf_buf = vec![0u8; block_size];
            write_extent_leaves(&mut leaf_buf, &leaves, leaf_max, 0);
            self.write_block(leaf_pblk, &leaf_buf)?;

            inode.block.fill(0);
            let root_hdr = ExtentHeader {
                magic: EXT4_EXT_MAGIC,
                entries: 1,
                max: EXT4_INLINE_EXTENT_MAX,
                depth: 1,
                generation: hdr.generation,
            };
            root_hdr.write_to(&mut inode.block[0..EXT4_EXT_ENTRY_SIZE]);
            let root_idx = ExtentIdx::new(leaves[0].ee_block, leaf_pblk);
            root_idx.write_to(&mut inode.block[EXT4_EXT_ENTRY_SIZE..2 * EXT4_EXT_ENTRY_SIZE]);

            inode.blocks_lo = inode
                .blocks_lo
                .checked_add(sectors_per_block)
                .ok_or(errno::ERR_OVERFLOW)?;
            return Ok(());
        }

        if hdr.depth == 1 {
            let mut indices = read_extent_indices(&inode.block, hdr.entries as usize);
            if indices.is_empty() {
                // Degenerate empty depth-1 tree: reset to depth-0 and insert.
                inode.init_empty_extent_tree();
                return self.insert_extent_mapping(inode, lblk, pblk);
            }

            // Choose the target child index: last index with `ei_block <= lblk`, or 0.
            let mut target_idx = 0usize;
            for (i, idx) in indices.iter().enumerate() {
                if idx.ei_block <= lblk {
                    target_idx = i;
                } else {
                    break;
                }
            }

            let leaf_pblk = indices[target_idx].leaf_phys();
            let mut leaf_buf = vec![0u8; block_size];
            self.read_block(leaf_pblk, &mut leaf_buf)?;
            let leaf_hdr = ExtentHeader::from_bytes(&leaf_buf)?;
            if leaf_hdr.depth != 0 {
                return Err(errno::ERR_INVAL);
            }

            let mut leaves = read_extent_leaves(&leaf_buf, leaf_hdr.entries as usize);
            insert_or_coalesce_leaf(&mut leaves, lblk, pblk);

            if leaves.len() <= (leaf_hdr.max as usize) {
                write_extent_leaves(&mut leaf_buf, &leaves, leaf_hdr.max, leaf_hdr.generation);
                self.write_block(leaf_pblk, &leaf_buf)?;
                if indices[target_idx].ei_block != leaves[0].ee_block {
                    indices[target_idx].ei_block = leaves[0].ee_block;
                    write_extent_indices(
                        &mut inode.block,
                        &indices,
                        EXT4_INLINE_EXTENT_MAX,
                        hdr.depth,
                        hdr.generation,
                    );
                }
                return Ok(());
            }

            // Leaf block full: split into two leaf blocks if root has room.
            if indices.len() >= (EXT4_INLINE_EXTENT_MAX as usize) {
                return Err(errno::ERR_NOMEM);
            }
            let mid = leaves.len() / 2;
            let right_leaves = leaves.split_off(mid);
            let left_leaves = leaves;

            let right_pblk = self.alloc_block(Some(leaf_pblk + 1))?;
            let mut right_buf = vec![0u8; block_size];
            write_extent_leaves(&mut right_buf, &right_leaves, leaf_max, 0);
            self.write_block(right_pblk, &right_buf)?;

            leaf_buf.fill(0);
            write_extent_leaves(&mut leaf_buf, &left_leaves, leaf_max, leaf_hdr.generation);
            self.write_block(leaf_pblk, &leaf_buf)?;

            indices[target_idx].ei_block = left_leaves[0].ee_block;
            indices.insert(
                target_idx + 1,
                ExtentIdx::new(right_leaves[0].ee_block, right_pblk),
            );
            write_extent_indices(
                &mut inode.block,
                &indices,
                EXT4_INLINE_EXTENT_MAX,
                hdr.depth,
                hdr.generation,
            );
            inode.blocks_lo = inode
                .blocks_lo
                .checked_add(sectors_per_block)
                .ok_or(errno::ERR_OVERFLOW)?;
            return Ok(());
        }

        Err(errno::ERR_NOSYS)
    }

    /// Frees all data blocks at logical block `>= keep_blocks` (and any emptied extent
    /// tree blocks), updating `inode.blocks_lo` accordingly.
    fn truncate_extents(&mut self, inode: &mut Inode, keep_blocks: u32) -> Result<(), i64> {
        let mut root_buf = inode.block;
        let freed_blocks = self.truncate_extent_node(&mut root_buf, EXT4_INLINE_EXTENT_MAX, keep_blocks)?;
        inode.block = root_buf;

        // If a depth > 0 root became empty, collapse back to an empty depth-0 root.
        let hdr = ExtentHeader::from_bytes(&inode.block)?;
        if hdr.depth > 0 && hdr.entries == 0 {
            inode.init_empty_extent_tree();
        }

        let freed_sectors = freed_blocks * self.sb.sectors_per_block();
        inode.blocks_lo = inode.blocks_lo.saturating_sub(freed_sectors as u32);
        Ok(())
    }

    fn truncate_extent_node(
        &mut self,
        node_buf: &mut [u8],
        max_entries: u16,
        keep_blocks: u32,
    ) -> Result<u64, i64> {
        let hdr = ExtentHeader::from_bytes(node_buf)?;
        let mut freed: u64 = 0;

        if hdr.depth == 0 {
            let leaves = read_extent_leaves(node_buf, hdr.entries as usize);
            let mut kept = Vec::with_capacity(leaves.len());

            for mut leaf in leaves {
                let len = leaf.block_len();
                if leaf.ee_block >= keep_blocks {
                    for i in 0..len {
                        self.free_block(leaf.start_phys() + (i as u64))?;
                        freed += 1;
                    }
                } else if leaf.ee_block.saturating_add(len) > keep_blocks {
                    let new_len = keep_blocks - leaf.ee_block;
                    for i in new_len..len {
                        self.free_block(leaf.start_phys() + (i as u64))?;
                        freed += 1;
                    }
                    leaf.ee_len = if leaf.is_unwritten() {
                        (new_len as u16) + EXT4_MAX_INIT_EXTENT_LEN
                    } else {
                        new_len as u16
                    };
                    kept.push(leaf);
                } else {
                    kept.push(leaf);
                }
            }

            write_extent_leaves(node_buf, &kept, max_entries, hdr.generation);
            return Ok(freed);
        }

        // Internal index node (`depth >= 1`).
        let block_size = self.block_size();
        let child_max = ((block_size - EXT4_EXT_ENTRY_SIZE) / EXT4_EXT_ENTRY_SIZE) as u16;
        let indices = read_extent_indices(node_buf, hdr.entries as usize);
        let mut kept_indices = Vec::with_capacity(indices.len());
        let mut child_buf = vec![0u8; block_size];

        for idx in indices {
            let child_pblk = idx.leaf_phys();
            self.read_block(child_pblk, &mut child_buf)?;
            freed += self.truncate_extent_node(&mut child_buf, child_max, keep_blocks)?;

            let child_hdr = ExtentHeader::from_bytes(&child_buf)?;
            if child_hdr.entries == 0 {
                // Child extent block is completely empty: reclaim the extent block itself.
                self.free_block(child_pblk)?;
                freed += 1;
            } else {
                self.write_block(child_pblk, &child_buf)?;
                kept_indices.push(idx);
            }
        }

        write_extent_indices(node_buf, &kept_indices, max_entries, hdr.depth, hdr.generation);
        Ok(freed)
    }

    // -------------------------------------------------------------------------
    // Block & Inode allocators
    // -------------------------------------------------------------------------

    fn alloc_block(&mut self, hint: Option<u64>) -> Result<u64, i64> {
        if self.sb.free_blocks_count == 0 {
            return Err(errno::ERR_NOMEM);
        }

        let block_size = self.block_size();
        let group_count = self.groups.len();
        let mut bitmap = vec![0u8; block_size];

        // Fast path: try the hinted physical block directly for contiguous extents.
        if let Some(h) = hint {
            if h >= (self.sb.first_data_block as u64) && h < self.sb.blocks_count {
                let rel = h - (self.sb.first_data_block as u64);
                let g = (rel / (self.sb.blocks_per_group as u64)) as usize;
                let bit = (rel % (self.sb.blocks_per_group as u64)) as usize;
                if g < group_count && self.groups[g].free_blocks_count > 0 {
                    let bb_pblk = self.groups[g].block_bitmap;
                    self.read_block(bb_pblk, &mut bitmap)?;
                    if !bitmap_test(&bitmap, bit) {
                        bitmap_set(&mut bitmap, bit);
                        self.write_block(bb_pblk, &bitmap)?;
                        self.groups[g].free_blocks_count -= 1;
                        self.sb.free_blocks_count -= 1;
                        self.write_group_desc(g)?;
                        self.write_superblock()?;
                        return Ok(h);
                    }
                }
            }
        }

        let start_group = hint
            .and_then(|h| h.checked_sub(self.sb.first_data_block as u64))
            .map(|rel| ((rel / (self.sb.blocks_per_group as u64)) as usize) % group_count)
            .unwrap_or(0);

        for step in 0..group_count {
            let g = (start_group + step) % group_count;
            if self.groups[g].free_blocks_count == 0 {
                continue;
            }
            let g_blocks = self.sb.blocks_in_group(g as u32) as usize;
            let bb_pblk = self.groups[g].block_bitmap;
            self.read_block(bb_pblk, &mut bitmap)?;

            if let Some(bit) = bitmap_find_free(&bitmap, g_blocks) {
                bitmap_set(&mut bitmap, bit);
                self.write_block(bb_pblk, &bitmap)?;
                self.groups[g].free_blocks_count -= 1;
                self.sb.free_blocks_count -= 1;
                self.write_group_desc(g)?;
                self.write_superblock()?;

                let pblk = (self.sb.first_data_block as u64)
                    + (g as u64) * (self.sb.blocks_per_group as u64)
                    + (bit as u64);
                return Ok(pblk);
            }
        }

        Err(errno::ERR_NOMEM)
    }

    fn free_block(&mut self, pblk: u64) -> Result<(), i64> {
        if pblk < (self.sb.first_data_block as u64) || pblk >= self.sb.blocks_count {
            return Err(errno::ERR_INVAL);
        }
        let rel = pblk - (self.sb.first_data_block as u64);
        let g = (rel / (self.sb.blocks_per_group as u64)) as usize;
        let bit = (rel % (self.sb.blocks_per_group as u64)) as usize;
        if g >= self.groups.len() {
            return Err(errno::ERR_INVAL);
        }

        let bb_pblk = self.groups[g].block_bitmap;
        let mut bitmap = vec![0u8; self.block_size()];
        self.read_block(bb_pblk, &mut bitmap)?;
        if bitmap_test(&bitmap, bit) {
            bitmap_clear(&mut bitmap, bit);
            self.write_block(bb_pblk, &bitmap)?;
            self.groups[g].free_blocks_count += 1;
            self.sb.free_blocks_count += 1;
            self.write_group_desc(g)?;
            self.write_superblock()?;
        }
        Ok(())
    }

    fn alloc_inode(&mut self, is_dir: bool) -> Result<u32, i64> {
        if self.sb.free_inodes_count == 0 {
            return Err(errno::ERR_NOMEM);
        }

        let block_size = self.block_size();
        let inodes_per_group = self.sb.inodes_per_group as usize;
        let mut bitmap = vec![0u8; block_size];

        for g in 0..self.groups.len() {
            if self.groups[g].free_inodes_count == 0 {
                continue;
            }
            let ib_pblk = self.groups[g].inode_bitmap;
            self.read_block(ib_pblk, &mut bitmap)?;

            let start_bit = if g == 0 {
                (self.sb.first_ino as usize).saturating_sub(1)
            } else {
                0
            };

            if let Some(bit) = bitmap_find_free_from(&bitmap, start_bit, inodes_per_group) {
                bitmap_set(&mut bitmap, bit);
                self.write_block(ib_pblk, &bitmap)?;
                self.groups[g].free_inodes_count -= 1;
                if is_dir {
                    self.groups[g].used_dirs_count += 1;
                }
                self.sb.free_inodes_count -= 1;
                self.write_group_desc(g)?;
                self.write_superblock()?;

                let ino = (g as u32) * self.sb.inodes_per_group + (bit as u32) + 1;
                return Ok(ino);
            }
        }

        Err(errno::ERR_NOMEM)
    }

    fn free_inode(&mut self, ino: u32, is_dir: bool) -> Result<(), i64> {
        if ino < self.sb.first_ino || ino > self.sb.inodes_count {
            return Err(errno::ERR_INVAL);
        }
        let g = ((ino - 1) / self.sb.inodes_per_group) as usize;
        let bit = ((ino - 1) % self.sb.inodes_per_group) as usize;
        if g >= self.groups.len() {
            return Err(errno::ERR_INVAL);
        }

        let ib_pblk = self.groups[g].inode_bitmap;
        let mut bitmap = vec![0u8; self.block_size()];
        self.read_block(ib_pblk, &mut bitmap)?;
        if bitmap_test(&bitmap, bit) {
            bitmap_clear(&mut bitmap, bit);
            self.write_block(ib_pblk, &bitmap)?;
            self.groups[g].free_inodes_count += 1;
            if is_dir {
                self.groups[g].used_dirs_count = self.groups[g].used_dirs_count.saturating_sub(1);
            }
            self.sb.free_inodes_count += 1;
            self.write_group_desc(g)?;
            self.write_superblock()?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Low-level metadata & block I/O
    // -------------------------------------------------------------------------

    fn inode_location(&self, ino: u32) -> Result<(u64, usize), i64> {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(errno::ERR_INVAL);
        }
        let g = ((ino - 1) / self.sb.inodes_per_group) as usize;
        let idx = ((ino - 1) % self.sb.inodes_per_group) as usize;
        if g >= self.groups.len() {
            return Err(errno::ERR_INVAL);
        }
        let inode_size = self.sb.inode_size as usize;
        let block_size = self.block_size();
        let byte_off = idx * inode_size;
        let pblk = self.groups[g].inode_table + ((byte_off / block_size) as u64);
        let in_blk = byte_off % block_size;
        Ok((pblk, in_blk))
    }

    fn read_inode(&mut self, ino: u32) -> Result<Inode, i64> {
        let (pblk, in_blk) = self.inode_location(ino)?;
        let inode_size = self.sb.inode_size as usize;
        let mut buf = vec![0u8; self.block_size()];
        self.read_block(pblk, &mut buf)?;
        Ok(Inode::from_bytes(&buf[in_blk..in_blk + inode_size]))
    }

    fn write_inode(&mut self, ino: u32, inode: &Inode) -> Result<(), i64> {
        let (pblk, in_blk) = self.inode_location(ino)?;
        let inode_size = self.sb.inode_size as usize;
        let mut buf = vec![0u8; self.block_size()];
        self.read_block(pblk, &mut buf)?;
        inode.write_to(&mut buf[in_blk..in_blk + inode_size]);
        self.write_block(pblk, &buf)
    }

    fn write_group_desc(&mut self, group: usize) -> Result<(), i64> {
        let block_size = self.block_size();
        let desc_size = self.sb.desc_size as usize;
        let byte_off = group * desc_size;
        let pblk = self.sb.bgdt_start_block() + ((byte_off / block_size) as u64);
        let in_blk = byte_off % block_size;

        let mut buf = vec![0u8; block_size];
        self.read_block(pblk, &mut buf)?;
        self.groups[group].write_to(&mut buf[in_blk..in_blk + desc_size], self.sb.is_64bit());
        self.write_block(pblk, &buf)
    }

    fn write_superblock(&mut self) -> Result<(), i64> {
        let raw = self.sb.to_bytes();
        write_superblock_raw(&mut self.blk, &raw)
    }

    fn read_block(&mut self, pblk: u64, dst: &mut [u8]) -> Result<(), i64> {
        if pblk >= self.sb.blocks_count {
            return Err(errno::ERR_INVAL);
        }
        let block_size = self.block_size();
        read_block_raw(&mut self.blk, block_size, pblk, dst)
    }

    fn write_block(&mut self, pblk: u64, src: &[u8]) -> Result<(), i64> {
        if pblk >= self.sb.blocks_count {
            return Err(errno::ERR_INVAL);
        }
        let block_size = self.block_size();
        write_block_raw(&mut self.blk, block_size, pblk, src)
    }
}

// -----------------------------------------------------------------------------
// Free helper functions
// -----------------------------------------------------------------------------

fn read_superblock_raw<B: BlockDevice>(
    blk: &mut B,
    dst: &mut [u8; EXT4_SUPER_SIZE],
) -> Result<(), i64> {
    let mut sec0 = [0u8; SECTOR_SIZE];
    let mut sec1 = [0u8; SECTOR_SIZE];
    blk.read_sector(EXT4_SUPER_LBA, &mut sec0)?;
    blk.read_sector(EXT4_SUPER_LBA + 1, &mut sec1)?;
    dst[..SECTOR_SIZE].copy_from_slice(&sec0);
    dst[SECTOR_SIZE..].copy_from_slice(&sec1);
    Ok(())
}

fn write_superblock_raw<B: BlockDevice>(
    blk: &mut B,
    src: &[u8; EXT4_SUPER_SIZE],
) -> Result<(), i64> {
    let mut sec0 = [0u8; SECTOR_SIZE];
    let mut sec1 = [0u8; SECTOR_SIZE];
    sec0.copy_from_slice(&src[..SECTOR_SIZE]);
    sec1.copy_from_slice(&src[SECTOR_SIZE..]);
    blk.write_sector(EXT4_SUPER_LBA, &sec0)?;
    blk.write_sector(EXT4_SUPER_LBA + 1, &sec1)?;
    Ok(())
}

fn read_block_raw<B: BlockDevice>(
    blk: &mut B,
    block_size: usize,
    pblk: u64,
    dst: &mut [u8],
) -> Result<(), i64> {
    if dst.len() != block_size {
        return Err(errno::ERR_INVAL);
    }
    let sectors = (block_size / SECTOR_SIZE) as u64;
    let base_lba = pblk.checked_mul(sectors).ok_or(errno::ERR_OVERFLOW)?;
    let mut sec = [0u8; SECTOR_SIZE];
    for i in 0..sectors {
        blk.read_sector(base_lba + i, &mut sec)?;
        let off = (i as usize) * SECTOR_SIZE;
        dst[off..off + SECTOR_SIZE].copy_from_slice(&sec);
    }
    Ok(())
}

fn write_block_raw<B: BlockDevice>(
    blk: &mut B,
    block_size: usize,
    pblk: u64,
    src: &[u8],
) -> Result<(), i64> {
    if src.len() != block_size {
        return Err(errno::ERR_INVAL);
    }
    let sectors = (block_size / SECTOR_SIZE) as u64;
    let base_lba = pblk.checked_mul(sectors).ok_or(errno::ERR_OVERFLOW)?;
    let mut sec = [0u8; SECTOR_SIZE];
    for i in 0..sectors {
        let off = (i as usize) * SECTOR_SIZE;
        sec.copy_from_slice(&src[off..off + SECTOR_SIZE]);
        blk.write_sector(base_lba + i, &sec)?;
    }
    Ok(())
}

fn write_dir_entry(
    buf: &mut [u8],
    off: usize,
    ino: u32,
    rec_len: u16,
    file_type: u8,
    name: &[u8],
) {
    write_le32(buf, off, ino);
    write_le16(buf, off + 4, rec_len);
    buf[off + 6] = name.len() as u8;
    buf[off + 7] = file_type;
    buf[off + EXT4_DIR_ENTRY_HEADER_SIZE..off + EXT4_DIR_ENTRY_HEADER_SIZE + name.len()]
        .copy_from_slice(name);
}

#[inline]
fn bitmap_test(bitmap: &[u8], bit: usize) -> bool {
    (bitmap[bit / 8] & (1u8 << (bit % 8))) != 0
}

#[inline]
fn bitmap_set(bitmap: &mut [u8], bit: usize) {
    bitmap[bit / 8] |= 1u8 << (bit % 8);
}

#[inline]
fn bitmap_clear(bitmap: &mut [u8], bit: usize) {
    bitmap[bit / 8] &= !(1u8 << (bit % 8));
}

fn bitmap_find_free(bitmap: &[u8], limit: usize) -> Option<usize> {
    bitmap_find_free_from(bitmap, 0, limit)
}

fn bitmap_find_free_from(bitmap: &[u8], start: usize, limit: usize) -> Option<usize> {
    let mut bit = start;
    while bit < limit {
        // Fast skip full bytes when byte-aligned.
        if (bit & 7) == 0 && bit + 8 <= limit && bitmap[bit / 8] == 0xFF {
            bit += 8;
            continue;
        }
        if !bitmap_test(bitmap, bit) {
            return Some(bit);
        }
        bit += 1;
    }
    None
}

fn read_extent_leaves(buf: &[u8], count: usize) -> Vec<ExtentLeaf> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = EXT4_EXT_ENTRY_SIZE + i * EXT4_EXT_ENTRY_SIZE;
        out.push(ExtentLeaf::from_bytes(&buf[off..off + EXT4_EXT_ENTRY_SIZE]));
    }
    out
}

fn write_extent_leaves(buf: &mut [u8], leaves: &[ExtentLeaf], max: u16, generation: u32) {
    buf.fill(0);
    let hdr = ExtentHeader {
        magic: EXT4_EXT_MAGIC,
        entries: leaves.len() as u16,
        max,
        depth: 0,
        generation,
    };
    hdr.write_to(&mut buf[0..EXT4_EXT_ENTRY_SIZE]);
    for (i, leaf) in leaves.iter().enumerate() {
        let off = EXT4_EXT_ENTRY_SIZE + i * EXT4_EXT_ENTRY_SIZE;
        leaf.write_to(&mut buf[off..off + EXT4_EXT_ENTRY_SIZE]);
    }
}

fn read_extent_indices(buf: &[u8], count: usize) -> Vec<ExtentIdx> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = EXT4_EXT_ENTRY_SIZE + i * EXT4_EXT_ENTRY_SIZE;
        out.push(ExtentIdx::from_bytes(&buf[off..off + EXT4_EXT_ENTRY_SIZE]));
    }
    out
}

fn write_extent_indices(
    buf: &mut [u8],
    indices: &[ExtentIdx],
    max: u16,
    depth: u16,
    generation: u32,
) {
    buf.fill(0);
    let hdr = ExtentHeader {
        magic: EXT4_EXT_MAGIC,
        entries: indices.len() as u16,
        max,
        depth,
        generation,
    };
    hdr.write_to(&mut buf[0..EXT4_EXT_ENTRY_SIZE]);
    for (i, idx) in indices.iter().enumerate() {
        let off = EXT4_EXT_ENTRY_SIZE + i * EXT4_EXT_ENTRY_SIZE;
        idx.write_to(&mut buf[off..off + EXT4_EXT_ENTRY_SIZE]);
    }
}

/// Inserts `(lblk, pblk)` into a sorted `ExtentLeaf` vector, coalescing with adjacent
/// contiguous initialized extents on either side (up to `EXT4_MAX_INIT_EXTENT_LEN`).
fn insert_or_coalesce_leaf(leaves: &mut Vec<ExtentLeaf>, lblk: u32, pblk: u64) {
    let pos = leaves.partition_point(|e| e.ee_block < lblk);

    // Try extending the preceding extent.
    let mut merged_prev = false;
    if pos > 0 {
        let prev = &mut leaves[pos - 1];
        if !prev.is_unwritten()
            && prev.ee_len < EXT4_MAX_INIT_EXTENT_LEN
            && prev.ee_block + (prev.ee_len as u32) == lblk
            && prev.start_phys() + (prev.ee_len as u64) == pblk
        {
            prev.ee_len += 1;
            merged_prev = true;
        }
    }

    if merged_prev {
        // Also merge with the following extent if it now touches contiguously.
        if pos < leaves.len() {
            let prev = leaves[pos - 1];
            let next = leaves[pos];
            if !next.is_unwritten()
                && (prev.ee_len as u32) + (next.ee_len as u32) <= (EXT4_MAX_INIT_EXTENT_LEN as u32)
                && prev.ee_block + (prev.ee_len as u32) == next.ee_block
                && prev.start_phys() + (prev.ee_len as u64) == next.start_phys()
            {
                leaves[pos - 1].ee_len += next.ee_len;
                leaves.remove(pos);
            }
        }
        return;
    }

    // Try prepending to the following extent.
    if pos < leaves.len() {
        let next = &mut leaves[pos];
        if !next.is_unwritten()
            && next.ee_len < EXT4_MAX_INIT_EXTENT_LEN
            && lblk + 1 == next.ee_block
            && pblk + 1 == next.start_phys()
        {
            *next = ExtentLeaf::new(lblk, next.ee_len + 1, pblk);
            return;
        }
    }

    leaves.insert(pos, ExtentLeaf::new(lblk, 1, pblk));
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_fs::BlockReader;

    /// In-memory 512-byte sector block device for host testing.
    struct MemDisk {
        data: Vec<u8>,
    }

    impl MemDisk {
        fn new_mib(mib: usize) -> Self {
            Self {
                data: vec![0u8; mib * 1024 * 1024],
            }
        }
    }

    impl BlockReader for MemDisk {
        fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
            let off = (lba as usize)
                .checked_mul(SECTOR_SIZE)
                .ok_or(errno::ERR_OVERFLOW)?;
            if off + SECTOR_SIZE > self.data.len() {
                return Err(errno::ERR_INVAL);
            }
            buf.copy_from_slice(&self.data[off..off + SECTOR_SIZE]);
            Ok(())
        }
    }

    impl BlockDevice for MemDisk {
        fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
            let off = (lba as usize)
                .checked_mul(SECTOR_SIZE)
                .ok_or(errno::ERR_OVERFLOW)?;
            if off + SECTOR_SIZE > self.data.len() {
                return Err(errno::ERR_INVAL);
            }
            self.data[off..off + SECTOR_SIZE].copy_from_slice(buf);
            Ok(())
        }

        fn sector_count(&self) -> u64 {
            (self.data.len() / SECTOR_SIZE) as u64
        }
    }

    #[test]
    fn format_and_remount_superblock_invariants() {
        let disk = MemDisk::new_mib(4);
        let vol = Ext4Volume::format(disk, "CAIRN_EXT4").expect("format 4 MiB ext4");
        assert_eq!(vol.label(), "CAIRN_EXT4");
        assert_eq!(vol.block_size(), 4096);
        assert_eq!(vol.total_blocks(), 1024);
        assert!(vol.free_blocks() > 950 && vol.free_blocks() < 1024);
        assert!(vol.free_inodes() > 200);

        let fb = vol.free_blocks();
        let fi = vol.free_inodes();
        let disk = vol.into_inner();

        // Check raw on-disk superblock magic & fields at byte offset 1024.
        assert_eq!(read_le16(&disk.data, 1024 + 56), EXT4_SUPER_MAGIC);
        assert_eq!(read_le32(&disk.data, 1024 + 24), 2); // 4 KiB blocks
        assert_eq!(read_le16(&disk.data, 1024 + 88), 256); // 256B inodes
        assert_eq!(
            read_le32(&disk.data, 1024 + 96),
            EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS
        );

        let mut remounted = Ext4Volume::mount(disk).expect("remount ext4");
        assert_eq!(remounted.label(), "CAIRN_EXT4");
        assert_eq!(remounted.free_blocks(), fb);
        assert_eq!(remounted.free_inodes(), fi);

        let root_stat = remounted.stat("/").expect("stat root");
        assert_eq!(root_stat.ino, EXT4_ROOT_INO);
        assert!(root_stat.is_dir);
        assert!(!root_stat.is_symlink);
        assert_eq!(root_stat.links, 2);

        let entries = remounted.list_dir("/").expect("list root");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec![".", ".."]);

        // open_or_format must mount existing volume without reformatting.
        let disk = remounted.into_inner();
        let opened = Ext4Volume::open_or_format(disk, "OTHER").expect("open existing");
        assert_eq!(opened.label(), "CAIRN_EXT4");
    }

    #[test]
    fn mkdir_create_write_read_multiblock_extents_and_remount() {
        let disk = MemDisk::new_mib(4);
        let mut vol = Ext4Volume::format(disk, "DATA").unwrap();

        let etc_ino = vol.mkdir("/etc").unwrap();
        let sub_ino = vol.mkdir("/etc/cairn").unwrap();
        assert_ne!(etc_ino, sub_ino);
        assert_eq!(vol.stat("/etc").unwrap().links, 3); // root + . + cairn/..

        // Write a 48 KiB multi-block file spanning 12 contiguous blocks (single coalesced extent).
        let mut payload = Vec::with_capacity(48 * 1024 + 137);
        for i in 0..(48 * 1024 + 137) {
            payload.push(((i * 31 + 7) & 0xFF) as u8);
        }
        vol.write_file("/etc/cairn/config.bin", &payload).unwrap();

        let empty_ino = vol.create_file("/etc/empty.txt").unwrap();
        assert_eq!(vol.stat_ino(empty_ino).unwrap().size, 0);

        // Verify coalesced extent (single leaf entry covering 13 blocks).
        let cfg_ino = vol.resolve_path("/etc/cairn/config.bin").unwrap();
        let cfg_inode = vol.read_inode(cfg_ino).unwrap();
        let hdr = ExtentHeader::from_bytes(&cfg_inode.block).unwrap();
        assert_eq!(hdr.depth, 0);
        assert_eq!(hdr.entries, 1);
        let leaf = ExtentLeaf::from_bytes(&cfg_inode.block[12..24]);
        assert_eq!(leaf.ee_block, 0);
        assert_eq!(leaf.ee_len, 13);

        // Remount from raw disk and verify everything persisted.
        let disk = vol.into_inner();
        let mut vol2 = Ext4Volume::mount(disk).unwrap();
        assert_eq!(vol2.read_file("/etc/cairn/config.bin").unwrap(), payload);
        assert_eq!(vol2.read_file("/etc/empty.txt").unwrap(), Vec::<u8>::new());

        let dir_entries = vol2.list_dir("/etc/cairn").unwrap();
        assert!(dir_entries
            .iter()
            .any(|e| e.name == "config.bin" && !e.is_dir && e.file_type == EXT4_FT_REG_FILE));
    }

    #[test]
    fn write_at_truncate_and_sparse_growth() {
        let disk = MemDisk::new_mib(4);
        let mut vol = Ext4Volume::format(disk, "SPARSE").unwrap();

        let ino = vol.create_file("/sparse.dat").unwrap();
        let fb_before = vol.free_blocks();

        // Write at offset 20000 (creates sparse hole for blocks 0..4, allocates only block 4..5).
        let msg = b"hello-sparse-ext4!";
        assert_eq!(vol.write_at(ino, 20000, msg).unwrap(), msg.len());
        assert_eq!(vol.stat_ino(ino).unwrap().size, 20000 + msg.len() as u64);
        // Only 1 data block should be allocated!
        assert_eq!(vol.free_blocks(), fb_before - 1);

        // Reading across the hole must return zeros followed by `msg`.
        let full = vol.read_file("/sparse.dat").unwrap();
        assert_eq!(full.len(), 20000 + msg.len());
        assert!(full[..20000].iter().all(|&b| b == 0));
        assert_eq!(&full[20000..], msg);

        // Truncate down into the middle of the written region, then sparsely grow back out.
        vol.truncate(ino, 20005).unwrap();
        assert_eq!(vol.stat_ino(ino).unwrap().size, 20005);
        vol.truncate(ino, 25000).unwrap();
        assert_eq!(vol.stat_ino(ino).unwrap().size, 25000);

        let mut slice = [0xAAu8; 32];
        let n = vol.read_at(ino, 20000, &mut slice).unwrap();
        assert_eq!(n, 32);
        assert_eq!(&slice[..5], b"hello");
        // Tail past the prior truncation point MUST be zeroed!
        assert!(slice[5..].iter().all(|&b| b == 0));

        // Truncate to 0 must reclaim the allocated data block.
        vol.truncate(ino, 0).unwrap();
        assert_eq!(vol.stat_ino(ino).unwrap().size, 0);
        assert_eq!(vol.free_blocks(), fb_before);
    }

    #[test]
    fn unlink_reclaims_blocks_and_inodes() {
        let disk = MemDisk::new_mib(4);
        let mut vol = Ext4Volume::format(disk, "RECLAIM").unwrap();

        let fb0 = vol.free_blocks();
        let fi0 = vol.free_inodes();

        vol.mkdir("/work").unwrap();
        let data = vec![0x5Au8; 16 * 4096];
        vol.write_file("/work/a.bin", &data).unwrap();
        vol.write_file("/work/b.bin", &data).unwrap();
        vol.write_file("/work/c.bin", &data).unwrap();

        assert!(vol.free_blocks() < fb0 - 48);
        assert_eq!(vol.free_inodes(), fi0 - 4);

        // Cannot unlink non-empty directory.
        assert_eq!(vol.unlink("/work").unwrap_err(), errno::ERR_BUSY);

        // Remove middle entry, then first and last (exercises rec_len coalescing & inode=0 slot).
        vol.unlink("/work/b.bin").unwrap();
        vol.unlink("/work/a.bin").unwrap();
        vol.unlink("/work/c.bin").unwrap();
        vol.unlink("/work").unwrap();

        // All blocks and inodes must be completely reclaimed!
        assert_eq!(vol.free_blocks(), fb0);
        assert_eq!(vol.free_inodes(), fi0);
        assert!(vol.resolve_path("/work").is_err());

        // Directory entry coalescing allows reusing space in root dir cleanly.
        for i in 0..32 {
            let path = alloc::format!("/file_{i:02}.txt");
            vol.write_file(&path, b"ok").unwrap();
            vol.unlink(&path).unwrap();
        }
        assert_eq!(vol.free_blocks(), fb0);
        assert_eq!(vol.free_inodes(), fi0);
    }

    #[test]
    fn symlink_fast_and_long_roundtrip() {
        let disk = MemDisk::new_mib(4);
        let mut vol = Ext4Volume::format(disk, "SYMLINK").unwrap();

        vol.mkdir("/dir").unwrap();
        vol.write_file("/dir/hello.txt", b"world").unwrap();

        let fb_before_fast = vol.free_blocks();
        let fast_ino = vol.symlink("/dir/hello.txt", "/fast_link").unwrap();
        // Fast symlink (<= 60B) consumes 0 data blocks!
        assert_eq!(vol.free_blocks(), fb_before_fast);

        let st = vol.stat("/fast_link").unwrap();
        assert_eq!(st.ino, fast_ino);
        assert!(st.is_symlink);
        assert!(!st.is_dir);
        assert_eq!(st.size, "/dir/hello.txt".len() as u64);
        assert_eq!(vol.readlink("/fast_link").unwrap(), "/dir/hello.txt");
        assert_eq!(vol.read_file("/fast_link").unwrap(), b"world");

        // Long symlink (> 60B) allocates an extent block.
        let long_target = "/very/long/symlink/target/path/that/exceeds/sixty/bytes/easily/hello.txt";
        assert!(long_target.len() > EXT4_FAST_SYMLINK_MAX);
        let fb_before_long = vol.free_blocks();
        let long_ino = vol.symlink(long_target, "/long_link").unwrap();
        assert_eq!(vol.free_blocks(), fb_before_long - 1);

        let long_st = vol.stat("/long_link").unwrap();
        assert_eq!(long_st.ino, long_ino);
        assert!(long_st.is_symlink);
        assert_eq!(long_st.size, long_target.len() as u64);
        assert_eq!(vol.readlink("/long_link").unwrap(), long_target);

        // Remount and verify both symlinks persist cleanly.
        let disk = vol.into_inner();
        let mut vol2 = Ext4Volume::mount(disk).unwrap();
        assert_eq!(vol2.readlink("/fast_link").unwrap(), "/dir/hello.txt");
        assert_eq!(vol2.readlink("/long_link").unwrap(), long_target);

        // Unlinking long symlink reclaims its extent block; fast symlink frees 0 blocks.
        let fb_now = vol2.free_blocks();
        vol2.unlink("/long_link").unwrap();
        assert_eq!(vol2.free_blocks(), fb_now + 1);
        vol2.unlink("/fast_link").unwrap();
        assert_eq!(vol2.free_blocks(), fb_now + 1);
    }

    #[test]
    fn depth1_extent_tree_handles_fragmented_file() {
        let disk = MemDisk::new_mib(4);
        let mut vol = Ext4Volume::format(disk, "FRAG").unwrap();

        let fb0 = vol.free_blocks();
        let fi0 = vol.free_inodes();

        let a_ino = vol.create_file("/frag_a.bin").unwrap();
        let b_ino = vol.create_file("/frag_b.bin").unwrap();

        // Interleave 1-block writes between two files so `frag_a.bin` gets 12 disjoint
        // non-contiguous physical blocks, forcing automatic promotion from depth-0 -> depth-1!
        let mut expected_a = Vec::new();
        let mut expected_b = Vec::new();
        for blk_idx in 0u32..12 {
            let chunk_a = vec![(0x10 + blk_idx) as u8; 4096];
            let chunk_b = vec![(0xA0 + blk_idx) as u8; 4096];
            vol.write_at(a_ino, (blk_idx as u64) * 4096, &chunk_a).unwrap();
            vol.write_at(b_ino, (blk_idx as u64) * 4096, &chunk_b).unwrap();
            expected_a.extend_from_slice(&chunk_a);
            expected_b.extend_from_slice(&chunk_b);
        }

        // Confirm inode `frag_a.bin` promoted to depth-1 extent tree.
        let a_inode = vol.read_inode(a_ino).unwrap();
        let hdr = ExtentHeader::from_bytes(&a_inode.block).unwrap();
        assert_eq!(hdr.depth, 1);
        assert_eq!(hdr.entries, 1);

        // Remount and verify full fragmented read fidelity.
        let disk = vol.into_inner();
        let mut vol2 = Ext4Volume::mount(disk).unwrap();
        assert_eq!(vol2.read_file("/frag_a.bin").unwrap(), expected_a);
        assert_eq!(vol2.read_file("/frag_b.bin").unwrap(), expected_b);

        // Unlinking both must reclaim all data blocks AND both depth-1 extent leaf blocks!
        vol2.unlink("/frag_a.bin").unwrap();
        vol2.unlink("/frag_b.bin").unwrap();
        assert_eq!(vol2.free_blocks(), fb0);
        assert_eq!(vol2.free_inodes(), fi0);
    }

    #[test]
    fn classic_indirect_block_read_fallback() {
        let disk = MemDisk::new_mib(4);
        let mut vol = Ext4Volume::format(disk, "CLASSIC").unwrap();

        // Manually craft a classic ext2/3 inode (without EXT4_EXTENTS_FL) using 12 direct
        // blocks + 1 single-indirect block pointing to block 12.
        let ino = vol.create_file("/legacy.bin").unwrap();
        let mut inode = vol.read_inode(ino).unwrap();
        inode.flags = 0; // Disable EXT4_EXTENTS_FL to exercise classic fallback.
        inode.block.fill(0);

        let mut expected = Vec::new();
        for i in 0..12usize {
            let pblk = vol.alloc_block(None).unwrap();
            let block_data = vec![(0x30 + i) as u8; 4096];
            vol.write_block(pblk, &block_data).unwrap();
            write_le32(&mut inode.block, i * 4, pblk as u32);
            expected.extend_from_slice(&block_data);
        }

        // Single indirect block for logical block 12 and 13.
        let ind_pblk = vol.alloc_block(None).unwrap();
        let mut ind_buf = vec![0u8; 4096];
        for j in 0..2usize {
            let pblk = vol.alloc_block(None).unwrap();
            let block_data = vec![(0x70 + j) as u8; 4096];
            vol.write_block(pblk, &block_data).unwrap();
            write_le32(&mut ind_buf, j * 4, pblk as u32);
            expected.extend_from_slice(&block_data);
        }
        vol.write_block(ind_pblk, &ind_buf).unwrap();
        write_le32(&mut inode.block, 12 * 4, ind_pblk as u32);

        inode.set_size((14 * 4096) as u64);
        inode.blocks_lo = 15 * 8;
        vol.write_inode(ino, &inode).unwrap();

        let read_back = vol.read_file("/legacy.bin").unwrap();
        assert_eq!(read_back, expected);
    }

    #[test]
    fn open_or_format_1mib_and_multiblock_dir_growth() {
        let disk = MemDisk::new_mib(1);
        let mut vol = Ext4Volume::open_or_format(disk, "TINY1M").unwrap();
        assert_eq!(vol.label(), "TINY1M");
        assert_eq!(vol.total_blocks(), 256);

        // Create a directory and insert enough entries (each ~28B) to span > 1 directory block.
        // We only have ~54 inodes on 1 MiB, so test multi-block dir on 4 MiB below.
        vol.write_file("/hello.txt", b"small disk").unwrap();
        assert_eq!(vol.read_file("/hello.txt").unwrap(), b"small disk");

        let disk4 = MemDisk::new_mib(4);
        let mut vol4 = Ext4Volume::format(disk4, "BIGDIR").unwrap();
        vol4.mkdir("/many").unwrap();
        let fb0 = vol4.free_blocks();
        let fi0 = vol4.free_inodes();

        // 180 entries with 24-byte names (~32 bytes each -> ~5760 bytes > 4096B => 2 dir blocks).
        for i in 0..180 {
            let p = alloc::format!("/many/long_entry_name_{i:04}.txt");
            vol4.create_file(&p).unwrap();
        }
        assert_eq!(vol4.stat("/many").unwrap().size, 8192);
        let entries = vol4.list_dir("/many").unwrap();
        assert_eq!(entries.len(), 182); // 180 files + "." + ".."

        for i in 0..180 {
            let p = alloc::format!("/many/long_entry_name_{i:04}.txt");
            vol4.unlink(&p).unwrap();
        }
        assert_eq!(vol4.list_dir("/many").unwrap().len(), 2);
        vol4.unlink("/many").unwrap();
        // Removing `/many` reclaims BOTH directory data blocks + its inode!
        assert_eq!(vol4.free_blocks(), fb0 + 1); // +1 for `/many`'s original block before fb0
        assert_eq!(vol4.free_inodes(), fi0 + 1);
    }
}
