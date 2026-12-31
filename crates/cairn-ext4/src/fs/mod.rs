//! Read/write Linux-interop `ext4` filesystem implementation over [`cairn_fs::BlockDevice`].

mod alloc;
mod dir;
mod extent;
mod io;
#[cfg(test)]
mod tests;

use ::alloc::string::String;
use ::alloc::vec;
use ::alloc::vec::Vec;

use cairn_abi::errno;
use cairn_fs::{BlockDevice, SECTOR_SIZE};

use crate::layout::{
    BlockGroupDesc, DEFAULT_DIR_PERM, EXT4_BLOCKS_PER_GROUP_4K, EXT4_DEFAULT_BLOCK_SIZE,
    EXT4_DESC_SIZE_32, EXT4_DYNAMIC_REV, EXT4_EXTENTS_FL, EXT4_EXT_ENTRY_SIZE, EXT4_EXT_MAGIC,
    EXT4_FEATURE_INCOMPAT_EXTENTS, EXT4_FEATURE_INCOMPAT_FILETYPE,
    EXT4_FEATURE_RO_COMPAT_LARGE_FILE, EXT4_FIRST_INO, EXT4_FT_DIR, EXT4_INLINE_EXTENT_MAX,
    EXT4_INODE_SIZE, EXT4_LOG_BLOCK_SIZE_4K, EXT4_ROOT_INO, EXT4_SUPER_MAGIC, EXT4_SUPER_SIZE,
    EXT4_VALID_FS, ExtentHeader, ExtentLeaf, Inode, S_IFDIR, Superblock, write_le16,
};

use self::alloc::bitmap_set;
use self::dir::write_dir_entry;
use self::io::{read_block_raw, read_superblock_raw, write_block_raw, write_superblock_raw};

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

/// Number of 4 KiB metadata blocks held in [`Ext4Volume`]'s write-through LRU block cache.
pub const BLOCK_CACHE_ENTRIES: usize = 256;

struct BlockCacheEntry {
    pblk: u64,
    last_used: u64,
    valid: bool,
    data: Vec<u8>,
}

/// 256-entry indexed write-through LRU block cache accelerating repeated metadata & directory reads.
pub(super) struct BlockCache {
    block_size: usize,
    clock: u64,
    hits: u64,
    misses: u64,
    entries: Vec<BlockCacheEntry>,
    index: ::alloc::collections::BTreeMap<u64, usize>,
}

impl BlockCache {
    pub(super) fn new(block_size: usize) -> Self {
        Self {
            block_size,
            clock: 0,
            hits: 0,
            misses: 0,
            entries: Vec::new(),
            index: ::alloc::collections::BTreeMap::new(),
        }
    }

    #[inline]
    fn tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    pub(super) fn get(&mut self, pblk: u64, dst: &mut [u8]) -> bool {
        if dst.len() != self.block_size {
            return false;
        }
        if let Some(&idx) = self.index.get(&pblk) {
            let ts = self.tick();
            let entry = &mut self.entries[idx];
            entry.last_used = ts;
            dst.copy_from_slice(&entry.data);
            self.hits = self.hits.saturating_add(1);
            true
        } else {
            self.misses = self.misses.saturating_add(1);
            false
        }
    }

    pub(super) fn put(&mut self, pblk: u64, src: &[u8]) {
        if src.len() != self.block_size {
            return;
        }
        let ts = self.tick();
        if let Some(&idx) = self.index.get(&pblk) {
            let entry = &mut self.entries[idx];
            entry.last_used = ts;
            entry.data.copy_from_slice(src);
            return;
        }

        let slot = if let Some(empty) = self.entries.iter().position(|e| !e.valid) {
            empty
        } else if self.entries.len() < BLOCK_CACHE_ENTRIES {
            let idx = self.entries.len();
            self.entries.push(BlockCacheEntry {
                pblk,
                last_used: ts,
                valid: true,
                data: src.to_vec(),
            });
            self.index.insert(pblk, idx);
            return;
        } else {
            // Evict least-recently-used slot.
            let victim = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(i, _)| i)
                .unwrap_or(0);
            let old_pblk = self.entries[victim].pblk;
            self.index.remove(&old_pblk);
            victim
        };

        let entry = &mut self.entries[slot];
        entry.pblk = pblk;
        entry.last_used = ts;
        entry.valid = true;
        entry.data.copy_from_slice(src);
        self.index.insert(pblk, slot);
    }

    pub(super) fn invalidate_block(&mut self, pblk: u64) {
        if let Some(idx) = self.index.remove(&pblk) {
            self.entries[idx].valid = false;
        }
    }

    pub(super) fn invalidate_all(&mut self) {
        for entry in &mut self.entries {
            entry.valid = false;
        }
        self.index.clear();
    }

    pub(super) fn stats(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }
}

/// Mounted read/write Linux `ext4` filesystem over a [`BlockDevice`].
pub struct Ext4Volume<B: BlockDevice> {
    blk: B,
    sb: Superblock,
    groups: Vec<BlockGroupDesc>,
    label: String,
    cache: BlockCache,
    dirty: bool,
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
    ///
    /// Preserves `errno::ERR_NOSYS` without reformatting so foreign Linux volumes with
    /// unsupported incompatible features are never clobbered.
    pub fn open_or_format(blk: B, label: &str) -> Result<Self, i64> {
        match Self::mount_inner(blk) {
            Ok(vol) => Ok(vol),
            Err((_, errno::ERR_NOSYS)) => Err(errno::ERR_NOSYS),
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
        if let Err(e) = sb.validate_supported_features() {
            return Err((blk, e));
        }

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

        let Some(inode_table_bytes) =
            (sb.inodes_per_group as u64).checked_mul(sb.inode_size as u64)
        else {
            return Err((blk, errno::ERR_INVAL));
        };
        let inode_table_blocks = inode_table_bytes.div_ceil(block_size as u64);

        let mut groups = Vec::with_capacity(group_count as usize);
        for g in 0..(group_count as usize) {
            let off = g * desc_size;
            let desc = BlockGroupDesc::from_bytes(&bgdt_raw[off..off + desc_size], is_64bit);
            let Some(it_end) = desc.inode_table.checked_add(inode_table_blocks) else {
                return Err((blk, errno::ERR_INVAL));
            };
            if desc.block_bitmap >= sb.blocks_count
                || desc.inode_bitmap >= sb.blocks_count
                || desc.inode_table >= sb.blocks_count
                || it_end > sb.blocks_count
            {
                return Err((blk, errno::ERR_INVAL));
            }
            groups.push(desc);
        }

        let label = String::from(sb.label_str());
        let cache = BlockCache::new(block_size);
        let mut vol = Self {
            blk,
            sb,
            groups,
            label,
            cache,
            dirty: false,
        };

        // Validate root inode (inode 2) is a directory.
        match vol.read_inode(EXT4_ROOT_INO) {
            Ok(root) if root.is_dir() && root.links_count > 0 => Ok(vol),
            Ok(_) => Err((vol.blk, errno::ERR_INVAL)),
            Err(e) => Err((vol.blk, e)),
        }
    }

    /// Marks the superblock cleanly unmounted (`s_state = EXT4_VALID_FS`), writes
    /// the superblock to disk when dirty (or not yet marked valid), flushes the
    /// underlying block device, and invalidates the in-memory block cache.
    pub fn sync_and_unmount(&mut self) -> Result<(), i64> {
        if self.dirty || self.sb.state != EXT4_VALID_FS {
            self.sb.state = EXT4_VALID_FS;
            self.write_superblock()?;
            self.dirty = false;
        }
        self.blk.flush()?;
        self.cache.invalidate_all();
        Ok(())
    }

    /// Returns `(hits, misses)` telemetry for the 32-entry write-through LRU block cache.
    pub fn cache_stats(&self) -> (u64, u64) {
        self.cache.stats()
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

    /// Returns metadata for `rel_path` strictly confined under `root_path`
    /// (does not follow a final symlink, rejects intermediate symlinks escaping `root_path`).
    pub fn stat_confined(&mut self, root_path: &str, rel_path: &str) -> Result<Ext4Stat, i64> {
        let ino = self.resolve_path_confined(root_path, rel_path, false)?;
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
}
