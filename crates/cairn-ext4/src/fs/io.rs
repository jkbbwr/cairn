//! File data I/O, truncation, and low-level metadata/block I/O for [`Ext4Volume`].

use ::alloc::vec;
use ::alloc::vec::Vec;

use cairn_abi::errno;
use cairn_fs::{BlockDevice, SECTOR_SIZE};

use crate::layout::{
    DEFAULT_FILE_PERM, EXT4_EXTENTS_FL, EXT4_FT_REG_FILE, EXT4_ROOT_INO, EXT4_SUPER_LBA,
    EXT4_SUPER_SIZE, Inode, S_IFREG,
};

use super::extent::BlockMapping;
use super::Ext4Volume;

impl<B: BlockDevice> Ext4Volume<B> {
    /// Reads the entire contents of the regular file at `path` (following symlinks).
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, i64> {
        let ino = self.resolve_path_opts(EXT4_ROOT_INO, path, true, 0)?;
        self.read_file_ino(ino)
    }

    /// Reads the regular file at `rel_path` strictly confined under `root_path`
    /// (rejecting symlinks that attempt to escape above `root_path`).
    pub fn read_file_confined(&mut self, root_path: &str, rel_path: &str) -> Result<Vec<u8>, i64> {
        let ino = self.resolve_path_confined(root_path, rel_path, true)?;
        self.read_file_ino(ino)
    }

    fn read_file_ino(&mut self, ino: u32) -> Result<Vec<u8>, i64> {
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
    /// Sparse holes return zero bytes. Full-block contiguous mapped runs issue direct
    /// multi-block `read_sectors` DMA (up to 64 KiB) bypassing the metadata `BlockCache`.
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
        let sectors_per_block = (block_size / SECTOR_SIZE) as u64;
        let max_direct_blocks = (64 * 1024 / block_size).max(1);
        let mut blk_buf: Vec<u8> = Vec::new();
        let mut copied = 0usize;

        while copied < to_read {
            let file_pos = offset + (copied as u64);
            let lblk = u32::try_from(file_pos / (block_size as u64))
                .map_err(|_| errno::ERR_OVERFLOW)?;
            let in_blk = (file_pos % (block_size as u64)) as usize;
            let rem = to_read - copied;

            let (mapping, run_blocks) = self.map_logical_block_run(&inode, lblk)?;
            match mapping {
                BlockMapping::Mapped(pblk) => {
                    // Direct multi-block read fast path when block-aligned with >= 1 full block.
                    if in_blk == 0 && rem >= block_size {
                        let full_blks = (rem / block_size)
                            .min(run_blocks as usize)
                            .min(max_direct_blocks);
                        if pblk
                            .checked_add(full_blks as u64)
                            .is_none_or(|e| e > self.sb.blocks_count)
                        {
                            return Err(errno::ERR_INVAL);
                        }
                        let bytes = full_blks * block_size;
                        let base_lba = pblk
                            .checked_mul(sectors_per_block)
                            .ok_or(errno::ERR_OVERFLOW)?;
                        self.blk
                            .read_sectors(base_lba, &mut dst[copied..copied + bytes])?;
                        copied += bytes;
                        continue;
                    }
                    let chunk = (block_size - in_blk).min(rem);
                    if blk_buf.len() != block_size {
                        blk_buf.resize(block_size, 0);
                    }
                    self.read_block(pblk, &mut blk_buf)?;
                    dst[copied..copied + chunk].copy_from_slice(&blk_buf[in_blk..in_blk + chunk]);
                    copied += chunk;
                }
                BlockMapping::Hole | BlockMapping::Unwritten(_) => {
                    let max_zero = (run_blocks as usize)
                        .saturating_mul(block_size)
                        .saturating_sub(in_blk)
                        .min(rem);
                    let chunk = max_zero.max((block_size - in_blk).min(rem));
                    dst[copied..copied + chunk].fill(0);
                    copied += chunk;
                }
            }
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
        if let Err(e) = self.write_inode(ino, &inode) {
            let _ = self.free_inode(ino, false);
            return Err(e);
        }
        if let Err(e) = self.dir_add_entry(parent_ino, name, ino, EXT4_FT_REG_FILE) {
            let _ = self.free_inode(ino, false);
            return Err(e);
        }
        self.blk.flush()?;
        Ok(ino)
    }

    /// Writes `data` to `path`, creating the file if missing or truncating it if it exists.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        let (parent_ino, name) = self.resolve_parent_and_name(path)?;
        self.write_file_in_parent(EXT4_ROOT_INO, None, parent_ino, name, data)
    }

    /// Writes `data` to `rel_path` strictly confined under `root_path`.
    pub fn write_file_confined(
        &mut self,
        root_path: &str,
        rel_path: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let root_ino = self.resolve_confined_root(root_path)?;
        let (mut dir_stack, name) = self.resolve_parent_and_name_confined(root_ino, rel_path)?;
        let parent_ino = *dir_stack.last().ok_or(errno::ERR_INVAL)?;
        self.write_file_in_parent(root_ino, Some(&mut dir_stack), parent_ino, name, data)
    }

    fn write_file_in_parent(
        &mut self,
        root_ino: u32,
        confined_stack: Option<&mut Vec<u32>>,
        parent_ino: u32,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let ino = match self.dir_lookup(parent_ino, name)? {
            Some(existing) => {
                let target_ino = match confined_stack {
                    Some(stack) => self.follow_if_symlink_confined(root_ino, stack, existing, 0)?,
                    None => self.follow_if_symlink(parent_ino, existing, 0)?,
                };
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
                if let Err(e) = self.write_inode(new_ino, &inode) {
                    let _ = self.free_inode(new_ino, false);
                    return Err(e);
                }
                if let Err(e) = self.dir_add_entry(parent_ino, name, new_ino, EXT4_FT_REG_FILE) {
                    let _ = self.free_inode(new_ino, false);
                    return Err(e);
                }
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
        let mut prealloc_pool: Vec<u64> = Vec::new();
        let mut prealloc_idx: usize = 0;

        let loop_res: Result<(), i64> = (|| {
            while written < src.len() {
                let file_pos = offset + (written as u64);
                let lblk = u32::try_from(file_pos / (block_size as u64))
                    .map_err(|_| errno::ERR_OVERFLOW)?;
                let in_blk = (file_pos % (block_size as u64)) as usize;
                let chunk = (block_size - in_blk).min(src.len() - written);

                let pblk = match self.map_logical_block_state(&inode, lblk)? {
                    BlockMapping::Mapped(existing) => {
                        if in_blk != 0 || chunk != block_size {
                            self.read_block(existing, &mut blk_buf)?;
                        }
                        blk_buf[in_blk..in_blk + chunk]
                            .copy_from_slice(&src[written..written + chunk]);
                        self.write_block(existing, &blk_buf)?;
                        existing
                    }
                    BlockMapping::Unwritten(existing) => {
                        if in_blk != 0 || chunk != block_size {
                            blk_buf.fill(0);
                        }
                        blk_buf[in_blk..in_blk + chunk]
                            .copy_from_slice(&src[written..written + chunk]);
                        self.write_block(existing, &blk_buf)?;
                        self.insert_extent_mapping(&mut inode, lblk, existing)?;
                        existing
                    }
                    BlockMapping::Hole => {
                        let new_pblk = if prealloc_idx < prealloc_pool.len() {
                            let b = prealloc_pool[prealloc_idx];
                            prealloc_idx += 1;
                            b
                        } else {
                            let rem_blocks = (src.len() - written).div_ceil(block_size).min(64);
                            let mut missing_run = 1usize;
                            while missing_run < rem_blocks {
                                let next_lblk = match lblk.checked_add(missing_run as u32) {
                                    Some(v) => v,
                                    None => break,
                                };
                                if !matches!(
                                    self.map_logical_block_state(&inode, next_lblk)?,
                                    BlockMapping::Hole
                                ) {
                                    break;
                                }
                                missing_run += 1;
                            }
                            // Reserve 2 blocks of headroom for potential extent tree promotion/splits
                            // when batch pre-allocating so a batch does not starve extent metadata.
                            if missing_run > 1 {
                                let headroom_cap =
                                    (self.sb.free_blocks_count as usize).saturating_sub(2).max(1);
                                missing_run = missing_run.min(headroom_cap);
                            }
                            let hint = prev_pblk_hint.or_else(|| {
                                if lblk > 0 {
                                    match self.map_logical_block_state(&inode, lblk - 1).ok()? {
                                        BlockMapping::Mapped(b) | BlockMapping::Unwritten(b) => {
                                            Some(b + 1)
                                        }
                                        BlockMapping::Hole => None,
                                    }
                                } else {
                                    None
                                }
                            });
                            prealloc_pool = self.alloc_blocks_batch(missing_run, hint)?;
                            prealloc_idx = 1;
                            prealloc_pool[0]
                        };
                        if in_blk != 0 || chunk != block_size {
                            blk_buf.fill(0);
                        }
                        blk_buf[in_blk..in_blk + chunk]
                            .copy_from_slice(&src[written..written + chunk]);
                        if let Err(e) = self.write_block(new_pblk, &blk_buf) {
                            let _ = self.free_block(new_pblk);
                            return Err(e);
                        }
                        if let Err(e) = self.insert_extent_mapping(&mut inode, lblk, new_pblk) {
                            let _ = self.free_block(new_pblk);
                            return Err(e);
                        }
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
            Ok(())
        })();

        // Always release any unused pre-allocated blocks on both success and error paths.
        if prealloc_idx < prealloc_pool.len() {
            for &unused in &prealloc_pool[prealloc_idx..] {
                let _ = self.free_block(unused);
            }
        }

        if let Err(e) = loop_res {
            if written > 0 {
                let committed_end = offset.saturating_add(written as u64);
                if committed_end > inode.size() {
                    inode.set_size(committed_end);
                }
                let _ = self.write_inode(ino, &inode);
                let _ = self.blk.flush();
            }
            return Err(e);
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
                // Reclaim all direct/indirect blocks before converting to an empty extent tree.
                self.free_classic_blocks(&mut inode)?;
                inode.flags |= EXT4_EXTENTS_FL;
                inode.init_empty_extent_tree();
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

    pub(super) fn read_inode(&mut self, ino: u32) -> Result<Inode, i64> {
        let (pblk, in_blk) = self.inode_location(ino)?;
        let inode_size = self.sb.inode_size as usize;
        let mut buf = vec![0u8; self.block_size()];
        self.read_block(pblk, &mut buf)?;
        Ok(Inode::from_bytes(&buf[in_blk..in_blk + inode_size]))
    }

    pub(super) fn write_inode(&mut self, ino: u32, inode: &Inode) -> Result<(), i64> {
        let (pblk, in_blk) = self.inode_location(ino)?;
        let inode_size = self.sb.inode_size as usize;
        let mut buf = vec![0u8; self.block_size()];
        self.read_block(pblk, &mut buf)?;
        inode.write_to(&mut buf[in_blk..in_blk + inode_size]);
        self.write_block(pblk, &buf)
    }

    pub(super) fn write_group_desc(&mut self, group: usize) -> Result<(), i64> {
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

    pub(super) fn write_superblock(&mut self) -> Result<(), i64> {
        let raw = self.sb.to_bytes();
        write_superblock_raw(&mut self.blk, &raw)?;
        self.dirty = true;
        // Keep block cache coherent with the superblock's containing block (block 0 for 2K/4K,
        // block 1 for 1K blocks).
        let sb_block = self.sb.first_data_block as u64;
        self.cache.invalidate_block(sb_block);
        Ok(())
    }

    pub(super) fn read_block(&mut self, pblk: u64, dst: &mut [u8]) -> Result<(), i64> {
        if pblk >= self.sb.blocks_count {
            return Err(errno::ERR_INVAL);
        }
        let block_size = self.block_size();
        if dst.len() != block_size {
            return Err(errno::ERR_INVAL);
        }
        if self.cache.get(pblk, dst) {
            return Ok(());
        }
        read_block_raw(&mut self.blk, block_size, pblk, dst)?;
        self.cache.put(pblk, dst);
        Ok(())
    }

    pub(super) fn write_block(&mut self, pblk: u64, src: &[u8]) -> Result<(), i64> {
        if pblk >= self.sb.blocks_count {
            return Err(errno::ERR_INVAL);
        }
        let block_size = self.block_size();
        if src.len() != block_size {
            return Err(errno::ERR_INVAL);
        }
        write_block_raw(&mut self.blk, block_size, pblk, src)?;
        self.dirty = true;
        self.cache.put(pblk, src);
        Ok(())
    }
}

pub(super) fn read_superblock_raw<B: BlockDevice>(
    blk: &mut B,
    dst: &mut [u8; EXT4_SUPER_SIZE],
) -> Result<(), i64> {
    blk.read_sectors(EXT4_SUPER_LBA, dst)
}

pub(super) fn write_superblock_raw<B: BlockDevice>(
    blk: &mut B,
    src: &[u8; EXT4_SUPER_SIZE],
) -> Result<(), i64> {
    blk.write_sectors(EXT4_SUPER_LBA, src)
}

pub(super) fn read_block_raw<B: BlockDevice>(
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
    blk.read_sectors(base_lba, dst)
}

pub(super) fn write_block_raw<B: BlockDevice>(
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
    blk.write_sectors(base_lba, src)
}
