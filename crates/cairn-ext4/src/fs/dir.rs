//! Directory operations, path traversal, and symlink handling for [`Ext4Volume`].

use ::alloc::string::String;
use ::alloc::vec;
use ::alloc::vec::Vec;

use cairn_abi::errno;
use cairn_fs::BlockDevice;

use crate::layout::{
    DEFAULT_DIR_PERM, DEFAULT_SYMLINK_PERM, EXT4_DIR_ENTRY_HEADER_SIZE, EXT4_EXTENTS_FL,
    EXT4_FAST_SYMLINK_MAX, EXT4_FT_DIR, EXT4_FT_SYMLINK, EXT4_FT_UNKNOWN, EXT4_NAME_MAX,
    EXT4_ROOT_INO, Inode, S_IFDIR, S_IFLNK, dir_entry_min_len, read_le16, read_le32, write_le16,
    write_le32,
};

use super::{Ext4DirEntry, Ext4Volume};

/// Maximum symlink indirection depth during path traversal.
const MAX_SYMLINK_DEPTH: usize = 8;

impl<B: BlockDevice> Ext4Volume<B> {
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

                if ino != 0
                    && name_len > 0
                    && off + EXT4_DIR_ENTRY_HEADER_SIZE + name_len <= block_size
                {
                    let name_bytes = &blk_buf[off + EXT4_DIR_ENTRY_HEADER_SIZE
                        ..off + EXT4_DIR_ENTRY_HEADER_SIZE + name_len];
                    let name =
                        String::from_utf8(name_bytes.to_vec()).map_err(|_| errno::ERR_INVAL)?;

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

    pub(super) fn follow_if_symlink(
        &mut self,
        parent_ino: u32,
        ino: u32,
        depth: usize,
    ) -> Result<u32, i64> {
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

    pub(super) fn resolve_path_opts(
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

    pub(super) fn resolve_parent_and_name<'a>(
        &mut self,
        path: &'a str,
    ) -> Result<(u32, &'a str), i64> {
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

    pub(super) fn dir_lookup(&mut self, dir_ino: u32, name: &str) -> Result<Option<u32>, i64> {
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

    pub(super) fn dir_add_entry(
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
}

pub(super) fn write_dir_entry(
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
