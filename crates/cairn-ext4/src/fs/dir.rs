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
        self.list_dir_ino(dir_ino)
    }

    /// Lists all directory entries inside `rel_path` strictly confined under `root_path`.
    pub fn list_dir_confined(
        &mut self,
        root_path: &str,
        rel_path: &str,
    ) -> Result<Vec<Ext4DirEntry>, i64> {
        let dir_ino = self.resolve_path_confined(root_path, rel_path, true)?;
        self.list_dir_ino(dir_ino)
    }

    fn list_dir_ino(&mut self, dir_ino: u32) -> Result<Vec<Ext4DirEntry>, i64> {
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
        self.mkdir_in_parent(parent_ino, name)
    }

    /// Creates a new directory at `rel_path` strictly confined under `root_path`.
    pub fn mkdir_confined(&mut self, root_path: &str, rel_path: &str) -> Result<u32, i64> {
        let root_ino = self.resolve_confined_root(root_path)?;
        let (dir_stack, name) = self.resolve_parent_and_name_confined(root_ino, rel_path)?;
        let parent_ino = *dir_stack.last().ok_or(errno::ERR_INVAL)?;
        self.mkdir_in_parent(parent_ino, name)
    }

    fn mkdir_in_parent(&mut self, parent_ino: u32, name: &str) -> Result<u32, i64> {
        if self.dir_lookup(parent_ino, name)?.is_some() {
            return Err(errno::ERR_DUP_SLOT);
        }

        let ino = self.alloc_inode(true)?;
        let dir_pblk = match self.alloc_block(None) {
            Ok(b) => b,
            Err(e) => {
                let _ = self.free_inode(ino, true);
                return Err(e);
            }
        };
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
        let init_res: Result<(), i64> = (|| {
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
            Ok(())
        })();
        if let Err(e) = init_res {
            let _ = self.free_block(dir_pblk);
            let _ = self.free_inode(ino, true);
            return Err(e);
        }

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
        self.unlink_in_parent(parent_ino, name)
    }

    /// Removes a file, symlink, or empty directory at `rel_path` strictly confined under `root_path`.
    pub fn unlink_confined(&mut self, root_path: &str, rel_path: &str) -> Result<(), i64> {
        let root_ino = self.resolve_confined_root(root_path)?;
        let (dir_stack, name) = self.resolve_parent_and_name_confined(root_ino, rel_path)?;
        let parent_ino = *dir_stack.last().ok_or(errno::ERR_INVAL)?;
        self.unlink_in_parent(parent_ino, name)
    }

    fn unlink_in_parent(&mut self, parent_ino: u32, name: &str) -> Result<(), i64> {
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
            } else {
                self.free_classic_blocks(&mut target)?;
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
                if !target.is_fast_symlink() {
                    if target.has_extents() {
                        self.truncate_extents(&mut target, 0)?;
                    } else {
                        self.free_classic_blocks(&mut target)?;
                    }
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

    /// Renames or moves a file, symlink, or directory from `old_path` to `new_path`
    /// atomically by updating directory entries without copying file data.
    ///
    /// Handles same-directory renames, cross-directory moves, overwriting an existing file
    /// or empty directory, cycle rejection when moving a directory into its own subtree,
    /// and updating `..` plus parent link counts when moving directories.
    pub fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), i64> {
        let (old_parent_ino, old_name) = self.resolve_parent_and_name(old_path)?;
        let (new_parent_ino, new_name) = self.resolve_parent_and_name(new_path)?;
        self.rename_in_parents(old_parent_ino, old_name, new_parent_ino, new_name)
    }

    /// Renames `old_rel` to `new_rel` strictly confined under `root_path`.
    pub fn rename_confined(
        &mut self,
        root_path: &str,
        old_rel: &str,
        new_rel: &str,
    ) -> Result<(), i64> {
        let root_ino = self.resolve_confined_root(root_path)?;
        let (old_stack, old_name) = self.resolve_parent_and_name_confined(root_ino, old_rel)?;
        let (new_stack, new_name) = self.resolve_parent_and_name_confined(root_ino, new_rel)?;
        let old_parent_ino = *old_stack.last().ok_or(errno::ERR_INVAL)?;
        let new_parent_ino = *new_stack.last().ok_or(errno::ERR_INVAL)?;
        self.rename_in_parents(old_parent_ino, old_name, new_parent_ino, new_name)
    }

    fn rename_in_parents(
        &mut self,
        old_parent_ino: u32,
        old_name: &str,
        new_parent_ino: u32,
        new_name: &str,
    ) -> Result<(), i64> {
        if old_name == "." || old_name == ".." || new_name == "." || new_name == ".." {
            return Err(errno::ERR_INVAL);
        }

        let src_ino = self
            .dir_lookup(old_parent_ino, old_name)?
            .ok_or(errno::ERR_INVAL)?;
        if src_ino == EXT4_ROOT_INO {
            return Err(errno::ERR_BUSY);
        }

        if old_parent_ino == new_parent_ino && old_name == new_name {
            return Ok(());
        }

        let src_inode = self.read_inode(src_ino)?;
        let src_is_dir = src_inode.is_dir();

        // Prevent moving a directory into itself or one of its descendants.
        if src_is_dir && old_parent_ino != new_parent_ino {
            if new_parent_ino == src_ino || self.is_ancestor_dir(src_ino, new_parent_ino)? {
                return Err(errno::ERR_INVAL);
            }
        }

        let existing_dst = self.dir_lookup(new_parent_ino, new_name)?;
        if existing_dst == Some(src_ino) {
            // Source and destination already refer to the exact same inode.
            return Ok(());
        }

        if let Some(dst_ino) = existing_dst {
            if dst_ino == EXT4_ROOT_INO {
                return Err(errno::ERR_BUSY);
            }
            let dst_inode = self.read_inode(dst_ino)?;
            if src_is_dir != dst_inode.is_dir() {
                return Err(errno::ERR_INVAL);
            }
            if dst_inode.is_dir() && !self.is_dir_empty(&dst_inode)? {
                return Err(errno::ERR_BUSY);
            }
        }

        let file_type = src_inode.dir_file_type();

        // Update destination directory first, then unlink old directory entry.
        if existing_dst.is_some() {
            self.dir_replace_entry(new_parent_ino, new_name, src_ino, file_type)?;
        } else {
            self.dir_add_entry(new_parent_ino, new_name, src_ino, file_type)?;
        }
        self.dir_remove_entry(old_parent_ino, old_name)?;

        // If moving a directory across parents, update its `..` entry and parent link counts.
        if src_is_dir && old_parent_ino != new_parent_ino {
            self.dir_replace_entry(src_ino, "..", new_parent_ino, EXT4_FT_DIR)?;

            let mut old_parent = self.read_inode(old_parent_ino)?;
            old_parent.links_count = old_parent.links_count.saturating_sub(1);
            self.write_inode(old_parent_ino, &old_parent)?;

            if existing_dst.is_none() {
                let mut new_parent = self.read_inode(new_parent_ino)?;
                new_parent.links_count = new_parent.links_count.saturating_add(1);
                self.write_inode(new_parent_ino, &new_parent)?;
            }
        } else if src_is_dir && old_parent_ino == new_parent_ino && existing_dst.is_some() {
            // Overwrote an existing subdirectory in the same parent -> parent loses one `..` link.
            let mut parent = self.read_inode(old_parent_ino)?;
            parent.links_count = parent.links_count.saturating_sub(1);
            self.write_inode(old_parent_ino, &parent)?;
        }

        // Reclaim overwritten destination inode if one existed.
        if let Some(dst_ino) = existing_dst {
            let mut dst_inode = self.read_inode(dst_ino)?;
            if dst_inode.is_dir() {
                if dst_inode.has_extents() {
                    self.truncate_extents(&mut dst_inode, 0)?;
                } else {
                    self.free_classic_blocks(&mut dst_inode)?;
                }
                dst_inode.links_count = 0;
                dst_inode.set_size(0);
                dst_inode.dtime = 1;
                self.write_inode(dst_ino, &dst_inode)?;
                self.free_inode(dst_ino, true)?;
            } else {
                dst_inode.links_count = dst_inode.links_count.saturating_sub(1);
                if dst_inode.links_count == 0 {
                    if !dst_inode.is_fast_symlink() {
                        if dst_inode.has_extents() {
                            self.truncate_extents(&mut dst_inode, 0)?;
                        } else {
                            self.free_classic_blocks(&mut dst_inode)?;
                        }
                    }
                    dst_inode.set_size(0);
                    dst_inode.dtime = 1;
                    self.write_inode(dst_ino, &dst_inode)?;
                    self.free_inode(dst_ino, false)?;
                } else {
                    self.write_inode(dst_ino, &dst_inode)?;
                }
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
            if let Err(e) = self.write_inode(ino, &inode) {
                let _ = self.free_inode(ino, false);
                return Err(e);
            }
            if let Err(e) = self.dir_add_entry(parent_ino, name, ino, EXT4_FT_SYMLINK) {
                let _ = self.free_inode(ino, false);
                return Err(e);
            }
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
            if let Err(e) = self.write_inode(ino, &inode) {
                let _ = self.free_inode(ino, false);
                return Err(e);
            }
            // Write slow-symlink target data BEFORE linking into the parent directory so
            // ENOSPC never leaves an empty/broken symlink entry behind.
            let write_res = self.write_at(ino, 0, target_bytes);
            let ok_len = match write_res {
                Ok(n) if n == target_bytes.len() => Ok(()),
                Ok(_) => Err(errno::ERR_NOMEM),
                Err(e) => Err(e),
            };
            if let Err(e) = ok_len {
                if let Ok(mut cur) = self.read_inode(ino) {
                    let _ = self.truncate_extents(&mut cur, 0);
                }
                let _ = self.free_inode(ino, false);
                return Err(e);
            }
            if let Err(e) = self.dir_add_entry(parent_ino, name, ino, EXT4_FT_SYMLINK) {
                if let Ok(mut cur) = self.read_inode(ino) {
                    let _ = self.truncate_extents(&mut cur, 0);
                }
                let _ = self.free_inode(ino, false);
                return Err(e);
            }
            self.blk.flush()?;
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

    pub(super) fn resolve_confined_root(&mut self, root_path: &str) -> Result<u32, i64> {
        let root_ino = self.resolve_path_opts(EXT4_ROOT_INO, root_path, true, 0)?;
        let root_inode = self.read_inode(root_ino)?;
        if !root_inode.is_dir() {
            return Err(errno::ERR_INVAL);
        }
        Ok(root_ino)
    }

    pub(super) fn follow_if_symlink_confined(
        &mut self,
        root_ino: u32,
        dir_stack: &mut Vec<u32>,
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
        self.resolve_confined_opts(root_ino, dir_stack, &target, true, depth + 1)
    }

    pub(super) fn resolve_path_confined(
        &mut self,
        root_path: &str,
        rel_path: &str,
        follow_final: bool,
    ) -> Result<u32, i64> {
        let root_ino = self.resolve_confined_root(root_path)?;
        let mut dir_stack = vec![root_ino];
        self.resolve_confined_opts(root_ino, &mut dir_stack, rel_path, follow_final, 0)
    }

    fn resolve_confined_opts(
        &mut self,
        root_ino: u32,
        dir_stack: &mut Vec<u32>,
        rel_path: &str,
        follow_final: bool,
        depth: usize,
    ) -> Result<u32, i64> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(errno::ERR_INVAL);
        }

        if rel_path.starts_with('/') {
            if root_ino != EXT4_ROOT_INO {
                return Err(errno::ERR_PERM);
            }
            dir_stack.clear();
            dir_stack.push(EXT4_ROOT_INO);
        }

        let components: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
        if components.is_empty() {
            return dir_stack.last().copied().ok_or(errno::ERR_INVAL);
        }

        for (idx, comp) in components.iter().enumerate() {
            let is_last = idx + 1 == components.len();
            match *comp {
                "." => {
                    if is_last {
                        return dir_stack.last().copied().ok_or(errno::ERR_INVAL);
                    }
                }
                ".." => {
                    if dir_stack.len() <= 1 {
                        return Err(errno::ERR_PERM);
                    }
                    dir_stack.pop();
                    if is_last {
                        return dir_stack.last().copied().ok_or(errno::ERR_INVAL);
                    }
                }
                name => {
                    let cur = *dir_stack.last().ok_or(errno::ERR_INVAL)?;
                    let cur_inode = self.read_inode(cur)?;
                    if !cur_inode.is_dir() {
                        return Err(errno::ERR_INVAL);
                    }
                    let next = self.dir_lookup(cur, name)?.ok_or(errno::ERR_INVAL)?;
                    let next_inode = self.read_inode(next)?;
                    if next_inode.is_symlink() && (!is_last || follow_final) {
                        if depth >= MAX_SYMLINK_DEPTH {
                            return Err(errno::ERR_INVAL);
                        }
                        let target = self.readlink_ino(next)?;
                        let resolved = self.resolve_confined_opts(
                            root_ino,
                            dir_stack,
                            &target,
                            true,
                            depth + 1,
                        )?;
                        if is_last {
                            return Ok(resolved);
                        }
                        if !self.read_inode(resolved)?.is_dir() {
                            return Err(errno::ERR_INVAL);
                        }
                    } else if is_last {
                        if next_inode.is_dir() {
                            dir_stack.push(next);
                        }
                        return Ok(next);
                    } else {
                        if !next_inode.is_dir() {
                            return Err(errno::ERR_INVAL);
                        }
                        dir_stack.push(next);
                    }
                }
            }
        }

        dir_stack.last().copied().ok_or(errno::ERR_INVAL)
    }

    pub(super) fn resolve_parent_and_name_confined<'a>(
        &mut self,
        root_ino: u32,
        rel_path: &'a str,
    ) -> Result<(Vec<u32>, &'a str), i64> {
        if rel_path.starts_with('/') {
            return Err(errno::ERR_PERM);
        }
        let trimmed = rel_path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let (parent_rel, name) = match trimmed.rfind('/') {
            Some(pos) => (&trimmed[..pos], &trimmed[pos + 1..]),
            None => ("", trimmed),
        };
        if name.is_empty() || name.len() > EXT4_NAME_MAX || name.contains('\0') {
            return Err(errno::ERR_INVAL);
        }

        let mut dir_stack = vec![root_ino];
        if !parent_rel.is_empty() {
            let parent_ino =
                self.resolve_confined_opts(root_ino, &mut dir_stack, parent_rel, true, 0)?;
            let parent_inode = self.read_inode(parent_ino)?;
            if !parent_inode.is_dir() {
                return Err(errno::ERR_INVAL);
            }
        }
        Ok((dir_stack, name))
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
        if let Err(e) = self.write_block(new_pblk, &blk_buf) {
            let _ = self.free_block(new_pblk);
            return Err(e);
        }
        if let Err(e) = self.insert_extent_mapping(&mut dir_inode, total_blocks, new_pblk) {
            let _ = self.free_block(new_pblk);
            return Err(e);
        }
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

    /// Updates an existing directory entry's target inode number and `file_type` in place.
    fn dir_replace_entry(
        &mut self,
        dir_ino: u32,
        name: &str,
        new_target_ino: u32,
        new_file_type: u8,
    ) -> Result<(), i64> {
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
                    write_le32(&mut blk_buf, off, new_target_ino);
                    blk_buf[off + 7] = new_file_type;
                    self.write_block(pblk, &blk_buf)?;
                    return Ok(());
                }
                off += rec_len;
            }
        }

        Err(errno::ERR_INVAL)
    }

    /// Returns `true` if `candidate_ancestor` is an ancestor directory of `dir_ino`.
    fn is_ancestor_dir(&mut self, candidate_ancestor: u32, dir_ino: u32) -> Result<bool, i64> {
        let mut cur = dir_ino;
        for _ in 0..256 {
            if cur == candidate_ancestor {
                return Ok(true);
            }
            if cur == EXT4_ROOT_INO {
                return Ok(false);
            }
            let Some(parent) = self.dir_lookup(cur, "..")? else {
                return Ok(false);
            };
            if parent == cur {
                return Ok(false);
            }
            cur = parent;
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
