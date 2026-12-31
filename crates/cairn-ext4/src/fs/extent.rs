//! Ext4 extent tree mapping, insertion, truncation, and classic ext2/3 indirect block fallback.

use ::alloc::vec;
use ::alloc::vec::Vec;

use cairn_abi::errno;
use cairn_fs::BlockDevice;

use crate::layout::{
    EXT4_EXT_ENTRY_SIZE, EXT4_EXT_MAGIC, EXT4_INLINE_EXTENT_MAX, EXT4_MAX_INIT_EXTENT_LEN,
    ExtentHeader, ExtentIdx, ExtentLeaf, Inode, read_le32,
};

use super::Ext4Volume;

/// Three-state logical-to-physical block mapping result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BlockMapping {
    /// Sparse hole (no physical block allocated).
    Hole,
    /// Initialized data extent mapped to physical block `u64`.
    Mapped(u64),
    /// Preallocated unwritten extent (`ee_len > 32768`) backed by physical block `u64`.
    Unwritten(u64),
}

impl<B: BlockDevice> Ext4Volume<B> {
    pub(super) fn map_logical_block_state(
        &mut self,
        inode: &Inode,
        lblk: u32,
    ) -> Result<BlockMapping, i64> {
        if inode.has_extents() {
            self.map_extent_block(&inode.block, lblk)
        } else {
            self.map_classic_block(inode, lblk)
                .map(|opt| opt.map_or(BlockMapping::Hole, BlockMapping::Mapped))
        }
    }

    pub(super) fn map_logical_block(&mut self, inode: &Inode, lblk: u32) -> Result<Option<u64>, i64> {
        match self.map_logical_block_state(inode, lblk)? {
            BlockMapping::Mapped(pblk) => Ok(Some(pblk)),
            BlockMapping::Hole | BlockMapping::Unwritten(_) => Ok(None),
        }
    }

    /// Maps logical block `lblk` and returns `(mapping, contiguous_run_blocks)` (`>= 1`)
    /// so sequential readers can issue multi-block DMA transfers without per-block tree walks.
    pub(super) fn map_logical_block_run(
        &mut self,
        inode: &Inode,
        lblk: u32,
    ) -> Result<(BlockMapping, u32), i64> {
        if inode.has_extents() {
            self.map_extent_block_run(&inode.block, lblk)
        } else {
            Ok((self.map_logical_block_state(inode, lblk)?, 1))
        }
    }

    fn map_extent_block(&mut self, root_buf: &[u8], lblk: u32) -> Result<BlockMapping, i64> {
        self.map_extent_block_run(root_buf, lblk).map(|(m, _)| m)
    }

    fn map_extent_block_run(
        &mut self,
        root_buf: &[u8],
        lblk: u32,
    ) -> Result<(BlockMapping, u32), i64> {
        let mut hdr = ExtentHeader::from_bytes(root_buf)?;
        let block_size = self.block_size();
        // Zero heap allocation when `eh_depth == 0` (inline root in inode.block, >99% of files).
        let mut owned_buf: Vec<u8> = Vec::new();
        let mut use_owned = false;

        // Walk down internal index levels (`eh_depth > 0`) using binary search.
        let mut guard = 8u8;
        while hdr.depth > 0 {
            if guard == 0 {
                return Err(errno::ERR_INVAL);
            }
            guard -= 1;

            let entries = hdr.entries as usize;
            if entries == 0 {
                return Ok((BlockMapping::Hole, 1));
            }
            let cur_buf: &[u8] = if use_owned { &owned_buf } else { root_buf };
            if EXT4_EXT_ENTRY_SIZE + entries * EXT4_EXT_ENTRY_SIZE > cur_buf.len() {
                return Err(errno::ERR_INVAL);
            }

            // Binary search for the rightmost index with `ei_block <= lblk`.
            let mut lo = 0usize;
            let mut hi = entries;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let off = EXT4_EXT_ENTRY_SIZE + mid * EXT4_EXT_ENTRY_SIZE;
                let idx = ExtentIdx::from_bytes(&cur_buf[off..off + EXT4_EXT_ENTRY_SIZE]);
                if idx.ei_block <= lblk {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if lo == 0 {
                return Ok((BlockMapping::Hole, 1));
            }
            let chosen_off = EXT4_EXT_ENTRY_SIZE + (lo - 1) * EXT4_EXT_ENTRY_SIZE;
            let idx = ExtentIdx::from_bytes(&cur_buf[chosen_off..chosen_off + EXT4_EXT_ENTRY_SIZE]);
            let child_phys = idx.leaf_phys();
            if owned_buf.len() != block_size {
                owned_buf.resize(block_size, 0);
            }
            self.read_block(child_phys, &mut owned_buf)?;
            use_owned = true;
            let next_hdr = ExtentHeader::from_bytes(&owned_buf)?;
            if next_hdr.depth >= hdr.depth {
                return Err(errno::ERR_INVAL);
            }
            hdr = next_hdr;
        }

        // Leaf level (`eh_depth == 0`): binary search for rightmost leaf with `ee_block <= lblk`.
        let cur_buf: &[u8] = if use_owned { &owned_buf } else { root_buf };
        let entries = hdr.entries as usize;
        if entries == 0 {
            return Ok((BlockMapping::Hole, 1));
        }
        if EXT4_EXT_ENTRY_SIZE + entries * EXT4_EXT_ENTRY_SIZE > cur_buf.len() {
            return Err(errno::ERR_INVAL);
        }
        let mut lo = 0usize;
        let mut hi = entries;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = EXT4_EXT_ENTRY_SIZE + mid * EXT4_EXT_ENTRY_SIZE;
            let leaf = ExtentLeaf::from_bytes(&cur_buf[off..off + EXT4_EXT_ENTRY_SIZE]);
            if leaf.ee_block <= lblk {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo > 0 {
            let off = EXT4_EXT_ENTRY_SIZE + (lo - 1) * EXT4_EXT_ENTRY_SIZE;
            let leaf = ExtentLeaf::from_bytes(&cur_buf[off..off + EXT4_EXT_ENTRY_SIZE]);
            let len = leaf.block_len();
            let end_lblk = leaf.ee_block.saturating_add(len);
            if lblk >= leaf.ee_block && lblk < end_lblk {
                let delta = lblk - leaf.ee_block;
                let pblk = leaf.start_phys() + delta as u64;
                let run = (end_lblk - lblk).max(1);
                if leaf.is_unwritten() {
                    return Ok((BlockMapping::Unwritten(pblk), run));
                }
                return Ok((BlockMapping::Mapped(pblk), run));
            }
        }
        let hole_run = if lo < entries {
            let off = EXT4_EXT_ENTRY_SIZE + lo * EXT4_EXT_ENTRY_SIZE;
            let next_leaf = ExtentLeaf::from_bytes(&cur_buf[off..off + EXT4_EXT_ENTRY_SIZE]);
            next_leaf.ee_block.saturating_sub(lblk).max(1)
        } else {
            1
        };
        Ok((BlockMapping::Hole, hole_run))
    }

    /// Classic ext2/ext3 direct + single/double indirect block lookup (read fallback).
    /// Frees all direct and single/double/triple indirect blocks owned by a classic
    /// non-extent (`!has_extents()`) ext2/ext3 inode, preventing permanent block leaks
    /// on truncate, unlink, or rename overwrite.
    pub(super) fn free_classic_blocks(&mut self, inode: &mut Inode) -> Result<(), i64> {
        let block_size = self.block_size();
        let ptrs_per_block = block_size / 4;

        fn free_indirect_tree<B: BlockDevice>(
            vol: &mut Ext4Volume<B>,
            pblk: u32,
            depth: u8,
            block_size: usize,
            ptrs_per_block: usize,
        ) -> Result<(), i64> {
            if pblk == 0 {
                return Ok(());
            }
            if depth > 0 {
                let mut buf = vec![0u8; block_size];
                vol.read_block(pblk as u64, &mut buf)?;
                for i in 0..ptrs_per_block {
                    let child = read_le32(&buf, i * 4);
                    if child != 0 {
                        free_indirect_tree(vol, child, depth - 1, block_size, ptrs_per_block)?;
                    }
                }
            }
            vol.free_block(pblk as u64)
        }

        for i in 0..12 {
            let p = inode.direct_ptr(i);
            if p != 0 {
                self.free_block(p as u64)?;
            }
        }
        let ind = inode.direct_ptr(12);
        if ind != 0 {
            free_indirect_tree(self, ind, 1, block_size, ptrs_per_block)?;
        }
        let dind = inode.direct_ptr(13);
        if dind != 0 {
            free_indirect_tree(self, dind, 2, block_size, ptrs_per_block)?;
        }
        let tind = inode.direct_ptr(14);
        if tind != 0 {
            free_indirect_tree(self, tind, 3, block_size, ptrs_per_block)?;
        }
        inode.block.fill(0);
        inode.blocks_lo = 0;
        Ok(())
    }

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
    /// coalescing contiguous extents and automatically promoting depth-0 -> depth-1 -> depth-2
    /// (splitting full leaf and index blocks) when needed.
    pub(super) fn insert_extent_mapping(
        &mut self,
        inode: &mut Inode,
        lblk: u32,
        pblk: u64,
    ) -> Result<(), i64> {
        let hdr = ExtentHeader::from_bytes(&inode.block)?;
        let block_size = self.block_size();
        let node_max = ((block_size - EXT4_EXT_ENTRY_SIZE) / EXT4_EXT_ENTRY_SIZE) as u16;
        let sectors_per_block = self.sb.sectors_per_block() as u32;

        if hdr.depth == 0 {
            let mut leaves = read_extent_leaves(&inode.block, hdr.entries as usize);
            insert_or_coalesce_leaf(&mut leaves, lblk, pblk);

            if leaves.len() <= (EXT4_INLINE_EXTENT_MAX as usize) {
                write_extent_leaves(
                    &mut inode.block,
                    &leaves,
                    EXT4_INLINE_EXTENT_MAX,
                    hdr.generation,
                );
                return Ok(());
            }

            // Exceeded 4 inline extents -> promote to depth-1 extent tree.
            let new_blocks_lo = inode
                .blocks_lo
                .checked_add(sectors_per_block)
                .ok_or(errno::ERR_OVERFLOW)?;
            let leaf_pblk = self.alloc_block(Some(pblk + 1))?;
            let mut leaf_buf = vec![0u8; block_size];
            write_extent_leaves(&mut leaf_buf, &leaves, node_max, 0);
            if let Err(e) = self.write_block(leaf_pblk, &leaf_buf) {
                let _ = self.free_block(leaf_pblk);
                return Err(e);
            }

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
            inode.blocks_lo = new_blocks_lo;
            return Ok(());
        }

        if hdr.depth == 1 {
            let mut indices = read_extent_indices(&inode.block, hdr.entries as usize);
            if indices.is_empty() {
                // Degenerate empty depth-1 tree: reset to depth-0 and insert.
                inode.init_empty_extent_tree();
                return self.insert_extent_mapping(inode, lblk, pblk);
            }

            let target_idx = select_index_slot(&indices, lblk);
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
                        1,
                        hdr.generation,
                    );
                }
                return Ok(());
            }

            // Leaf split required: pre-allocate every needed block BEFORE mutating `leaf_pblk`.
            let need_promote = indices.len() >= (EXT4_INLINE_EXTENT_MAX as usize);
            let extra_sectors = sectors_per_block
                .checked_mul(if need_promote { 2 } else { 1 })
                .ok_or(errno::ERR_OVERFLOW)?;
            let new_blocks_lo = inode
                .blocks_lo
                .checked_add(extra_sectors)
                .ok_or(errno::ERR_OVERFLOW)?;

            let right_pblk = self.alloc_block(Some(leaf_pblk + 1))?;
            let idx_pblk = if need_promote {
                match self.alloc_block(Some(right_pblk + 1)) {
                    Ok(b) => Some(b),
                    Err(e) => {
                        let _ = self.free_block(right_pblk);
                        return Err(e);
                    }
                }
            } else {
                None
            };

            let mid = leaves.len() / 2;
            let right_leaves = leaves.split_off(mid);
            let left_leaves = leaves;

            let mut right_buf = vec![0u8; block_size];
            write_extent_leaves(&mut right_buf, &right_leaves, node_max, 0);
            if let Err(e) = self.write_block(right_pblk, &right_buf) {
                let _ = self.free_block(right_pblk);
                if let Some(ipblk) = idx_pblk {
                    let _ = self.free_block(ipblk);
                }
                return Err(e);
            }

            indices[target_idx].ei_block = left_leaves[0].ee_block;
            indices.insert(
                target_idx + 1,
                ExtentIdx::new(right_leaves[0].ee_block, right_pblk),
            );

            if let Some(ipblk) = idx_pblk {
                let mut idx_buf = vec![0u8; block_size];
                write_extent_indices(&mut idx_buf, &indices, node_max, 1, 0);
                if let Err(e) = self.write_block(ipblk, &idx_buf) {
                    let _ = self.free_block(right_pblk);
                    let _ = self.free_block(ipblk);
                    return Err(e);
                }
            }

            write_extent_leaves(&mut leaf_buf, &left_leaves, node_max, leaf_hdr.generation);
            if let Err(e) = self.write_block(leaf_pblk, &leaf_buf) {
                let _ = self.free_block(right_pblk);
                if let Some(ipblk) = idx_pblk {
                    let _ = self.free_block(ipblk);
                }
                return Err(e);
            }

            if let Some(ipblk) = idx_pblk {
                let root_indices = [ExtentIdx::new(indices[0].ei_block, ipblk)];
                write_extent_indices(
                    &mut inode.block,
                    &root_indices,
                    EXT4_INLINE_EXTENT_MAX,
                    2,
                    hdr.generation,
                );
            } else {
                write_extent_indices(
                    &mut inode.block,
                    &indices,
                    EXT4_INLINE_EXTENT_MAX,
                    1,
                    hdr.generation,
                );
            }
            inode.blocks_lo = new_blocks_lo;
            return Ok(());
        }

        if hdr.depth == 2 {
            let mut root_indices = read_extent_indices(&inode.block, hdr.entries as usize);
            if root_indices.is_empty() {
                inode.init_empty_extent_tree();
                return self.insert_extent_mapping(inode, lblk, pblk);
            }

            let l2_slot = select_index_slot(&root_indices, lblk);
            let l1_pblk = root_indices[l2_slot].leaf_phys();
            let mut l1_buf = vec![0u8; block_size];
            self.read_block(l1_pblk, &mut l1_buf)?;
            let l1_hdr = ExtentHeader::from_bytes(&l1_buf)?;
            if l1_hdr.depth != 1 || l1_hdr.entries == 0 {
                return Err(errno::ERR_INVAL);
            }

            let mut l1_indices = read_extent_indices(&l1_buf, l1_hdr.entries as usize);
            let l1_slot = select_index_slot(&l1_indices, lblk);
            let leaf_pblk = l1_indices[l1_slot].leaf_phys();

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
                if l1_indices[l1_slot].ei_block != leaves[0].ee_block {
                    l1_indices[l1_slot].ei_block = leaves[0].ee_block;
                    write_extent_indices(
                        &mut l1_buf,
                        &l1_indices,
                        l1_hdr.max,
                        1,
                        l1_hdr.generation,
                    );
                    self.write_block(l1_pblk, &l1_buf)?;
                    if root_indices[l2_slot].ei_block != l1_indices[0].ei_block {
                        root_indices[l2_slot].ei_block = l1_indices[0].ei_block;
                        write_extent_indices(
                            &mut inode.block,
                            &root_indices,
                            EXT4_INLINE_EXTENT_MAX,
                            2,
                            hdr.generation,
                        );
                    }
                }
                return Ok(());
            }

            // Leaf split required: verify depth-2 capacity and pre-allocate ALL needed blocks
            // BEFORE modifying `leaf_pblk` or `l1_pblk` on disk.
            let need_l1_split = l1_indices.len() >= (l1_hdr.max as usize);
            if need_l1_split && root_indices.len() >= (EXT4_INLINE_EXTENT_MAX as usize) {
                return Err(errno::ERR_NOMEM);
            }
            let extra_sectors = sectors_per_block
                .checked_mul(if need_l1_split { 2 } else { 1 })
                .ok_or(errno::ERR_OVERFLOW)?;
            let new_blocks_lo = inode
                .blocks_lo
                .checked_add(extra_sectors)
                .ok_or(errno::ERR_OVERFLOW)?;

            let right_leaf_pblk = self.alloc_block(Some(leaf_pblk + 1))?;
            let right_l1_pblk = if need_l1_split {
                match self.alloc_block(Some(l1_pblk + 1)) {
                    Ok(b) => Some(b),
                    Err(e) => {
                        let _ = self.free_block(right_leaf_pblk);
                        return Err(e);
                    }
                }
            } else {
                None
            };

            let mid = leaves.len() / 2;
            let right_leaves = leaves.split_off(mid);
            let left_leaves = leaves;

            let mut right_leaf_buf = vec![0u8; block_size];
            write_extent_leaves(&mut right_leaf_buf, &right_leaves, node_max, 0);
            if let Err(e) = self.write_block(right_leaf_pblk, &right_leaf_buf) {
                let _ = self.free_block(right_leaf_pblk);
                if let Some(rl1) = right_l1_pblk {
                    let _ = self.free_block(rl1);
                }
                return Err(e);
            }

            l1_indices[l1_slot].ei_block = left_leaves[0].ee_block;
            l1_indices.insert(
                l1_slot + 1,
                ExtentIdx::new(right_leaves[0].ee_block, right_leaf_pblk),
            );

            if let Some(rl1_pblk) = right_l1_pblk {
                let l1_mid = l1_indices.len() / 2;
                let right_l1 = l1_indices.split_off(l1_mid);
                let left_l1 = l1_indices;

                let mut right_l1_buf = vec![0u8; block_size];
                write_extent_indices(&mut right_l1_buf, &right_l1, node_max, 1, 0);
                if let Err(e) = self.write_block(rl1_pblk, &right_l1_buf) {
                    let _ = self.free_block(right_leaf_pblk);
                    let _ = self.free_block(rl1_pblk);
                    return Err(e);
                }

                write_extent_leaves(&mut leaf_buf, &left_leaves, node_max, leaf_hdr.generation);
                if let Err(e) = self.write_block(leaf_pblk, &leaf_buf) {
                    let _ = self.free_block(right_leaf_pblk);
                    let _ = self.free_block(rl1_pblk);
                    return Err(e);
                }

                write_extent_indices(&mut l1_buf, &left_l1, node_max, 1, l1_hdr.generation);
                self.write_block(l1_pblk, &l1_buf)?;

                root_indices[l2_slot].ei_block = left_l1[0].ei_block;
                root_indices.insert(
                    l2_slot + 1,
                    ExtentIdx::new(right_l1[0].ei_block, rl1_pblk),
                );
                write_extent_indices(
                    &mut inode.block,
                    &root_indices,
                    EXT4_INLINE_EXTENT_MAX,
                    2,
                    hdr.generation,
                );
            } else {
                write_extent_leaves(&mut leaf_buf, &left_leaves, node_max, leaf_hdr.generation);
                if let Err(e) = self.write_block(leaf_pblk, &leaf_buf) {
                    let _ = self.free_block(right_leaf_pblk);
                    return Err(e);
                }

                write_extent_indices(&mut l1_buf, &l1_indices, l1_hdr.max, 1, l1_hdr.generation);
                self.write_block(l1_pblk, &l1_buf)?;
                if root_indices[l2_slot].ei_block != l1_indices[0].ei_block {
                    root_indices[l2_slot].ei_block = l1_indices[0].ei_block;
                    write_extent_indices(
                        &mut inode.block,
                        &root_indices,
                        EXT4_INLINE_EXTENT_MAX,
                        2,
                        hdr.generation,
                    );
                }
            }
            inode.blocks_lo = new_blocks_lo;
            return Ok(());
        }

        Err(errno::ERR_NOSYS)
    }

    /// Frees all data blocks at logical block `>= keep_blocks` (and any emptied extent
    /// tree blocks), updating `inode.blocks_lo` accordingly.
    pub(super) fn truncate_extents(
        &mut self,
        inode: &mut Inode,
        keep_blocks: u32,
    ) -> Result<(), i64> {
        let mut root_buf = inode.block;
        let freed_blocks =
            self.truncate_extent_node(&mut root_buf, EXT4_INLINE_EXTENT_MAX, keep_blocks)?;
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
                    self.free_block_range(leaf.start_phys(), len as u64)?;
                    freed += len as u64;
                } else if leaf.ee_block.saturating_add(len) > keep_blocks {
                    let new_len = keep_blocks - leaf.ee_block;
                    let drop_len = (len - new_len) as u64;
                    self.free_block_range(leaf.start_phys() + (new_len as u64), drop_len)?;
                    freed += drop_len;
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
}

fn select_index_slot(indices: &[ExtentIdx], lblk: u32) -> usize {
    let mut target_idx = 0usize;
    for (i, idx) in indices.iter().enumerate() {
        if idx.ei_block <= lblk {
            target_idx = i;
        } else {
            break;
        }
    }
    target_idx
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

/// Inserts `(lblk, pblk)` into a sorted `ExtentLeaf` vector, splitting any covering
/// unwritten extent cleanly and coalescing with adjacent contiguous initialized extents
/// on either side (up to `EXT4_MAX_INIT_EXTENT_LEN`).
fn insert_or_coalesce_leaf(leaves: &mut Vec<ExtentLeaf>, lblk: u32, pblk: u64) {
    if let Some(ov_idx) = leaves.iter().position(|e| {
        e.is_unwritten() && lblk >= e.ee_block && lblk < e.ee_block.saturating_add(e.block_len())
    }) {
        let u = leaves.remove(ov_idx);
        let u_start = u.ee_block;
        let u_end = u_start + u.block_len();
        let u_phys = u.start_phys();
        let mut insert_at = ov_idx;
        if lblk > u_start {
            leaves.insert(
                insert_at,
                ExtentLeaf::new_unwritten(u_start, (lblk - u_start) as u16, u_phys),
            );
            insert_at += 1;
        }
        if lblk + 1 < u_end {
            let right_off = (lblk + 1) - u_start;
            leaves.insert(
                insert_at,
                ExtentLeaf::new_unwritten(
                    lblk + 1,
                    (u_end - (lblk + 1)) as u16,
                    u_phys + right_off as u64,
                ),
            );
        }
    }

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
