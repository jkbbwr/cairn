//! Block and inode bitmap allocators for [`Ext4Volume`].

use ::alloc::vec;

use cairn_abi::errno;
use cairn_fs::BlockDevice;

use super::Ext4Volume;

impl<B: BlockDevice> Ext4Volume<B> {
    pub(super) fn alloc_block(&mut self, hint: Option<u64>) -> Result<u64, i64> {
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

    pub(super) fn free_block(&mut self, pblk: u64) -> Result<(), i64> {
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

    pub(super) fn alloc_inode(&mut self, is_dir: bool) -> Result<u32, i64> {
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

    pub(super) fn free_inode(&mut self, ino: u32, is_dir: bool) -> Result<(), i64> {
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
}

#[inline]
fn bitmap_test(bitmap: &[u8], bit: usize) -> bool {
    (bitmap[bit / 8] & (1u8 << (bit % 8))) != 0
}

#[inline]
pub(super) fn bitmap_set(bitmap: &mut [u8], bit: usize) {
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
