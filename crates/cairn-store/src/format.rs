//! On-disk CoW binary format for `cairn-store`.
//!
//! Layout overview:
//! - Block size = 4096 bytes (`8` x 512-byte sectors).
//! - Block 0 & Block 1: Dual atomic superblock ring (commit writes to `block = txg % 2`).
//! - Blocks `2..total_blocks`: Copy-on-Write data extents, serialized object catalogs,
//!   and serialized snapshot tables. Every structure is protected by Castagnoli CRC32C.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use cairn_abi::errno;

use crate::crc32c::crc32c;
use crate::store::{ObjId, ObjMeta, Tag};

/// Native CoW block size in bytes (4 KiB).
pub const BLOCK_SIZE: usize = 4096;

/// Number of 512-byte sectors per 4 KiB CoW block.
pub const SECTORS_PER_BLOCK: u64 = 8;

/// Minimum volume size in 4 KiB blocks (256 KiB).
pub const MIN_VOLUME_BLOCKS: u64 = 64;

/// First allocatable CoW block (Blocks 0 and 1 hold the dual superblock ring).
pub const FIRST_DATA_BLOCK: u64 = 2;

/// Superblock magic signature (`"CAIRNSTR"`).
pub const SUPERBLOCK_MAGIC: [u8; 8] = *b"CAIRNSTR";

/// Current on-disk format version.
pub const FORMAT_VERSION: u32 = 1;

const CATALOG_MAGIC: [u8; 4] = *b"CCAT";
const SNAPSHOT_TABLE_MAGIC: [u8; 4] = *b"CSNP";

/// Offset of `header_crc32c` within a serialized 4 KiB superblock.
pub const SUPERBLOCK_CRC_OFFSET: usize = 88;

/// Dual-ring atomic superblock stored at Block 0 (`txg % 2 == 0`) or Block 1 (`txg % 2 == 1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Superblock {
    pub magic: [u8; 8],
    pub version: u32,
    pub flags: u32,
    pub txg: u64,
    pub total_blocks: u64,
    pub alloc_cursor: u64,
    pub meta_root_block: u64,
    pub meta_block_count: u32,
    pub snap_root_block: u64,
    pub snap_block_count: u32,
    pub next_obj_id: u64,
    pub meta_crc32c: u32,
    pub snap_crc32c: u32,
    pub header_crc32c: u32,
}

impl Superblock {
    /// Serializes this superblock into a zero-padded 4 KiB block, computing `header_crc32c`
    /// over bytes `0..SUPERBLOCK_CRC_OFFSET`.
    pub fn encode(&mut self) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..12].copy_from_slice(&self.version.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..24].copy_from_slice(&self.txg.to_le_bytes());
        buf[24..32].copy_from_slice(&self.total_blocks.to_le_bytes());
        buf[32..40].copy_from_slice(&self.alloc_cursor.to_le_bytes());
        buf[40..48].copy_from_slice(&self.meta_root_block.to_le_bytes());
        buf[48..52].copy_from_slice(&self.meta_block_count.to_le_bytes());
        // 52..56 reserved (0)
        buf[56..64].copy_from_slice(&self.snap_root_block.to_le_bytes());
        buf[64..68].copy_from_slice(&self.snap_block_count.to_le_bytes());
        // 68..72 reserved (0)
        buf[72..80].copy_from_slice(&self.next_obj_id.to_le_bytes());
        buf[80..84].copy_from_slice(&self.meta_crc32c.to_le_bytes());
        buf[84..88].copy_from_slice(&self.snap_crc32c.to_le_bytes());

        let hdr_crc = crc32c(&buf[0..SUPERBLOCK_CRC_OFFSET]);
        self.header_crc32c = hdr_crc;
        buf[88..92].copy_from_slice(&hdr_crc.to_le_bytes());
        buf
    }

    /// Decodes and validates a 4 KiB superblock for `expected_slot` (0 or 1) and device capacity.
    pub fn decode(
        buf: &[u8; BLOCK_SIZE],
        expected_slot: u64,
        device_blocks: u64,
    ) -> Result<Self, i64> {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&buf[0..8]);
        if magic != SUPERBLOCK_MAGIC {
            return Err(errno::ERR_INVAL);
        }

        let version = read_u32_le(buf, 8);
        if version != FORMAT_VERSION {
            return Err(errno::ERR_INVAL);
        }

        let stored_crc = read_u32_le(buf, 88);
        let computed_crc = crc32c(&buf[0..SUPERBLOCK_CRC_OFFSET]);
        if stored_crc != computed_crc {
            return Err(errno::ERR_INVAL);
        }

        let flags = read_u32_le(buf, 12);
        let txg = read_u64_le(buf, 16);
        let total_blocks = read_u64_le(buf, 24);
        let alloc_cursor = read_u64_le(buf, 32);
        let meta_root_block = read_u64_le(buf, 40);
        let meta_block_count = read_u32_le(buf, 48);
        let snap_root_block = read_u64_le(buf, 56);
        let snap_block_count = read_u32_le(buf, 64);
        let next_obj_id = read_u64_le(buf, 72);
        let meta_crc32c = read_u32_le(buf, 80);
        let snap_crc32c = read_u32_le(buf, 84);

        // Validate invariants.
        if txg == 0 || (txg % 2) != expected_slot {
            return Err(errno::ERR_INVAL);
        }
        if total_blocks < MIN_VOLUME_BLOCKS || total_blocks > device_blocks {
            return Err(errno::ERR_INVAL);
        }
        if alloc_cursor < FIRST_DATA_BLOCK || alloc_cursor >= total_blocks {
            return Err(errno::ERR_INVAL);
        }
        validate_block_range(meta_root_block, meta_block_count, total_blocks)?;
        validate_block_range(snap_root_block, snap_block_count, total_blocks)?;
        if next_obj_id == 0 {
            return Err(errno::ERR_INVAL);
        }

        Ok(Self {
            magic,
            version,
            flags,
            txg,
            total_blocks,
            alloc_cursor,
            meta_root_block,
            meta_block_count,
            snap_root_block,
            snap_block_count,
            next_obj_id,
            meta_crc32c,
            snap_crc32c,
            header_crc32c: stored_crc,
        })
    }
}

/// A contiguous run of immutable CoW data blocks belonging to an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub start_block: u64,
    pub block_count: u32,
    pub byte_len: u32,
    pub data_crc32c: u32,
}

/// Complete catalog entry for an object (metadata + CoW data extents).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRecord {
    pub meta: ObjMeta,
    pub extents: Vec<Extent>,
}

/// On-disk snapshot descriptor capturing an O(1) immutable point-in-time catalog root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub name: String,
    pub txg: u64,
    pub meta_root_block: u64,
    pub meta_block_count: u32,
    pub meta_crc32c: u32,
    pub next_obj_id: u64,
    pub object_count: u32,
}

/// Serializes the CoW object catalog into block-aligned 4 KiB pages and returns `(bytes, crc32c)`.
pub fn encode_catalog(objects: &[ObjectRecord]) -> Result<(Vec<u8>, u32), i64> {
    let mut out = Vec::with_capacity(BLOCK_SIZE);
    out.extend_from_slice(&CATALOG_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    let obj_count = u32::try_from(objects.len()).map_err(|_| errno::ERR_OVERFLOW)?;
    out.extend_from_slice(&obj_count.to_le_bytes());

    for obj in objects {
        out.extend_from_slice(&obj.meta.id.to_le_bytes());
        out.extend_from_slice(&obj.meta.generation.to_le_bytes());
        out.extend_from_slice(&obj.meta.size.to_le_bytes());
        out.push(u8::from(obj.meta.sealed));
        out.extend_from_slice(&[0u8; 3]);

        let tag_count = u32::try_from(obj.meta.tags.len()).map_err(|_| errno::ERR_OVERFLOW)?;
        let ext_count = u32::try_from(obj.extents.len()).map_err(|_| errno::ERR_OVERFLOW)?;
        out.extend_from_slice(&tag_count.to_le_bytes());
        out.extend_from_slice(&ext_count.to_le_bytes());

        for tag in &obj.meta.tags {
            let klen = u16::try_from(tag.key.len()).map_err(|_| errno::ERR_INVAL)?;
            let vlen = u16::try_from(tag.val.len()).map_err(|_| errno::ERR_INVAL)?;
            out.extend_from_slice(&klen.to_le_bytes());
            out.extend_from_slice(&vlen.to_le_bytes());
            out.extend_from_slice(tag.key.as_bytes());
            out.extend_from_slice(tag.val.as_bytes());
        }

        for ext in &obj.extents {
            out.extend_from_slice(&ext.start_block.to_le_bytes());
            out.extend_from_slice(&ext.block_count.to_le_bytes());
            out.extend_from_slice(&ext.byte_len.to_le_bytes());
            out.extend_from_slice(&ext.data_crc32c.to_le_bytes());
        }
    }

    pad_to_block_boundary(&mut out);
    let checksum = crc32c(&out);
    Ok((out, checksum))
}

/// Verifies `expected_crc` and decodes a block-aligned CoW object catalog.
pub fn decode_catalog(
    raw: &[u8],
    expected_crc: u32,
    total_blocks: u64,
) -> Result<Vec<ObjectRecord>, i64> {
    if raw.is_empty() || !raw.len().is_multiple_of(BLOCK_SIZE) {
        return Err(errno::ERR_INVAL);
    }
    if crc32c(raw) != expected_crc {
        return Err(errno::ERR_INVAL);
    }

    let mut cur = Cursor::new(raw);
    if cur.take_bytes(4)? != CATALOG_MAGIC {
        return Err(errno::ERR_INVAL);
    }
    if cur.take_u32()? != FORMAT_VERSION {
        return Err(errno::ERR_INVAL);
    }
    let obj_count = cur.take_u32()? as usize;

    let mut objects = Vec::with_capacity(obj_count.min(1024));
    for _ in 0..obj_count {
        let id: ObjId = cur.take_u64()?;
        let generation = cur.take_u64()?;
        let size = cur.take_u64()?;
        let sealed_byte = cur.take_u8()?;
        if sealed_byte > 1 {
            return Err(errno::ERR_INVAL);
        }
        let sealed = sealed_byte == 1;
        let _reserved = cur.take_bytes(3)?;
        let tag_count = cur.take_u32()? as usize;
        let ext_count = cur.take_u32()? as usize;

        let mut tags = Vec::with_capacity(tag_count.min(64));
        for _ in 0..tag_count {
            let klen = cur.take_u16()? as usize;
            let vlen = cur.take_u16()? as usize;
            let key_bytes = cur.take_bytes(klen)?;
            let val_bytes = cur.take_bytes(vlen)?;
            let key = core::str::from_utf8(key_bytes).map_err(|_| errno::ERR_INVAL)?;
            let val = core::str::from_utf8(val_bytes).map_err(|_| errno::ERR_INVAL)?;
            tags.push(Tag {
                key: String::from(key),
                val: String::from(val),
            });
        }

        let mut extents = Vec::with_capacity(ext_count.min(64));
        let mut total_bytes: u64 = 0;
        for _ in 0..ext_count {
            let start_block = cur.take_u64()?;
            let block_count = cur.take_u32()?;
            let byte_len = cur.take_u32()?;
            let data_crc32c = cur.take_u32()?;

            validate_block_range(start_block, block_count, total_blocks)?;
            let max_bytes = (block_count as u64)
                .checked_mul(BLOCK_SIZE as u64)
                .ok_or(errno::ERR_OVERFLOW)?;
            if byte_len == 0 || (byte_len as u64) > max_bytes {
                return Err(errno::ERR_INVAL);
            }
            total_bytes = total_bytes
                .checked_add(byte_len as u64)
                .ok_or(errno::ERR_OVERFLOW)?;

            extents.push(Extent {
                start_block,
                block_count,
                byte_len,
                data_crc32c,
            });
        }

        if total_bytes != size {
            return Err(errno::ERR_INVAL);
        }

        objects.push(ObjectRecord {
            meta: ObjMeta {
                id,
                generation,
                size,
                sealed,
                tags,
            },
            extents,
        });
    }

    Ok(objects)
}

/// Serializes the CoW snapshot table into block-aligned 4 KiB pages and returns `(bytes, crc32c)`.
pub fn encode_snapshot_table(snapshots: &[SnapshotEntry]) -> Result<(Vec<u8>, u32), i64> {
    let mut out = Vec::with_capacity(BLOCK_SIZE);
    out.extend_from_slice(&SNAPSHOT_TABLE_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    let snap_count = u32::try_from(snapshots.len()).map_err(|_| errno::ERR_OVERFLOW)?;
    out.extend_from_slice(&snap_count.to_le_bytes());

    for snap in snapshots {
        out.extend_from_slice(&snap.txg.to_le_bytes());
        out.extend_from_slice(&snap.meta_root_block.to_le_bytes());
        out.extend_from_slice(&snap.meta_block_count.to_le_bytes());
        out.extend_from_slice(&snap.meta_crc32c.to_le_bytes());
        out.extend_from_slice(&snap.next_obj_id.to_le_bytes());
        out.extend_from_slice(&snap.object_count.to_le_bytes());
        let name_len = u16::try_from(snap.name.len()).map_err(|_| errno::ERR_INVAL)?;
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(snap.name.as_bytes());
    }

    pad_to_block_boundary(&mut out);
    let checksum = crc32c(&out);
    Ok((out, checksum))
}

/// Verifies `expected_crc` and decodes a block-aligned CoW snapshot table.
pub fn decode_snapshot_table(
    raw: &[u8],
    expected_crc: u32,
    total_blocks: u64,
) -> Result<Vec<SnapshotEntry>, i64> {
    if raw.is_empty() || !raw.len().is_multiple_of(BLOCK_SIZE) {
        return Err(errno::ERR_INVAL);
    }
    if crc32c(raw) != expected_crc {
        return Err(errno::ERR_INVAL);
    }

    let mut cur = Cursor::new(raw);
    if cur.take_bytes(4)? != SNAPSHOT_TABLE_MAGIC {
        return Err(errno::ERR_INVAL);
    }
    if cur.take_u32()? != FORMAT_VERSION {
        return Err(errno::ERR_INVAL);
    }
    let snap_count = cur.take_u32()? as usize;

    let mut snapshots = Vec::with_capacity(snap_count.min(256));
    for _ in 0..snap_count {
        let txg = cur.take_u64()?;
        let meta_root_block = cur.take_u64()?;
        let meta_block_count = cur.take_u32()?;
        let meta_crc32c = cur.take_u32()?;
        let next_obj_id = cur.take_u64()?;
        let object_count = cur.take_u32()?;
        let name_len = cur.take_u16()? as usize;
        let _reserved = cur.take_u16()?;
        let name_bytes = cur.take_bytes(name_len)?;
        let name = core::str::from_utf8(name_bytes).map_err(|_| errno::ERR_INVAL)?;

        validate_block_range(meta_root_block, meta_block_count, total_blocks)?;
        if next_obj_id == 0 || name.is_empty() {
            return Err(errno::ERR_INVAL);
        }

        snapshots.push(SnapshotEntry {
            name: String::from(name),
            txg,
            meta_root_block,
            meta_block_count,
            meta_crc32c,
            next_obj_id,
            object_count,
        });
    }

    Ok(snapshots)
}

/// Validates that `[start_block, start_block + block_count)` lies strictly within `[2, total_blocks)`.
#[inline]
pub fn validate_block_range(
    start_block: u64,
    block_count: u32,
    total_blocks: u64,
) -> Result<(), i64> {
    if block_count == 0 || start_block < FIRST_DATA_BLOCK {
        return Err(errno::ERR_INVAL);
    }
    let end = start_block
        .checked_add(block_count as u64)
        .ok_or(errno::ERR_OVERFLOW)?;
    if end > total_blocks {
        return Err(errno::ERR_INVAL);
    }
    Ok(())
}

fn pad_to_block_boundary(buf: &mut Vec<u8>) {
    let target = if buf.is_empty() {
        BLOCK_SIZE
    } else {
        buf.len().div_ceil(BLOCK_SIZE) * BLOCK_SIZE
    };
    buf.resize(target, 0);
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take_bytes(&mut self, len: usize) -> Result<&'a [u8], i64> {
        let end = self.pos.checked_add(len).ok_or(errno::ERR_INVAL)?;
        if end > self.data.len() {
            return Err(errno::ERR_INVAL);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn take_u8(&mut self) -> Result<u8, i64> {
        Ok(self.take_bytes(1)?[0])
    }

    fn take_u16(&mut self) -> Result<u16, i64> {
        let b = self.take_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn take_u32(&mut self) -> Result<u32, i64> {
        let b = self.take_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn take_u64(&mut self) -> Result<u64, i64> {
        let b = self.take_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

/// Compact per-block occupancy bitmap over `0..total_blocks`.
#[derive(Clone, Debug)]
pub(crate) struct BlockBitmap {
    words: Vec<u64>,
    total_blocks: u64,
}

impl BlockBitmap {
    pub(crate) fn new(total_blocks: u64) -> Self {
        let word_len = (total_blocks as usize).div_ceil(64);
        Self {
            words: vec![0u64; word_len],
            total_blocks,
        }
    }

    #[inline]
    pub(crate) fn set(&mut self, block: u64) {
        if block < self.total_blocks {
            let idx = (block >> 6) as usize;
            let mask = 1u64 << (block & 63);
            self.words[idx] |= mask;
        }
    }

    #[inline]
    pub(crate) fn get(&self, block: u64) -> bool {
        if block >= self.total_blocks {
            return true;
        }
        let idx = (block >> 6) as usize;
        let mask = 1u64 << (block & 63);
        (self.words[idx] & mask) != 0
    }

    pub(crate) fn set_range(&mut self, start: u64, count: u64) {
        let end = start.saturating_add(count).min(self.total_blocks);
        if start >= end {
            return;
        }
        let mut cur = start;
        let start_bit = (cur & 63) as u32;
        if start_bit != 0 {
            let rem_in_word = 64 - start_bit;
            let take = ((end - cur) as u32).min(rem_in_word);
            let mask = if take == 64 {
                u64::MAX
            } else {
                ((1u64 << take) - 1) << start_bit
            };
            self.words[(cur >> 6) as usize] |= mask;
            cur += take as u64;
        }
        while cur + 64 <= end {
            self.words[(cur >> 6) as usize] = u64::MAX;
            cur += 64;
        }
        if cur < end {
            let rem = (end - cur) as u32;
            let mask = (1u64 << rem) - 1;
            self.words[(cur >> 6) as usize] |= mask;
        }
    }

    pub(crate) fn count_ones(&self) -> u64 {
        self.words.iter().map(|w| u64::from(w.count_ones())).sum()
    }
}
