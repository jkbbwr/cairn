//! Git Packfile v2 parser, unpacker, and delta reconstructor.
//!
//! Supports all 6 Git pack object types:
//! - `OBJ_COMMIT` (1)
//! - `OBJ_TREE` (2)
//! - `OBJ_BLOB` (3)
//! - `OBJ_TAG` (4)
//! - `OBJ_OFS_DELTA` (6)
//! - `OBJ_REF_DELTA` (7)
//! including arbitrarily chained deltas.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::error::{GitError, GitResult};
use crate::object::{GitObject, ObjectKind};
use crate::sha1::{Oid, sha1};
use crate::zlib::{deflate_zlib, inflate_zlib_with_consumed};

pub const PACK_MAGIC: &[u8; 4] = b"PACK";
pub const PACK_VERSION_2: u32 = 2;

pub const OBJ_COMMIT: u8 = 1;
pub const OBJ_TREE: u8 = 2;
pub const OBJ_BLOB: u8 = 3;
pub const OBJ_TAG: u8 = 4;
pub const OBJ_OFS_DELTA: u8 = 6;
pub const OBJ_REF_DELTA: u8 = 7;

/// Upper bound on reconstructed delta output size to defend against delta bombs.
const MAX_DELTA_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

/// Read a little-endian base-128 varint used by Git delta headers.
fn read_delta_varint(data: &[u8], pos: &mut usize) -> GitResult<usize> {
    let mut val: usize = 0;
    let mut shift: u32 = 0;
    loop {
        if *pos >= data.len() {
            return Err(GitError::CorruptPack("truncated delta size varint"));
        }
        let b = data[*pos];
        *pos += 1;
        let low = (b & 0x7F) as usize;
        let shifted = low
            .checked_shl(shift)
            .ok_or(GitError::CorruptPack("delta size varint overflow"))?;
        if (shifted >> shift) != low {
            return Err(GitError::CorruptPack("delta size varint overflow"));
        }
        val |= shifted;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift = shift
            .checked_add(7)
            .ok_or(GitError::CorruptPack("delta size varint overflow"))?;
    }
}

/// Apply a Git binary delta instruction stream (`delta`) to `base`.
pub fn apply_delta(base: &[u8], delta: &[u8]) -> GitResult<Vec<u8>> {
    let mut pos = 0usize;
    let src_size = read_delta_varint(delta, &mut pos)?;
    let dst_size = read_delta_varint(delta, &mut pos)?;

    if src_size != base.len() {
        return Err(GitError::CorruptPack("delta base length mismatch"));
    }
    if dst_size > MAX_DELTA_OUTPUT_BYTES {
        return Err(GitError::CorruptPack("delta output size exceeds maximum limit"));
    }

    let mut out = Vec::with_capacity(dst_size.min(65_536));
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;

        if (cmd & 0x80) != 0 {
            // COPY instruction from base.
            let mut cp_off: usize = 0;
            let mut cp_size: usize = 0;

            if (cmd & 0x01) != 0 {
                if pos >= delta.len() {
                    return Err(GitError::CorruptPack("truncated delta copy offset"));
                }
                cp_off |= delta[pos] as usize;
                pos += 1;
            }
            if (cmd & 0x02) != 0 {
                if pos >= delta.len() {
                    return Err(GitError::CorruptPack("truncated delta copy offset"));
                }
                cp_off |= (delta[pos] as usize) << 8;
                pos += 1;
            }
            if (cmd & 0x04) != 0 {
                if pos >= delta.len() {
                    return Err(GitError::CorruptPack("truncated delta copy offset"));
                }
                cp_off |= (delta[pos] as usize) << 16;
                pos += 1;
            }
            if (cmd & 0x08) != 0 {
                if pos >= delta.len() {
                    return Err(GitError::CorruptPack("truncated delta copy offset"));
                }
                cp_off |= (delta[pos] as usize) << 24;
                pos += 1;
            }

            if (cmd & 0x10) != 0 {
                if pos >= delta.len() {
                    return Err(GitError::CorruptPack("truncated delta copy size"));
                }
                cp_size |= delta[pos] as usize;
                pos += 1;
            }
            if (cmd & 0x20) != 0 {
                if pos >= delta.len() {
                    return Err(GitError::CorruptPack("truncated delta copy size"));
                }
                cp_size |= (delta[pos] as usize) << 8;
                pos += 1;
            }
            if (cmd & 0x40) != 0 {
                if pos >= delta.len() {
                    return Err(GitError::CorruptPack("truncated delta copy size"));
                }
                cp_size |= (delta[pos] as usize) << 16;
                pos += 1;
            }

            if cp_size == 0 {
                cp_size = 0x10000;
            }

            let end = cp_off
                .checked_add(cp_size)
                .ok_or(GitError::CorruptPack("delta copy range overflow"))?;
            if end > base.len() {
                return Err(GitError::CorruptPack("delta copy out of base bounds"));
            }
            if out.len().checked_add(cp_size).is_none_or(|n| n > dst_size) {
                return Err(GitError::CorruptPack("delta output exceeds declared target size"));
            }
            out.extend_from_slice(&base[cp_off..end]);
        } else if cmd != 0 {
            // INSERT instruction: copy `cmd` literal bytes from delta stream.
            let len = cmd as usize;
            let end = pos
                .checked_add(len)
                .ok_or(GitError::CorruptPack("delta insert overflow"))?;
            if end > delta.len() {
                return Err(GitError::CorruptPack("truncated delta insert bytes"));
            }
            if out.len().checked_add(len).is_none_or(|n| n > dst_size) {
                return Err(GitError::CorruptPack("delta output exceeds declared target size"));
            }
            out.extend_from_slice(&delta[pos..end]);
            pos = end;
        } else {
            return Err(GitError::CorruptPack("reserved delta opcode 0x00"));
        }
    }

    if out.len() != dst_size {
        return Err(GitError::CorruptPack("delta output length mismatch"));
    }
    Ok(out)
}

/// Encode a simple delta instruction stream that transforms `base` into `target`.
///
/// Finds the longest common prefix and suffix with `base` to emit COPY + INSERT ops.
pub fn encode_delta(base: &[u8], target: &[u8]) -> Vec<u8> {
    let mut delta = Vec::new();
    write_delta_varint(&mut delta, base.len());
    write_delta_varint(&mut delta, target.len());

    let mut prefix = 0usize;
    while prefix < base.len() && prefix < target.len() && base[prefix] == target[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while prefix + suffix < base.len()
        && prefix + suffix < target.len()
        && base[base.len() - 1 - suffix] == target[target.len() - 1 - suffix]
    {
        suffix += 1;
    }

    if prefix > 0 {
        emit_delta_copy(&mut delta, 0, prefix);
    }

    let mid = &target[prefix..target.len() - suffix];
    for chunk in mid.chunks(127) {
        delta.push(chunk.len() as u8);
        delta.extend_from_slice(chunk);
    }

    if suffix > 0 {
        emit_delta_copy(&mut delta, base.len() - suffix, suffix);
    }

    delta
}

fn write_delta_varint(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn emit_delta_copy(out: &mut Vec<u8>, mut off: usize, mut size: usize) {
    while size > 0 {
        let chunk = size.min(0x10000);
        let mut cmd = 0x80u8;
        let mut extra = Vec::with_capacity(7);

        if (off & 0xFF) != 0 {
            cmd |= 0x01;
            extra.push((off & 0xFF) as u8);
        }
        if ((off >> 8) & 0xFF) != 0 {
            cmd |= 0x02;
            extra.push(((off >> 8) & 0xFF) as u8);
        }
        if ((off >> 16) & 0xFF) != 0 {
            cmd |= 0x04;
            extra.push(((off >> 16) & 0xFF) as u8);
        }
        if ((off >> 24) & 0xFF) != 0 {
            cmd |= 0x08;
            extra.push(((off >> 24) & 0xFF) as u8);
        }

        let enc_size = if chunk == 0x10000 { 0 } else { chunk };
        if (enc_size & 0xFF) != 0 {
            cmd |= 0x10;
            extra.push((enc_size & 0xFF) as u8);
        }
        if ((enc_size >> 8) & 0xFF) != 0 {
            cmd |= 0x20;
            extra.push(((enc_size >> 8) & 0xFF) as u8);
        }
        if ((enc_size >> 16) & 0xFF) != 0 {
            cmd |= 0x40;
            extra.push(((enc_size >> 16) & 0xFF) as u8);
        }

        out.push(cmd);
        out.extend_from_slice(&extra);
        off += chunk;
        size -= chunk;
    }
}

enum PendingDelta {
    Ofs {
        offset: usize,
        base_offset: usize,
        delta: Vec<u8>,
    },
    Ref {
        offset: usize,
        base_oid: Oid,
        delta: Vec<u8>,
    },
}

/// Unpack a complete Git Packfile v2 into its reconstructed [`GitObject`]s.
///
/// Verifies the `PACK` header, version 2, exact entry count, and trailing 20-byte SHA-1 checksum.
pub fn unpack_packfile(pack: &[u8]) -> GitResult<Vec<GitObject>> {
    unpack_packfile_with_external(pack, |_| None)
}

/// Unpack a Git Packfile v2, allowing an external base-object resolver for thin packs.
pub fn unpack_packfile_with_external<F>(
    pack: &[u8],
    mut external_lookup: F,
) -> GitResult<Vec<GitObject>>
where
    F: FnMut(&Oid) -> Option<GitObject>,
{
    if pack.len() < 12 + 20 {
        return Err(GitError::CorruptPack("packfile shorter than header+trailer"));
    }
    if &pack[0..4] != PACK_MAGIC {
        return Err(GitError::CorruptPack("invalid PACK magic"));
    }
    let version = u32::from_be_bytes([pack[4], pack[5], pack[6], pack[7]]);
    if version != PACK_VERSION_2 {
        return Err(GitError::CorruptPack("unsupported packfile version"));
    }
    let obj_count = u32::from_be_bytes([pack[8], pack[9], pack[10], pack[11]]) as usize;

    let body_end = pack.len() - 20;
    let expected_sha = &pack[body_end..];
    let actual_sha = sha1(&pack[..body_end]);
    if actual_sha.as_slice() != expected_sha {
        return Err(GitError::CorruptPack("packfile trailing SHA-1 mismatch"));
    }

    // Each pack entry requires at least 1 header byte + compressed payload bytes.
    if obj_count > (body_end - 12) / 2 {
        return Err(GitError::CorruptPack("packfile object count exceeds body size"));
    }

    let mut pos = 12usize;
    let mut by_offset: BTreeMap<usize, GitObject> = BTreeMap::new();
    let mut by_oid: BTreeMap<Oid, GitObject> = BTreeMap::new();
    let mut pending: Vec<PendingDelta> = Vec::new();
    let mut entry_offsets: Vec<usize> = Vec::with_capacity(obj_count.min(4096));

    for _ in 0..obj_count {
        if pos >= body_end {
            return Err(GitError::CorruptPack("unexpected EOF in packfile entries"));
        }
        let entry_offset = pos;
        entry_offsets.push(entry_offset);

        // Variable-length type + uncompressed size header.
        let mut b = pack[pos];
        pos += 1;
        let obj_type = (b >> 4) & 0x07;
        let mut size = (b & 0x0F) as usize;
        let mut shift = 4u32;
        while (b & 0x80) != 0 {
            if pos >= body_end {
                return Err(GitError::CorruptPack("truncated pack object header"));
            }
            b = pack[pos];
            pos += 1;
            let low = (b & 0x7F) as usize;
            let shifted = low
                .checked_shl(shift)
                .ok_or(GitError::CorruptPack("pack object size overflow"))?;
            if (shifted >> shift) != low {
                return Err(GitError::CorruptPack("pack object size overflow"));
            }
            size |= shifted;
            shift = shift
                .checked_add(7)
                .ok_or(GitError::CorruptPack("pack object size overflow"))?;
        }

        match obj_type {
            OBJ_COMMIT | OBJ_TREE | OBJ_BLOB | OBJ_TAG => {
                let kind = ObjectKind::from_pack_type(obj_type)?;
                let (data, consumed) = inflate_zlib_with_consumed(&pack[pos..body_end])?;
                if data.len() != size {
                    return Err(GitError::CorruptPack("inflated pack object size mismatch"));
                }
                pos += consumed;
                let obj = GitObject::new(kind, data);
                let oid = obj.oid();
                by_offset.insert(entry_offset, obj.clone());
                by_oid.insert(oid, obj);
            }
            OBJ_OFS_DELTA => {
                if pos >= body_end {
                    return Err(GitError::CorruptPack("truncated OFS_DELTA offset"));
                }
                let mut ob = pack[pos];
                pos += 1;
                let mut neg_off = (ob & 0x7F) as usize;
                while (ob & 0x80) != 0 {
                    if pos >= body_end {
                        return Err(GitError::CorruptPack("truncated OFS_DELTA offset"));
                    }
                    ob = pack[pos];
                    pos += 1;
                    neg_off = neg_off
                        .checked_add(1)
                        .and_then(|v| v.checked_shl(7))
                        .ok_or(GitError::CorruptPack("OFS_DELTA offset overflow"))?
                        | ((ob & 0x7F) as usize);
                }
                let base_offset = entry_offset
                    .checked_sub(neg_off)
                    .ok_or(GitError::CorruptPack("OFS_DELTA base offset underflow"))?;

                let (delta, consumed) = inflate_zlib_with_consumed(&pack[pos..body_end])?;
                if delta.len() != size {
                    return Err(GitError::CorruptPack("OFS_DELTA inflated size mismatch"));
                }
                pos += consumed;

                if let Some(base) = by_offset.get(&base_offset) {
                    let reconstructed = apply_delta(&base.data, &delta)?;
                    let obj = GitObject::new(base.kind, reconstructed);
                    let oid = obj.oid();
                    by_offset.insert(entry_offset, obj.clone());
                    by_oid.insert(oid, obj);
                } else {
                    pending.push(PendingDelta::Ofs {
                        offset: entry_offset,
                        base_offset,
                        delta,
                    });
                }
            }
            OBJ_REF_DELTA => {
                if pos + 20 > body_end {
                    return Err(GitError::CorruptPack("truncated REF_DELTA base OID"));
                }
                let mut base_bytes = [0u8; 20];
                base_bytes.copy_from_slice(&pack[pos..pos + 20]);
                pos += 20;
                let base_oid = Oid::from_bytes(base_bytes);

                let (delta, consumed) = inflate_zlib_with_consumed(&pack[pos..body_end])?;
                if delta.len() != size {
                    return Err(GitError::CorruptPack("REF_DELTA inflated size mismatch"));
                }
                pos += consumed;

                if let Some(base) = by_oid.get(&base_oid) {
                    let reconstructed = apply_delta(&base.data, &delta)?;
                    let obj = GitObject::new(base.kind, reconstructed);
                    let oid = obj.oid();
                    by_offset.insert(entry_offset, obj.clone());
                    by_oid.insert(oid, obj);
                } else {
                    pending.push(PendingDelta::Ref {
                        offset: entry_offset,
                        base_oid,
                        delta,
                    });
                }
            }
            _ => return Err(GitError::CorruptPack("unknown pack object type")),
        }
    }

    // Iteratively resolve any chained or forward-referenced deltas.
    while !pending.is_empty() {
        let mut next_pending = Vec::new();
        let mut progress = false;

        for item in pending {
            match item {
                PendingDelta::Ofs {
                    offset,
                    base_offset,
                    delta,
                } => {
                    if let Some(base) = by_offset.get(&base_offset) {
                        let reconstructed = apply_delta(&base.data, &delta)?;
                        let obj = GitObject::new(base.kind, reconstructed);
                        let oid = obj.oid();
                        by_offset.insert(offset, obj.clone());
                        by_oid.insert(oid, obj);
                        progress = true;
                    } else {
                        next_pending.push(PendingDelta::Ofs {
                            offset,
                            base_offset,
                            delta,
                        });
                    }
                }
                PendingDelta::Ref {
                    offset,
                    base_oid,
                    delta,
                } => {
                    let base_opt = by_oid
                        .get(&base_oid)
                        .cloned()
                        .or_else(|| external_lookup(&base_oid));
                    if let Some(base) = base_opt {
                        let reconstructed = apply_delta(&base.data, &delta)?;
                        let obj = GitObject::new(base.kind, reconstructed);
                        let oid = obj.oid();
                        by_offset.insert(offset, obj.clone());
                        by_oid.insert(oid, obj);
                        progress = true;
                    } else {
                        next_pending.push(PendingDelta::Ref {
                            offset,
                            base_oid,
                            delta,
                        });
                    }
                }
            }
        }

        if !progress {
            return Err(GitError::CorruptPack("unresolvable delta base in packfile"));
        }
        pending = next_pending;
    }

    let mut out = Vec::with_capacity(entry_offsets.len());
    for off in entry_offsets {
        if let Some(obj) = by_offset.remove(&off) {
            out.push(obj);
        }
    }
    Ok(out)
}

/// Entry descriptor for building a Packfile v2 with [`build_packfile`].
#[derive(Clone, Debug)]
pub enum PackBuildEntry {
    Base(GitObject),
    /// `base_index` is the 0-based index of an earlier entry in the same packfile.
    OfsDelta {
        base_index: usize,
        delta: Vec<u8>,
    },
    RefDelta {
        base_oid: Oid,
        delta: Vec<u8>,
    },
}

fn write_pack_obj_header(out: &mut Vec<u8>, obj_type: u8, mut size: usize) {
    let mut first = ((obj_type & 0x07) << 4) | ((size & 0x0F) as u8);
    size >>= 4;
    if size != 0 {
        first |= 0x80;
    }
    out.push(first);
    while size != 0 {
        let mut b = (size & 0x7F) as u8;
        size >>= 7;
        if size != 0 {
            b |= 0x80;
        }
        out.push(b);
    }
}

fn write_ofs_delta_offset(out: &mut Vec<u8>, mut neg_off: usize) {
    let mut bytes = Vec::new();
    bytes.push((neg_off & 0x7F) as u8);
    neg_off >>= 7;
    while neg_off > 0 {
        neg_off -= 1;
        bytes.push(((neg_off & 0x7F) as u8) | 0x80);
        neg_off >>= 7;
    }
    bytes.reverse();
    out.extend_from_slice(&bytes);
}

/// Build a valid Git Packfile v2 from a list of base and delta entries.
pub fn build_packfile(entries: &[PackBuildEntry]) -> GitResult<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION_2.to_be_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());

    let mut offsets: Vec<usize> = Vec::with_capacity(entries.len());

    for entry in entries {
        let entry_offset = out.len();
        offsets.push(entry_offset);
        match entry {
            PackBuildEntry::Base(obj) => {
                write_pack_obj_header(&mut out, obj.kind.pack_type(), obj.data.len());
                out.extend_from_slice(&deflate_zlib(&obj.data));
            }
            PackBuildEntry::OfsDelta { base_index, delta } => {
                let base_offset = *offsets
                    .get(*base_index)
                    .ok_or(GitError::CorruptPack("invalid OfsDelta base_index"))?;
                let neg_off = entry_offset
                    .checked_sub(base_offset)
                    .ok_or(GitError::CorruptPack("invalid OfsDelta offset"))?;
                write_pack_obj_header(&mut out, OBJ_OFS_DELTA, delta.len());
                write_ofs_delta_offset(&mut out, neg_off);
                out.extend_from_slice(&deflate_zlib(delta));
            }
            PackBuildEntry::RefDelta { base_oid, delta } => {
                write_pack_obj_header(&mut out, OBJ_REF_DELTA, delta.len());
                out.extend_from_slice(base_oid.as_bytes());
                out.extend_from_slice(&deflate_zlib(delta));
            }
        }
    }

    let trailer = sha1(&out);
    out.extend_from_slice(&trailer);
    Ok(out)
}
