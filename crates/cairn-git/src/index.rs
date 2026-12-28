//! Git `.git/index` v2 (`DIRC`) staging area reader and writer.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{GitError, GitResult};
use crate::object::{MODE_BLOB, is_safe_tree_entry_name};
use crate::sha1::{Oid, sha1};

/// Validate a repository-relative working-tree / index path against traversal and `.git` access.
pub fn is_safe_worktree_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains('\0')
    {
        return false;
    }
    path.split('/').all(is_safe_tree_entry_name)
}

pub const INDEX_MAGIC: &[u8; 4] = b"DIRC";
pub const INDEX_VERSION_2: u32 = 2;

/// One staged file entry in `.git/index`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub ctime_sec: u32,
    pub ctime_nsec: u32,
    pub mtime_sec: u32,
    pub mtime_nsec: u32,
    pub dev: u32,
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub file_size: u32,
    pub oid: Oid,
    pub flags: u16,
    pub path: String,
}

impl IndexEntry {
    /// Construct a new regular-file index entry with normalized flags.
    pub fn new(path: String, oid: Oid, file_size: u32, mode: u32) -> Self {
        let name_len = path.len().min(0x0FFF) as u16;
        Self {
            ctime_sec: 0,
            ctime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            dev: 0,
            ino: 0,
            mode: if mode == 0 { MODE_BLOB } else { mode },
            uid: 0,
            gid: 0,
            file_size,
            oid,
            flags: name_len,
            path,
        }
    }
}

/// In-memory representation of `.git/index` v2.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index {
    entries: Vec<IndexEntry>,
}

impl Index {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn entries(&self) -> &[IndexEntry] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn get(&self, path: &str) -> Option<&IndexEntry> {
        self.entries
            .binary_search_by(|e| e.path.as_str().cmp(path))
            .ok()
            .map(|idx| &self.entries[idx])
    }

    /// Insert or update an entry, maintaining canonical lexicographical path order.
    pub fn add_or_update(&mut self, mut entry: IndexEntry) {
        entry.flags = (entry.flags & 0xF000) | (entry.path.len().min(0x0FFF) as u16);
        match self
            .entries
            .binary_search_by(|e| e.path.as_str().cmp(entry.path.as_str()))
        {
            Ok(idx) => self.entries[idx] = entry,
            Err(idx) => self.entries.insert(idx, entry),
        }
    }

    /// Remove an entry by path. Returns `true` if present.
    pub fn remove(&mut self, path: &str) -> bool {
        match self
            .entries
            .binary_search_by(|e| e.path.as_str().cmp(path))
        {
            Ok(idx) => {
                self.entries.remove(idx);
                true
            }
            Err(_) => false,
        }
    }

    /// Parse a `.git/index` binary file (version 2 or 3) and verify trailing SHA-1 checksum.
    pub fn parse(data: &[u8]) -> GitResult<Self> {
        if data.len() < 12 + 20 {
            return Err(GitError::CorruptIndex("index file too short"));
        }
        if &data[0..4] != INDEX_MAGIC {
            return Err(GitError::CorruptIndex("invalid DIRC magic"));
        }
        let version = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        if version != 2 && version != 3 {
            return Err(GitError::CorruptIndex("unsupported index version"));
        }
        let count = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;

        let body_end = data.len() - 20;
        let expected_sha = &data[body_end..];
        let actual_sha = sha1(&data[..body_end]);
        if actual_sha.as_slice() != expected_sha {
            return Err(GitError::CorruptIndex("index SHA-1 checksum mismatch"));
        }

        // Each v2/v3 index entry is at least 64 bytes (62-byte fixed header + path + NUL, 8-byte padded).
        let max_entries = (body_end - 12) / 64;
        if count > max_entries {
            return Err(GitError::CorruptIndex("index entry count exceeds file size"));
        }

        let mut pos = 12usize;
        let mut entries = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let entry_start = pos;
            if pos + 62 > body_end {
                return Err(GitError::CorruptIndex("truncated index entry"));
            }
            let ctime_sec = read_u32_be(data, &mut pos);
            let ctime_nsec = read_u32_be(data, &mut pos);
            let mtime_sec = read_u32_be(data, &mut pos);
            let mtime_nsec = read_u32_be(data, &mut pos);
            let dev = read_u32_be(data, &mut pos);
            let ino = read_u32_be(data, &mut pos);
            let mode = read_u32_be(data, &mut pos);
            let uid = read_u32_be(data, &mut pos);
            let gid = read_u32_be(data, &mut pos);
            let file_size = read_u32_be(data, &mut pos);
            let mut oid_bytes = [0u8; 20];
            oid_bytes.copy_from_slice(&data[pos..pos + 20]);
            pos += 20;
            let flags = u16::from_be_bytes([data[pos], data[pos + 1]]);
            pos += 2;

            // Version 3 extended flags (2 bytes) when bit 14 is set.
            if version == 3 && (flags & 0x4000) != 0 {
                if pos + 2 > body_end {
                    return Err(GitError::CorruptIndex("truncated v3 extended flags"));
                }
                pos += 2;
            }

            let nul = data[pos..body_end]
                .iter()
                .position(|&b| b == 0)
                .map(|p| pos + p)
                .ok_or(GitError::CorruptIndex("missing NUL after index entry path"))?;
            let path = core::str::from_utf8(&data[pos..nul])
                .map_err(|_| GitError::CorruptIndex("non-UTF8 index entry path"))?;
            if !is_safe_worktree_path(path) {
                return Err(GitError::CorruptIndex("unsafe index entry path"));
            }
            let path = String::from(path);

            let entry_raw_len = (nul - entry_start) + 1;
            let padded_len = (entry_raw_len + 7) & !7;
            pos = entry_start + padded_len;
            if pos > body_end {
                return Err(GitError::CorruptIndex("index entry padding past EOF"));
            }

            entries.push(IndexEntry {
                ctime_sec,
                ctime_nsec,
                mtime_sec,
                mtime_nsec,
                dev,
                ino,
                mode,
                uid,
                gid,
                file_size,
                oid: Oid::from_bytes(oid_bytes),
                flags,
                path,
            });
        }

        entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        Ok(Self { entries })
    }

    /// Serialize to canonical `.git/index` v2 bytes with trailing SHA-1 checksum.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.entries.len() * 80 + 20);
        out.extend_from_slice(INDEX_MAGIC);
        out.extend_from_slice(&INDEX_VERSION_2.to_be_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());

        for e in &self.entries {
            let start = out.len();
            out.extend_from_slice(&e.ctime_sec.to_be_bytes());
            out.extend_from_slice(&e.ctime_nsec.to_be_bytes());
            out.extend_from_slice(&e.mtime_sec.to_be_bytes());
            out.extend_from_slice(&e.mtime_nsec.to_be_bytes());
            out.extend_from_slice(&e.dev.to_be_bytes());
            out.extend_from_slice(&e.ino.to_be_bytes());
            out.extend_from_slice(&e.mode.to_be_bytes());
            out.extend_from_slice(&e.uid.to_be_bytes());
            out.extend_from_slice(&e.gid.to_be_bytes());
            out.extend_from_slice(&e.file_size.to_be_bytes());
            out.extend_from_slice(e.oid.as_bytes());
            let flags = (e.flags & 0x3000) | (e.path.len().min(0x0FFF) as u16);
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(e.path.as_bytes());

            // 1..=8 NUL bytes so total entry length is a multiple of 8.
            let raw_len = out.len() - start;
            let pad = 8 - (raw_len % 8);
            for _ in 0..pad {
                out.push(0);
            }
        }

        let digest = sha1(&out);
        out.extend_from_slice(&digest);
        out
    }
}

fn read_u32_be(data: &[u8], pos: &mut usize) -> u32 {
    let v = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
    *pos += 4;
    v
}
