//! Git object model (`Blob`, `Tree`, `Commit`, `Tag`) and loose object codec.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use crate::error::{GitError, GitResult};
use crate::sha1::Oid;
use crate::zlib::{deflate_zlib, inflate_zlib};

/// Standard Git file/tree modes.
pub const MODE_TREE: u32 = 0o040000;
pub const MODE_BLOB: u32 = 0o100644;
pub const MODE_BLOB_EXEC: u32 = 0o100755;
pub const MODE_SYMLINK: u32 = 0o120000;
pub const MODE_GITLINK: u32 = 0o160000;

/// Kind of a Git object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    Blob,
    Tree,
    Commit,
    Tag,
}

impl ObjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
            Self::Tag => "tag",
        }
    }

    pub fn parse(s: &str) -> GitResult<Self> {
        match s {
            "blob" => Ok(Self::Blob),
            "tree" => Ok(Self::Tree),
            "commit" => Ok(Self::Commit),
            "tag" => Ok(Self::Tag),
            _ => Err(GitError::InvalidObject("unknown object type")),
        }
    }

    pub const fn pack_type(self) -> u8 {
        match self {
            Self::Commit => 1,
            Self::Tree => 2,
            Self::Blob => 3,
            Self::Tag => 4,
        }
    }

    pub fn from_pack_type(t: u8) -> GitResult<Self> {
        match t {
            1 => Ok(Self::Commit),
            2 => Ok(Self::Tree),
            3 => Ok(Self::Blob),
            4 => Ok(Self::Tag),
            _ => Err(GitError::CorruptPack("invalid base object pack type")),
        }
    }
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A raw typed Git object (payload without the `"<type> <len>\0"` header).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitObject {
    pub kind: ObjectKind,
    pub data: Vec<u8>,
}

impl GitObject {
    pub fn new(kind: ObjectKind, data: Vec<u8>) -> Self {
        Self { kind, data }
    }

    pub fn blob(data: Vec<u8>) -> Self {
        Self::new(ObjectKind::Blob, data)
    }

    /// Compute the SHA-1 OID for this object.
    pub fn oid(&self) -> Oid {
        Oid::hash_object(self.kind.as_str(), &self.data)
    }

    /// Encode with `"<type> <len>\0"` header and raw payload (uncompressed).
    pub fn encode_uncompressed(&self) -> Vec<u8> {
        let header = format!("{} {}\0", self.kind.as_str(), self.data.len());
        let mut raw = Vec::with_capacity(header.len() + self.data.len());
        raw.extend_from_slice(header.as_bytes());
        raw.extend_from_slice(&self.data);
        raw
    }

    /// Encode as a zlib-compressed Git loose object.
    pub fn encode_loose(&self) -> Vec<u8> {
        let raw = self.encode_uncompressed();
        deflate_zlib(&raw)
    }

    /// Decode an uncompressed `"<type> <len>\0<payload>"` buffer.
    pub fn decode_uncompressed(raw: &[u8]) -> GitResult<Self> {
        let nul = raw
            .iter()
            .position(|&b| b == 0)
            .ok_or(GitError::InvalidObject("missing NUL header terminator"))?;
        let header = core::str::from_utf8(&raw[..nul])
            .map_err(|_| GitError::InvalidObject("non-UTF8 object header"))?;
        let (kind_str, size_str) = header
            .split_once(' ')
            .ok_or(GitError::InvalidObject("malformed object header"))?;
        let kind = ObjectKind::parse(kind_str)?;
        let declared_len = size_str
            .parse::<usize>()
            .map_err(|_| GitError::InvalidObject("invalid object size"))?;
        let payload = &raw[nul + 1..];
        if payload.len() != declared_len {
            return Err(GitError::InvalidObject("object payload length mismatch"));
        }
        Ok(Self {
            kind,
            data: payload.to_vec(),
        })
    }

    /// Decode a zlib-compressed Git loose object.
    pub fn decode_loose(compressed: &[u8]) -> GitResult<Self> {
        let raw = inflate_zlib(compressed)?;
        Self::decode_uncompressed(&raw)
    }
}

/// One entry inside a Git `tree` object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    pub mode: u32,
    pub name: String,
    pub oid: Oid,
}

impl TreeEntry {
    pub fn is_tree(&self) -> bool {
        self.mode == MODE_TREE
    }
}

/// Git's canonical tree entry sort order: directories compare as if suffixed with `'/'`.
pub fn cmp_tree_entry(a: &TreeEntry, b: &TreeEntry) -> Ordering {
    let ab = a.name.as_bytes();
    let bb = b.name.as_bytes();
    let common = ab.len().min(bb.len());
    for i in 0..common {
        match ab[i].cmp(&bb[i]) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    if ab.len() == bb.len() {
        return Ordering::Equal;
    }
    let a_next = if common < ab.len() {
        Some(ab[common])
    } else if a.is_tree() {
        Some(b'/')
    } else {
        None
    };
    let b_next = if common < bb.len() {
        Some(bb[common])
    } else if b.is_tree() {
        Some(b'/')
    } else {
        None
    };
    a_next.cmp(&b_next)
}

/// Encode a Git `tree` payload with canonical Git tree entry ordering.
pub fn encode_tree(entries: &[TreeEntry]) -> Vec<u8> {
    let mut sorted: Vec<&TreeEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| cmp_tree_entry(a, b));

    let mut out = Vec::new();
    for entry in sorted {
        // Git omits the leading zero for trees ("40000" instead of "040000").
        let header = format!("{:o} {}\0", entry.mode, entry.name);
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(entry.oid.as_bytes());
    }
    out
}

/// Validate a single Git tree entry name against path traversal and `.git` overwrite.
pub fn is_safe_tree_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.eq_ignore_ascii_case(".git")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

/// Parse a Git `tree` payload into its entries.
pub fn parse_tree(data: &[u8]) -> GitResult<Vec<TreeEntry>> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let sp = data[pos..]
            .iter()
            .position(|&b| b == b' ')
            .map(|p| pos + p)
            .ok_or(GitError::InvalidObject("tree entry missing space"))?;
        let mode_str = core::str::from_utf8(&data[pos..sp])
            .map_err(|_| GitError::InvalidObject("tree mode non-UTF8"))?;
        let mode = u32::from_str_radix(mode_str, 8)
            .map_err(|_| GitError::InvalidObject("tree mode invalid octal"))?;
        pos = sp + 1;

        let nul = data[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| pos + p)
            .ok_or(GitError::InvalidObject("tree entry missing NUL"))?;
        let name = core::str::from_utf8(&data[pos..nul])
            .map_err(|_| GitError::InvalidObject("tree entry name non-UTF8"))?;
        if !is_safe_tree_entry_name(name) {
            return Err(GitError::InvalidObject("unsafe tree entry name"));
        }
        pos = nul + 1;

        if pos + 20 > data.len() {
            return Err(GitError::InvalidObject("truncated tree entry OID"));
        }
        let mut oid_bytes = [0u8; 20];
        oid_bytes.copy_from_slice(&data[pos..pos + 20]);
        pos += 20;

        entries.push(TreeEntry {
            mode,
            name: String::from(name),
            oid: Oid::from_bytes(oid_bytes),
        });
    }
    Ok(entries)
}

/// Git author/committer/tagger identity signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub name: String,
    pub email: String,
    pub timestamp: i64,
    pub tz_offset: String,
}

impl Signature {
    pub fn new(name: &str, email: &str, timestamp: i64, tz_offset: &str) -> Self {
        Self {
            name: String::from(name),
            email: String::from(email),
            timestamp,
            tz_offset: String::from(tz_offset),
        }
    }

    pub fn format_line(&self) -> String {
        format!(
            "{} <{}> {} {}",
            self.name, self.email, self.timestamp, self.tz_offset
        )
    }

    pub fn parse(raw: &str) -> GitResult<Self> {
        let lt = raw
            .find('<')
            .ok_or(GitError::InvalidObject("signature missing '<'"))?;
        let gt = raw[lt..]
            .find('>')
            .map(|p| lt + p)
            .ok_or(GitError::InvalidObject("signature missing '>'"))?;
        let name = raw[..lt].trim();
        let email = raw[lt + 1..gt].trim();
        let rest = raw[gt + 1..].trim();
        let (ts_str, tz_str) = rest
            .split_once(' ')
            .ok_or(GitError::InvalidObject("signature missing timestamp/tz"))?;
        let timestamp = ts_str
            .parse::<i64>()
            .map_err(|_| GitError::InvalidObject("signature invalid timestamp"))?;
        Ok(Self {
            name: String::from(name),
            email: String::from(email),
            timestamp,
            tz_offset: String::from(tz_str.trim()),
        })
    }
}

/// Parsed Git `commit` object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    pub tree: Oid,
    pub parents: Vec<Oid>,
    pub author: Signature,
    pub committer: Signature,
    pub message: String,
}

impl Commit {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str(&format!("tree {}\n", self.tree.to_hex()));
        for p in &self.parents {
            out.push_str(&format!("parent {}\n", p.to_hex()));
        }
        out.push_str(&format!("author {}\n", self.author.format_line()));
        out.push_str(&format!("committer {}\n", self.committer.format_line()));
        out.push('\n');
        out.push_str(&self.message);
        if !self.message.ends_with('\n') {
            out.push('\n');
        }
        out.into_bytes()
    }

    pub fn parse(data: &[u8]) -> GitResult<Self> {
        let text = core::str::from_utf8(data)
            .map_err(|_| GitError::InvalidObject("commit object non-UTF8"))?;
        let (hdr_part, msg_part) = text
            .split_once("\n\n")
            .ok_or(GitError::InvalidObject("commit missing header/body separator"))?;

        let mut tree: Option<Oid> = None;
        let mut parents: Vec<Oid> = Vec::new();
        let mut author: Option<Signature> = None;
        let mut committer: Option<Signature> = None;

        for line in hdr_part.lines() {
            if let Some(rest) = line.strip_prefix("tree ") {
                tree = Some(Oid::from_hex(rest.trim())?);
            } else if let Some(rest) = line.strip_prefix("parent ") {
                parents.push(Oid::from_hex(rest.trim())?);
            } else if let Some(rest) = line.strip_prefix("author ") {
                author = Some(Signature::parse(rest)?);
            } else if let Some(rest) = line.strip_prefix("committer ") {
                committer = Some(Signature::parse(rest)?);
            }
            // Ignore extra headers such as gpgsig or encoding.
        }

        Ok(Self {
            tree: tree.ok_or(GitError::InvalidObject("commit missing tree"))?,
            parents,
            author: author.ok_or(GitError::InvalidObject("commit missing author"))?,
            committer: committer.ok_or(GitError::InvalidObject("commit missing committer"))?,
            message: String::from(msg_part),
        })
    }

    /// First line of the commit message.
    pub fn summary(&self) -> &str {
        self.message.lines().next().unwrap_or("")
    }
}

/// Parsed Git annotated `tag` object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tag {
    pub object: Oid,
    pub object_type: ObjectKind,
    pub tag: String,
    pub tagger: Option<Signature>,
    pub message: String,
}

impl Tag {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str(&format!("object {}\n", self.object.to_hex()));
        out.push_str(&format!("type {}\n", self.object_type.as_str()));
        out.push_str(&format!("tag {}\n", self.tag));
        if let Some(ref tagger) = self.tagger {
            out.push_str(&format!("tagger {}\n", tagger.format_line()));
        }
        out.push('\n');
        out.push_str(&self.message);
        if !self.message.ends_with('\n') {
            out.push('\n');
        }
        out.into_bytes()
    }

    pub fn parse(data: &[u8]) -> GitResult<Self> {
        let text = core::str::from_utf8(data)
            .map_err(|_| GitError::InvalidObject("tag object non-UTF8"))?;
        let (hdr_part, msg_part) = text
            .split_once("\n\n")
            .unwrap_or((text, ""));

        let mut object: Option<Oid> = None;
        let mut object_type: Option<ObjectKind> = None;
        let mut tag: Option<String> = None;
        let mut tagger: Option<Signature> = None;

        for line in hdr_part.lines() {
            if let Some(rest) = line.strip_prefix("object ") {
                object = Some(Oid::from_hex(rest.trim())?);
            } else if let Some(rest) = line.strip_prefix("type ") {
                object_type = Some(ObjectKind::parse(rest.trim())?);
            } else if let Some(rest) = line.strip_prefix("tag ") {
                tag = Some(String::from(rest.trim()));
            } else if let Some(rest) = line.strip_prefix("tagger ") {
                tagger = Some(Signature::parse(rest)?);
            }
        }

        Ok(Self {
            object: object.ok_or(GitError::InvalidObject("tag missing object"))?,
            object_type: object_type.ok_or(GitError::InvalidObject("tag missing type"))?,
            tag: tag.ok_or(GitError::InvalidObject("tag missing tag name"))?,
            tagger,
            message: String::from(msg_part),
        })
    }
}
