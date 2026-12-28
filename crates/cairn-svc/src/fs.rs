//! Out-of-process capability-attenuated Filesystem Service protocol (`fs-svc`,
//! protocol `cairn.fs.v1`), declarative `mounts.conf` parser/formatter, pure `#![no_std]`
//! [`FsRouter`] VFS + [`DirCapTable`] engine, [`Ext4Mount`] adapter, and [`FsServiceClient`].
//!
//! Connects clients or supervisors to an isolated `fs-svc` domain over a direct SPSC
//! `RingProducer`/`RingConsumer` pair, shared `BufferSlab`, and Dekker `Doorbell`/`ActiveBitmap`
//! wakeup channel.
//!
//! Security model:
//! - Every filesystem path operation is strictly gated by a `DirCap` handle (`dir_cap_id: u32`)
//!   stored in [`DirCapTable`].
//! - [`DirCap`] confines relative paths inside its canonical root (rejecting `..` traversal
//!   escapes, leading `/`, backslashes, and NUL bytes) and enforces monotonic rights attenuation.
//! - Mount-level rights (`ro`, `rw`, `rx`, `rwx`) are always intersected with the caller's
//!   `DirCap` rights so a read-only mount can never be mutated regardless of capability mask.
//! - `REVOKE_DIR_CAP` atomically cascades across the full derivation subtree and invalidates
//!   any in-flight staged writes belonging to revoked handles.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use cairn_abi::{CapId, Cqe, ErrorDetail, ErrorKind, ErrorSubsys, RingProducer, Sqe, errno};
use cairn_ext4::Ext4Volume;
use cairn_fs::{BlockDevice, DirCap, DirRights, MountFs, MountTable, VfsDirEntry, VfsStat};
use cairn_rt::{InflightSlotSet, SlabView, UserBootstrap};

use crate::rpc::{
    DEFAULT_DESCRIBE_MAX_LEN, RpcClient, RpcServer, ServerAction, SysRingOps,
};
use crate::wire::{TextWriter, WireReader, WireWriter};

/// Wire protocol identifier advertised by `fs-svc` in `broker-svc` and `SVC_OP_DESCRIBE`.
pub const FS_SVC_PROTOCOL: &str = "cairn.fs.v1";

/// Completion marker emitted via `OP_NOP` by `fs-svc` after cleanly syncing all mounts
/// and parking on [`fs_op::SHUTDOWN`].
pub const FS_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_000F;

/// Default shared `BufferSlab` slot used for outbound client RPC requests.
pub const FS_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot used for inbound server RPC responses.
pub const FS_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Maximum payload size sent via single-shot [`fs_op::WRITE_SMALL`] (3.5 KiB).
/// Larger payloads automatically stream via `WRITE_BEGIN` / `WRITE_CHUNK` / `WRITE_COMMIT`.
pub const FS_WRITE_SMALL_MAX: usize = 3584;

/// Maximum total payload size accepted by a streaming `WRITE_BEGIN`/`WRITE_CHUNK`/`WRITE_COMMIT`
/// upload (16 MiB).
pub const FS_MAX_STAGED_WRITE_BYTES: usize = 128 * 1024 * 1024;

/// Maximum concurrent in-flight streaming writes tracked by [`FsRouter`].
const MAX_ACTIVE_STAGED_WRITES: usize = 16;

/// Canonical `cairn-store` owner for declarative `mounts.conf` storage.
pub const MOUNTS_STORE_OWNER: &str = "fs";

/// Canonical `cairn-store` kind for declarative `mounts.conf` storage.
pub const MOUNTS_STORE_KIND: &str = "config";

/// Canonical `cairn-store` object name for declarative `mounts.conf` storage.
pub const MOUNTS_STORE_NAME: &str = "mounts";

/// Canonical `cairn-store` schema tag for declarative `mounts.conf` storage.
pub const MOUNTS_STORE_SCHEMA: &str = "cairn.mounts.v1";

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0xF5C1_0000_0000_0000;

/// Wire byte size of [`FsStat`] (`size: u64` + `is_dir: u8` + `rights: u32` = 13 bytes).
pub const FS_STAT_WIRE_SIZE: usize = 13;

/// Read-only mount rights (`READ | LIST`).
pub const RIGHTS_RO: DirRights = DirRights::READ.union(DirRights::LIST);

/// Read-write mount rights (`READ | WRITE | CREATE | DELETE | LIST`).
pub const RIGHTS_RW: DirRights = DirRights::READ
    .union(DirRights::WRITE)
    .union(DirRights::CREATE)
    .union(DirRights::DELETE)
    .union(DirRights::LIST);

/// Read-execute mount rights (`READ | LIST | EXEC`).
pub const RIGHTS_RX: DirRights = DirRights::READ
    .union(DirRights::LIST)
    .union(DirRights::EXEC);

/// Full read-write-execute mount rights (`DirRights::ALL`).
pub const RIGHTS_RWX: DirRights = DirRights::ALL;

/// Wire opcodes for the Cairn out-of-process Filesystem Service (`cairn.fs.v1`).
pub mod fs_op {
    /// List directory entries under `(dir_cap_id, rel_path)`.
    /// - Request (`slot 0`): `(dir_cap_id: u32, rel_path: str16)`, `args[0] = max_resp_bytes`.
    /// - Response (`slot 1`): `[count: u16][FsDirEntry...]` (`result = byte_len`,
    ///   `slab_extra = total_entries`).
    pub const LIST_DIR: u16 = 1;

    /// Query file/directory metadata under `(dir_cap_id, rel_path)`.
    /// - Request (`slot 0`): `(dir_cap_id: u32, rel_path: str16)`.
    /// - Response (`slot 1`): 13-byte [`FsStat`](super::FsStat) (`result = 13`).
    pub const STAT: u16 = 2;

    /// Read a byte chunk from `(dir_cap_id, rel_path)` at arbitrary byte offset.
    /// - Request (`slot 0`): `(dir_cap_id: u32, rel_path: str16)`,
    ///   `args[0] = byte_offset`, `args[1] = max_len` (`0` = full slab slot).
    /// - Response (`slot 1`): raw file bytes (`result = copied_len`,
    ///   `slab_extra = total_file_size.min(u32::MAX)`).
    pub const READ_CHUNK: u16 = 3;

    /// Single-shot write for small files (`<= FS_WRITE_SMALL_MAX`).
    /// - Request (`slot 0`): `(dir_cap_id: u32, rel_path: str16, data: bytes16)`.
    /// - Response: `Cqe::simple(ud, written_len as i64, 0)`.
    pub const WRITE_SMALL: u16 = 4;

    /// Begin a multi-chunk streaming write (supports files >4 KiB up to 16 MiB).
    /// - Request (`slot 0`): `(dir_cap_id: u32, rel_path: str16)`,
    ///   `args[0] = expected_total_bytes` (`0` = unspecified).
    /// - Response: `Cqe::simple(ud, stage_id as i64, 0)`.
    pub const WRITE_BEGIN: u16 = 5;

    /// Append a raw byte chunk to an active streaming write.
    /// - Request (`slot 0`): raw payload bytes (`len <= slab.slot_size()`),
    ///   `args[0] = stage_id`, `args[1] = byte_offset` (must equal current staged length).
    /// - Response: `Cqe::simple(ud, new_staged_len as i64, 0)`.
    pub const WRITE_CHUNK: u16 = 6;

    /// Atomically commit a staged streaming write into the target filesystem.
    /// - Request (no slab payload): `args[0] = stage_id`.
    /// - Response: `Cqe::simple(ud, committed_len as i64, 0)`.
    pub const WRITE_COMMIT: u16 = 7;

    /// Create a directory at `(dir_cap_id, rel_path)`.
    /// - Request (`slot 0`): `(dir_cap_id: u32, rel_path: str16)`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const MKDIR: u16 = 8;

    /// Remove a file or empty directory at `(dir_cap_id, rel_path)`.
    /// - Request (`slot 0`): `(dir_cap_id: u32, rel_path: str16)`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const REMOVE: u16 = 9;

    /// Rename `old_rel` to `new_rel` within `dir_cap_id`.
    /// - Request (`slot 0`): `(dir_cap_id: u32, old_rel: str16, new_rel: str16)`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const RENAME: u16 = 10;

    /// Synchronize the filesystem backing `args[0] = dir_cap_id` (or all mounts when `0`
    /// and caller is Admin).
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const SYNC: u16 = 11;

    /// Admin-only: mount a filesystem described by `(mount_point, source, fs, rights, optional)`.
    /// - Request (`slot 0`): encoded [`MountSpec`](super::MountSpec).
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const MOUNT: u16 = 12;

    /// Admin-only: unmount the filesystem at `mount_point`, revoking capabilities rooted under it.
    /// - Request (`slot 0`): `(mount_point: str16)`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const UMOUNT: u16 = 13;

    /// List all currently active mounts.
    /// - Request (no slab payload): `args[0] = max_resp_bytes` (`0` = full slab slot).
    /// - Response (`slot 1`): `[count: u16][MountInfo...]` (`result = byte_len`,
    ///   `slab_extra = total_mounts`).
    pub const LIST_MOUNTS: u16 = 14;

    /// Admin-only: parse and apply a declarative `mounts.conf` document.
    /// - Request (`slot 0`): UTF-8 `mounts.conf` text (`len` bytes).
    /// - Response: `Cqe::simple(ud, newly_mounted_count as i64, 0)`.
    pub const LOAD_MOUNTS_CONF: u16 = 15;

    /// Admin-only: mint a root `DirCap` handle at canonical `path` with `rights`.
    /// - Request (`slot 0`): `(path: str16, rights_bits: u32)`.
    /// - Response: `Cqe::simple(ud, dir_cap_id as i64, 0)`.
    pub const MINT_DIR_CAP: u16 = 16;

    /// Any holder: monotonically derive a narrower child `DirCap` at `subpath` with `rights_mask`.
    /// Strictly rejects widening (requesting any right absent from parent) or `..` traversal.
    /// - Request (`slot 0`): `(parent_cap_id: u32, subpath: str16, rights_mask: u32)`.
    /// - Response: `Cqe::simple(ud, child_dir_cap_id as i64, 0)`.
    pub const ATTENUATE_DIR_CAP: u16 = 17;

    /// Revoke a `DirCap` handle and cascade-revoke every child derived from it.
    /// - Request (no slab payload): `args[0] = dir_cap_id`.
    /// - Response: `Cqe::simple(ud, revoked_count as i64, 0)`.
    pub const REVOKE_DIR_CAP: u16 = 18;

    /// Admin-only: sync all mounts cleanly, emit [`FS_SVC_SHUTDOWN_MARKER`](super::FS_SVC_SHUTDOWN_MARKER),
    /// and park `fs-svc`.
    pub const SHUTDOWN: u16 = 19;
}

// ============================================================================
// Declarative `mounts.conf` Schema, Parser & Formatter
// ============================================================================

/// Supported filesystem backend types in `mounts.conf` and `cairn.fs.v1`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FsKind {
    Ext4 = 1,
    Fat32 = 2,
    NineP = 3,
    TmpFs = 4,
}

impl FsKind {
    /// Returns the canonical `mounts.conf` filesystem type name.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Fat32 => "fat32",
            Self::NineP => "9p",
            Self::TmpFs => "tmpfs",
        }
    }

    /// Parses a `mounts.conf` `fs=` value (`ext4`, `fat32`, `9p`, `tmpfs`).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ext4" => Some(Self::Ext4),
            "fat32" => Some(Self::Fat32),
            "9p" => Some(Self::NineP),
            "tmpfs" => Some(Self::TmpFs),
            _ => None,
        }
    }

    /// Encodes as wire discriminant byte.
    #[inline]
    pub const fn to_wire_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from wire discriminant byte.
    #[inline]
    pub const fn from_wire_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Ext4),
            2 => Some(Self::Fat32),
            3 => Some(Self::NineP),
            4 => Some(Self::TmpFs),
            _ => None,
        }
    }
}

/// Parses a `mounts.conf` `rights=` value (`ro`, `rw`, `rx`, `rwx`).
pub fn parse_mount_rights(s: &str) -> Option<DirRights> {
    match s {
        "ro" => Some(RIGHTS_RO),
        "rw" => Some(RIGHTS_RW),
        "rx" => Some(RIGHTS_RX),
        "rwx" => Some(RIGHTS_RWX),
        _ => None,
    }
}

/// Formats a [`DirRights`] mask as its canonical `mounts.conf` shorthand (`ro`, `rw`, `rx`, `rwx`).
pub const fn format_mount_rights(rights: DirRights) -> &'static str {
    let writable = rights.intersects(
        DirRights::WRITE
            .union(DirRights::CREATE)
            .union(DirRights::DELETE),
    );
    let executable = rights.contains(DirRights::EXEC);
    match (writable, executable) {
        (true, true) => "rwx",
        (true, false) => "rw",
        (false, true) => "rx",
        (false, false) => "ro",
    }
}

/// Declarative mount entry parsed from or formatted into `mounts.conf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountSpec {
    pub mount_point: String,
    pub source: String,
    pub fs: FsKind,
    pub rights: DirRights,
    pub optional: bool,
}

/// Validation or syntax error returned by [`parse_mounts_conf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountsConfError {
    /// 1-indexed source line where the error occurred.
    pub line: usize,
    /// Human-readable static explanation.
    pub reason: &'static str,
}

impl fmt::Display for MountsConfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mounts.conf:{}: {}", self.line, self.reason)
    }
}

/// Canonicalizes an absolute mount point path, rejecting NUL, backslashes, relative paths,
/// and `..` components.
fn canonicalize_mount_point(path: &str) -> Result<String, i64> {
    if path.contains('\0') || path.contains('\\') || !path.starts_with('/') {
        return Err(errno::ERR_INVAL);
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => return Err(errno::ERR_PERM),
            name => parts.push(name),
        }
    }
    if parts.is_empty() {
        Ok(String::from("/"))
    } else {
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(p);
        }
        Ok(out)
    }
}

/// Parses a declarative `mounts.conf` document into validated [`MountSpec`] entries.
///
/// Syntax (blank lines and `#` comments are ignored):
/// ```text
/// mount /ext4  from=blk0    fs=ext4   rights=rw
/// mount /fat   from=blk1    fs=fat32  rights=rw  optional=true
/// mount /host  from=9p:host fs=9p     rights=rw  optional=true
/// mount /tmp   from=mem:8M  fs=tmpfs  rights=rw
/// ```
pub fn parse_mounts_conf(src: &str) -> Result<Vec<MountSpec>, MountsConfError> {
    let mut specs: Vec<MountSpec> = Vec::new();

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Strip trailing inline comments starting with `#` after whitespace.
        let effective = match trimmed.find(" #").or_else(|| trimmed.find("\t#")) {
            Some(pos) => trimmed[..pos].trim_end(),
            None => trimmed,
        };

        let mut tokens = effective.split_whitespace();
        let verb = tokens.next().ok_or(MountsConfError {
            line: line_no,
            reason: "empty directive",
        })?;
        if verb != "mount" {
            return Err(MountsConfError {
                line: line_no,
                reason: "expected 'mount' directive",
            });
        }

        let raw_mp = tokens.next().ok_or(MountsConfError {
            line: line_no,
            reason: "missing mount point",
        })?;
        let mount_point = canonicalize_mount_point(raw_mp).map_err(|_| MountsConfError {
            line: line_no,
            reason: "invalid mount point path",
        })?;
        if specs.iter().any(|s| s.mount_point == mount_point) {
            return Err(MountsConfError {
                line: line_no,
                reason: "duplicate mount point",
            });
        }

        let mut source: Option<String> = None;
        let mut fs: Option<FsKind> = None;
        let mut rights: Option<DirRights> = None;
        let mut optional: Option<bool> = None;

        for tok in tokens {
            let (k, v) = tok.split_once('=').ok_or(MountsConfError {
                line: line_no,
                reason: "expected key=value option",
            })?;
            match k {
                "from" => {
                    if source.is_some() {
                        return Err(MountsConfError {
                            line: line_no,
                            reason: "duplicate 'from' option",
                        });
                    }
                    if v.is_empty() || v.contains('\0') {
                        return Err(MountsConfError {
                            line: line_no,
                            reason: "invalid 'from' source",
                        });
                    }
                    source = Some(v.to_string());
                }
                "fs" => {
                    if fs.is_some() {
                        return Err(MountsConfError {
                            line: line_no,
                            reason: "duplicate 'fs' option",
                        });
                    }
                    let parsed = FsKind::parse(v).ok_or(MountsConfError {
                        line: line_no,
                        reason: "unsupported filesystem type (expected ext4|fat32|9p|tmpfs)",
                    })?;
                    fs = Some(parsed);
                }
                "rights" => {
                    if rights.is_some() {
                        return Err(MountsConfError {
                            line: line_no,
                            reason: "duplicate 'rights' option",
                        });
                    }
                    let parsed = parse_mount_rights(v).ok_or(MountsConfError {
                        line: line_no,
                        reason: "invalid rights (expected ro|rw|rx|rwx)",
                    })?;
                    rights = Some(parsed);
                }
                "optional" => {
                    if optional.is_some() {
                        return Err(MountsConfError {
                            line: line_no,
                            reason: "duplicate 'optional' option",
                        });
                    }
                    let parsed = match v {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(MountsConfError {
                                line: line_no,
                                reason: "invalid optional flag (expected true|false)",
                            });
                        }
                    };
                    optional = Some(parsed);
                }
                _ => {
                    return Err(MountsConfError {
                        line: line_no,
                        reason: "unknown mount option",
                    });
                }
            }
        }

        let source = source.ok_or(MountsConfError {
            line: line_no,
            reason: "missing required 'from=' option",
        })?;
        let fs = fs.ok_or(MountsConfError {
            line: line_no,
            reason: "missing required 'fs=' option",
        })?;
        let rights = rights.unwrap_or(RIGHTS_RW);
        let optional = optional.unwrap_or(false);

        specs.push(MountSpec {
            mount_point,
            source,
            fs,
            rights,
            optional,
        });
    }

    Ok(specs)
}

/// Formats a slice of [`MountSpec`] entries into canonical `mounts.conf` text.
pub fn format_mounts_conf(specs: &[MountSpec]) -> String {
    let mut out = String::new();
    for spec in specs {
        out.push_str("mount ");
        out.push_str(&spec.mount_point);
        out.push_str(" from=");
        out.push_str(&spec.source);
        out.push_str(" fs=");
        out.push_str(spec.fs.as_str());
        out.push_str(" rights=");
        out.push_str(format_mount_rights(spec.rights));
        if spec.optional {
            out.push_str(" optional=true");
        }
        out.push('\n');
    }
    out
}

// ============================================================================
// Wire Record Types & Zero-Alloc Binary Codecs
// ============================================================================

/// File or directory metadata returned by [`fs_op::STAT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsStat {
    pub size: u64,
    pub is_dir: bool,
    pub rights: DirRights,
}

impl FsStat {
    /// Serializes this [`FsStat`] into its 13-byte little-endian wire encoding.
    pub fn to_bytes(&self) -> [u8; FS_STAT_WIRE_SIZE] {
        let mut out = [0u8; FS_STAT_WIRE_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_u64(self.size);
        let _ = w.write_bool(self.is_dir);
        let _ = w.write_u32(self.rights.bits());
        out
    }

    /// Deserializes an [`FsStat`] from at least 13 wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < FS_STAT_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        let size = r.read_u64()?;
        let is_dir = r.read_bool()?;
        let rights = DirRights::from_bits_truncate(r.read_u32()?);
        Some(Self {
            size,
            is_dir,
            rights,
        })
    }
}

/// Directory entry returned by [`fs_op::LIST_DIR`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsDirEntry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
}

/// Active mount descriptor returned by [`fs_op::LIST_MOUNTS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountInfo {
    pub mount_point: String,
    pub source: String,
    pub fs: FsKind,
    pub rights: DirRights,
}

/// Encodes `(dir_cap_id: u32, rel_path: str16)`.
pub fn encode_cap_path_req(dst: &mut [u8], dir_cap_id: u32, rel_path: &str) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u32(dir_cap_id) || !w.write_str16(rel_path) {
        return None;
    }
    Some(w.finish())
}

/// Decodes `(dir_cap_id, rel_path)` produced by [`encode_cap_path_req`].
pub fn decode_cap_path_req(src: &[u8]) -> Option<(u32, &str)> {
    let mut r = WireReader::new(src);
    let cap_id = r.read_u32()?;
    let rel = r.read_str16()?;
    Some((cap_id, rel))
}

/// Encodes [`fs_op::WRITE_SMALL`]: `(dir_cap_id: u32, rel_path: str16, data: bytes16)`.
pub fn encode_write_small_req(
    dst: &mut [u8],
    dir_cap_id: u32,
    rel_path: &str,
    data: &[u8],
) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u32(dir_cap_id) || !w.write_str16(rel_path) || !w.write_bytes16(data) {
        return None;
    }
    Some(w.finish())
}

/// Decodes [`fs_op::WRITE_SMALL`] into `(dir_cap_id, rel_path, data)`.
pub fn decode_write_small_req(src: &[u8]) -> Option<(u32, &str, &[u8])> {
    let mut r = WireReader::new(src);
    let cap_id = r.read_u32()?;
    let rel = r.read_str16()?;
    let data = r.read_bytes16()?;
    Some((cap_id, rel, data))
}

/// Encodes [`fs_op::RENAME`]: `(dir_cap_id: u32, old_rel: str16, new_rel: str16)`.
pub fn encode_rename_req(
    dst: &mut [u8],
    dir_cap_id: u32,
    old_rel: &str,
    new_rel: &str,
) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u32(dir_cap_id) || !w.write_str16(old_rel) || !w.write_str16(new_rel) {
        return None;
    }
    Some(w.finish())
}

/// Decodes [`fs_op::RENAME`] into `(dir_cap_id, old_rel, new_rel)`.
pub fn decode_rename_req(src: &[u8]) -> Option<(u32, &str, &str)> {
    let mut r = WireReader::new(src);
    let cap_id = r.read_u32()?;
    let old_rel = r.read_str16()?;
    let new_rel = r.read_str16()?;
    Some((cap_id, old_rel, new_rel))
}

/// Encodes [`fs_op::MOUNT`]: `(mount_point, source, fs_u8, rights_u32, optional_bool)`.
pub fn encode_mount_req(dst: &mut [u8], spec: &MountSpec) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_str16(&spec.mount_point)
        || !w.write_str16(&spec.source)
        || !w.write_u8(spec.fs.to_wire_u8())
        || !w.write_u32(spec.rights.bits())
        || !w.write_bool(spec.optional)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes [`fs_op::MOUNT`] into a [`MountSpec`].
pub fn decode_mount_req(src: &[u8]) -> Option<MountSpec> {
    let mut r = WireReader::new(src);
    let mount_point = r.read_str16()?.to_string();
    let source = r.read_str16()?.to_string();
    let fs = FsKind::from_wire_u8(r.read_u8()?)?;
    let rights_bits = r.read_u32()?;
    if (rights_bits & !DirRights::ALL.bits()) != 0 {
        return None;
    }
    let rights = DirRights::from_bits_truncate(rights_bits);
    let optional = r.read_bool()?;
    Some(MountSpec {
        mount_point,
        source,
        fs,
        rights,
        optional,
    })
}

/// Encodes a single path string (`UMOUNT`).
pub fn encode_path_req(dst: &mut [u8], path: &str) -> Option<usize> {
    if path.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(path) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a single path string produced by [`encode_path_req`].
pub fn decode_path_req(src: &[u8]) -> Option<&str> {
    let mut r = WireReader::new(src);
    let path = r.read_str16()?;
    if path.is_empty() {
        return None;
    }
    Some(path)
}

/// Encodes [`fs_op::MINT_DIR_CAP`]: `(path: str16, rights_bits: u32)`.
pub fn encode_mint_dir_cap_req(dst: &mut [u8], path: &str, rights: DirRights) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_str16(path) || !w.write_u32(rights.bits()) {
        return None;
    }
    Some(w.finish())
}

/// Decodes [`fs_op::MINT_DIR_CAP`] into `(path, raw_rights_bits)`.
pub fn decode_mint_dir_cap_req(src: &[u8]) -> Option<(&str, u32)> {
    let mut r = WireReader::new(src);
    let path = r.read_str16()?;
    let rights_bits = r.read_u32()?;
    Some((path, rights_bits))
}

/// Encodes [`fs_op::ATTENUATE_DIR_CAP`]: `(parent_cap_id: u32, subpath: str16, rights_mask: u32)`.
pub fn encode_attenuate_dir_cap_req(
    dst: &mut [u8],
    parent_cap_id: u32,
    subpath: &str,
    rights_mask: DirRights,
) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u32(parent_cap_id) || !w.write_str16(subpath) || !w.write_u32(rights_mask.bits()) {
        return None;
    }
    Some(w.finish())
}

/// Decodes [`fs_op::ATTENUATE_DIR_CAP`] into `(parent_cap_id, subpath, raw_rights_mask)`.
pub fn decode_attenuate_dir_cap_req(src: &[u8]) -> Option<(u32, &str, u32)> {
    let mut r = WireReader::new(src);
    let parent = r.read_u32()?;
    let subpath = r.read_str16()?;
    let mask = r.read_u32()?;
    Some((parent, subpath, mask))
}

/// Encodes one [`FsDirEntry`] into `w`, rewinding cleanly on overflow.
pub fn encode_dir_entry(w: &mut WireWriter<'_>, entry: &FsDirEntry) -> bool {
    let mark = w.checkpoint();
    if !w.write_str16(&entry.name) || !w.write_u64(entry.size) || !w.write_bool(entry.is_dir) {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes one [`FsDirEntry`] from `r`.
pub fn decode_dir_entry(r: &mut WireReader<'_>) -> Option<FsDirEntry> {
    let name = r.read_str16()?.to_string();
    let size = r.read_u64()?;
    let is_dir = r.read_bool()?;
    Some(FsDirEntry { name, size, is_dir })
}

/// Encodes one [`MountInfo`] into `w`, rewinding cleanly on overflow.
pub fn encode_mount_info(w: &mut WireWriter<'_>, info: &MountInfo) -> bool {
    let mark = w.checkpoint();
    if !w.write_str16(&info.mount_point)
        || !w.write_str16(&info.source)
        || !w.write_u8(info.fs.to_wire_u8())
        || !w.write_u32(info.rights.bits())
    {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes one [`MountInfo`] from `r`.
pub fn decode_mount_info(r: &mut WireReader<'_>) -> Option<MountInfo> {
    let mount_point = r.read_str16()?.to_string();
    let source = r.read_str16()?.to_string();
    let fs = FsKind::from_wire_u8(r.read_u8()?)?;
    let rights = DirRights::from_bits_truncate(r.read_u32()?);
    Some(MountInfo {
        mount_point,
        source,
        fs,
        rights,
    })
}

// ============================================================================
// `Ext4Mount` Adapter implementing `cairn_fs::MountFs`
// ============================================================================

/// Adapter wrapping a mounted [`Ext4Volume`] so it can be mounted directly inside
/// [`MountTable`] and [`FsRouter`].
pub struct Ext4Mount<B: BlockDevice> {
    vol: Ext4Volume<B>,
}

impl<B: BlockDevice> Ext4Mount<B> {
    /// Wraps an already-mounted [`Ext4Volume`].
    #[inline]
    pub const fn new(vol: Ext4Volume<B>) -> Self {
        Self { vol }
    }

    /// Shared reference to the underlying [`Ext4Volume`].
    #[inline]
    pub const fn volume(&self) -> &Ext4Volume<B> {
        &self.vol
    }

    /// Mutable reference to the underlying [`Ext4Volume`].
    #[inline]
    pub fn volume_mut(&mut self) -> &mut Ext4Volume<B> {
        &mut self.vol
    }

    /// Consumes this adapter and returns the underlying [`Ext4Volume`].
    #[inline]
    pub fn into_inner(self) -> Ext4Volume<B> {
        self.vol
    }
}

impl<B: BlockDevice> MountFs for Ext4Mount<B> {
    fn list_dir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, i64> {
        let entries = self.vol.list_dir(path)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            let size = if entry.is_dir {
                0
            } else {
                self.vol.stat_ino(entry.ino).map(|st| st.size).unwrap_or(0)
            };
            out.push(VfsDirEntry {
                name: entry.name,
                size,
                is_dir: entry.is_dir,
            });
        }
        Ok(out)
    }

    fn stat(&mut self, path: &str) -> Result<VfsStat, i64> {
        let st = self.vol.stat(path)?;
        Ok(VfsStat {
            size: st.size,
            is_dir: st.is_dir,
            mode: st.mode as u32,
        })
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, i64> {
        self.vol.read_file(path)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        self.vol.write_file(path, data)
    }

    fn mkdir(&mut self, path: &str) -> Result<(), i64> {
        self.vol.mkdir(path).map(|_| ())
    }

    fn remove(&mut self, path: &str) -> Result<(), i64> {
        self.vol.unlink(path)
    }

    fn rename(&mut self, old: &str, new: &str) -> Result<(), i64> {
        self.vol.rename(old, new)
    }

    fn sync(&mut self) -> Result<(), i64> {
        self.vol.sync_and_unmount()
    }

    fn list_dir_confined(&mut self, root: &str, rel: &str) -> Result<Vec<VfsDirEntry>, i64> {
        let entries = self.vol.list_dir_confined(root, rel)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            let size = if entry.is_dir {
                0
            } else {
                self.vol.stat_ino(entry.ino).map(|st| st.size).unwrap_or(0)
            };
            out.push(VfsDirEntry {
                name: entry.name,
                size,
                is_dir: entry.is_dir,
            });
        }
        Ok(out)
    }

    fn stat_confined(&mut self, root: &str, rel: &str) -> Result<VfsStat, i64> {
        let st = self.vol.stat_confined(root, rel)?;
        Ok(VfsStat {
            size: st.size,
            is_dir: st.is_dir,
            mode: st.mode as u32,
        })
    }

    fn read_file_confined(&mut self, root: &str, rel: &str) -> Result<Vec<u8>, i64> {
        self.vol.read_file_confined(root, rel)
    }

    fn write_file_confined(&mut self, root: &str, rel: &str, data: &[u8]) -> Result<(), i64> {
        self.vol.write_file_confined(root, rel, data)
    }

    fn mkdir_confined(&mut self, root: &str, rel: &str) -> Result<(), i64> {
        self.vol.mkdir_confined(root, rel).map(|_| ())
    }

    fn remove_confined(&mut self, root: &str, rel: &str) -> Result<(), i64> {
        self.vol.unlink_confined(root, rel)
    }

    fn rename_confined(&mut self, root: &str, old_rel: &str, new_rel: &str) -> Result<(), i64> {
        self.vol.rename_confined(root, old_rel, new_rel)
    }
}

// ============================================================================
// Capability Derivation Tree (`DirCapTable`)
// ============================================================================

#[derive(Clone, Debug)]
struct DirCapNode {
    parent_id: Option<u32>,
    cap: DirCap,
    children: Vec<u32>,
}

/// Monotonic capability table tracking root and derived [`DirCap`] handles with
/// strict attenuation and cascading subtree revocation.
///
/// Handle IDs are monotonically allocated starting from `1` and never reused, ensuring
/// revoked handles can never accidentally alias newly minted capabilities.
#[derive(Clone, Debug)]
pub struct DirCapTable {
    entries: BTreeMap<u32, DirCapNode>,
    next_id: u32,
}

impl Default for DirCapTable {
    fn default() -> Self {
        Self::new()
    }
}

impl DirCapTable {
    /// Creates an empty [`DirCapTable`].
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            next_id: 1,
        }
    }

    fn alloc_id(&mut self) -> Result<u32, i64> {
        let id = self.next_id;
        if id == 0 || id == u32::MAX {
            return Err(errno::ERR_OVERFLOW);
        }
        self.next_id = id + 1;
        Ok(id)
    }

    /// Mints a new root [`DirCap`] rooted at canonical absolute `root_path` with `rights`.
    pub fn mint(&mut self, root_path: &str, rights: DirRights) -> Result<u32, i64> {
        let cap = DirCap::new(root_path, rights)?;
        let id = self.alloc_id()?;
        self.entries.insert(
            id,
            DirCapNode {
                parent_id: None,
                cap,
                children: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Monotonically derives a child [`DirCap`] from `parent_id` confined to `subpath`
    /// with `requested_rights`.
    ///
    /// Strictly fails with `Err(ERR_PERM)` if `requested_rights` asks for any right not
    /// held by the parent or if `subpath` attempts `..` escape / absolute path / backslash.
    pub fn attenuate(
        &mut self,
        parent_id: u32,
        subpath: &str,
        requested_rights: DirRights,
    ) -> Result<u32, i64> {
        let child_cap = {
            let parent = self.entries.get(&parent_id).ok_or(errno::ERR_BADCAP)?;
            parent.cap.attenuate_strict(subpath, requested_rights)?
        };
        let child_id = self.alloc_id()?;
        self.entries.insert(
            child_id,
            DirCapNode {
                parent_id: Some(parent_id),
                cap: child_cap,
                children: Vec::new(),
            },
        );
        if let Some(parent) = self.entries.get_mut(&parent_id) {
            parent.children.push(child_id);
        }
        Ok(child_id)
    }

    /// Revokes `cap_id` and cascade-revokes every descendant capability derived from it.
    ///
    /// Returns the list of all revoked capability IDs (starting with `cap_id`), or
    /// `Err(ERR_BADCAP)` if `cap_id` is invalid or already revoked.
    pub fn revoke(&mut self, cap_id: u32) -> Result<Vec<u32>, i64> {
        let parent_id = self
            .entries
            .get(&cap_id)
            .ok_or(errno::ERR_BADCAP)?
            .parent_id;

        if let Some(pid) = parent_id
            && let Some(parent) = self.entries.get_mut(&pid)
        {
            parent.children.retain(|&c| c != cap_id);
        }

        let mut stack = vec![cap_id];
        let mut revoked = Vec::new();
        while let Some(id) = stack.pop() {
            if let Some(node) = self.entries.remove(&id) {
                revoked.push(id);
                for child in node.children {
                    stack.push(child);
                }
            }
        }
        Ok(revoked)
    }

    /// Revokes every active capability whose root path falls under `mount_prefix`,
    /// returning all revoked handle IDs.
    pub fn revoke_under_mount(&mut self, mount_prefix: &str) -> Vec<u32> {
        let targets: Vec<u32> = self
            .entries
            .iter()
            .filter_map(|(&id, node)| {
                let rp = node.cap.root_path();
                let matches = if mount_prefix == "/" {
                    true
                } else {
                    rp == mount_prefix
                        || (rp.starts_with(mount_prefix)
                            && rp.as_bytes().get(mount_prefix.len()) == Some(&b'/'))
                };
                if matches { Some(id) } else { None }
            })
            .collect();

        let mut all_revoked = Vec::new();
        for id in targets {
            if let Ok(mut list) = self.revoke(id) {
                all_revoked.append(&mut list);
            }
        }
        all_revoked
    }

    /// Looks up an active [`DirCap`] by handle ID, returning `Err(ERR_BADCAP)` if missing/revoked.
    #[inline]
    pub fn get(&self, cap_id: u32) -> Result<&DirCap, i64> {
        self.entries
            .get(&cap_id)
            .map(|n| &n.cap)
            .ok_or(errno::ERR_BADCAP)
    }

    /// Number of currently active capabilities.
    #[inline]
    pub fn active_count(&self) -> usize {
        self.entries.len()
    }
}

// ============================================================================
// Pure `#![no_std]` Filesystem Service Router (`FsRouter`)
// ============================================================================

struct StagedWrite {
    dir_cap_id: u32,
    rel_path: String,
    expected_len: usize,
    data: Vec<u8>,
}

/// Callback used by [`FsRouter::load_mounts_conf`] and [`FsRouter::handle_sqe`] to
/// instantiate a concrete [`MountFs`] backend from a declarative [`MountSpec`].
pub type MountOpenFn<'a> = dyn FnMut(&MountSpec) -> Result<Box<dyn MountFs>, i64> + 'a;

/// Pure `#![no_std]` multi-mount VFS and capability-attenuation router powering `fs-svc`
/// and host-testable without QEMU.
pub struct FsRouter {
    mounts: MountTable,
    mount_meta: Vec<MountInfo>,
    caps: DirCapTable,
    staged_writes: BTreeMap<u64, StagedWrite>,
    /// Single-entry streaming read cache `(cap_id, rel_path, bytes)` for `READ_CHUNK`.
    /// Eliminates O(N^2) full-file re-reads across sequential 4 KiB slab chunks while
    /// re-reading on `offset == 0` (so external host/9P changes are always observed)
    /// and invalidating on any local mutation, unmount, or sync.
    last_read_cache: Option<(u32, String, Vec<u8>)>,
    next_stage_id: u64,
    requests_served: u64,
}

impl Default for FsRouter {
    fn default() -> Self {
        Self::new()
    }
}

fn fs_error_detail(op: &str, path: &str, code: i64) -> ErrorDetail {
    let (kind, summary, hint) = match code {
        errno::ERR_PERM => (
            ErrorKind::CapDenied,
            alloc::format!("{op}: directory capability lacks required permission"),
            "check mount rights (ro vs rw) or attenuate DirCap with required rights",
        ),
        errno::ERR_BADCAP => (
            ErrorKind::CapDenied,
            alloc::format!("{op}: invalid or unknown DirCap handle"),
            "mint a valid DirCap via MINT_DIR_CAP",
        ),
        errno::ERR_REVOKED => (
            ErrorKind::CapRevoked,
            alloc::format!("{op}: DirCap was revoked (or underlying mount unmounted)"),
            "re-acquire a DirCap after remounting the target path",
        ),
        errno::ERR_INVAL => (
            ErrorKind::NotFound,
            alloc::format!("{op}: path not found or invalid"),
            "run 'ls' or 'mounts' to inspect available paths",
        ),
        errno::ERR_OVERFLOW => (
            ErrorKind::InvalidArg,
            alloc::format!("{op}: payload exceeds slab/buffer limit"),
            "use chunked streaming WRITE_BEGIN/WRITE_CHUNK/WRITE_COMMIT for large writes",
        ),
        _ => (
            ErrorKind::from_errno(code),
            alloc::format!("{op} failed"),
            "",
        ),
    };
    let mut d = ErrorDetail::new(ErrorSubsys::Fs, kind, code, summary).with_subject(path);
    if !hint.is_empty() {
        d = d.with_hint(hint);
    }
    d
}

impl FsRouter {
    /// Creates an empty [`FsRouter`] with no mounts and no minted capabilities.
    pub fn new() -> Self {
        Self {
            mounts: MountTable::new(),
            mount_meta: Vec::new(),
            caps: DirCapTable::new(),
            staged_writes: BTreeMap::new(),
            last_read_cache: None,
            next_stage_id: 1,
            requests_served: 0,
        }
    }

    /// Mounts `fs` according to `spec`, storing its metadata sorted longest-prefix first
    /// to match [`MountTable`]'s routing order.
    pub fn mount_fs(&mut self, spec: MountSpec, fs: Box<dyn MountFs>) -> Result<(), i64> {
        let prefix = canonicalize_mount_point(&spec.mount_point)?;
        let _ = self.mounts.mount(&prefix, fs)?;
        self.mount_meta.push(MountInfo {
            mount_point: prefix,
            source: spec.source,
            fs: spec.fs,
            rights: DirRights::from_bits_truncate(spec.rights.bits()),
        });
        self.mount_meta.sort_by(|a, b| {
            b.mount_point
                .len()
                .cmp(&a.mount_point.len())
                .then_with(|| a.mount_point.cmp(&b.mount_point))
        });
        Ok(())
    }

    /// Unmounts `mount_point`, cascade-revoking capabilities rooted under it and discarding
    /// any in-flight staged writes targeting revoked handles.
    pub fn umount(&mut self, mount_point: &str) -> Result<Box<dyn MountFs>, i64> {
        let prefix = canonicalize_mount_point(mount_point)?;
        self.last_read_cache = None;
        let fs = self.mounts.unmount(&prefix)?;
        self.mount_meta.retain(|m| m.mount_point != prefix);
        let revoked = self.caps.revoke_under_mount(&prefix);
        self.purge_staged_for_caps(&revoked);
        Ok(fs)
    }

    /// Returns metadata for all active mounts.
    #[inline]
    pub fn list_mounts(&self) -> &[MountInfo] {
        &self.mount_meta
    }

    /// Returns `true` if a filesystem is already mounted at canonical `mount_point`.
    pub fn is_mounted(&self, mount_point: &str) -> bool {
        let Ok(prefix) = canonicalize_mount_point(mount_point) else {
            return false;
        };
        self.mount_meta.iter().any(|m| m.mount_point == prefix)
    }

    /// Parses `conf` and mounts every entry not already mounted using `opener`.
    ///
    /// Entries with `optional == true` that fail to open are skipped cleanly; required
    /// entries (`optional == false`) fail immediately and return the opener error.
    /// Returns the number of newly mounted filesystems.
    pub fn load_mounts_conf(
        &mut self,
        conf: &str,
        opener: &mut MountOpenFn<'_>,
    ) -> Result<usize, i64> {
        let specs = parse_mounts_conf(conf).map_err(|_| errno::ERR_INVAL)?;
        let mut mounted = 0usize;
        for spec in specs {
            if self.is_mounted(&spec.mount_point) {
                continue;
            }
            match opener(&spec) {
                Ok(fs) => {
                    self.mount_fs(spec, fs)?;
                    mounted += 1;
                }
                Err(_) if spec.optional => {}
                Err(e) => return Err(e),
            }
        }
        Ok(mounted)
    }

    /// Mints a new root `DirCap` handle at canonical absolute `path` with `rights`.
    pub fn mint_dir_cap(&mut self, path: &str, rights: DirRights) -> Result<u32, i64> {
        self.caps.mint(path, rights)
    }

    /// Monotonically derives a child `DirCap` from `parent_id` at `subpath` with `rights_mask`.
    ///
    /// Strictly rejects widening (`requested_rights` containing any bit absent from parent)
    /// and any `..` escape / absolute path / backslash / NUL byte.
    pub fn attenuate_dir_cap(
        &mut self,
        parent_id: u32,
        subpath: &str,
        rights_mask: DirRights,
    ) -> Result<u32, i64> {
        self.caps.attenuate(parent_id, subpath, rights_mask)
    }

    /// Revokes `cap_id` and every descendant derived from it, returning the total number
    /// of revoked handles.
    pub fn revoke_dir_cap(&mut self, cap_id: u32) -> Result<usize, i64> {
        let revoked = self.caps.revoke(cap_id)?;
        let count = revoked.len();
        self.purge_staged_for_caps(&revoked);
        Ok(count)
    }

    /// Returns the number of active `DirCap` handles.
    #[inline]
    pub fn active_dir_cap_count(&self) -> usize {
        self.caps.active_count()
    }

    /// Returns total RPC requests served so far.
    #[inline]
    pub fn requests_served(&self) -> u64 {
        self.requests_served
    }

    fn purge_staged_for_caps(&mut self, revoked_caps: &[u32]) {
        if revoked_caps.is_empty() {
            return;
        }
        self.staged_writes
            .retain(|_, st| !revoked_caps.contains(&st.dir_cap_id));
    }

    /// Finds the configured mount-level [`DirRights`] governing canonical `abs_path`.
    fn mount_rights_for_abs(&self, abs_path: &str) -> Result<DirRights, i64> {
        for meta in &self.mount_meta {
            if meta.mount_point == "/" {
                return Ok(meta.rights);
            }
            if abs_path == meta.mount_point {
                return Ok(meta.rights);
            }
            if abs_path.starts_with(&meta.mount_point)
                && abs_path.as_bytes().get(meta.mount_point.len()) == Some(&b'/')
            {
                return Ok(meta.rights);
            }
        }
        Err(errno::ERR_INVAL)
    }

    /// Resolves `(cap_id, rel_path)` and returns a mount-rights-attenuated [`DirCap`]
    /// whose rights are strictly `cap.rights() & mount.rights`.
    fn effective_cap(&self, cap_id: u32, rel_path: &str) -> Result<DirCap, i64> {
        let cap = self.caps.get(cap_id)?;
        let abs = cap.resolve(rel_path)?;
        let mount_rights = self.mount_rights_for_abs(&abs)?;
        DirCap::from_mount(
            cap.mount(),
            cap.subpath(),
            cap.rights().intersection(mount_rights),
        )
    }

    /// Lists entries in `(cap_id, rel_path)`.
    pub fn list_dir(&mut self, cap_id: u32, rel_path: &str) -> Result<Vec<FsDirEntry>, i64> {
        let cap = self.effective_cap(cap_id, rel_path)?;
        let entries = self.mounts.list_dir(&cap, rel_path)?;
        Ok(entries
            .into_iter()
            .map(|e| FsDirEntry {
                name: e.name,
                size: e.size,
                is_dir: e.is_dir,
            })
            .collect())
    }

    /// Returns metadata and effective rights for `(cap_id, rel_path)`.
    pub fn stat(&mut self, cap_id: u32, rel_path: &str) -> Result<FsStat, i64> {
        let cap = self.effective_cap(cap_id, rel_path)?;
        let st = self.mounts.stat(&cap, rel_path)?;
        Ok(FsStat {
            size: st.size,
            is_dir: st.is_dir,
            rights: cap.rights(),
        })
    }

    /// Reads up to `max_len` bytes starting at `offset` from `(cap_id, rel_path)`,
    /// returning `(chunk, total_file_size)`.
    pub fn read_chunk(
        &mut self,
        cap_id: u32,
        rel_path: &str,
        offset: u64,
        max_len: usize,
    ) -> Result<(Vec<u8>, u64), i64> {
        let cap = self.effective_cap(cap_id, rel_path)?;
        let cache_hit = offset > 0
            && matches!(
                self.last_read_cache.as_ref(),
                Some((cid, p, _)) if *cid == cap_id && p == rel_path
            );
        if !cache_hit {
            let full = self.mounts.read_file(&cap, rel_path)?;
            self.last_read_cache = Some((cap_id, rel_path.to_string(), full));
        }
        let Some((_, _, full)) = self.last_read_cache.as_ref() else {
            return Err(errno::ERR_INVAL);
        };
        let total_size = full.len() as u64;
        let off = usize::try_from(offset).unwrap_or(full.len());
        if off >= full.len() || max_len == 0 {
            return Ok((Vec::new(), total_size));
        }
        let end = off.saturating_add(max_len).min(full.len());
        let chunk = full[off..end].to_vec();
        if end >= full.len() {
            // Reached EOF: release cached full file buffer immediately to keep heap lean.
            self.last_read_cache = None;
        }
        Ok((chunk, total_size))
    }

    /// Writes `data` to `(cap_id, rel_path)`.
    pub fn write_file(&mut self, cap_id: u32, rel_path: &str, data: &[u8]) -> Result<(), i64> {
        let cap = self.effective_cap(cap_id, rel_path)?;
        self.last_read_cache = None;
        self.mounts.write_file(&cap, rel_path, data)
    }

    /// Begins a multi-chunk streaming write, validating capability confinement and write
    /// (plus create, if new) permissions up front.
    pub fn write_begin(
        &mut self,
        cap_id: u32,
        rel_path: &str,
        expected_len: usize,
    ) -> Result<u64, i64> {
        if expected_len > FS_MAX_STAGED_WRITE_BYTES {
            return Err(errno::ERR_OVERFLOW);
        }
        if self.staged_writes.len() >= MAX_ACTIVE_STAGED_WRITES {
            return Err(errno::ERR_BUSY);
        }
        let cap = self.effective_cap(cap_id, rel_path)?;
        cap.require(DirRights::WRITE)?;
        if cap.resolve(rel_path)? == cap.root_path() {
            return Err(errno::ERR_PERM);
        }
        // Check if target already exists; if not, require CREATE up front.
        let exists = self.mounts.stat(&cap, rel_path).is_ok();
        if !exists {
            cap.require(DirRights::CREATE)?;
        }

        let stage_id = self.next_stage_id;
        self.next_stage_id = self.next_stage_id.wrapping_add(1).max(1);
        self.staged_writes.insert(
            stage_id,
            StagedWrite {
                dir_cap_id: cap_id,
                rel_path: rel_path.to_string(),
                expected_len,
                data: Vec::with_capacity(expected_len),
            },
        );
        Ok(stage_id)
    }

    /// Appends a chunk at `offset` to an active streaming write `stage_id`.
    pub fn write_chunk(
        &mut self,
        stage_id: u64,
        offset: usize,
        chunk: &[u8],
    ) -> Result<usize, i64> {
        let staged = self
            .staged_writes
            .get_mut(&stage_id)
            .ok_or(errno::ERR_INVAL)?;
        // Ensure capability has not been revoked mid-stream.
        if self.caps.get(staged.dir_cap_id).is_err() {
            self.staged_writes.remove(&stage_id);
            return Err(errno::ERR_BADCAP);
        }
        if offset != staged.data.len() {
            return Err(errno::ERR_INVAL);
        }
        let new_len = staged
            .data
            .len()
            .checked_add(chunk.len())
            .ok_or(errno::ERR_OVERFLOW)?;
        if new_len > FS_MAX_STAGED_WRITE_BYTES {
            return Err(errno::ERR_OVERFLOW);
        }
        if staged.expected_len > 0 && new_len > staged.expected_len {
            return Err(errno::ERR_OVERFLOW);
        }
        staged.data.extend_from_slice(chunk);
        Ok(new_len)
    }

    /// Commits a staged streaming write into its target mount and returns total bytes written.
    pub fn write_commit(&mut self, stage_id: u64) -> Result<usize, i64> {
        let staged = self
            .staged_writes
            .remove(&stage_id)
            .ok_or(errno::ERR_INVAL)?;
        if staged.expected_len > 0 && staged.data.len() != staged.expected_len {
            return Err(errno::ERR_INVAL);
        }
        let cap = self.effective_cap(staged.dir_cap_id, &staged.rel_path)?;
        let len = staged.data.len();
        self.last_read_cache = None;
        self.mounts
            .write_file(&cap, &staged.rel_path, &staged.data)?;
        Ok(len)
    }

    /// Creates a directory at `(cap_id, rel_path)`.
    pub fn mkdir(&mut self, cap_id: u32, rel_path: &str) -> Result<(), i64> {
        let cap = self.effective_cap(cap_id, rel_path)?;
        self.last_read_cache = None;
        self.mounts.mkdir(&cap, rel_path)
    }

    /// Removes a file or empty directory at `(cap_id, rel_path)`.
    pub fn remove(&mut self, cap_id: u32, rel_path: &str) -> Result<(), i64> {
        let cap = self.effective_cap(cap_id, rel_path)?;
        self.last_read_cache = None;
        self.mounts.remove(&cap, rel_path)
    }

    /// Renames `old_rel` to `new_rel` within `cap_id`.
    pub fn rename(&mut self, cap_id: u32, old_rel: &str, new_rel: &str) -> Result<(), i64> {
        let cap_old = self.effective_cap(cap_id, old_rel)?;
        let cap_new = self.effective_cap(cap_id, new_rel)?;
        let eff_rights = cap_old.rights().intersection(cap_new.rights());
        let cap = DirCap::from_mount(cap_old.mount(), cap_old.subpath(), eff_rights)?;
        self.last_read_cache = None;
        self.mounts.rename(&cap, old_rel, new_rel)
    }

    /// Synchronizes the mount backing `cap_id`, or all mounts when `cap_id == 0` and `is_admin`.
    pub fn sync(&mut self, cap_id: u32, is_admin: bool) -> Result<(), i64> {
        self.last_read_cache = None;
        if cap_id == 0 {
            if !is_admin {
                return Err(errno::ERR_PERM);
            }
            return self.mounts.sync_all();
        }
        let cap = self.effective_cap(cap_id, "")?;
        self.mounts.sync(&cap)
    }

    /// Synchronizes every mounted filesystem (used on clean service shutdown).
    pub fn sync_all(&mut self) -> Result<(), i64> {
        self.last_read_cache = None;
        self.mounts.sync_all()
    }

    /// Formats a human-readable `SVC_OP_DESCRIBE` report listing mounts and active `DirCap`s.
    pub fn write_describe(&self, dst: &mut [u8]) -> usize {
        let mut w = TextWriter::new(dst);
        w.write_str("service  : fs-svc\n");
        w.write_str("protocol : ");
        w.write_str(FS_SVC_PROTOCOL);
        w.write_str(
            "\nops      : LIST_DIR(1) STAT(2) READ_CHUNK(3) WRITE_SMALL(4) WRITE_BEGIN(5) WRITE_CHUNK(6) WRITE_COMMIT(7) MKDIR(8) REMOVE(9) RENAME(10) SYNC(11) MOUNT(12) UMOUNT(13) LIST_MOUNTS(14) LOAD_MOUNTS_CONF(15) MINT_DIR_CAP(16) ATTENUATE_DIR_CAP(17) REVOKE_DIR_CAP(18) SHUTDOWN(19) DESCRIBE(65535)\n",
        );
        w.write_str("mounts   : ");
        w.write_u64(self.mount_meta.len() as u64);
        w.write_str("\n");
        for m in &self.mount_meta {
            w.write_str("  ");
            w.write_str(&m.mount_point);
            w.write_str(" (");
            w.write_str(m.fs.as_str());
            w.write_str(", ");
            w.write_str(&m.source);
            w.write_str(", ");
            w.write_str(format_mount_rights(m.rights));
            w.write_str(")\n");
        }
        w.write_str("dir_caps : ");
        w.write_u64(self.caps.active_count() as u64);
        w.write_str("\nrequests : ");
        w.write_u64(self.requests_served);
        w.write_str("\n");
        w.written()
    }

    /// Pre-validates and acquires shared `BufferSlab` slots for incoming `cairn.fs.v1` SQEs.
    pub fn prepare_sqe(sqe: &Sqe, slab: &SlabView, inflight: &mut InflightSlotSet) -> i64 {
        match sqe.opcode {
            fs_op::LIST_DIR
            | fs_op::STAT
            | fs_op::READ_CHUNK
            | fs_op::WRITE_SMALL
            | fs_op::WRITE_BEGIN
            | fs_op::MKDIR
            | fs_op::REMOVE
            | fs_op::RENAME
            | fs_op::MOUNT
            | fs_op::UMOUNT
            | fs_op::LOAD_MOUNTS_CONF
            | fs_op::MINT_DIR_CAP
            | fs_op::ATTENUATE_DIR_CAP => RpcServer::acquire_slab_range(slab, inflight, sqe, true),
            fs_op::WRITE_CHUNK => RpcServer::acquire_slab_range(slab, inflight, sqe, false),
            _ => errno::OK,
        }
    }

    /// Dispatches one decoded `cairn.fs.v1` SQE using `srv`'s shared `BufferSlab`.
    pub fn handle_sqe(
        &mut self,
        srv: &mut RpcServer,
        sqe: &Sqe,
        acquire_err: i64,
        is_admin: bool,
        opener: &mut MountOpenFn<'_>,
    ) -> ServerAction {
        let slot_size = srv.slab().slot_size() as usize;
        let mut is_shutdown = false;

        let reply = match sqe.opcode {
            fs_op::LIST_DIR => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_cap_path_req) {
                        Some((cap_id, rel_path)) => {
                            let max_resp = if sqe.args[0] == 0 {
                                slot_size
                            } else {
                                (sqe.args[0] as usize).min(slot_size)
                            };
                            match self.list_dir(cap_id, rel_path) {
                                Ok(entries) => {
                                    let total = entries.len().min(u32::MAX as usize) as u32;
                                    let mut out = vec![0u8; max_resp];
                                    let mut w = WireWriter::new(&mut out);
                                    if !w.write_u16(0) {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    } else {
                                        let mut count = 0u16;
                                        for entry in &entries {
                                            if count == u16::MAX || !encode_dir_entry(&mut w, entry)
                                            {
                                                break;
                                            }
                                            count += 1;
                                        }
                                        let _ = w.patch_u16(0, count);
                                        let len = w.finish();
                                        if srv.slab_mut().write_from(
                                            FS_RESP_SLOT_IDX,
                                            DEFAULT_IO_SLAB_OFFSET,
                                            &out[..len],
                                        ) {
                                            Cqe::slab(
                                                sqe.user_data,
                                                len as i64,
                                                0,
                                                sqe.slab_slot,
                                                sqe.slab_gen,
                                                FS_RESP_SLOT_IDX,
                                                total,
                                            )
                                        } else {
                                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                        }
                                    }
                                }
                                Err(e) => srv.reply_error_detail(
                                    sqe.user_data,
                                    FS_RESP_SLOT_IDX,
                                    &fs_error_detail("list_dir", rel_path, e),
                                ),
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::STAT => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_cap_path_req) {
                        Some((cap_id, rel_path)) => match self.stat(cap_id, rel_path) {
                            Ok(st) => {
                                let wire = st.to_bytes();
                                if srv.slab_mut().write_from(
                                    FS_RESP_SLOT_IDX,
                                    DEFAULT_IO_SLAB_OFFSET,
                                    &wire,
                                ) {
                                    Cqe::slab(
                                        sqe.user_data,
                                        FS_STAT_WIRE_SIZE as i64,
                                        0,
                                        sqe.slab_slot,
                                        sqe.slab_gen,
                                        FS_RESP_SLOT_IDX,
                                        0,
                                    )
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            Err(e) => srv.reply_error_detail(
                                sqe.user_data,
                                FS_RESP_SLOT_IDX,
                                &fs_error_detail("stat", rel_path, e),
                            ),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::READ_CHUNK => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_cap_path_req) {
                        Some((cap_id, rel_path)) => {
                            let offset = sqe.args[0];
                            let max_len = if sqe.args[1] == 0 {
                                slot_size
                            } else {
                                (sqe.args[1] as usize).min(slot_size)
                            };
                            match self.read_chunk(cap_id, rel_path, offset, max_len) {
                                Ok((chunk, total_size)) => {
                                    let copied = chunk.len();
                                    let wrote = if copied == 0 {
                                        true
                                    } else {
                                        srv.slab_mut().write_from(
                                            FS_RESP_SLOT_IDX,
                                            DEFAULT_IO_SLAB_OFFSET,
                                            &chunk,
                                        )
                                    };
                                    if wrote {
                                        Cqe::slab(
                                            sqe.user_data,
                                            copied as i64,
                                            0,
                                            sqe.slab_slot,
                                            sqe.slab_gen,
                                            FS_RESP_SLOT_IDX,
                                            total_size.min(u32::MAX as u64) as u32,
                                        )
                                    } else {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    }
                                }
                                Err(e) => srv.reply_error_detail(
                                    sqe.user_data,
                                    FS_RESP_SLOT_IDX,
                                    &fs_error_detail("read", rel_path, e),
                                ),
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::WRITE_SMALL => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_write_small_req) {
                        Some((cap_id, rel_path, data)) => {
                            if data.len() > FS_WRITE_SMALL_MAX {
                                srv.reply_error_detail(
                                    sqe.user_data,
                                    FS_RESP_SLOT_IDX,
                                    &fs_error_detail("write", rel_path, errno::ERR_OVERFLOW),
                                )
                            } else {
                                match self.write_file(cap_id, rel_path, data) {
                                    Ok(()) => Cqe::simple(sqe.user_data, data.len() as i64, 0),
                                    Err(e) => srv.reply_error_detail(
                                        sqe.user_data,
                                        FS_RESP_SLOT_IDX,
                                        &fs_error_detail("write", rel_path, e),
                                    ),
                                }
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::WRITE_BEGIN => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_cap_path_req) {
                        Some((cap_id, rel_path)) => {
                            let expected = usize::try_from(sqe.args[0]).unwrap_or(usize::MAX);
                            match self.write_begin(cap_id, rel_path, expected) {
                                Ok(stage_id) => Cqe::simple(sqe.user_data, stage_id as i64, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::WRITE_CHUNK => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let chunk = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match chunk {
                        Some(bytes) => {
                            let stage_id = sqe.args[0];
                            let offset = usize::try_from(sqe.args[1]).unwrap_or(usize::MAX);
                            match self.write_chunk(stage_id, offset, &bytes) {
                                Ok(new_len) => Cqe::simple(sqe.user_data, new_len as i64, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::WRITE_COMMIT => {
                let stage_id = sqe.args[0];
                match self.write_commit(stage_id) {
                    Ok(written) => Cqe::simple(sqe.user_data, written as i64, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                }
            }

            fs_op::MKDIR => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_cap_path_req) {
                        Some((cap_id, rel_path)) => match self.mkdir(cap_id, rel_path) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::REMOVE => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_cap_path_req) {
                        Some((cap_id, rel_path)) => match self.remove(cap_id, rel_path) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::RENAME => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_rename_req) {
                        Some((cap_id, old_rel, new_rel)) => {
                            match self.rename(cap_id, old_rel, new_rel) {
                                Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::SYNC => {
                let cap_id = u32::try_from(sqe.args[0]).unwrap_or(u32::MAX);
                match self.sync(cap_id, is_admin) {
                    Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                }
            }

            fs_op::MOUNT => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else if !is_admin {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_mount_req) {
                        Some(spec) => match opener(&spec) {
                            Ok(fs) => match self.mount_fs(spec, fs) {
                                Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::UMOUNT => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else if !is_admin {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_path_req) {
                        Some(mp) => match self.umount(mp) {
                            Ok(_) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::LIST_MOUNTS => {
                let max_resp = if sqe.args[0] == 0 {
                    slot_size
                } else {
                    (sqe.args[0] as usize).min(slot_size)
                };
                let total = self.mount_meta.len().min(u32::MAX as usize) as u32;
                let mut out = vec![0u8; max_resp];
                let mut w = WireWriter::new(&mut out);
                if !w.write_u16(0) {
                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                } else {
                    let mut count = 0u16;
                    for info in &self.mount_meta {
                        if count == u16::MAX || !encode_mount_info(&mut w, info) {
                            break;
                        }
                        count += 1;
                    }
                    let _ = w.patch_u16(0, count);
                    let len = w.finish();
                    if srv.slab_mut().write_from(
                        FS_RESP_SLOT_IDX,
                        DEFAULT_IO_SLAB_OFFSET,
                        &out[..len],
                    ) {
                        Cqe::slab(
                            sqe.user_data,
                            len as i64,
                            0,
                            srv.slab().slab_slot(),
                            srv.slab().slab_gen(),
                            FS_RESP_SLOT_IDX,
                            total,
                        )
                    } else {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    }
                }
            }

            fs_op::LOAD_MOUNTS_CONF => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else if !is_admin {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(|b| core::str::from_utf8(b).ok()) {
                        Some(conf_str) => match self.load_mounts_conf(conf_str, opener) {
                            Ok(mounted) => Cqe::simple(sqe.user_data, mounted as i64, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::MINT_DIR_CAP => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else if !is_admin {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_mint_dir_cap_req) {
                        Some((path, rights_bits)) => {
                            if (rights_bits & !DirRights::ALL.bits()) != 0 {
                                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                            } else {
                                let rights = DirRights::from_bits_truncate(rights_bits);
                                match self.mint_dir_cap(path, rights) {
                                    Ok(id) => Cqe::simple(sqe.user_data, id as i64, 0),
                                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                }
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::ATTENUATE_DIR_CAP => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_attenuate_dir_cap_req) {
                        Some((parent_id, subpath, mask_bits)) => {
                            if (mask_bits & !DirRights::ALL.bits()) != 0 {
                                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                            } else {
                                let mask = DirRights::from_bits_truncate(mask_bits);
                                match self.attenuate_dir_cap(parent_id, subpath, mask) {
                                    Ok(child_id) => Cqe::simple(sqe.user_data, child_id as i64, 0),
                                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                }
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                cqe
            }

            fs_op::REVOKE_DIR_CAP => {
                let cap_id = match u32::try_from(sqe.args[0]) {
                    Ok(id) => id,
                    Err(_) => return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_BADCAP, 0)),
                };
                match self.revoke_dir_cap(cap_id) {
                    Ok(count) => Cqe::simple(sqe.user_data, count as i64, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                }
            }

            crate::SVC_OP_DESCRIBE => {
                srv.handle_describe(sqe, acquire_err, DEFAULT_DESCRIBE_MAX_LEN, |dst| {
                    self.write_describe(dst)
                })
            }

            fs_op::SHUTDOWN => {
                if !is_admin {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    is_shutdown = true;
                    self.staged_writes.clear();
                    let res = match self.sync_all() {
                        Ok(()) => errno::OK,
                        Err(e) => e,
                    };
                    Cqe::simple(sqe.user_data, res, 0)
                }
            }

            _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
        };

        self.requests_served = self.requests_served.saturating_add(1);
        if is_shutdown {
            ServerAction::Shutdown(reply)
        } else {
            ServerAction::Reply(reply)
        }
    }
}

// ============================================================================
// SPSC Client Handle (`FsServiceClient`)
// ============================================================================

/// High-level client handle for Cairn's isolated Filesystem Service (`fs-svc`, `cairn.fs.v1`).
pub struct FsServiceClient {
    rpc: RpcClient,
}

impl FsServiceClient {
    /// Creates a new [`FsServiceClient`] over an established peer SPSC ring, shared
    /// `BufferSlab` (at least 2 slots), and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs an [`FsServiceClient`] from a producer domain's [`UserBootstrap`].
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and slab mappings in `boot`
    /// must be valid and properly aligned.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 2)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self { rpc })
    }

    /// Shared reference to the underlying [`RpcClient`].
    #[inline]
    pub const fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    /// Mutable reference to the underlying [`RpcClient`].
    #[inline]
    pub fn rpc_mut(&mut self) -> &mut RpcClient {
        &mut self.rpc
    }

    fn write_req_slot<F>(&mut self, encode: F) -> Result<u32, i64>
    where
        F: FnOnce(&mut [u8]) -> Option<usize>,
    {
        let slot_size = self.rpc.slab().slot_size();
        let dst = self
            .rpc
            .slab_mut()
            .slot_slice_mut(FS_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
            .ok_or(errno::ERR_INVAL)?;
        let len = encode(dst).ok_or(errno::ERR_OVERFLOW)?;
        Ok(len as u32)
    }

    /// Lists entries in the directory at `(dir_cap_id, rel_path)`.
    pub fn list_dir<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
        rel_path: &str,
    ) -> Result<Vec<FsDirEntry>, i64> {
        let req_len =
            self.write_req_slot(|dst| encode_cap_path_req(dst, dir_cap_id, rel_path))?;
        let slot_size = self.rpc.slab().slot_size() as usize;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::LIST_DIR,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [slot_size as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, FS_RESP_SLOT_IDX)?;
        let resp_len = (cqe.result as usize).min(slot_size);
        let mut buf = vec![0u8; resp_len];
        if resp_len > 0
            && !self
                .rpc
                .slab()
                .read_into(FS_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&buf);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(decode_dir_entry(&mut r).ok_or(errno::ERR_INVAL)?);
        }
        Ok(out)
    }

    /// Queries metadata and effective rights for `(dir_cap_id, rel_path)`.
    pub fn stat<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
        rel_path: &str,
    ) -> Result<FsStat, i64> {
        let req_len =
            self.write_req_slot(|dst| encode_cap_path_req(dst, dir_cap_id, rel_path))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::STAT,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, FS_RESP_SLOT_IDX)?;
        if (cqe.result as usize) < FS_STAT_WIRE_SIZE {
            return Err(errno::ERR_INVAL);
        }
        let mut buf = [0u8; FS_STAT_WIRE_SIZE];
        if !self
            .rpc
            .slab()
            .read_into(FS_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        FsStat::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Reads one chunk of `(dir_cap_id, rel_path)` starting at `offset` into `dst`.
    ///
    /// Returns `(copied_bytes, total_file_size)`.
    pub fn read_chunk<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
        rel_path: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<(usize, u64), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let max_len = dst.len().min(slot_size);
        let req_len =
            self.write_req_slot(|buf| encode_cap_path_req(buf, dir_cap_id, rel_path))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::READ_CHUNK,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [offset, max_len as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, FS_RESP_SLOT_IDX)?;
        let copied = (cqe.result as usize).min(max_len);
        if copied > 0
            && !self
                .rpc
                .slab()
                .read_into(FS_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut dst[..copied])
        {
            return Err(errno::ERR_INVAL);
        }
        let total = cqe.slab_extra() as u64;
        Ok((copied, total))
    }

    /// Reads an entire file (up to `max_bytes`), looping [`Self::read_chunk`] cleanly for
    /// files larger than one 4 KiB slab slot.
    pub fn read_file<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, i64> {
        let slot_size = (self.rpc.slab().slot_size() as usize).max(1);
        let mut out = Vec::new();
        let mut chunk_buf = vec![0u8; slot_size];
        let mut offset = 0u64;

        loop {
            let remaining_cap = max_bytes.saturating_sub(out.len());
            if remaining_cap == 0 {
                break;
            }
            let want = remaining_cap.min(slot_size);
            let (copied, total_size) =
                self.read_chunk(sys, dir_cap_id, rel_path, offset, &mut chunk_buf[..want])?;
            out.extend_from_slice(&chunk_buf[..copied]);
            offset = offset.saturating_add(copied as u64);
            if copied == 0 || offset >= total_size {
                break;
            }
        }
        Ok(out)
    }

    /// Begins a streaming multi-chunk write (`fs_op::WRITE_BEGIN`) and returns `stage_id`.
    pub fn write_begin<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
        rel_path: &str,
        expected_total_bytes: usize,
    ) -> Result<u64, i64> {
        let req_len =
            self.write_req_slot(|dst| encode_cap_path_req(dst, dir_cap_id, rel_path))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::WRITE_BEGIN,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [expected_total_bytes as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u64)
        }
    }

    /// Sends one raw byte chunk (`len <= slab.slot_size()`) to an active staged write.
    pub fn write_chunk<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        stage_id: u64,
        offset: usize,
        chunk: &[u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        if chunk.len() > slot_size {
            return Err(errno::ERR_OVERFLOW);
        }
        if !chunk.is_empty()
            && !self
                .rpc
                .slab_mut()
                .write_from(FS_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, chunk)
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::WRITE_CHUNK,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            chunk.len() as u32,
            [stage_id, offset as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Commits a staged streaming write (`fs_op::WRITE_COMMIT`) and returns committed byte length.
    pub fn write_commit<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        stage_id: u64,
    ) -> Result<usize, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fs_op::WRITE_COMMIT,
                user_data: ud,
                args: [stage_id, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Writes `data` to `(dir_cap_id, rel_path)`, using single-shot `WRITE_SMALL` when the
    /// encoded request fits in one slab slot and `data.len() <= FS_WRITE_SMALL_MAX`, or
    /// streaming automatically via `WRITE_BEGIN` / `WRITE_CHUNK` / `WRITE_COMMIT` for larger files.
    pub fn write_file<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
        rel_path: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let small_wire_len = 4 + 2 + rel_path.len() + 2 + data.len();
        if data.len() <= FS_WRITE_SMALL_MAX && small_wire_len <= slot_size {
            let req_len = self
                .write_req_slot(|dst| encode_write_small_req(dst, dir_cap_id, rel_path, data))?;
            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                fs_op::WRITE_SMALL,
                ud,
                FS_REQ_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                req_len,
                [0; 4],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;
            return if cqe.result < 0 {
                Err(cqe.result)
            } else {
                Ok(())
            };
        }

        let stage_id = self.write_begin(sys, dir_cap_id, rel_path, data.len())?;
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + slot_size).min(data.len());
            self.write_chunk(sys, stage_id, offset, &data[offset..end])?;
            offset = end;
        }
        let _ = self.write_commit(sys, stage_id)?;
        Ok(())
    }

    /// Creates a directory at `(dir_cap_id, rel_path)`.
    pub fn mkdir<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
        rel_path: &str,
    ) -> Result<(), i64> {
        let req_len =
            self.write_req_slot(|dst| encode_cap_path_req(dst, dir_cap_id, rel_path))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::MKDIR,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Removes a file or empty directory at `(dir_cap_id, rel_path)`.
    pub fn remove<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
        rel_path: &str,
    ) -> Result<(), i64> {
        let req_len =
            self.write_req_slot(|dst| encode_cap_path_req(dst, dir_cap_id, rel_path))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::REMOVE,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Renames `old_rel` to `new_rel` within `dir_cap_id`.
    pub fn rename<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
        old_rel: &str,
        new_rel: &str,
    ) -> Result<(), i64> {
        let req_len =
            self.write_req_slot(|dst| encode_rename_req(dst, dir_cap_id, old_rel, new_rel))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::RENAME,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Synchronizes the filesystem backing `dir_cap_id` (or all mounts when `0` as Admin).
    pub fn sync<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fs_op::SYNC,
                user_data: ud,
                args: [dir_cap_id as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Admin-only: mounts a filesystem described by `spec`.
    pub fn mount<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        spec: &MountSpec,
    ) -> Result<(), i64> {
        let req_len = self.write_req_slot(|dst| encode_mount_req(dst, spec))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::MOUNT,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Admin-only: unmounts the filesystem at `mount_point`.
    pub fn umount<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        mount_point: &str,
    ) -> Result<(), i64> {
        let req_len = self.write_req_slot(|dst| encode_path_req(dst, mount_point))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::UMOUNT,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Lists all active mounts reported by `fs-svc`.
    pub fn list_mounts<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
    ) -> Result<Vec<MountInfo>, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fs_op::LIST_MOUNTS,
                user_data: ud,
                args: [slot_size as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, FS_RESP_SLOT_IDX)?;
        let resp_len = (cqe.result as usize).min(slot_size);
        let mut buf = vec![0u8; resp_len];
        if resp_len > 0
            && !self
                .rpc
                .slab()
                .read_into(FS_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&buf);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(decode_mount_info(&mut r).ok_or(errno::ERR_INVAL)?);
        }
        Ok(out)
    }

    /// Admin-only: uploads and applies a declarative `mounts.conf` document.
    pub fn load_mounts_conf<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        conf: &str,
    ) -> Result<usize, i64> {
        let bytes = conf.as_bytes();
        let slot_size = self.rpc.slab().slot_size() as usize;
        if bytes.is_empty() || bytes.len() > slot_size {
            return Err(errno::ERR_OVERFLOW);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(FS_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, bytes)
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::LOAD_MOUNTS_CONF,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            bytes.len() as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Admin-only: mints a new root `DirCap` handle at canonical `path` with `rights`.
    pub fn mint_dir_cap<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        path: &str,
        rights: DirRights,
    ) -> Result<u32, i64> {
        let req_len = self.write_req_slot(|dst| encode_mint_dir_cap_req(dst, path, rights))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::MINT_DIR_CAP,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Monotonically derives a narrower child `DirCap` from `parent_cap_id` at `subpath`
    /// with `rights_mask`.
    pub fn attenuate_dir_cap<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        parent_cap_id: u32,
        subpath: &str,
        rights_mask: DirRights,
    ) -> Result<u32, i64> {
        let req_len = self.write_req_slot(|dst| {
            encode_attenuate_dir_cap_req(dst, parent_cap_id, subpath, rights_mask)
        })?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fs_op::ATTENUATE_DIR_CAP,
            ud,
            FS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Revokes `dir_cap_id` and every descendant capability derived from it, returning the
    /// total count of revoked handles.
    pub fn revoke_dir_cap<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        dir_cap_id: u32,
    ) -> Result<usize, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fs_op::REVOKE_DIR_CAP,
                user_data: ud,
                args: [dir_cap_id as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Queries universal `SVC_OP_DESCRIBE` self-description into `out`.
    pub fn describe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, FS_RESP_SLOT_IDX, out)
    }

    /// Admin-only: cleanly syncs all mounts and parks `fs-svc`.
    pub fn shutdown_service<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fs_op::SHUTDOWN,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

// ============================================================================
// Host Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ActiveBitmap, ConsumerControl, ProducerControl, RingConsumer};
    use cairn_fs::{BlockReader, Fat32Volume, SECTOR_SIZE, TmpFs};
    use cairn_rt::SystemRing;
    use core::ptr::NonNull;
    use std::thread;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 5;
    const SLAB_GEN: u16 = 11;
    const SLAB_SLOT_SIZE: u32 = 4096;
    const SLAB_SLOT_COUNT: u32 = 4;

    /// In-memory 512-byte sector block device for host `Ext4Volume` & `Fat32Volume` tests.
    struct MemBlockDevice {
        sectors: Vec<[u8; SECTOR_SIZE]>,
    }

    impl MemBlockDevice {
        fn new(sector_count: usize) -> Self {
            Self {
                sectors: vec![[0u8; SECTOR_SIZE]; sector_count],
            }
        }
    }

    impl BlockReader for MemBlockDevice {
        fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
            let idx = usize::try_from(lba).map_err(|_| errno::ERR_INVAL)?;
            let src = self.sectors.get(idx).ok_or(errno::ERR_INVAL)?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    impl BlockDevice for MemBlockDevice {
        fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
            let idx = usize::try_from(lba).map_err(|_| errno::ERR_INVAL)?;
            let dst = self.sectors.get_mut(idx).ok_or(errno::ERR_INVAL)?;
            dst.copy_from_slice(buf);
            Ok(())
        }

        fn sector_count(&self) -> u64 {
            self.sectors.len() as u64
        }
    }

    struct RingBacking {
        prod: *mut ProducerControl,
        cons: *mut ConsumerControl,
        sq: Box<[Sqe]>,
        cq: Box<[Cqe]>,
    }

    impl RingBacking {
        fn new() -> Self {
            Self {
                prod: Box::into_raw(Box::new(ProducerControl::new())),
                cons: Box::into_raw(Box::new(ConsumerControl::new())),
                sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
                cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            let prod_nn = NonNull::new(self.prod).unwrap();
            let cons_nn = NonNull::new(self.cons).unwrap();
            let sq_nn = NonNull::new(self.sq.as_mut_ptr()).unwrap();
            let cq_nn = NonNull::new(self.cq.as_mut_ptr()).unwrap();
            unsafe {
                (
                    RingProducer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                    RingConsumer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                )
            }
        }
    }

    impl Drop for RingBacking {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.prod));
                drop(Box::from_raw(self.cons));
            }
        }
    }

    #[test]
    fn mounts_conf_roundtrip_and_validation_errors() {
        let sample = "\
# Cairn declarative mount table
mount /ext4  from=blk0    fs=ext4   rights=rw
mount /fat   from=blk1    fs=fat32  rights=ro  optional=true
mount /host  from=9p:host fs=9p     rights=rx  optional=true # host share
mount /tmp   from=mem:8M  fs=tmpfs  rights=rwx optional=false
";
        let specs = parse_mounts_conf(sample).expect("valid mounts.conf");
        assert_eq!(specs.len(), 4);
        assert_eq!(specs[0].mount_point, "/ext4");
        assert_eq!(specs[0].source, "blk0");
        assert_eq!(specs[0].fs, FsKind::Ext4);
        assert_eq!(specs[0].rights, RIGHTS_RW);
        assert!(!specs[0].optional);

        assert_eq!(specs[1].mount_point, "/fat");
        assert_eq!(specs[1].fs, FsKind::Fat32);
        assert_eq!(specs[1].rights, RIGHTS_RO);
        assert!(specs[1].optional);

        assert_eq!(specs[2].mount_point, "/host");
        assert_eq!(specs[2].source, "9p:host");
        assert_eq!(specs[2].fs, FsKind::NineP);
        assert_eq!(specs[2].rights, RIGHTS_RX);
        assert!(specs[2].optional);

        assert_eq!(specs[3].mount_point, "/tmp");
        assert_eq!(specs[3].source, "mem:8M");
        assert_eq!(specs[3].fs, FsKind::TmpFs);
        assert_eq!(specs[3].rights, RIGHTS_RWX);
        assert!(!specs[3].optional);

        let formatted = format_mounts_conf(&specs);
        let reparsed = parse_mounts_conf(&formatted).expect("reparse formatted mounts.conf");
        assert_eq!(specs, reparsed);

        // Validation errors.
        assert_eq!(
            parse_mounts_conf("umount /tmp from=mem:1M fs=tmpfs").unwrap_err().line,
            1
        );
        assert!(parse_mounts_conf("mount relative from=mem:1M fs=tmpfs").is_err());
        assert!(parse_mounts_conf("mount /a/../b from=mem:1M fs=tmpfs").is_err());
        assert!(parse_mounts_conf("mount /tmp fs=tmpfs").is_err());
        assert!(parse_mounts_conf("mount /tmp from=mem:1M").is_err());
        assert!(parse_mounts_conf("mount /tmp from=mem:1M fs=btrfs").is_err());
        assert!(parse_mounts_conf("mount /tmp from=mem:1M fs=tmpfs rights=all").is_err());
        assert!(parse_mounts_conf("mount /tmp from=mem:1M fs=tmpfs optional=maybe").is_err());
        assert!(parse_mounts_conf("mount /tmp from=mem:1M fs=tmpfs bogus=1").is_err());
        assert!(
            parse_mounts_conf(
                "mount /tmp from=mem:1M fs=tmpfs\nmount /tmp from=mem:2M fs=tmpfs\n"
            )
            .is_err()
        );
    }

    #[test]
    fn fs_router_multi_mount_tmpfs_fat32_and_ext4() {
        let mut router = FsRouter::new();

        // 1. Mount TmpFs at /tmp
        router
            .mount_fs(
                MountSpec {
                    mount_point: String::from("/tmp"),
                    source: String::from("mem:4M"),
                    fs: FsKind::TmpFs,
                    rights: RIGHTS_RW,
                    optional: false,
                },
                Box::new(TmpFs::new()),
            )
            .expect("mount /tmp");

        // 2. Mount in-memory Fat32Volume at /fat (1 MiB = 2048 sectors)
        let fat_vol =
            Fat32Volume::format(MemBlockDevice::new(2048), "CAIRNFAT").expect("format fat32");
        router
            .mount_fs(
                MountSpec {
                    mount_point: String::from("/fat"),
                    source: String::from("blk1"),
                    fs: FsKind::Fat32,
                    rights: RIGHTS_RW,
                    optional: true,
                },
                Box::new(fat_vol),
            )
            .expect("mount /fat");

        // 3. Mount in-memory Ext4Volume wrapped in Ext4Mount at /ext4 (2 MiB = 4096 sectors)
        let ext4_vol =
            Ext4Volume::format(MemBlockDevice::new(4096), "cairn-ext4").expect("format ext4");
        router
            .mount_fs(
                MountSpec {
                    mount_point: String::from("/ext4"),
                    source: String::from("blk0"),
                    fs: FsKind::Ext4,
                    rights: RIGHTS_RW,
                    optional: false,
                },
                Box::new(Ext4Mount::new(ext4_vol)),
            )
            .expect("mount /ext4");

        // Exercise full CRUD across all three distinct filesystems via root DirCaps.
        let tmp_cap = router.mint_dir_cap("/tmp", DirRights::ALL).unwrap();
        let fat_cap = router.mint_dir_cap("/fat", DirRights::ALL).unwrap();
        let ext4_cap = router.mint_dir_cap("/ext4", DirRights::ALL).unwrap();

        for (cap, label) in [(tmp_cap, "tmp"), (fat_cap, "fat"), (ext4_cap, "ext4")] {
            router.mkdir(cap, "work").expect("mkdir");
            let payload: Vec<u8> = (0..5000usize).map(|i| ((i * 13 + 7) % 251) as u8).collect();
            router
                .write_file(cap, "work/hello.bin", &payload)
                .expect("write_file");

            let st = router.stat(cap, "work/hello.bin").expect("stat");
            assert_eq!(st.size, payload.len() as u64);
            assert!(!st.is_dir);

            let (c1, total1) = router.read_chunk(cap, "work/hello.bin", 0, 2048).unwrap();
            let (c2, total2) = router.read_chunk(cap, "work/hello.bin", 2048, 4096).unwrap();
            assert_eq!(total1, payload.len() as u64);
            assert_eq!(total2, payload.len() as u64);
            let mut combined = c1;
            combined.extend_from_slice(&c2);
            assert_eq!(combined, payload, "data mismatch on {label}");

            router
                .rename(cap, "work/hello.bin", "work/renamed.bin")
                .expect("rename");
            let entries = router.list_dir(cap, "work").expect("list_dir");
            assert_eq!(entries.len(), 1, "unexpected entries on {label}: {entries:?}");
            assert_eq!(entries[0].name, "renamed.bin");
            assert_eq!(entries[0].size, payload.len() as u64);

            router.remove(cap, "work/renamed.bin").expect("remove file");
            router.remove(cap, "work").expect("remove dir");
            router.sync(cap, false).expect("sync");
        }

        // Read-only mount enforces mount-level rights even when DirCap has DirRights::ALL.
        let mut ro_fs = TmpFs::new();
        ro_fs.write_file("/readme.txt", b"readonly").unwrap();
        router
            .mount_fs(
                MountSpec {
                    mount_point: String::from("/ro"),
                    source: String::from("mem:1M"),
                    fs: FsKind::TmpFs,
                    rights: RIGHTS_RO,
                    optional: false,
                },
                Box::new(ro_fs),
            )
            .unwrap();
        let ro_cap = router.mint_dir_cap("/ro", DirRights::ALL).unwrap();
        let (ro_data, _) = router.read_chunk(ro_cap, "readme.txt", 0, 64).unwrap();
        assert_eq!(ro_data, b"readonly");
        assert_eq!(
            router.write_file(ro_cap, "readme.txt", b"hacked"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(router.mkdir(ro_cap, "sub"), Err(errno::ERR_PERM));
    }

    #[test]
    fn dir_cap_attenuation_confinement_and_cascade_revocation() {
        let mut router = FsRouter::new();
        router
            .mount_fs(
                MountSpec {
                    mount_point: String::from("/tmp"),
                    source: String::from("mem:4M"),
                    fs: FsKind::TmpFs,
                    rights: RIGHTS_RW,
                    optional: false,
                },
                Box::new(TmpFs::new()),
            )
            .unwrap();

        let root_cap = router.mint_dir_cap("/tmp", RIGHTS_RW).unwrap();
        router.mkdir(root_cap, "secret").unwrap();
        router.write_file(root_cap, "secret/key.txt", b"top-secret").unwrap();
        router.mkdir(root_cap, "pub").unwrap();
        router.mkdir(root_cap, "pub/nested").unwrap();
        router.write_file(root_cap, "pub/nested/info.txt", b"public-data").unwrap();

        // Derive narrower read-only child cap rooted at /tmp/pub.
        let pub_ro = router
            .attenuate_dir_cap(root_cap, "pub", DirRights::READ | DirRights::LIST)
            .expect("attenuate pub_ro");
        // Further derive grandchild at /tmp/pub/nested with READ only.
        let nested_read = router
            .attenuate_dir_cap(pub_ro, "nested", DirRights::READ)
            .expect("attenuate nested_read");
        assert_eq!(router.active_dir_cap_count(), 3);

        // Grandchild can read info.txt, cannot list dir, cannot write.
        let (data, _) = router.read_chunk(nested_read, "info.txt", 0, 64).unwrap();
        assert_eq!(data, b"public-data");
        assert_eq!(router.list_dir(nested_read, ""), Err(errno::ERR_PERM));
        assert_eq!(
            router.write_file(nested_read, "info.txt", b"overwrite"),
            Err(errno::ERR_PERM)
        );

        // Rights escalation must be strictly rejected!
        assert_eq!(
            router.attenuate_dir_cap(pub_ro, "", DirRights::READ | DirRights::WRITE),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            router.attenuate_dir_cap(nested_read, "", DirRights::READ | DirRights::LIST),
            Err(errno::ERR_PERM)
        );

        // Path traversal / escape attacks must be strictly rejected on both attenuate and ops!
        for bad in [
            "..",
            "../secret/key.txt",
            "nested/../../secret/key.txt",
            "/tmp/secret/key.txt",
            "nested\\..\\..\\secret",
        ] {
            assert_eq!(
                router.attenuate_dir_cap(pub_ro, bad, DirRights::READ),
                Err(errno::ERR_PERM),
                "attenuate should reject {bad:?}"
            );
            assert_eq!(
                router.read_chunk(pub_ro, bad, 0, 64),
                Err(errno::ERR_PERM),
                "read_chunk should reject {bad:?}"
            );
        }
        assert_eq!(
            router.read_chunk(pub_ro, "info\0.txt", 0, 64),
            Err(errno::ERR_INVAL)
        );

        // Cascading REVOKE_DIR_CAP on `pub_ro` must revoke both `pub_ro` and `nested_read`
        // while keeping `root_cap` alive!
        let revoked_count = router.revoke_dir_cap(pub_ro).expect("revoke pub_ro");
        assert_eq!(revoked_count, 2);
        assert_eq!(router.active_dir_cap_count(), 1);
        assert_eq!(
            router.read_chunk(pub_ro, "nested/info.txt", 0, 64),
            Err(errno::ERR_BADCAP)
        );
        assert_eq!(
            router.read_chunk(nested_read, "info.txt", 0, 64),
            Err(errno::ERR_BADCAP)
        );
        // Double revoke returns ERR_BADCAP.
        assert_eq!(router.revoke_dir_cap(pub_ro), Err(errno::ERR_BADCAP));
        // Parent root_cap still works.
        let (sec, _) = router.read_chunk(root_cap, "secret/key.txt", 0, 64).unwrap();
        assert_eq!(sec, b"top-secret");
    }

    #[test]
    fn loopback_spsc_client_streaming_over_4kib_and_caps() {
        let mut client_sys_backing = RingBacking::new();
        let (client_sys_prod, _client_sys_cons) = client_sys_backing.split();
        let mut client_sys = SystemRing::new(client_sys_prod);

        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, _srv_sys_cons) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;

        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        let server_thread = thread::spawn(move || {
            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let bitmap = ActiveBitmap::new();
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId::INVALID, 1);
            let mut router = FsRouter::new();
            let mut opener = |spec: &MountSpec| -> Result<Box<dyn MountFs>, i64> {
                match spec.fs {
                    FsKind::TmpFs => Ok(Box::new(TmpFs::new())),
                    FsKind::Ext4 => {
                        let vol = Ext4Volume::format(MemBlockDevice::new(4096), "loopback-ext4")?;
                        Ok(Box::new(Ext4Mount::new(vol)))
                    }
                    FsKind::Fat32 => {
                        let vol = Fat32Volume::format(MemBlockDevice::new(2048), "LOOPFAT")?;
                        Ok(Box::new(vol))
                    }
                    FsKind::NineP => Err(errno::ERR_NOSYS),
                }
            };

            server.run_loop::<8, FsRouter>(
                &mut srv_sys,
                &bitmap,
                &mut router,
                |_st, _idx| {},
                |_st, _sys| {},
                FsRouter::prepare_sqe,
                |op| op == fs_op::SHUTDOWN,
                |st, srv, _sys, sqe, err| st.handle_sqe(srv, &sqe, err, true, &mut opener),
            );
        });

        let mut client = FsServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        // 1. Load declarative mounts.conf (mounting /tmp, /ext4, and skipping optional missing 9p).
        let conf = "\
mount /tmp  from=mem:8M  fs=tmpfs rights=rw
mount /ext4 from=blk0    fs=ext4  rights=rw
mount /host from=9p:host fs=9p    rights=rw optional=true
";
        let mounted = client
            .load_mounts_conf(&mut client_sys, conf)
            .expect("load_mounts_conf");
        assert_eq!(mounted, 2);

        let mounts = client.list_mounts(&mut client_sys).expect("list_mounts");
        assert_eq!(mounts.len(), 2);

        // 2. Mint root DirCap for /ext4 and derive a child DirCap for /ext4/assets.
        let ext4_root = client
            .mint_dir_cap(&mut client_sys, "/ext4", RIGHTS_RW)
            .expect("mint ext4 root");
        client
            .mkdir(&mut client_sys, ext4_root, "assets")
            .expect("mkdir assets");

        let assets_cap = client
            .attenuate_dir_cap(&mut client_sys, ext4_root, "assets", RIGHTS_RW)
            .expect("attenuate assets");

        // 3. Small single-shot WRITE_SMALL (< 3.5 KiB) roundtrip.
        client
            .write_file(&mut client_sys, assets_cap, "small.txt", b"hello cairn.fs.v1")
            .expect("write small");
        let small = client
            .read_file(&mut client_sys, assets_cap, "small.txt", 4096)
            .expect("read small");
        assert_eq!(small, b"hello cairn.fs.v1");

        // 4. Streaming >4 KiB WRITE_BEGIN/WRITE_CHUNK/WRITE_COMMIT & READ_CHUNK roundtrip (14 KiB).
        let big_payload: Vec<u8> = (0..14_336usize).map(|i| ((i * 29 + 11) % 251) as u8).collect();
        client
            .write_file(&mut client_sys, assets_cap, "bundle.bin", &big_payload)
            .expect("streaming write >4KiB");

        let st = client
            .stat(&mut client_sys, assets_cap, "bundle.bin")
            .expect("stat bundle");
        assert_eq!(st.size, big_payload.len() as u64);
        assert!(!st.is_dir);

        let fetched = client
            .read_file(&mut client_sys, assets_cap, "bundle.bin", 64 * 1024)
            .expect("streaming read >4KiB");
        assert_eq!(fetched, big_payload);

        // 5. Rename, list_dir, attenuate RO child, verify rejection, and cascade revoke.
        client
            .rename(&mut client_sys, assets_cap, "small.txt", "greeting.txt")
            .expect("rename");
        let entries = client
            .list_dir(&mut client_sys, assets_cap, "")
            .expect("list_dir");
        assert_eq!(entries.len(), 2);

        let ro_child = client
            .attenuate_dir_cap(&mut client_sys, assets_cap, "", RIGHTS_RO)
            .expect("attenuate ro child");
        assert_eq!(
            client.write_file(&mut client_sys, ro_child, "greeting.txt", b"nope"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.attenuate_dir_cap(&mut client_sys, ro_child, "", RIGHTS_RW),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.read_file(&mut client_sys, ro_child, "../outside", 64),
            Err(errno::ERR_PERM)
        );

        // Universal SVC_OP_DESCRIBE reports mounts and active DirCap count.
        let mut desc_buf = [0u8; 512];
        let dlen = client
            .describe(&mut client_sys, &mut desc_buf)
            .expect("describe");
        let desc = core::str::from_utf8(&desc_buf[..dlen]).unwrap();
        assert!(desc.contains("fs-svc"));
        assert!(desc.contains(FS_SVC_PROTOCOL));
        assert!(desc.contains("/ext4"));
        assert!(desc.contains("dir_caps : 3"));

        // Cascade revoke `assets_cap` revokes both `assets_cap` and `ro_child`.
        let revoked = client
            .revoke_dir_cap(&mut client_sys, assets_cap)
            .expect("revoke assets_cap");
        assert_eq!(revoked, 2);
        assert_eq!(
            client.stat(&mut client_sys, ro_child, "greeting.txt"),
            Err(errno::ERR_BADCAP)
        );

        // Mount + umount dynamic tmpfs via MOUNT / UMOUNT opcodes.
        client
            .mount(
                &mut client_sys,
                &MountSpec {
                    mount_point: String::from("/scratch"),
                    source: String::from("mem:2M"),
                    fs: FsKind::TmpFs,
                    rights: RIGHTS_RW,
                    optional: false,
                },
            )
            .expect("dynamic mount");
        client
            .umount(&mut client_sys, "/scratch")
            .expect("dynamic umount");

        client.sync(&mut client_sys, 0).expect("sync all");
        client.shutdown_service(&mut client_sys).expect("shutdown");
        server_thread.join().expect("server thread panicked");
    }

    #[test]
    fn non_admin_gating_umount_revocation_and_midstream_revoke() {
        let mut router = FsRouter::new();
        router
            .mount_fs(
                MountSpec {
                    mount_point: String::from("/tmp"),
                    source: String::from("mem:4M"),
                    fs: FsKind::TmpFs,
                    rights: RIGHTS_RW,
                    optional: false,
                },
                Box::new(TmpFs::new()),
            )
            .unwrap();
        let root_cap = router.mint_dir_cap("/tmp", RIGHTS_RW).unwrap();
        let child_cap = router.attenuate_dir_cap(root_cap, "", RIGHTS_RW).unwrap();

        // Mid-stream revocation cancels staged writes cleanly.
        let stage = router.write_begin(child_cap, "partial.bin", 16).unwrap();
        assert_eq!(router.write_chunk(stage, 0, b"12345678"), Ok(8));
        // Wrong offset rejected.
        assert_eq!(router.write_chunk(stage, 0, b"xxxx"), Err(errno::ERR_INVAL));
        // Revoking parent cascades to child_cap and purges its staged write.
        assert_eq!(router.revoke_dir_cap(root_cap), Ok(2));
        assert_eq!(
            router.write_chunk(stage, 8, b"abcdefgh"),
            Err(errno::ERR_INVAL)
        );
        assert_eq!(router.write_commit(stage), Err(errno::ERR_INVAL));
        assert_eq!(router.active_dir_cap_count(), 0);

        // UMOUNT revokes capabilities rooted under the unmounted prefix.
        let new_cap = router.mint_dir_cap("/tmp", RIGHTS_RW).unwrap();
        let _nested = router.attenuate_dir_cap(new_cap, "", RIGHTS_RO).unwrap();
        assert_eq!(router.active_dir_cap_count(), 2);
        let _ = router.umount("/tmp").expect("umount /tmp");
        assert_eq!(router.active_dir_cap_count(), 0);
        assert_eq!(router.stat(new_cap, ""), Err(errno::ERR_BADCAP));

        // Non-admin RPC client is blocked from MOUNT, UMOUNT, LOAD_MOUNTS_CONF,
        // MINT_DIR_CAP, SYNC(0), and SHUTDOWN, while allowed ATTENUATE_DIR_CAP & I/O.
        let mut client_sys_backing = RingBacking::new();
        let (client_sys_prod, _) = client_sys_backing.split();
        let mut client_sys = SystemRing::new(client_sys_prod);

        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, _) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();
        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        let (cap_tx, cap_rx) = std::sync::mpsc::channel();
        let server_thread = thread::spawn(move || {
            let mut non_admin_router = FsRouter::new();
            non_admin_router
                .mount_fs(
                    MountSpec {
                        mount_point: String::from("/tmp"),
                        source: String::from("mem:2M"),
                        fs: FsKind::TmpFs,
                        rights: RIGHTS_RW,
                        optional: false,
                    },
                    Box::new(TmpFs::new()),
                )
                .unwrap();
            let pre_minted = non_admin_router.mint_dir_cap("/tmp", RIGHTS_RW).unwrap();
            cap_tx.send(pre_minted).unwrap();

            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId::INVALID, 1);
            let mut opener = |_spec: &MountSpec| -> Result<Box<dyn MountFs>, i64> {
                Ok(Box::new(TmpFs::new()))
            };
            let mut reqs = 0usize;
            while reqs < 8 {
                let (batch, n) = server.poll_batch::<4>(|_| false, FsRouter::prepare_sqe);
                for &(sqe, err) in &batch[..n] {
                    let act =
                        non_admin_router.handle_sqe(&mut server, &sqe, err, false, &mut opener);
                    let cqe = match act {
                        ServerAction::Reply(c) | ServerAction::Shutdown(c) => c,
                    };
                    server.push_cqe_retry(cqe);
                    reqs += 1;
                }
                if n > 0 {
                    server.commit_and_notify(&mut srv_sys);
                } else {
                    thread::yield_now();
                }
            }
        });
        let pre_minted = cap_rx.recv().unwrap();

        let mut client = FsServiceClient::new(peer_prod, client_slab, CapId::INVALID);
        assert_eq!(
            client.mint_dir_cap(&mut client_sys, "/tmp", RIGHTS_RO),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.mount(
                &mut client_sys,
                &MountSpec {
                    mount_point: String::from("/x"),
                    source: String::from("mem:1M"),
                    fs: FsKind::TmpFs,
                    rights: RIGHTS_RW,
                    optional: false,
                },
            ),
            Err(errno::ERR_PERM)
        );
        assert_eq!(client.umount(&mut client_sys, "/tmp"), Err(errno::ERR_PERM));
        assert_eq!(
            client.load_mounts_conf(&mut client_sys, "mount /x from=mem:1M fs=tmpfs"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(client.sync(&mut client_sys, 0), Err(errno::ERR_PERM));
        assert_eq!(client.shutdown_service(&mut client_sys), Err(errno::ERR_PERM));

        // Holder CAN attenuate and use its existing DirCap.
        let ro = client
            .attenuate_dir_cap(&mut client_sys, pre_minted, "", RIGHTS_RO)
            .expect("non-admin attenuate");
        assert!(client.list_dir(&mut client_sys, ro, "").is_ok());

        server_thread.join().expect("non-admin server thread panicked");
    }
}
