//! Wire opcodes, summary records, and encode/decode helpers for `cairn.proc.v1`.

use core::mem::size_of;

use crate::wire::{WireReader, WireWriter};

/// Wire opcodes for the Cairn standalone program protocol (`cairn.proc.v1`).
pub mod proc_op {
    /// Write `sqe.len` bytes from slab slot 0 to supervisor stdout.
    ///
    /// Completion: `Cqe::slab(ud, written_bytes, 0, slab_slot, slab_gen, 0, 0)`.
    pub const WRITE_STDOUT: u16 = 1;

    /// Non-blocking read of up to `sqe.len` bytes from supervisor stdin into slab slot 0.
    ///
    /// Completion: `Cqe::slab(ud, read_bytes, 0, slab_slot, slab_gen, 0, 0)` (`0` if empty).
    pub const READ_STDIN: u16 = 2;

    /// Read a named `cairn-store` object: name in slab slot 0 (`len = name_len`),
    /// `args[0] = dst_slot_idx` (`1`), `args[1] = dst_max_len`.
    ///
    /// Host writes object bytes into `dst_slot_idx` and replies
    /// `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, dst_slot_idx, 0)`.
    pub const STORE_GET: u16 = 3;

    /// Write or create a named `cairn-store` object: name in slab slot 0 (`len = name_len`),
    /// payload in slab slot 1 (`args[0] = 1`, `args[1] = payload_len`).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or negative errno).
    pub const STORE_PUT: u16 = 4;

    /// Read a `/ext4/...` or `/boot/...` file: path in slab slot 0 (`len = path_len`),
    /// `args[0] = dst_slot_idx` (`1`), `args[1] = dst_max_len`.
    ///
    /// Host writes file bytes into `dst_slot_idx` and replies
    /// `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, dst_slot_idx, 0)`.
    pub const FS_READ: u16 = 5;

    /// Write a `/ext4/...` file: path in slab slot 0 (`len = path_len`),
    /// payload in slab slot 1 (`args[0] = 1`, `args[1] = payload_len`).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or negative errno).
    pub const FS_WRITE: u16 = 6;

    /// Clean program exit with `args[0] = exit_code as u64`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const EXIT: u16 = 7;

    /// Query active supervisor-tracked domains (requires `TrustTier::System` authority).
    ///
    /// `args[0] = dst_slot_idx` (`1`), `args[1] = dst_max_len`.
    /// Supervisor writes packed [`super::ProcDomainRecord`] entries into `dst_slot_idx` and
    /// replies `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, dst_slot_idx, 0)`.
    pub const LIST_DOMAINS: u16 = 8;

    /// Revoke a supervisor-tracked domain capability (`args[0] = cap_id.raw() as u64`).
    ///
    /// Supervisor verifies caller authority (`TrustTier::System`), revokes the domain cap,
    /// and replies `Cqe::simple(ud, torn_down_nodes, 0)` (or negative errno).
    pub const REVOKE_DOMAIN: u16 = 9;

    /// Resolve a hostname to an IPv4 address (`hostname` UTF-8 in slab slot 0, `len = name_len`).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` with `aux32 = u32::from_be_bytes(ipv4)`.
    pub const NET_DNS_RESOLVE: u16 = 10;

    /// Open a TCP connection (`args[0] = u32::from_be_bytes(ip) as u64`, `args[1] = port`).
    ///
    /// Completion: `Cqe::simple(ud, conn_id as i64, 0)` (or negative errno).
    pub const NET_TCP_CONNECT: u16 = 11;

    /// Bind a TCP listener on `args[0] = port`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or negative errno).
    pub const NET_TCP_LISTEN: u16 = 12;

    /// Accept one incoming TCP connection on `args[0] = port` (`args[1] = max_polls`).
    ///
    /// Completion: `result = conn_id` (`>= 0`, or `ERR_AGAIN`), `aux32 = peer_ip_be`, `aux64 = peer_port`.
    pub const NET_TCP_ACCEPT: u16 = 13;

    /// Send payload bytes from slab slot 0 (`len = byte_len`) on `args[0] = conn_id`.
    ///
    /// Completion: `Cqe::simple(ud, sent_bytes, 0)` (or negative errno).
    pub const NET_TCP_SEND: u16 = 14;

    /// Receive up to `args[1] = max_len` bytes into `args[0] = dst_slot_idx (1)` on `args[2] = conn_id`.
    ///
    /// Completion: `Cqe::slab(ud, read_bytes, 0, slab_slot, slab_gen, dst_slot_idx, 0)` (`0` on EOF).
    pub const NET_TCP_RECV: u16 = 15;

    /// Close TCP connection `args[0] = conn_id`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const NET_TCP_CLOSE: u16 = 16;

    /// Send a UDP datagram from slab slot 0 (`len = byte_len`):
    /// `args[0] = dst_ip_be`, `args[1] = dst_port`, `args[2] = src_port`.
    ///
    /// Completion: `Cqe::simple(ud, sent_bytes, 0)`.
    pub const NET_UDP_SEND: u16 = 17;

    /// Receive a UDP datagram on `args[2] = local_port` into `args[0] = dst_slot_idx (1)` (`args[1] = max_len`).
    ///
    /// Completion: `Cqe::slab(ud, payload_len, 0, slab_slot, slab_gen, dst_slot_idx, src_ip_be)`
    /// with `aux64 = src_port` (or `ERR_AGAIN` if no packet pending).
    pub const NET_UDP_RECV: u16 = 18;

    /// Query `cairn-store` objects matching an optional `"key=value"` filter (or empty for all).
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `filter: str16` (see [`super::encode_store_query_req`]).
    /// - `args[0] = PROC_DATA_SLOT_IDX (1)`, `args[1] = dst_max_len`.
    /// - Response in `PROC_DATA_SLOT_IDX` (slot 1): `count: u16`, followed by `count` records
    ///   encoded via [`super::encode_store_obj_summary`].
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, PROC_DATA_SLOT_IDX, 0)`.
    pub const STORE_QUERY: u16 = 19;

    /// Set (`Some(value)`) or remove (`None`) a metadata tag on a named `cairn-store` object.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `(name: str16, key: str16, value: opt_str16)`
    ///   (see [`super::encode_store_tag_req`]).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or negative errno).
    pub const STORE_TAG: u16 = 20;

    /// Permanently seal a named `cairn-store` object immutable.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `name: str16` (see [`super::encode_store_name_req`]).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or negative errno).
    pub const STORE_SEAL: u16 = 21;

    /// Delete an unsealed named `cairn-store` object.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `name: str16` (see [`super::encode_store_name_req`]).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or negative errno).
    pub const STORE_DELETE: u16 = 22;

    /// Create an O(1) CoW `cairn-store` snapshot with `label`.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `label: str16` (see [`super::encode_store_name_req`]).
    ///
    /// Completion: `Cqe::simple(ud, snap_id as i64, 0)` (or negative errno).
    pub const STORE_SNAP_CREATE: u16 = 23;

    /// List all `cairn-store` snapshots into `PROC_DATA_SLOT_IDX` (slot 1).
    ///
    /// - `args[0] = PROC_DATA_SLOT_IDX (1)`, `args[1] = dst_max_len`.
    /// - Response in `PROC_DATA_SLOT_IDX` (slot 1): `count: u16`, followed by `count` records
    ///   encoded via [`super::encode_store_snap_summary`].
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, PROC_DATA_SLOT_IDX, 0)`.
    pub const STORE_SNAP_LIST: u16 = 24;

    /// Atomically roll back `cairn-store` to the named snapshot `label`.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `label: str16` (see [`super::encode_store_name_req`]).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or negative errno).
    pub const STORE_ROLLBACK: u16 = 25;

    /// List directory entries at `path`.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `path: str16` (see [`super::encode_fs_path_req`]).
    /// - `args[0] = PROC_DATA_SLOT_IDX (1)`, `args[1] = dst_max_len`.
    /// - Response in `PROC_DATA_SLOT_IDX` (slot 1): `count: u16`, followed by `count` records
    ///   encoded via [`super::encode_fs_dir_entry`].
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, PROC_DATA_SLOT_IDX, 0)`.
    pub const FS_LIST_DIR: u16 = 26;

    /// Create a directory at `path`.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `path: str16` (see [`super::encode_fs_path_req`]).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or negative errno).
    pub const FS_MKDIR: u16 = 27;

    /// Remove a file or empty directory at `path`.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `path: str16` (see [`super::encode_fs_path_req`]).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or negative errno).
    pub const FS_REMOVE: u16 = 28;

    /// Query file/directory metadata for `path`.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `path: str16` (see [`super::encode_fs_path_req`]).
    /// - `args[0] = PROC_DATA_SLOT_IDX (1)`, `args[1] = dst_max_len`.
    /// - Response in `PROC_DATA_SLOT_IDX` (slot 1): `(exists: bool, is_dir: bool, size: u64)`
    ///   encoded via [`super::encode_fs_stat_resp`].
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, PROC_DATA_SLOT_IDX, 0)`.
    pub const FS_STAT: u16 = 29;

    /// Spawn a child program from `initrd` or `cairn-store`, capturing stdout into slot 1.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `(name: str16, argc: u16, args: [str16],
    ///   env_count: u16, env: [(str16, str16)])` (see [`super::encode_proc_spawn_req`]).
    /// - `args[0] = PROC_DATA_SLOT_IDX (1)`, `args[1] = dst_max_len`.
    /// - Response: captured stdout bytes in `PROC_DATA_SLOT_IDX` (slot 1).
    ///
    /// Completion: `Cqe::slab(ud, stdout_len, 0, slab_slot, slab_gen, PROC_DATA_SLOT_IDX, exit_code as u32)`.
    pub const PROC_SPAWN: u16 = 30;

    /// Open an additional direct 32 KiB `net-svc` SPSC client channel mapped into the calling
    /// child domain at `args[0] = target_va` (for lock-free per-VCore worker networking).
    ///
    /// Completion: `Cqe { result: child_db_cap, aux32: slab_slot | (slab_gen << 16), aux64: (slot_size << 32) | ring_len }`.
    pub const NET_OPEN_CHANNEL: u16 = 31;

    /// Deliver a typed lifecycle event to a supervisor-tracked domain (requires `TrustTier::System`).
    ///
    /// `args[0] = target_cap_id.raw() as u64`, `args[1] = event_bit as u64`,
    /// `args[2] = grace_ms as u64`, `args[3] = arg`.
    ///
    /// Completion: `Cqe::simple(ud, seq as i64, 0)` (or negative errno such as `ERR_PERM`,
    /// `ERR_BADCAP`, `ERR_INVAL`, or `ERR_NOSYS` if the target has no lifecycle mailbox).
    pub const LIFECYCLE_POST: u16 = 32;

    /// Trigger the `CAIRN TOPPLED` fatal diagnostic screen test (requires `TrustTier::System` SAK).
    ///
    /// `args[0] = mode` (`0` = Ring-0 `OP_DEBUG_TOPPLE`, `1` = root supervisor `init` panic).
    pub const DEBUG_TOPPLE: u16 = 33;

    /// Spawn a concurrent isolated child domain paired with a direct zero-copy SPSC IPC ring
    /// (`BufferSlab` + `Doorbell`), mapping the producer side into the caller at `args[0]`.
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `(name: str16, argc: u16, args: [str16],
    ///   env_count: u16, env: [(str16, str16)])` (see [`super::encode_proc_spawn_req`]).
    /// - `args[0] = parent_ring_va` (page-aligned VA in caller where producer ring + slab are mapped).
    /// - `args[1] = PROC_DATA_SLOT_IDX (1)` (destination slab slot for [`super::ProcSpawnIpcReply`]).
    /// - `args[2] = flags` (`0` = default).
    ///
    /// Completion: `Cqe::slab(ud, reply_len, 0, slab_slot, slab_gen, PROC_DATA_SLOT_IDX, child_handle)`.
    pub const PROC_SPAWN_IPC: u16 = 34;

    /// Wait for (or terminate) a concurrent IPC child domain created by [`PROC_SPAWN_IPC`].
    ///
    /// - `args[0] = child_handle` (`1..=4`).
    /// - `args[1] = flags` (`bit 0 = KILL`, `bit 1 = NONBLOCK`).
    ///
    /// Completion: `Cqe::simple(ud, exit_code_or_errno, aux32 = faulted_bit)`.
    pub const PROC_WAIT_IPC: u16 = 35;

    /// Submit a capability/attestation request to `init`'s SAK Inbox (non-blocking).
    ///
    /// - Request in `PROC_REQ_SLOT_IDX` (slot 0): `(target: str16, reason: str16, sha256: [u8; 32])`
    ///   encoded via [`crate::perm::encode_perm_req`].
    /// - `args[0] = cap_kind` (`perm_cap::*`), `args[1] = scope` (`perm_scope::ONCE | THIS_RUN`).
    ///
    /// Completion: `Cqe { result: req_id as i64, aux32: perm_state as u32, aux64: 0 }`
    /// (or negative errno such as `ERR_AGAIN` during deny cooldown / `ERR_BUSY` if inbox full).
    pub const PERM_REQUEST: u16 = 36;

    /// Poll decision status for an in-flight SAK Inbox request (`args[0] = req_id`).
    ///
    /// Completion: `Cqe { result: perm_state as i64, aux32: scope as u32, aux64: receipt_id }`.
    pub const PERM_POLL: u16 = 37;

    /// List pending SAK Inbox capability requests (requires `TrustTier::System` + `SYS_INSPECT`).
    ///
    /// - `args[0] = PROC_DATA_SLOT_IDX (1)`, `args[1] = dst_max_len`.
    /// - Response in `PROC_DATA_SLOT_IDX` (slot 1): `count: u16`, followed by `count` records
    ///   encoded via [`super::encode_sak_inbox_entry`].
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, PROC_DATA_SLOT_IDX, 0)`
    /// (or `ERR_PERM` for non-System callers).
    pub const SAK_INBOX_LIST: u16 = 38;

    /// Approve or deny a pending SAK Inbox capability request (requires `TrustTier::System` + `SYS_INSPECT`).
    ///
    /// - `args[0] = req_id`, `args[1] = approve` (`1` = approve, `0` = deny),
    ///   `args[2] = scope` (`perm_scope::ONCE | THIS_RUN`, or `0` for default/deny).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or negative errno such as `ERR_PERM` / `ERR_INVAL`).
    pub const SAK_INBOX_DECIDE: u16 = 39;

    /// Request a clean OS shutdown with exit code `args[0]` (requires `TrustTier::System` + `SYS_INSPECT`).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` (or `ERR_PERM` for unprivileged callers).
    pub const SHUTDOWN: u16 = 40;
}

/// Default virtual address for a direct parent<->child SPSC IPC ring + 16-slot `BufferSlab`.
pub const IPC_CHANNEL_DEFAULT_VA: u64 = 0x0000_0000_0D80_0000;

/// [`proc_op::PROC_WAIT_IPC`] flag: revoke/kill the child domain immediately before reaping.
pub const PROC_WAIT_FLAG_KILL: u64 = 1 << 0;

/// [`proc_op::PROC_WAIT_IPC`] flag: return `ERR_AGAIN` immediately if the child is still running.
pub const PROC_WAIT_FLAG_NONBLOCK: u64 = 1 << 1;

/// Fixed-size wire reply written into `PROC_DATA_SLOT_IDX` by [`proc_op::PROC_SPAWN_IPC`].
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcSpawnIpcReply {
    pub child_handle: u32,
    pub child_domain_id: u32,
    pub parent_db_cap: u32,
    pub ring_len: u32,
    pub slot_size: u32,
    pub slab_slot: u16,
    pub slab_gen: u16,
}

impl ProcSpawnIpcReply {
    /// Wire size of [`ProcSpawnIpcReply`] in bytes (`24`).
    pub const WIRE_LEN: usize = 24;

    /// Encodes this reply into `dst` (little-endian).
    pub fn encode(&self, dst: &mut [u8]) -> Option<usize> {
        let mut w = WireWriter::new(dst);
        if !w.write_u32(self.child_handle)
            || !w.write_u32(self.child_domain_id)
            || !w.write_u32(self.parent_db_cap)
            || !w.write_u32(self.ring_len)
            || !w.write_u32(self.slot_size)
            || !w.write_u16(self.slab_slot)
            || !w.write_u16(self.slab_gen)
        {
            return None;
        }
        Some(w.finish())
    }

    /// Decodes a [`ProcSpawnIpcReply`] from `src`.
    pub fn decode(src: &[u8]) -> Option<Self> {
        let mut r = WireReader::new(src);
        Some(Self {
            child_handle: r.read_u32()?,
            child_domain_id: r.read_u32()?,
            parent_db_cap: r.read_u32()?,
            ring_len: r.read_u32()?,
            slot_size: r.read_u32()?,
            slab_slot: r.read_u16()?,
            slab_gen: r.read_u16()?,
        })
    }
}

/// Borrowed summary header for one [`proc_op::STORE_QUERY`] object record.
///
/// Immediately followed on the wire by `tag_count` `(key: str16, value: str16)` pairs
/// decoded with [`decode_store_tag_pair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreObjSummary<'a> {
    pub id: u64,
    pub name: &'a str,
    pub size: u64,
    pub sealed: bool,
    pub tag_count: u16,
}

/// Borrowed summary record for one [`proc_op::STORE_SNAP_LIST`] snapshot entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreSnapSummary<'a> {
    pub id: u64,
    pub name: &'a str,
    pub object_count: u64,
}

/// Encodes a [`proc_op::STORE_QUERY`] request (`filter: str16`, empty string for all) into `dst`.
pub fn encode_store_query_req(dst: &mut [u8], filter: Option<&str>) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    let s = filter.unwrap_or("");
    if !w.write_str16(s) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`proc_op::STORE_QUERY`] request from `src`, returning `Ok(None)` when empty.
pub fn decode_store_query_req(src: &[u8]) -> Option<Option<&str>> {
    let mut r = WireReader::new(src);
    let s = r.read_str16()?;
    if s.is_empty() {
        Some(None)
    } else {
        Some(Some(s))
    }
}

/// Encodes one [`proc_op::STORE_QUERY`] object summary record into `w`, rewinding cleanly on overflow.
///
/// Wire layout: `(id: u64, name: str16, size: u64, sealed: u8, tags: kv_list)`.
pub fn encode_store_obj_summary(
    w: &mut WireWriter<'_>,
    id: u64,
    name: &str,
    size: u64,
    sealed: bool,
    tags: &[(&str, &str)],
) -> bool {
    let mark = w.checkpoint();
    if !w.write_u64(id)
        || !w.write_str16(name)
        || !w.write_u64(size)
        || !w.write_bool(sealed)
        || !w.write_kv_list(tags)
    {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes the header of one [`proc_op::STORE_QUERY`] object summary record from `r`.
///
/// Call [`decode_store_tag_pair`] `summary.tag_count` times immediately afterwards to consume
/// the object's tags before decoding the next summary record.
pub fn decode_store_obj_summary<'a>(r: &mut WireReader<'a>) -> Option<StoreObjSummary<'a>> {
    let id = r.read_u64()?;
    let name = r.read_str16()?;
    let size = r.read_u64()?;
    let sealed = r.read_bool()?;
    let tag_count = r.read_u16()?;
    Some(StoreObjSummary {
        id,
        name,
        size,
        sealed,
        tag_count,
    })
}

/// Decodes one `(key, value)` tag pair following a [`StoreObjSummary`] in `r`.
#[inline]
pub fn decode_store_tag_pair<'a>(r: &mut WireReader<'a>) -> Option<(&'a str, &'a str)> {
    let k = r.read_str16()?;
    let v = r.read_str16()?;
    Some((k, v))
}

/// Encodes a [`proc_op::STORE_TAG`] request `(name: str16, key: str16, value: opt_str16)` into `dst`.
///
/// Rejects empty `name` or empty `key`.
pub fn encode_store_tag_req(
    dst: &mut [u8],
    name: &str,
    key: &str,
    value: Option<&str>,
) -> Option<usize> {
    if name.is_empty() || key.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(name) || !w.write_str16(key) || !w.write_opt_str16(value) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`proc_op::STORE_TAG`] request `(name, key, value)` from `src`.
pub fn decode_store_tag_req(src: &[u8]) -> Option<(&str, &str, Option<&str>)> {
    let mut r = WireReader::new(src);
    let name = r.read_str16()?;
    let key = r.read_str16()?;
    if name.is_empty() || key.is_empty() {
        return None;
    }
    let value = r.read_opt_str16()?;
    Some((name, key, value))
}

/// Encodes a single-name `cairn-store` request (`STORE_SEAL`, `STORE_DELETE`,
/// `STORE_SNAP_CREATE`, `STORE_ROLLBACK`) into `dst` as `name: str16`.
///
/// Rejects an empty `name`.
pub fn encode_store_name_req(dst: &mut [u8], name: &str) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(name) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a single-name `cairn-store` request from `src`, rejecting empty names.
pub fn decode_store_name_req(src: &[u8]) -> Option<&str> {
    let mut r = WireReader::new(src);
    let name = r.read_str16()?;
    if name.is_empty() { None } else { Some(name) }
}

/// Encodes one [`proc_op::STORE_SNAP_LIST`] snapshot summary record into `w`, rewinding on overflow.
///
/// Wire layout: `(id: u64, name: str16, object_count: u64)`.
pub fn encode_store_snap_summary(
    w: &mut WireWriter<'_>,
    id: u64,
    name: &str,
    object_count: u64,
) -> bool {
    let mark = w.checkpoint();
    if !w.write_u64(id) || !w.write_str16(name) || !w.write_u64(object_count) {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes one [`proc_op::STORE_SNAP_LIST`] snapshot summary record from `r`.
pub fn decode_store_snap_summary<'a>(r: &mut WireReader<'a>) -> Option<StoreSnapSummary<'a>> {
    let id = r.read_u64()?;
    let name = r.read_str16()?;
    let object_count = r.read_u64()?;
    Some(StoreSnapSummary {
        id,
        name,
        object_count,
    })
}

/// Borrowed directory entry summary for [`proc_op::FS_LIST_DIR`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsDirEntrySummary<'a> {
    pub name: &'a str,
    pub is_dir: bool,
    pub size: u64,
}

/// File or directory metadata returned by [`proc_op::FS_STAT`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsStatSummary {
    pub exists: bool,
    pub is_dir: bool,
    pub size: u64,
}

/// Encoded byte length of [`FsStatSummary`] on the wire (`exists: u8 + is_dir: u8 + size: u64`).
pub const FS_STAT_WIRE_LEN: usize = 10;

/// Encodes a filesystem path request (`FS_LIST_DIR`, `FS_MKDIR`, `FS_REMOVE`, `FS_STAT`) into `dst`.
///
/// Rejects an empty `path`.
pub fn encode_fs_path_req(dst: &mut [u8], path: &str) -> Option<usize> {
    if path.is_empty() {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_str16(path) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a filesystem path request from `src`, rejecting empty paths.
pub fn decode_fs_path_req(src: &[u8]) -> Option<&str> {
    let mut r = WireReader::new(src);
    let path = r.read_str16()?;
    if path.is_empty() { None } else { Some(path) }
}

/// Encodes one [`proc_op::FS_LIST_DIR`] directory entry into `w`, rewinding cleanly on overflow.
///
/// Wire layout: `(name: str16, is_dir: bool, size: u64)`.
pub fn encode_fs_dir_entry(w: &mut WireWriter<'_>, name: &str, is_dir: bool, size: u64) -> bool {
    let mark = w.checkpoint();
    if !w.write_str16(name) || !w.write_bool(is_dir) || !w.write_u64(size) {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes one [`proc_op::FS_LIST_DIR`] directory entry from `r`.
pub fn decode_fs_dir_entry<'a>(r: &mut WireReader<'a>) -> Option<FsDirEntrySummary<'a>> {
    let name = r.read_str16()?;
    let is_dir = r.read_bool()?;
    let size = r.read_u64()?;
    Some(FsDirEntrySummary { name, is_dir, size })
}

/// Encodes a [`proc_op::FS_STAT`] response `(exists: bool, is_dir: bool, size: u64)` into `dst`.
pub fn encode_fs_stat_resp(dst: &mut [u8], stat: FsStatSummary) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_bool(stat.exists) || !w.write_bool(stat.is_dir) || !w.write_u64(stat.size) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`proc_op::FS_STAT`] response from `src`.
pub fn decode_fs_stat_resp(src: &[u8]) -> Option<FsStatSummary> {
    let mut r = WireReader::new(src);
    let exists = r.read_bool()?;
    let is_dir = r.read_bool()?;
    let size = r.read_u64()?;
    Some(FsStatSummary {
        exists,
        is_dir,
        size,
    })
}

/// Encodes a [`proc_op::PROC_SPAWN`] request into `dst`.
///
/// Wire layout: `(name: str16, argc: u16, args: [str16; argc], env_count: u16, env: [(str16, str16); env_count])`.
/// Rejects an empty `name`, an empty environment key, or buffer overflow.
pub fn encode_proc_spawn_req(
    dst: &mut [u8],
    name: &str,
    args: &[&str],
    env: &[(&str, &str)],
) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    let argc = u16::try_from(args.len()).ok()?;
    let env_count = u16::try_from(env.len()).ok()?;
    let mut w = WireWriter::new(dst);
    if !w.write_str16(name) || !w.write_u16(argc) {
        return None;
    }
    for arg in args {
        if !w.write_str16(arg) {
            return None;
        }
    }
    if !w.write_u16(env_count) {
        return None;
    }
    for &(k, v) in env {
        if k.is_empty() || !w.write_str16(k) || !w.write_str16(v) {
            return None;
        }
    }
    Some(w.finish())
}

/// Decodes the `(name, argc)` header of a [`proc_op::PROC_SPAWN`] request from `r`.
///
/// Immediately afterwards, call [`decode_proc_spawn_arg`] `argc` times, then
/// [`decode_proc_spawn_env_count`] and [`decode_proc_spawn_env_pair`] `env_count` times.
pub fn decode_proc_spawn_header<'a>(r: &mut WireReader<'a>) -> Option<(&'a str, u16)> {
    let name = r.read_str16()?;
    if name.is_empty() {
        return None;
    }
    let argc = r.read_u16()?;
    Some((name, argc))
}

/// Decodes one argument string from a [`proc_op::PROC_SPAWN`] request in `r`.
#[inline]
pub fn decode_proc_spawn_arg<'a>(r: &mut WireReader<'a>) -> Option<&'a str> {
    r.read_str16()
}

/// Decodes the environment variable count from a [`proc_op::PROC_SPAWN`] request in `r`.
#[inline]
pub fn decode_proc_spawn_env_count(r: &mut WireReader<'_>) -> Option<u16> {
    r.read_u16()
}

/// Decodes one `(key, value)` environment pair from a [`proc_op::PROC_SPAWN`] request in `r`.
pub fn decode_proc_spawn_env_pair<'a>(r: &mut WireReader<'a>) -> Option<(&'a str, &'a str)> {
    let k = r.read_str16()?;
    if k.is_empty() {
        return None;
    }
    let v = r.read_str16()?;
    Some((k, v))
}

/// Fixed-size wire record returned by [`proc_op::LIST_DOMAINS`] (96 bytes, zero padding).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcDomainRecord {
    pub cap_id: u32,
    pub domain_id: u32,
    pub trust_tier: u8,
    pub state: u8,
    pub tap_active: u8,
    pub alias_len: u8,
    pub _pad: u32,
    pub ring_enters: u64,
    pub sqes_processed: u64,
    pub faults_inline: u64,
    pub faults_pager: u64,
    pub quota_used: u64,
    pub quota_limit: u64,
    pub alias: [u8; 32],
}

impl Default for ProcDomainRecord {
    fn default() -> Self {
        Self {
            cap_id: 0,
            domain_id: 0,
            trust_tier: 0,
            state: 0,
            tap_active: 0,
            alias_len: 0,
            _pad: 0,
            ring_enters: 0,
            sqes_processed: 0,
            faults_inline: 0,
            faults_pager: 0,
            quota_used: 0,
            quota_limit: 0,
            alias: [0u8; 32],
        }
    }
}

impl ProcDomainRecord {
    pub const SIZE: usize = size_of::<Self>();

    /// Copy `alias_str` (truncated cleanly on UTF-8 boundary to 32 bytes) into `self.alias`.
    pub fn set_alias(&mut self, alias_str: &str) {
        let mut len = alias_str.len().min(self.alias.len());
        while len > 0 && !alias_str.is_char_boundary(len) {
            len -= 1;
        }
        self.alias.fill(0);
        self.alias[..len].copy_from_slice(&alias_str.as_bytes()[..len]);
        self.alias_len = len as u8;
    }

    /// Borrow the UTF-8 alias slice stored in this record.
    pub fn alias_str(&self) -> &str {
        let len = (self.alias_len as usize).min(self.alias.len());
        core::str::from_utf8(&self.alias[..len]).unwrap_or("")
    }

    /// Serialize this record into `dst` (must be at least [`Self::SIZE`] bytes).
    pub fn write_bytes(&self, dst: &mut [u8]) -> bool {
        if dst.len() < Self::SIZE {
            return false;
        }
        // SAFETY: `ProcDomainRecord` is `#[repr(C)]` with 0 uninitialized padding bytes (verified below).
        unsafe {
            core::ptr::copy_nonoverlapping(
                (self as *const Self).cast::<u8>(),
                dst.as_mut_ptr(),
                Self::SIZE,
            );
        }
        true
    }

    /// Deserialize a record from `src` (must be at least [`Self::SIZE`] bytes).
    pub fn from_bytes(src: &[u8]) -> Option<Self> {
        if src.len() < Self::SIZE {
            return None;
        }
        let mut out = Self::default();
        // SAFETY: `ProcDomainRecord` is plain-old-data `#[repr(C)]`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                (&mut out as *mut Self).cast::<u8>(),
                Self::SIZE,
            );
        }
        Some(out)
    }
}

const _: () = assert!(size_of::<ProcDomainRecord>() == 96);

/// Borrowed wire record for one pending entry returned by [`proc_op::SAK_INBOX_LIST`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SakInboxEntrySummary<'a> {
    pub req_id: u64,
    pub dom_id: u32,
    pub prog_name: &'a str,
    pub cap_kind: u16,
    pub scope: u8,
    pub target: &'a str,
    pub reason: &'a str,
}

/// Encodes one [`proc_op::SAK_INBOX_LIST`] pending request record into `w`, rewinding cleanly on overflow.
///
/// Wire layout: `(req_id: u64, dom_id: u32, prog_name: str16, cap_kind: u16, scope: u8, target: str16, reason: str16)`.
#[allow(clippy::too_many_arguments)]
pub fn encode_sak_inbox_entry(
    w: &mut WireWriter<'_>,
    req_id: u64,
    dom_id: u32,
    prog_name: &str,
    cap_kind: u16,
    scope: u8,
    target: &str,
    reason: &str,
) -> bool {
    let mark = w.checkpoint();
    if !w.write_u64(req_id)
        || !w.write_u32(dom_id)
        || !w.write_str16(prog_name)
        || !w.write_u16(cap_kind)
        || !w.write_u8(scope)
        || !w.write_str16(target)
        || !w.write_str16(reason)
    {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes one [`proc_op::SAK_INBOX_LIST`] pending request record from `r`.
pub fn decode_sak_inbox_entry<'a>(r: &mut WireReader<'a>) -> Option<SakInboxEntrySummary<'a>> {
    let req_id = r.read_u64()?;
    let dom_id = r.read_u32()?;
    let prog_name = r.read_str16()?;
    let cap_kind = r.read_u16()?;
    let scope = r.read_u8()?;
    let target = r.read_str16()?;
    let reason = r.read_str16()?;
    Some(SakInboxEntrySummary {
        req_id,
        dom_id,
        prog_name,
        cap_kind,
        scope,
        target,
        reason,
    })
}

#[cfg(test)]
mod sak_inbox_codec_tests {
    use super::*;
    use crate::perm::{perm_cap, perm_scope};

    #[test]
    fn sak_inbox_entry_wire_roundtrip_and_overflow_rewind() {
        let mut buf = [0u8; 256];
        let mut w = WireWriter::new(&mut buf);
        assert!(w.write_u16(2));
        assert!(encode_sak_inbox_entry(
            &mut w,
            42,
            7,
            "cairn-files",
            perm_cap::FS_WRITE,
            perm_scope::THIS_RUN,
            "/ext4/etc/net.conf",
            "Save updated network config",
        ));
        assert!(encode_sak_inbox_entry(
            &mut w,
            43,
            9,
            "curl",
            perm_cap::NET_OUTBOUND,
            perm_scope::ONCE,
            "https://example.com",
            "",
        ));
        let len = w.finish();

        let mut r = WireReader::new(&buf[..len]);
        assert_eq!(r.read_u16(), Some(2));
        let e0 = decode_sak_inbox_entry(&mut r).expect("first entry");
        assert_eq!(
            e0,
            SakInboxEntrySummary {
                req_id: 42,
                dom_id: 7,
                prog_name: "cairn-files",
                cap_kind: perm_cap::FS_WRITE,
                scope: perm_scope::THIS_RUN,
                target: "/ext4/etc/net.conf",
                reason: "Save updated network config",
            }
        );
        let e1 = decode_sak_inbox_entry(&mut r).expect("second entry");
        assert_eq!(
            e1,
            SakInboxEntrySummary {
                req_id: 43,
                dom_id: 9,
                prog_name: "curl",
                cap_kind: perm_cap::NET_OUTBOUND,
                scope: perm_scope::ONCE,
                target: "https://example.com",
                reason: "",
            }
        );
        assert_eq!(r.remaining(), 0);

        // Overflow must rewind cleanly without leaving partial bytes.
        let mut tiny = [0u8; 20];
        let mut tw = WireWriter::new(&mut tiny);
        assert!(tw.write_u16(0));
        let before = tw.checkpoint();
        assert!(!encode_sak_inbox_entry(
            &mut tw,
            1,
            2,
            "very-long-program-name",
            perm_cap::STORE_WRITE,
            perm_scope::ONCE,
            "store:system",
            "reason",
        ));
        assert_eq!(tw.checkpoint(), before);
    }
}

