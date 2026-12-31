//! Wire constants, opcodes, info records, and codecs for `cairn.sh.v1`.

use core::mem::size_of;

use crate::wire::{WireReader, WireWriter};

/// Protocol identifier for the least-privilege user shell RPC ring.
pub const SH_RPC_PROTOCOL: &str = "cairn.sh.v1";

/// Shared `BufferSlab` slot index carrying client request payloads.
pub const SH_REQ_SLOT_IDX: u32 = 0;

/// Shared `BufferSlab` slot index carrying supervisor response payloads.
pub const SH_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// [`sh_op::NET_HTTP_GET`] flag (`args[2]`) selecting TLS 1.3 HTTPS transport.
pub const SH_HTTP_FLAG_TLS: u64 = 1 << 0;

/// [`sh_op::EXEC_USER_PROGRAM`] flag (`args[0]`) requesting stdout capture into slot 1.
pub const SH_EXEC_FLAG_CAPTURE_STDOUT: u64 = 1 << 0;

/// Fixed wire size in bytes of [`ShSysInfo`].
pub const SH_SYS_INFO_SIZE: usize = 32;

/// Fixed wire size in bytes of [`ShNetInfo`].
pub const SH_NET_INFO_SIZE: usize = 24;


/// Wire opcodes for the least-privilege Cairn user shell protocol (`cairn.sh.v1`).
pub mod sh_op {
    /// Write `sqe.len` UTF-8 bytes from slab slot 0 to console output.
    ///
    /// Completion: `Cqe::slab(ud, written_bytes, 0, slab_slot, slab_gen, SH_REQ_SLOT_IDX, 0)`.
    pub const CONSOLE_WRITE: u16 = 1;

    /// Non-blocking read of up to `sqe.len` console input bytes into slab slot 1.
    ///
    /// Completion: `Cqe::slab(ud, read_bytes, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const CONSOLE_READ: u16 = 2;

    /// Wait up to `args[0]` milliseconds for console input and return up to `sqe.len` ready
    /// bytes into slab slot 1 (allowing the supervisor to park cleanly and intercept `Ctrl+]`).
    ///
    /// Completion: `Cqe::slab(ud, read_bytes, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const CONSOLE_WAIT: u16 = 3;

    /// Query monotonic uptime in nanoseconds.
    ///
    /// Completion: `Cqe { user_data: ud, result: OK, flags: 0, aux32: 0, aux64: monotonic_ns }`.
    pub const MONOTONIC_NS: u16 = 4;

    /// Query basic non-privileged system summary into slab slot 1 as [`ShSysInfo`](super::ShSysInfo).
    ///
    /// Completion: `Cqe::slab(ud, SH_SYS_INFO_SIZE as i64, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const SYS_INFO: u16 = 5;

    /// Query hardware RTC UTC wall-clock Unix timestamp in seconds.
    ///
    /// Completion: `Cqe { user_data: ud, result: 1 (present) | 0 (absent), flags: 0, aux32: 0, aux64: unix_secs }`.
    pub const WALL_CLOCK: u16 = 6;

    /// Fill slab slot 1 with up to `sqe.len` cryptographic hardware entropy bytes.
    ///
    /// Completion: `Cqe::slab(ud, written_bytes, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const RANDOM_BYTES: u16 = 7;

    /// List bundled `initrd.tar` filenames and sizes into slab slot 1:
    /// `count: u16`, followed by `count` entries of `(name: str16, size: u32)`.
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const LIST_INITRD: u16 = 8;

    /// List directory entries at `path: str16` (slot 0) into slab slot 1 (`args[0] = max_resp`):
    /// `count: u16`, followed by `count` entries of `(name: str16, size: u32, is_dir: u8)`.
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const FS_LS: u16 = 9;

    /// Read up to `args[0]` bytes of `/boot/...` or `/ext4/...` file `path: str16` (slot 0)
    /// as raw bytes into slab slot 1.
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const FS_CAT: u16 = 10;

    /// Create directory at `path: str16` (slot 0) under `/ext4/...`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const EXT4_MKDIR: u16 = 11;

    /// Write/overwrite `/ext4/...` file from slot 0: `(path: str16, data: bytes16)`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const EXT4_WRITE: u16 = 12;

    /// Remove file or empty directory at `path: str16` (slot 0) under `/ext4/...`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const EXT4_RM: u16 = 13;

    /// Query `cairn-store` objects matching `kv_list` filters in slot 0 into slab slot 1
    /// (`args[0] = max_resp`): `count: u16`, followed by `count` records of
    /// `(id: u64, name: str16, size: u64, generation: u64, sealed: u8, tag_count: u16, (k: str16, v: str16)*)`.
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const STORE_QUERY: u16 = 14;

    /// Create or overwrite a named `cairn-store` object from slot 0:
    /// `(name: str16, tags: kv_list, data: bytes16)`.
    ///
    /// Completion: `Cqe::simple(ud, obj_id as i64, 0)`.
    pub const STORE_PUT: u16 = 15;

    /// Append bytes to an existing named `cairn-store` object from slot 0:
    /// `(name: str16, data: bytes16)`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const STORE_APPEND: u16 = 16;

    /// Read full payload of named `cairn-store` object `name: str16` (slot 0)
    /// into slab slot 1 (`args[0] = max_resp`).
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const STORE_GET: u16 = 17;

    /// Add/remove tags on a named `cairn-store` object from slot 0:
    /// `(name: str16, add: kv_list, remove: kv_list)`, returning updated `kv_list` in slot 1
    /// (`args[0] = max_resp`).
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const STORE_TAG_EDIT: u16 = 18;

    /// Seal a named `cairn-store` object immutable (`name: str16` in slot 0).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const STORE_SEAL: u16 = 19;

    /// Delete a named `cairn-store` object (`name: str16` in slot 0).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const STORE_DELETE: u16 = 20;

    /// Create an O(1) CoW `cairn-store` snapshot (`name: str16` in slot 0).
    ///
    /// Completion: `Cqe::simple(ud, txg as i64, 0)`.
    pub const STORE_SNAP_CREATE: u16 = 21;

    /// List all `cairn-store` snapshots into slab slot 1 (`sqe.len = max_resp`):
    /// `count: u16`, followed by `count` entries of `(name: str16, txg: u64, object_count: u32)`.
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const STORE_SNAP_LIST: u16 = 22;

    /// Atomically roll back `cairn-store` to named snapshot (`name: str16` in slot 0).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const STORE_ROLLBACK: u16 = 23;

    /// Query VirtIO-net configuration into slab slot 1 as [`ShNetInfo`](super::ShNetInfo).
    ///
    /// Completion: `Cqe::slab(ud, SH_NET_INFO_SIZE as i64, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const NET_INFO: u16 = 24;

    /// Resolve UTF-8 `hostname: str16` (slot 0) via DNS over UDP/53.
    ///
    /// Completion: `Cqe { user_data: ud, result: OK, flags: 0, aux32: u32::from_be_bytes(ip), aux64: 0 }`.
    pub const NET_DNS_RESOLVE: u16 = 25;

    /// Send an ICMP Echo Request to `args[0]` (BE `u32` IPv4) with sequence `args[1] as u16`.
    ///
    /// Completion: `Cqe::simple(ud, rtt_us as i64, 0)`.
    pub const NET_PING: u16 = 26;

    /// Execute an HTTP/1.0 (`args[2] == 0`) or TLS 1.3 HTTPS (`args[2] == SH_HTTP_FLAG_TLS`)
    /// GET request to `(args[0] as u32 BE IPv4, args[1] as u16 port)` with
    /// `(host_hdr: str16, path: str16)` in slot 0; response bytes written into slot 1
    /// (up to `args[3]` bytes).
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const NET_HTTP_GET: u16 = 27;

    /// Execute a standalone `TrustTier::User` program from `initrd` / `cairn-store`:
    /// - Slot 0: `(name: str16, arg_count: u16, arg: str16*, env: kv_list)`
    /// - `args[0]`: flags (`SH_EXEC_FLAG_CAPTURE_STDOUT` bit 0)
    /// - `args[1]`: max response bytes in slot 1
    ///
    /// Supervisor writes `(found: u8, exit_code: i64, captured_stdout: bytes16)` into slot 1
    /// (see [`encode_exec_response`](super::encode_exec_response)) and replies
    /// `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const EXEC_USER_PROGRAM: u16 = 28;

    /// Synchronize wall-clock time via SNTP (UDP/123) against `args[0]` (BE `u32` IPv4).
    ///
    /// Completion: `Cqe { user_data: ud, result: OK, flags: 0, aux32: 0, aux64: unix_secs }`.
    pub const NET_SNTP_SYNC: u16 = 29;

    /// Read up to `args[0]` recent log lines for `service: str16` (slot 0) into slab slot 1
    /// (`args[1] = max_resp`): `count: u16`, followed by `count` entries of `line: str16`.
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, 0)`.
    pub const READ_SERVICE_LOGS: u16 = 30;

    /// Fetch the active `boot.tree` supervisor manifest UTF-8 source into slab slot 1
    /// (`sqe.len = max_resp`).
    ///
    /// Completion: `Cqe::slab(ud, byte_len, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, present)`
    /// where `present == 1` (`cqe.slab_extra() != 0`) when present and `0` when absent.
    pub const BOOT_TREE_SOURCE: u16 = 31;

    /// Read payload bytes of a `cairn-store` object by its unique `ObjId` (`args[0] = id`,
    /// `args[1] = max_resp`, `args[2] = byte_offset`) into slab slot 1.
    ///
    /// Completion: `Cqe::slab(ud, copied_bytes, 0, slab_slot, slab_gen, SH_RESP_SLOT_IDX, total_len)`.
    pub const STORE_GET_BY_ID: u16 = 32;

    /// List active `fs-svc` mounts as formatted UTF-8 text into slab slot 1 (`sqe.len = max_resp`).
    pub const FS_LIST_MOUNTS: u16 = 33;

    /// Verify `log-svc` SHA-256 hash-chained audit trail, returning UTF-8 summary in slab slot 1.
    pub const AUDIT_VERIFY: u16 = 34;

    /// Read up to `args[0]` recent audit records from `log-svc` as UTF-8 text into slab slot 1.
    pub const AUDIT_TAIL: u16 = 35;

    /// Query `time-svc` wall-clock offset, slew rate, and timezone as UTF-8 text in slab slot 1.
    pub const TIME_STATUS: u16 = 36;

    /// List active capability sessions from `session-svc` as UTF-8 text in slab slot 1.
    pub const SESSION_LIST: u16 = 37;

    /// Describe the current principal and active session from `session-svc` in slab slot 1.
    pub const SESSION_WHO: u16 = 38;

    /// Lock the current capability session via `session-svc`, returning status text in slab slot 1.
    pub const SESSION_LOCK: u16 = 39;

    /// Switch the active `session-svc` space scope (`space: str16` in slot 0, `args[0] = max_resp`),
    /// returning status text in slab slot 1.
    pub const SESSION_SET_SPACE: u16 = 40;

    /// Query `dns-svc` LRU cache statistics as UTF-8 text in slab slot 1.
    pub const DNS_STATS: u16 = 41;

    /// List local static host overrides managed by `dns-svc` as UTF-8 text in slab slot 1.
    pub const DNS_HOSTS: u16 = 42;

    /// List PCI/USB/Platform/VirtIO hardware topology from `dev-svc` as UTF-8 text in slab slot 1.
    pub const DEV_LIST: u16 = 43;

    /// Read recent hotplug events from `dev-svc` as UTF-8 text in slab slot 1.
    pub const DEV_EVENTS: u16 = 44;

    /// Query AC/battery/thermal/power state from `dev-svc` as UTF-8 text in slab slot 1.
    pub const DEV_POWER: u16 = 45;

    /// List captured post-mortem crash dumps from `crash-svc` as UTF-8 text in slab slot 1.
    pub const CRASH_LIST: u16 = 46;

    /// Read a detailed relative-PC crash dump for `args[0] = crash_id` from `crash-svc` in slot 1.
    pub const CRASH_SHOW: u16 = 47;

    // --- Admin-Gated Opcodes (Always rejected with `ERR_PERM` on User-tier `cairn.sh.v1`) ---

    /// Admin-only mount operation (rejected with `ERR_PERM` for `TrustTier::User`).
    pub const FS_MOUNT: u16 = 48;

    /// Admin-only unmount operation (rejected with `ERR_PERM` for `TrustTier::User`).
    pub const FS_UMOUNT: u16 = 49;

    /// Admin-only audit log rotation (rejected with `ERR_PERM` for `TrustTier::User`).
    pub const AUDIT_ROTATE: u16 = 50;

    /// Admin-only timezone configuration (rejected with `ERR_PERM` for `TrustTier::User`).
    pub const TIME_SET_TZ: u16 = 51;

    /// Admin-only static DNS host mutation (rejected with `ERR_PERM` for `TrustTier::User`).
    pub const DNS_ADD_HOST: u16 = 52;

    /// Admin-only DNS cache flush (rejected with `ERR_PERM` for `TrustTier::User`).
    pub const DNS_FLUSH: u16 = 53;

    /// Admin-only crash dump clearing (rejected with `ERR_PERM` for `TrustTier::User`).
    pub const CRASH_CLEAR: u16 = 54;

    /// Execute an `audio` subcommand against `audio-svc` (`args: str16` in slot 0, `args[0] = max_resp`).
    pub const AUDIO_CMD: u16 = 55;

    /// Admin-only: trigger `CAIRN TOPPLED` fatal screen test (`args[0] = mode`: 0 kernel, 1 init).
    pub const DEBUG_TOPPLE: u16 = 56;

    /// Admin-only: list supervisor-tracked domains (`args[0] = max_resp_bytes`).
    pub const LIST_DOMAINS: u16 = 57;

    /// Admin-only: graceful system poweroff (`args[1] = 0`) or reboot (`args[1] = 1`, `args[0] = exit_code`).
    pub const SYSTEM_SHUTDOWN: u16 = 58;

    /// Admin-only (SAK): list pending SAK Inbox requests as formatted UTF-8 text in slot 1.
    /// `aux32` returns the current pending count.
    pub const SAK_INBOX_LIST: u16 = 59;

    /// Admin-only (SAK): approve (`args[1] = 1`) or deny (`args[1] = 0`) pending request
    /// `args[0] = req_id` with ephemeral scope `args[2] = perm_scope::ONCE | THIS_RUN`.
    /// Response text written into slot 1.
    pub const SAK_INBOX_DECIDE: u16 = 60;

    /// Admin-only (SAK): list active ephemeral grants on live domains as UTF-8 text in slot 1.
    pub const SAK_GRANTS_LIST: u16 = 61;

    /// Admin-only (SAK): list and live-verify signed launch-time `CapAttestation` records
    /// from `/ext4/etc/caps/` and `store-svc` into slot 1.
    pub const SAK_CAP_LIST: u16 = 62;

    /// Admin-only (SAK): hash binary `path: str16` and Ed25519-sign a `CapAttestation` with
    /// `caps_spec: str16` (slot 0), writing `/ext4/etc/caps/<name>.attest` + audit log.
    pub const SAK_CAP_SET: u16 = 63;

    /// Admin-only (SAK): revoke/delete a signed `CapAttestation` for `target: str16` (slot 0).
    pub const SAK_CAP_REVOKE: u16 = 64;

    /// User-shell capability elevation request (`vouch`): computes all missing capabilities for
    /// `prog` + `args` + optional `extra_caps`, submits a SAK Inbox request (lighting `[SAK:N]`),
    /// and returns `(req_id: u64, state: u8, caps_summary: str16)` in slot 1.
    /// `req_id == 0` indicates no capabilities are missing and the command can run directly.
    pub const VOUCH_REQUEST: u16 = 65;

    /// Non-blocking poll for an in-flight `vouch` SAK Inbox request (`args[0] = req_id`).
    /// Completion: `Cqe { result: perm_state as i64, aux32: granted_scope as u32, aux64: 0 }`.
    pub const VOUCH_POLL: u16 = 66;

    /// Cancel a pending `vouch` SAK Inbox request (`args[0] = req_id`, e.g. on `Ctrl+C`).
    pub const VOUCH_CANCEL: u16 = 67;
}

/// Fixed 32-byte non-privileged system summary returned by [`sh_op::SYS_INFO`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShSysInfo {
    pub online_cpus: u32,
    pub iommu_kind: u32,
    pub total_frames: u64,
    pub free_frames: u64,
    pub sqpoll_serviced: u64,
}

const _: () = assert!(size_of::<ShSysInfo>() == SH_SYS_INFO_SIZE);

impl ShSysInfo {
    /// Serializes this record into a 32-byte little-endian wire buffer.
    pub fn to_bytes(&self) -> [u8; SH_SYS_INFO_SIZE] {
        let mut buf = [0u8; SH_SYS_INFO_SIZE];
        buf[0..4].copy_from_slice(&self.online_cpus.to_le_bytes());
        buf[4..8].copy_from_slice(&self.iommu_kind.to_le_bytes());
        buf[8..16].copy_from_slice(&self.total_frames.to_le_bytes());
        buf[16..24].copy_from_slice(&self.free_frames.to_le_bytes());
        buf[24..32].copy_from_slice(&self.sqpoll_serviced.to_le_bytes());
        buf
    }

    /// Parses a [`ShSysInfo`] from a 32-byte little-endian wire slice.
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < SH_SYS_INFO_SIZE {
            return None;
        }
        Some(Self {
            online_cpus: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            iommu_kind: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            total_frames: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            free_frames: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            sqpoll_serviced: u64::from_le_bytes([
                buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
            ]),
        })
    }
}

/// Fixed 24-byte network interface summary returned by [`sh_op::NET_INFO`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShNetInfo {
    pub mac: [u8; 6],
    pub _pad: [u8; 2],
    pub ip: [u8; 4],
    pub mask: [u8; 4],
    pub gateway: [u8; 4],
    pub iommu_kind: u32,
}

const _: () = assert!(size_of::<ShNetInfo>() == SH_NET_INFO_SIZE);

impl ShNetInfo {
    /// Serializes this record into a 24-byte wire buffer.
    pub fn to_bytes(&self) -> [u8; SH_NET_INFO_SIZE] {
        let mut buf = [0u8; SH_NET_INFO_SIZE];
        buf[0..6].copy_from_slice(&self.mac);
        buf[6..8].copy_from_slice(&self._pad);
        buf[8..12].copy_from_slice(&self.ip);
        buf[12..16].copy_from_slice(&self.mask);
        buf[16..20].copy_from_slice(&self.gateway);
        buf[20..24].copy_from_slice(&self.iommu_kind.to_le_bytes());
        buf
    }

    /// Parses a [`ShNetInfo`] from a 24-byte wire slice.
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < SH_NET_INFO_SIZE {
            return None;
        }
        let mut mac = [0u8; 6];
        let mut ip = [0u8; 4];
        let mut mask = [0u8; 4];
        let mut gateway = [0u8; 4];
        mac.copy_from_slice(&buf[0..6]);
        ip.copy_from_slice(&buf[8..12]);
        mask.copy_from_slice(&buf[12..16]);
        gateway.copy_from_slice(&buf[16..20]);
        Some(Self {
            mac,
            _pad: [buf[6], buf[7]],
            ip,
            mask,
            gateway,
            iommu_kind: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
        })
    }
}

/// Encodes one [`sh_op::LIST_INITRD`] entry `(name, size)` into `w`, rewinding on overflow.
pub fn encode_initrd_entry(w: &mut WireWriter<'_>, name: &str, size: u32) -> bool {
    let mark = w.checkpoint();
    if !w.write_str16(name) || !w.write_u32(size) {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes one [`sh_op::LIST_INITRD`] entry `(name, size)` from `r`.
pub fn decode_initrd_entry<'a>(r: &mut WireReader<'a>) -> Option<(&'a str, u32)> {
    let name = r.read_str16()?;
    let size = r.read_u32()?;
    Some((name, size))
}

/// Encodes one [`sh_op::FS_LS`] directory entry `(name, size, is_dir)` into `w`.
pub fn encode_fs_entry(w: &mut WireWriter<'_>, name: &str, size: u32, is_dir: bool) -> bool {
    let mark = w.checkpoint();
    if !w.write_str16(name) || !w.write_u32(size) || !w.write_u8(u8::from(is_dir)) {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes one [`sh_op::FS_LS`] directory entry `(name, size, is_dir)` from `r`.
pub fn decode_fs_entry<'a>(r: &mut WireReader<'a>) -> Option<(&'a str, u32, bool)> {
    let name = r.read_str16()?;
    let size = r.read_u32()?;
    let is_dir = r.read_u8()? != 0;
    Some((name, size, is_dir))
}

/// Encodes one [`sh_op::STORE_SNAP_LIST`] snapshot entry `(name, txg, object_count)` into `w`.
pub fn encode_snap_entry(w: &mut WireWriter<'_>, name: &str, txg: u64, object_count: u32) -> bool {
    let mark = w.checkpoint();
    if !w.write_str16(name) || !w.write_u64(txg) || !w.write_u32(object_count) {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes one [`sh_op::STORE_SNAP_LIST`] snapshot entry `(name, txg, object_count)` from `r`.
pub fn decode_snap_entry<'a>(r: &mut WireReader<'a>) -> Option<(&'a str, u64, u32)> {
    let name = r.read_str16()?;
    let txg = r.read_u64()?;
    let object_count = r.read_u32()?;
    Some((name, txg, object_count))
}

/// Encodes one [`sh_op::STORE_QUERY`] object record into `w`, rewinding cleanly on overflow.
pub fn encode_store_obj_record(
    w: &mut WireWriter<'_>,
    id: u64,
    name: &str,
    size: u64,
    generation: u64,
    sealed: bool,
    tags: &[(&str, &str)],
) -> bool {
    let mark = w.checkpoint();
    if !w.write_u64(id)
        || !w.write_str16(name)
        || !w.write_u64(size)
        || !w.write_u64(generation)
        || !w.write_u8(u8::from(sealed))
        || !w.write_kv_list(tags)
    {
        w.rewind(mark);
        return false;
    }
    true
}

/// Encodes a [`sh_op::EXEC_USER_PROGRAM`] reply into `dst` (slab slot 1).
///
/// Format: `found: u8`, `exit_code: i64`, `captured_stdout: bytes16` (truncated to fit `dst`
/// if necessary).
pub fn encode_exec_response(
    dst: &mut [u8],
    found: bool,
    exit_code: i64,
    captured_stdout: &[u8],
) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u8(u8::from(found)) || !w.write_i64(exit_code) {
        return None;
    }
    let max_cap = w.remaining().saturating_sub(2).min(u16::MAX as usize);
    let mut cap_len = captured_stdout.len().min(max_cap);
    if let Ok(s) = core::str::from_utf8(captured_stdout) {
        while cap_len > 0 && !s.is_char_boundary(cap_len) {
            cap_len -= 1;
        }
    }
    if !w.write_bytes16(&captured_stdout[..cap_len]) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`sh_op::EXEC_USER_PROGRAM`] reply from `src` (slab slot 1).
///
/// Returns `(found, exit_code, captured_stdout_bytes)`.
pub fn decode_exec_response(src: &[u8]) -> Option<(bool, i64, &[u8])> {
    let mut r = WireReader::new(src);
    let found = r.read_u8()? != 0;
    let exit_code = r.read_i64()?;
    let captured = r.read_bytes16()?;
    Some((found, exit_code, captured))
}

