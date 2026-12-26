//! Zero-copy SPSC least-privilege user shell RPC protocol (`cairn.sh.v1`).
//!
//! Connects a standalone `TrustTier::User` shell domain (`userspace/sh`, spawned as
//! `SPAWN_ROLE_IPC_PRODUCER`) to its root supervisor (`init`) over a single direct SPSC
//! `RingProducer`/`RingConsumer` pair, shared `BufferSlab` (slot 0 = request,
//! slot 1 = response), and Dekker `Doorbell`/`ActiveBitmap` wakeup channel.
//!
//! By construction this protocol exposes **only** non-privileged User-tier operations:
//! console I/O, monotonic/wall clocks, system summary, hardware entropy, `initrd` listing,
//! `cairn-store` object/snapshot CRUD, `/ext4` & `/boot` filesystem operations, networking
//! (`info`, `dns`, `ping`, `http`, `https`), and User-tier program execution.
//!
//! There are explicitly **zero** opcodes for capability revocation, privileged `spawn`,
//! CSpace inspection (`caps`), flight-recorder tracing (`trace`), ring tapping (`tap`),
//! PCIe enumeration, raw block I/O, kernel self-tests, or system shutdown.

use core::mem::size_of;

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, cqe_flags, errno};
use cairn_rt::{SlabView, SystemRing, UserBootstrap};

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

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0x5400_0000_0000_0000;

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

/// Bounds-checked zero-alloc binary encoder for `cairn.sh.v1` `BufferSlab` messages.
pub struct WireWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> WireWriter<'a> {
    /// Creates a new [`WireWriter`] targeting `buf`.
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Current write cursor in bytes.
    #[inline]
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// Remaining writable bytes in the backing slice.
    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Saves the current write cursor so a partially written record can be rolled back.
    #[inline]
    pub fn checkpoint(&self) -> usize {
        self.pos
    }

    /// Rewinds the write cursor to an earlier [`Self::checkpoint`] position.
    #[inline]
    pub fn rewind(&mut self, pos: usize) {
        if pos <= self.pos {
            self.pos = pos;
        }
    }

    /// Writes a single byte.
    #[inline]
    pub fn write_u8(&mut self, v: u8) -> bool {
        if self.remaining() < 1 {
            return false;
        }
        self.buf[self.pos] = v;
        self.pos += 1;
        true
    }

    /// Writes a little-endian `u16`.
    #[inline]
    pub fn write_u16(&mut self, v: u16) -> bool {
        if self.remaining() < 2 {
            return false;
        }
        self.buf[self.pos..self.pos + 2].copy_from_slice(&v.to_le_bytes());
        self.pos += 2;
        true
    }

    /// Overwrites a previously reserved little-endian `u16` at `offset`.
    #[inline]
    pub fn patch_u16(&mut self, offset: usize, v: u16) -> bool {
        let Some(end) = offset.checked_add(2) else {
            return false;
        };
        if end > self.pos {
            return false;
        }
        self.buf[offset..end].copy_from_slice(&v.to_le_bytes());
        true
    }

    /// Writes a little-endian `u32`.
    #[inline]
    pub fn write_u32(&mut self, v: u32) -> bool {
        if self.remaining() < 4 {
            return false;
        }
        self.buf[self.pos..self.pos + 4].copy_from_slice(&v.to_le_bytes());
        self.pos += 4;
        true
    }

    /// Writes a little-endian `u64`.
    #[inline]
    pub fn write_u64(&mut self, v: u64) -> bool {
        if self.remaining() < 8 {
            return false;
        }
        self.buf[self.pos..self.pos + 8].copy_from_slice(&v.to_le_bytes());
        self.pos += 8;
        true
    }

    /// Writes a little-endian `i64`.
    #[inline]
    pub fn write_i64(&mut self, v: i64) -> bool {
        self.write_u64(v as u64)
    }

    /// Writes a `u16` length prefix followed by `data` bytes.
    pub fn write_bytes16(&mut self, data: &[u8]) -> bool {
        let Ok(len) = u16::try_from(data.len()) else {
            return false;
        };
        if self.remaining() < 2 + data.len() {
            return false;
        }
        self.buf[self.pos..self.pos + 2].copy_from_slice(&len.to_le_bytes());
        self.pos += 2;
        self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
        self.pos += data.len();
        true
    }

    /// Writes a `u16` length prefix followed by UTF-8 bytes of `s`.
    #[inline]
    pub fn write_str16(&mut self, s: &str) -> bool {
        self.write_bytes16(s.as_bytes())
    }

    /// Writes a `u16` pair count followed by `(key: str16, val: str16)` pairs.
    pub fn write_kv_list(&mut self, pairs: &[(&str, &str)]) -> bool {
        let Ok(count) = u16::try_from(pairs.len()) else {
            return false;
        };
        let mark = self.checkpoint();
        if !self.write_u16(count) {
            return false;
        }
        for &(k, v) in pairs {
            if !self.write_str16(k) || !self.write_str16(v) {
                self.rewind(mark);
                return false;
            }
        }
        true
    }

    /// Consumes the writer and returns total encoded byte length.
    #[inline]
    pub fn finish(self) -> usize {
        self.pos
    }
}

/// Bounds-checked zero-alloc binary decoder for `cairn.sh.v1` `BufferSlab` messages.
pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    /// Creates a new [`WireReader`] over `buf`.
    #[inline]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Current read cursor in bytes.
    #[inline]
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// Remaining unread bytes.
    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Reads a single byte.
    #[inline]
    pub fn read_u8(&mut self) -> Option<u8> {
        if self.remaining() < 1 {
            return None;
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Some(v)
    }

    /// Reads a little-endian `u16`.
    #[inline]
    pub fn read_u16(&mut self) -> Option<u16> {
        if self.remaining() < 2 {
            return None;
        }
        let v = u16::from_le_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Some(v)
    }

    /// Reads a little-endian `u32`.
    #[inline]
    pub fn read_u32(&mut self) -> Option<u32> {
        if self.remaining() < 4 {
            return None;
        }
        let v = u32::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Some(v)
    }

    /// Reads a little-endian `u64`.
    #[inline]
    pub fn read_u64(&mut self) -> Option<u64> {
        if self.remaining() < 8 {
            return None;
        }
        let v = u64::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
            self.buf[self.pos + 4],
            self.buf[self.pos + 5],
            self.buf[self.pos + 6],
            self.buf[self.pos + 7],
        ]);
        self.pos += 8;
        Some(v)
    }

    /// Reads a little-endian `i64`.
    #[inline]
    pub fn read_i64(&mut self) -> Option<i64> {
        self.read_u64().map(|v| v as i64)
    }

    /// Reads a `u16`-length-prefixed byte slice.
    pub fn read_bytes16(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u16()? as usize;
        if self.remaining() < len {
            return None;
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Some(slice)
    }

    /// Reads a `u16`-length-prefixed UTF-8 string slice.
    #[inline]
    pub fn read_str16(&mut self) -> Option<&'a str> {
        let bytes = self.read_bytes16()?;
        core::str::from_utf8(bytes).ok()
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

/// Client handle for the least-privilege Cairn user shell RPC protocol (`cairn.sh.v1`).
pub struct ShellRpcClient {
    ring: RingProducer,
    slab: SlabView,
    doorbell: CapId,
    next_ud: u64,
}

impl ShellRpcClient {
    /// Creates a new [`ShellRpcClient`] over an established peer SPSC ring,
    /// shared `BufferSlab`, and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            ring,
            slab,
            doorbell,
            next_ud: 0,
        }
    }

    /// Constructs a [`ShellRpcClient`] from a `TrustTier::User` shell domain's
    /// [`UserBootstrap`] descriptor (`is_producer == 1`).
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and shared slab virtual
    /// addresses in `boot` must be valid, properly aligned mappings.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        if boot.is_producer == 0
            || boot.peer_prod_va == 0
            || boot.peer_cons_va == 0
            || boot.peer_sq_va == 0
            || boot.peer_cq_va == 0
            || boot.peer_ring_len == 0
            || boot.slab_va == 0
            || boot.slab_slot_size == 0
            || boot.slab_slot_count < 2
        {
            return None;
        }
        let ring = unsafe { boot.peer_producer() };
        let slab = unsafe { boot.slab_view() };
        Some(Self::new(ring, slab, CapId(boot.peer_doorbell_cap)))
    }

    /// Byte capacity of one shared `BufferSlab` slot (typically 4096 bytes).
    #[inline]
    pub fn slab_slot_size(&self) -> usize {
        self.slab.slot_size() as usize
    }

    #[inline]
    fn alloc_ud(&mut self) -> u64 {
        self.next_ud = self.next_ud.wrapping_add(1);
        if self.next_ud == 0 {
            self.next_ud = 1;
        }
        self.next_ud
    }

    fn verify_slab_cqe(&self, cqe: &Cqe, expected_slot: u32) -> Result<(), i64> {
        if (cqe.flags & cqe_flags::SLAB) == 0
            || cqe.slab_slot() != self.slab.slab_slot()
            || cqe.slab_gen() != self.slab.slab_gen()
            || cqe.slot_idx() != expected_slot
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(())
    }

    /// Submits one SQE over the peer SPSC ring, rings the supervisor doorbell when
    /// Dekker `flush_sq()` sees `SQ_NOTIFY_ON_EMPTY`, and waits for the matching CQE.
    fn submit_and_wait(&mut self, sys: &mut SystemRing, sqe: Sqe) -> Result<Cqe, i64> {
        let target_ud = sqe.user_data;

        while self.ring.push_sqe(sqe).is_err() {
            let _ = sys.yield_now();
            #[cfg(test)]
            std::thread::yield_now();
        }

        if self.ring.flush_sq() && self.doorbell != CapId::INVALID {
            let db_ud = SYS_DOORBELL_UD_TAG | target_ud;
            if sys.push_doorbell_ring(self.doorbell, db_ud).is_ok() {
                let _ = sys.submit();
                let _ = sys.drain_cq(|_| {});
            }
        }

        loop {
            let mut matched = None;
            let mut popped = false;
            while let Some(cqe) = self.ring.pop_cqe() {
                popped = true;
                if cqe.user_data == target_ud {
                    matched = Some(cqe);
                    break;
                }
            }
            if popped {
                self.ring.commit_cq();
            }
            if let Some(cqe) = matched {
                let _ = sys.drain_cq(|_| {});
                return Ok(cqe);
            }
            let _ = sys.yield_now();
            #[cfg(test)]
            std::thread::yield_now();
        }
    }

    /// Helper: encodes request into slot 0 via `encode`, submits `opcode` with `args`,
    /// and returns the raw `Cqe` (erroring on negative `result`).
    fn call_req_simple(
        &mut self,
        sys: &mut SystemRing,
        opcode: u16,
        args: [u64; 4],
        encode: impl FnOnce(&mut WireWriter<'_>) -> bool,
    ) -> Result<Cqe, i64> {
        let slot_cap = self.slab.slot_size();
        let req_len = {
            let Some(dst) = self
                .slab
                .slot_slice_mut(SH_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_cap)
            else {
                return Err(errno::ERR_INVAL);
            };
            let mut w = WireWriter::new(dst);
            if !encode(&mut w) {
                return Err(errno::ERR_OVERFLOW);
            }
            w.finish() as u32
        };

        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode,
                user_data: ud,
                slab_slot: self.slab.slab_slot(),
                slab_gen: self.slab.slab_gen(),
                slot_idx: SH_REQ_SLOT_IDX,
                slab_offset: DEFAULT_IO_SLAB_OFFSET,
                len: req_len,
                args,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe)
    }

    /// Helper: encodes request into slot 0 via `encode`, submits `opcode` with `args`,
    /// validates the slot-1 response CQE, and copies the response bytes into `out`.
    fn call_req_resp(
        &mut self,
        sys: &mut SystemRing,
        opcode: u16,
        mut args: [u64; 4],
        resp_arg_idx: Option<usize>,
        out: &mut [u8],
        encode: impl FnOnce(&mut WireWriter<'_>) -> bool,
    ) -> Result<usize, i64> {
        let max_resp = out.len().min(self.slab.slot_size() as usize);
        if max_resp == 0
            || self
                .slab
                .validate_range(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, max_resp as u32)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        if let Some(idx) = resp_arg_idx {
            args[idx] = max_resp as u64;
        }
        let cqe = self.call_req_simple(sys, opcode, args, encode)?;
        self.verify_slab_cqe(&cqe, SH_RESP_SLOT_IDX)?;
        let n = (cqe.result as usize).min(max_resp);
        if n > 0
            && !self
                .slab
                .read_into(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Helper: submits a response-only slab RPC targeting slot 1 and copies reply bytes into `out`.
    fn call_resp_only(
        &mut self,
        sys: &mut SystemRing,
        opcode: u16,
        args: [u64; 4],
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let req_len = out.len().min(self.slab.slot_size() as usize) as u32;
        if req_len == 0
            || self
                .slab
                .validate_range(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode,
                user_data: ud,
                slab_slot: self.slab.slab_slot(),
                slab_gen: self.slab.slab_gen(),
                slot_idx: SH_RESP_SLOT_IDX,
                slab_offset: DEFAULT_IO_SLAB_OFFSET,
                len: req_len,
                args,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.verify_slab_cqe(&cqe, SH_RESP_SLOT_IDX)?;
        let n = (cqe.result as usize).min(req_len as usize);
        if n > 0
            && !self
                .slab
                .read_into(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut out[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    // --- Console I/O ---

    /// Writes `bytes` to console output (automatically chunked to slab slot capacity).
    pub fn console_write(&mut self, sys: &mut SystemRing, bytes: &[u8]) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let max_chunk = self.slab.slot_size() as usize;
        if max_chunk == 0 {
            return Err(errno::ERR_INVAL);
        }
        let mut total = 0usize;
        for chunk in bytes.chunks(max_chunk) {
            if !self
                .slab
                .write_from(SH_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, chunk)
            {
                return Err(errno::ERR_INVAL);
            }
            let ud = self.alloc_ud();
            let cqe = self.submit_and_wait(
                sys,
                Sqe {
                    opcode: sh_op::CONSOLE_WRITE,
                    user_data: ud,
                    slab_slot: self.slab.slab_slot(),
                    slab_gen: self.slab.slab_gen(),
                    slot_idx: SH_REQ_SLOT_IDX,
                    slab_offset: DEFAULT_IO_SLAB_OFFSET,
                    len: chunk.len() as u32,
                    ..Sqe::default()
                },
            )?;
            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.verify_slab_cqe(&cqe, SH_REQ_SLOT_IDX)?;
            let written = (cqe.result as usize).min(chunk.len());
            total += written;
            if written < chunk.len() {
                break;
            }
        }
        Ok(total)
    }

    /// Non-blocking read of up to `out.len()` console input bytes.
    pub fn console_read(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        self.call_resp_only(sys, sh_op::CONSOLE_READ, [0; 4], out)
    }

    /// Parks in the supervisor up to `timeout_ms` waiting for console input, returning
    /// any ready bytes into `out`.
    pub fn console_wait(
        &mut self,
        sys: &mut SystemRing,
        timeout_ms: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        self.call_resp_only(sys, sh_op::CONSOLE_WAIT, [timeout_ms, 0, 0, 0], out)
    }

    // --- Clocks, Basic System Summary, Entropy, Initrd ---

    /// Queries monotonic uptime in nanoseconds.
    pub fn monotonic_ns(&mut self, sys: &mut SystemRing) -> Result<u64, i64> {
        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: sh_op::MONOTONIC_NS,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.aux64)
        }
    }

    /// Queries basic non-privileged system summary ([`ShSysInfo`]).
    pub fn sys_info(&mut self, sys: &mut SystemRing) -> Result<ShSysInfo, i64> {
        let mut buf = [0u8; SH_SYS_INFO_SIZE];
        let n = self.call_resp_only(sys, sh_op::SYS_INFO, [0; 4], &mut buf)?;
        if n < SH_SYS_INFO_SIZE {
            return Err(errno::ERR_INVAL);
        }
        ShSysInfo::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Queries hardware RTC UTC Unix timestamp in seconds (`Ok(None)` if unavailable).
    pub fn wall_clock_unix_secs(&mut self, sys: &mut SystemRing) -> Result<Option<u64>, i64> {
        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: sh_op::WALL_CLOCK,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else if cqe.result > 0 && cqe.aux64 > 0 {
            Ok(Some(cqe.aux64))
        } else {
            Ok(None)
        }
    }

    /// Fills `out` with hardware entropy bytes from the supervisor's VirtIO-RNG service.
    pub fn random_bytes(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        self.call_resp_only(sys, sh_op::RANDOM_BYTES, [0; 4], out)
    }

    /// Fetches the encoded `initrd.tar` file listing into `out`, returning byte length.
    pub fn list_initrd_raw(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::LIST_INITRD, [0; 4], out)
    }

    // --- `/boot` & `/ext4` Filesystem Ops ---

    /// Fetches the encoded directory listing for `path` into `out`, returning byte length.
    pub fn fs_ls_raw(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::FS_LS, [0; 4], Some(0), out, |w| {
            w.write_str16(path)
        })
    }

    /// Reads up to `out.len()` bytes from file `path` (`/boot/...` or `/ext4/...`).
    pub fn fs_cat(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::FS_CAT, [0; 4], Some(0), out, |w| {
            w.write_str16(path)
        })
    }

    /// Creates a directory at `path` under `/ext4/...`.
    pub fn ext4_mkdir(&mut self, sys: &mut SystemRing, path: &str) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::EXT4_MKDIR, [0; 4], |w| w.write_str16(path))?;
        Ok(())
    }

    /// Writes/overwrites a file at `path` under `/ext4/...`.
    pub fn ext4_write(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::EXT4_WRITE, [0; 4], |w| {
            w.write_str16(path) && w.write_bytes16(data)
        })?;
        Ok(())
    }

    /// Removes a file or empty directory at `path` under `/ext4/...`.
    pub fn ext4_rm(&mut self, sys: &mut SystemRing, path: &str) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::EXT4_RM, [0; 4], |w| w.write_str16(path))?;
        Ok(())
    }

    // --- `cairn-store` Queries, CRUD & O(1) CoW Snapshots ---

    /// Queries `cairn-store` objects matching `filters`, writing encoded records into `out`.
    pub fn store_query_raw(
        &mut self,
        sys: &mut SystemRing,
        filters: &[(&str, &str)],
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::STORE_QUERY, [0; 4], Some(0), out, |w| {
            w.write_kv_list(filters)
        })
    }

    /// Creates or overwrites a named `cairn-store` object, returning its assigned object ID.
    pub fn store_put(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        let cqe = self.call_req_simple(sys, sh_op::STORE_PUT, [0; 4], |w| {
            w.write_str16(name) && w.write_kv_list(tags) && w.write_bytes16(data)
        })?;
        Ok(cqe.result as u64)
    }

    /// Appends `data` to an existing named `cairn-store` object.
    pub fn store_append(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::STORE_APPEND, [0; 4], |w| {
            w.write_str16(name) && w.write_bytes16(data)
        })?;
        Ok(())
    }

    /// Reads the payload of named `cairn-store` object `name` into `out`.
    pub fn store_get(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::STORE_GET, [0; 4], Some(0), out, |w| {
            w.write_str16(name)
        })
    }

    /// Edits tags on a named `cairn-store` object, writing updated `kv_list` into `out`.
    pub fn store_tag_edit_raw(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_req_resp(sys, sh_op::STORE_TAG_EDIT, [0; 4], Some(0), out, |w| {
            w.write_str16(name) && w.write_kv_list(add) && w.write_kv_list(remove)
        })
    }

    /// Seals a named `cairn-store` object immutable.
    pub fn store_seal(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::STORE_SEAL, [0; 4], |w| w.write_str16(name))?;
        Ok(())
    }

    /// Deletes a named `cairn-store` object.
    pub fn store_delete(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::STORE_DELETE, [0; 4], |w| w.write_str16(name))?;
        Ok(())
    }

    /// Creates an O(1) CoW `cairn-store` snapshot, returning its `txg`.
    pub fn store_snap_create(&mut self, sys: &mut SystemRing, name: &str) -> Result<u64, i64> {
        let cqe =
            self.call_req_simple(sys, sh_op::STORE_SNAP_CREATE, [0; 4], |w| w.write_str16(name))?;
        Ok(cqe.result as u64)
    }

    /// Fetches the encoded `cairn-store` snapshot list into `out`, returning byte length.
    pub fn store_snap_list_raw(
        &mut self,
        sys: &mut SystemRing,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.call_resp_only(sys, sh_op::STORE_SNAP_LIST, [0; 4], out)
    }

    /// Rolls back `cairn-store` atomically to snapshot `name`.
    pub fn store_rollback(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.call_req_simple(sys, sh_op::STORE_ROLLBACK, [0; 4], |w| w.write_str16(name))?;
        Ok(())
    }

    // --- Networking (`info`, `dns`, `ping`, `http`, `https`) ---

    /// Queries VirtIO-net interface status ([`ShNetInfo`]).
    pub fn net_info(&mut self, sys: &mut SystemRing) -> Result<ShNetInfo, i64> {
        let mut buf = [0u8; SH_NET_INFO_SIZE];
        let n = self.call_resp_only(sys, sh_op::NET_INFO, [0; 4], &mut buf)?;
        if n < SH_NET_INFO_SIZE {
            return Err(errno::ERR_INVAL);
        }
        ShNetInfo::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Resolves `hostname` to an IPv4 address via DNS over UDP/53.
    pub fn net_dns_resolve(
        &mut self,
        sys: &mut SystemRing,
        hostname: &str,
    ) -> Result<[u8; 4], i64> {
        let cqe = self.call_req_simple(sys, sh_op::NET_DNS_RESOLVE, [0; 4], |w| {
            w.write_str16(hostname)
        })?;
        Ok(cqe.aux32.to_be_bytes())
    }

    /// Sends an ICMP Echo Request to `dst_ip` with `seq`, returning RTT in microseconds.
    pub fn net_ping(
        &mut self,
        sys: &mut SystemRing,
        dst_ip: [u8; 4],
        seq: u16,
    ) -> Result<u64, i64> {
        let ud = self.alloc_ud();
        let cqe = self.submit_and_wait(
            sys,
            Sqe {
                opcode: sh_op::NET_PING,
                user_data: ud,
                args: [u32::from_be_bytes(dst_ip) as u64, seq as u64, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u64)
        }
    }

    /// Executes an HTTP/1.0 (`use_tls = false`) or TLS 1.3 HTTPS (`use_tls = true`) GET request,
    /// writing up to `out.len()` response bytes into `out`.
    #[allow(clippy::too_many_arguments)]
    pub fn net_http_get(
        &mut self,
        sys: &mut SystemRing,
        dst_ip: [u8; 4],
        port: u16,
        use_tls: bool,
        host_hdr: &str,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let flags = if use_tls { SH_HTTP_FLAG_TLS } else { 0 };
        self.call_req_resp(
            sys,
            sh_op::NET_HTTP_GET,
            [u32::from_be_bytes(dst_ip) as u64, port as u64, flags, 0],
            Some(3),
            out,
            |w| w.write_str16(host_hdr) && w.write_str16(path),
        )
    }

    // --- User-Tier Standalone Program Execution ---

    /// Executes a standalone `TrustTier::User` program with `args` and explicit `launch_env`.
    ///
    /// When `capture_out` is `Some(buf)`, sets [`SH_EXEC_FLAG_CAPTURE_STDOUT`] and copies
    /// captured stdout bytes into `buf`.
    ///
    /// Returns:
    /// - `Ok(None)` if no matching User program exists
    /// - `Ok(Some((exit_code, captured_len)))` if the program ran
    /// - `Err(errno)` if launch failed or was denied
    pub fn exec_user_program(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        args: &[&str],
        launch_env: &[(&str, &str)],
        capture_out: Option<&mut [u8]>,
    ) -> Result<Option<(i64, usize)>, i64> {
        let slot_cap = self.slab.slot_size() as usize;
        if slot_cap < 16 {
            return Err(errno::ERR_INVAL);
        }
        let flags = if capture_out.is_some() {
            SH_EXEC_FLAG_CAPTURE_STDOUT
        } else {
            0
        };
        let cqe = self.call_req_simple(
            sys,
            sh_op::EXEC_USER_PROGRAM,
            [flags, slot_cap as u64, 0, 0],
            |w| {
                let Ok(argc) = u16::try_from(args.len()) else {
                    return false;
                };
                if !w.write_str16(name) || !w.write_u16(argc) {
                    return false;
                }
                for &arg in args {
                    if !w.write_str16(arg) {
                        return false;
                    }
                }
                w.write_kv_list(launch_env)
            },
        )?;
        self.verify_slab_cqe(&cqe, SH_RESP_SLOT_IDX)?;

        let resp_len = (cqe.result as usize).min(slot_cap);
        let Some(resp_slice) =
            self.slab
                .slot_slice(SH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, resp_len as u32)
        else {
            return Err(errno::ERR_INVAL);
        };
        let (found, exit_code, captured) =
            decode_exec_response(resp_slice).ok_or(errno::ERR_INVAL)?;
        if !found {
            return Ok(None);
        }
        let copied = if let Some(dst) = capture_out {
            let n = captured.len().min(dst.len());
            dst[..n].copy_from_slice(&captured[..n]);
            n
        } else {
            0
        };
        Ok(Some((exit_code, copied)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer, iommu_kind};
    use cairn_rt::InflightSlotSet;
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::format;
    use std::string::String;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 5;
    const SLAB_GEN: u16 = 13;
    const SLAB_SLOT_SIZE: u32 = 4096;
    const SLAB_SLOT_COUNT: u32 = 4;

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
    fn wire_helpers_roundtrip_and_overflow_rewind() {
        let mut buf = [0u8; 32];
        let mut w = WireWriter::new(&mut buf);
        assert!(w.write_u16(0)); // count placeholder
        assert!(encode_initrd_entry(&mut w, "edit.elf", 12345));
        let mark_before_overflow = w.pos();
        // Exceeds remaining space: must return false and rewind cleanly.
        assert!(!encode_initrd_entry(
            &mut w,
            "this_filename_is_way_too_long_for_buffer.elf",
            999
        ));
        assert_eq!(w.pos(), mark_before_overflow);
        assert!(w.patch_u16(0, 1));
        let len = w.finish();

        let mut r = WireReader::new(&buf[..len]);
        assert_eq!(r.read_u16(), Some(1));
        assert_eq!(decode_initrd_entry(&mut r), Some(("edit.elf", 12345)));
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn sh_rpc_client_full_user_tier_loopback() {
        let mut sys_backing = RingBacking::new();
        let (sys_prod, mut sys_cons) = sys_backing.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, mut peer_cons) = peer_backing.split();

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

        let console_tx: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let console_tx_srv = Arc::clone(&console_tx);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop_flag);

        let server = thread::spawn(move || {
            let mut srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let mut inflight = InflightSlotSet::new();
            let mut rx_queue: Vec<u8> = b"ls /\r".to_vec();
            let mut ext4_files: Vec<(String, Vec<u8>)> = Vec::new();
            let mut store_objs: Vec<(u64, String, Vec<u8>, bool, Vec<(String, String)>)> =
                Vec::new();
            let mut snaps: Vec<(String, u64, u32)> = Vec::new();
            let mut next_id: u64 = 1;

            while !stop_srv.load(Ordering::Acquire) {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let reply = match sqe.opcode {
                        sh_op::CONSOLE_WRITE => {
                            let res = match srv_slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            {
                                Some(src) => {
                                    console_tx_srv.lock().unwrap().extend_from_slice(src);
                                    src.len() as i64
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::slab(sqe.user_data, res, 0, SLAB_SLOT, SLAB_GEN, SH_REQ_SLOT_IDX, 0)
                        }
                        sh_op::CONSOLE_READ | sh_op::CONSOLE_WAIT => {
                            let res = match srv_slab.slot_slice_mut(
                                SH_RESP_SLOT_IDX,
                                DEFAULT_IO_SLAB_OFFSET,
                                sqe.len,
                            ) {
                                Some(dst) => {
                                    let n = rx_queue.len().min(dst.len());
                                    dst[..n].copy_from_slice(&rx_queue[..n]);
                                    rx_queue.drain(..n);
                                    n as i64
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::slab(
                                sqe.user_data,
                                res,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        sh_op::MONOTONIC_NS => Cqe {
                            user_data: sqe.user_data,
                            result: errno::OK,
                            flags: 0,
                            aux32: 0,
                            aux64: 123_456_789,
                        },
                        sh_op::SYS_INFO => {
                            let info = ShSysInfo {
                                online_cpus: 4,
                                iommu_kind: iommu_kind::ARM_SMMUV3,
                                total_frames: 65536,
                                free_frames: 40000,
                                sqpoll_serviced: 77,
                            };
                            let bytes = info.to_bytes();
                            assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, &bytes));
                            Cqe::slab(
                                sqe.user_data,
                                bytes.len() as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        sh_op::WALL_CLOCK => Cqe {
                            user_data: sqe.user_data,
                            result: 1,
                            flags: 0,
                            aux32: 0,
                            aux64: 1_798_270_000,
                        },
                        sh_op::RANDOM_BYTES => {
                            let dst = srv_slab
                                .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            for (i, b) in dst.iter_mut().enumerate() {
                                *b = 0xA0u8.wrapping_add(i as u8);
                            }
                            Cqe::slab(
                                sqe.user_data,
                                sqe.len as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        sh_op::LIST_INITRD => {
                            let dst = srv_slab
                                .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let mut w = WireWriter::new(dst);
                            w.write_u16(2);
                            encode_initrd_entry(&mut w, "edit.elf", 8192);
                            encode_initrd_entry(&mut w, "sh.elf", 16384);
                            let n = w.finish();
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        sh_op::FS_LS => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let path = String::from(r.read_str16().unwrap());
                            let dst = srv_slab
                                .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.args[0] as u32)
                                .unwrap();
                            let mut w = WireWriter::new(dst);
                            if path == "/ext4" {
                                w.write_u16(ext4_files.len() as u16);
                                for (p, data) in &ext4_files {
                                    encode_fs_entry(&mut w, p, data.len() as u32, false);
                                }
                            } else {
                                w.write_u16(1);
                                encode_fs_entry(&mut w, "README.TXT", 12, false);
                            }
                            let n = w.finish();
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        sh_op::FS_CAT => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let path = String::from(r.read_str16().unwrap());
                            if let Some((_, data)) = ext4_files.iter().find(|(p, _)| *p == path) {
                                assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, data));
                                Cqe::slab(
                                    sqe.user_data,
                                    data.len() as i64,
                                    0,
                                    SLAB_SLOT,
                                    SLAB_GEN,
                                    SH_RESP_SLOT_IDX,
                                    0,
                                )
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        sh_op::EXT4_MKDIR => Cqe::simple(sqe.user_data, errno::OK, 0),
                        sh_op::EXT4_WRITE => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let path = String::from(r.read_str16().unwrap());
                            let data = r.read_bytes16().unwrap().to_vec();
                            if let Some(slot) = ext4_files.iter_mut().find(|(p, _)| *p == path) {
                                slot.1 = data;
                            } else {
                                ext4_files.push((path, data));
                            }
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        sh_op::EXT4_RM => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let path = String::from(r.read_str16().unwrap());
                            ext4_files.retain(|(p, _)| *p != path);
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        sh_op::STORE_PUT => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let name = String::from(r.read_str16().unwrap());
                            let tcnt = r.read_u16().unwrap();
                            let mut tags = Vec::new();
                            for _ in 0..tcnt {
                                let k = String::from(r.read_str16().unwrap());
                                let v = String::from(r.read_str16().unwrap());
                                tags.push((k, v));
                            }
                            let data = r.read_bytes16().unwrap().to_vec();
                            let id = next_id;
                            next_id += 1;
                            store_objs.push((id, name, data, false, tags));
                            Cqe::simple(sqe.user_data, id as i64, 0)
                        }
                        sh_op::STORE_APPEND => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let name = String::from(r.read_str16().unwrap());
                            let data = r.read_bytes16().unwrap().to_vec();
                            if let Some(obj) = store_objs.iter_mut().find(|o| o.1 == name) {
                                obj.2.extend_from_slice(&data);
                                Cqe::simple(sqe.user_data, errno::OK, 0)
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        sh_op::STORE_GET => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let name = String::from(r.read_str16().unwrap());
                            if let Some(obj) = store_objs.iter().find(|o| o.1 == name) {
                                assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, &obj.2));
                                Cqe::slab(
                                    sqe.user_data,
                                    obj.2.len() as i64,
                                    0,
                                    SLAB_SLOT,
                                    SLAB_GEN,
                                    SH_RESP_SLOT_IDX,
                                    0,
                                )
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        sh_op::STORE_QUERY => {
                            assert!(inflight.acquire(SH_RESP_SLOT_IDX));
                            let dst = srv_slab
                                .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.args[0] as u32)
                                .unwrap();
                            let mut w = WireWriter::new(dst);
                            w.write_u16(store_objs.len() as u16);
                            for (id, name, data, sealed, tags) in &store_objs {
                                let refs: Vec<(&str, &str)> = tags
                                    .iter()
                                    .map(|(k, v)| (k.as_str(), v.as_str()))
                                    .collect();
                                encode_store_obj_record(
                                    &mut w,
                                    *id,
                                    name,
                                    data.len() as u64,
                                    1,
                                    *sealed,
                                    &refs,
                                );
                            }
                            let n = w.finish();
                            let _ = inflight.release(SH_RESP_SLOT_IDX);
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        sh_op::STORE_TAG_EDIT => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let name = String::from(r.read_str16().unwrap());
                            let add_n = r.read_u16().unwrap();
                            let mut adds = Vec::new();
                            for _ in 0..add_n {
                                adds.push((
                                    String::from(r.read_str16().unwrap()),
                                    String::from(r.read_str16().unwrap()),
                                ));
                            }
                            let rem_n = r.read_u16().unwrap();
                            let mut rems = Vec::new();
                            for _ in 0..rem_n {
                                rems.push((
                                    String::from(r.read_str16().unwrap()),
                                    String::from(r.read_str16().unwrap()),
                                ));
                            }
                            if let Some(obj) = store_objs.iter_mut().find(|o| o.1 == name) {
                                for pair in adds {
                                    obj.4.push(pair);
                                }
                                for pair in rems {
                                    obj.4.retain(|t| *t != pair);
                                }
                                let refs: Vec<(&str, &str)> = obj
                                    .4
                                    .iter()
                                    .map(|(k, v)| (k.as_str(), v.as_str()))
                                    .collect();
                                let dst = srv_slab
                                    .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.args[0] as u32)
                                    .unwrap();
                                let mut w = WireWriter::new(dst);
                                w.write_kv_list(&refs);
                                let n = w.finish();
                                Cqe::slab(
                                    sqe.user_data,
                                    n as i64,
                                    0,
                                    SLAB_SLOT,
                                    SLAB_GEN,
                                    SH_RESP_SLOT_IDX,
                                    0,
                                )
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        sh_op::STORE_SEAL => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let name = String::from(r.read_str16().unwrap());
                            if let Some(obj) = store_objs.iter_mut().find(|o| o.1 == name) {
                                obj.3 = true;
                                Cqe::simple(sqe.user_data, errno::OK, 0)
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        sh_op::STORE_DELETE => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let name = String::from(r.read_str16().unwrap());
                            if store_objs.iter().any(|o| o.1 == name && o.3) {
                                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                            } else {
                                store_objs.retain(|o| o.1 != name);
                                Cqe::simple(sqe.user_data, errno::OK, 0)
                            }
                        }
                        sh_op::STORE_SNAP_CREATE => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let name = String::from(r.read_str16().unwrap());
                            let txg = snaps.len() as u64 + 10;
                            snaps.push((name, txg, store_objs.len() as u32));
                            Cqe::simple(sqe.user_data, txg as i64, 0)
                        }
                        sh_op::STORE_SNAP_LIST => {
                            let dst = srv_slab
                                .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let mut w = WireWriter::new(dst);
                            w.write_u16(snaps.len() as u16);
                            for (name, txg, cnt) in &snaps {
                                encode_snap_entry(&mut w, name, *txg, *cnt);
                            }
                            let n = w.finish();
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        sh_op::STORE_ROLLBACK => Cqe::simple(sqe.user_data, errno::OK, 0),
                        sh_op::NET_INFO => {
                            let ni = ShNetInfo {
                                mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
                                _pad: [0; 2],
                                ip: [10, 0, 2, 15],
                                mask: [255, 255, 255, 0],
                                gateway: [10, 0, 2, 2],
                                iommu_kind: iommu_kind::ARM_SMMUV3,
                            };
                            let bytes = ni.to_bytes();
                            assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, &bytes));
                            Cqe::slab(
                                sqe.user_data,
                                bytes.len() as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        sh_op::NET_DNS_RESOLVE => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let host = r.read_str16().unwrap();
                            if host == "example.com" {
                                Cqe {
                                    user_data: sqe.user_data,
                                    result: errno::OK,
                                    flags: 0,
                                    aux32: u32::from_be_bytes([93, 184, 216, 34]),
                                    aux64: 0,
                                }
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        sh_op::NET_PING => Cqe::simple(sqe.user_data, 250 + sqe.args[1] as i64, 0),
                        sh_op::NET_HTTP_GET => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let host_hdr = String::from(r.read_str16().unwrap());
                            let path = String::from(r.read_str16().unwrap());
                            let scheme = if (sqe.args[2] & SH_HTTP_FLAG_TLS) != 0 {
                                "HTTPS"
                            } else {
                                "HTTP"
                            };
                            let body = format!("{scheme} 200 {host_hdr}{path}");
                            assert!(srv_slab.write_from(SH_RESP_SLOT_IDX, 0, body.as_bytes()));
                            Cqe::slab(
                                sqe.user_data,
                                body.len() as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        sh_op::EXEC_USER_PROGRAM => {
                            let req = srv_slab.slot_slice(SH_REQ_SLOT_IDX, 0, sqe.len).unwrap();
                            let mut r = WireReader::new(req);
                            let name = String::from(r.read_str16().unwrap());
                            let argc = r.read_u16().unwrap();
                            let mut argv = Vec::new();
                            for _ in 0..argc {
                                argv.push(String::from(r.read_str16().unwrap()));
                            }
                            let envc = r.read_u16().unwrap();
                            let mut envp = Vec::new();
                            for _ in 0..envc {
                                envp.push((
                                    String::from(r.read_str16().unwrap()),
                                    String::from(r.read_str16().unwrap()),
                                ));
                            }
                            let capture = (sqe.args[0] & SH_EXEC_FLAG_CAPTURE_STDOUT) != 0;
                            let dst = srv_slab
                                .slot_slice_mut(SH_RESP_SLOT_IDX, 0, sqe.args[1] as u32)
                                .unwrap();
                            let written = if name == "edit" {
                                let out_str = format!(
                                    "ran {name} args={argv:?} env={envp:?}"
                                );
                                let cap_bytes = if capture { out_str.as_bytes() } else { b"" };
                                encode_exec_response(dst, true, 0, cap_bytes).unwrap()
                            } else {
                                encode_exec_response(dst, false, 0, b"").unwrap()
                            };
                            Cqe::slab(
                                sqe.user_data,
                                written as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                SH_RESP_SLOT_IDX,
                                0,
                            )
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                    };

                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                }
                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                } else {
                    let _ = peer_cons.arm_notify_and_check_empty();
                    thread::yield_now();
                }
            }
        });

        let mut client = ShellRpcClient::new(peer_prod, client_slab, CapId(88));
        let mut scratch = vec![0u8; 4096];

        // Console write / read / wait
        assert_eq!(client.console_write(&mut sys, b"hello sh\n"), Ok(9));
        assert_eq!(console_tx.lock().unwrap().as_slice(), b"hello sh\n");
        let mut rx = [0u8; 8];
        let n1 = client.console_read(&mut sys, &mut rx[..2]).unwrap();
        assert_eq!(&rx[..n1], b"ls");
        let n2 = client.console_wait(&mut sys, 20, &mut rx).unwrap();
        assert_eq!(&rx[..n2], b" /\r");

        // Clocks, sys_info, RNG, initrd
        assert_eq!(client.monotonic_ns(&mut sys), Ok(123_456_789));
        let si = client.sys_info(&mut sys).unwrap();
        assert_eq!(si.online_cpus, 4);
        assert_eq!(si.total_frames, 65536);
        assert_eq!(client.wall_clock_unix_secs(&mut sys), Ok(Some(1_798_270_000)));
        let mut rng = [0u8; 4];
        assert_eq!(client.random_bytes(&mut sys, &mut rng), Ok(4));
        assert_eq!(rng, [0xA0, 0xA1, 0xA2, 0xA3]);

        let n = client.list_initrd_raw(&mut sys, &mut scratch).unwrap();
        let mut r = WireReader::new(&scratch[..n]);
        assert_eq!(r.read_u16(), Some(2));
        assert_eq!(decode_initrd_entry(&mut r), Some(("edit.elf", 8192)));
        assert_eq!(decode_initrd_entry(&mut r), Some(("sh.elf", 16384)));

        // FS & /ext4 ops
        assert_eq!(client.ext4_mkdir(&mut sys, "/ext4/work"), Ok(()));
        assert_eq!(
            client.ext4_write(&mut sys, "/ext4/work/a.txt", b"payload"),
            Ok(())
        );
        let n = client
            .fs_cat(&mut sys, "/ext4/work/a.txt", &mut scratch)
            .unwrap();
        assert_eq!(&scratch[..n], b"payload");
        let n = client.fs_ls_raw(&mut sys, "/ext4", &mut scratch).unwrap();
        let mut r = WireReader::new(&scratch[..n]);
        assert_eq!(r.read_u16(), Some(1));
        assert_eq!(
            decode_fs_entry(&mut r),
            Some(("/ext4/work/a.txt", 7, false))
        );
        assert_eq!(client.ext4_rm(&mut sys, "/ext4/work/a.txt"), Ok(()));

        // cairn-store CRUD + tags + seal + snapshots
        let id = client
            .store_put(&mut sys, "notes.md", &[("tag", "work")], b"v1")
            .unwrap();
        assert_eq!(id, 1);
        assert_eq!(client.store_append(&mut sys, "notes.md", b"+v2"), Ok(()));
        let n = client.store_get(&mut sys, "notes.md", &mut scratch).unwrap();
        assert_eq!(&scratch[..n], b"v1+v2");

        let n = client
            .store_tag_edit_raw(
                &mut sys,
                "notes.md",
                &[("env", "dev")],
                &[("tag", "work")],
                &mut scratch,
            )
            .unwrap();
        let mut r = WireReader::new(&scratch[..n]);
        assert_eq!(r.read_u16(), Some(1));
        assert_eq!(r.read_str16(), Some("env"));
        assert_eq!(r.read_str16(), Some("dev"));

        let n = client.store_query_raw(&mut sys, &[], &mut scratch).unwrap();
        let mut r = WireReader::new(&scratch[..n]);
        assert_eq!(r.read_u16(), Some(1));
        assert_eq!(r.read_u64(), Some(1));
        assert_eq!(r.read_str16(), Some("notes.md"));

        assert_eq!(client.store_snap_create(&mut sys, "s1"), Ok(10));
        let n = client.store_snap_list_raw(&mut sys, &mut scratch).unwrap();
        let mut r = WireReader::new(&scratch[..n]);
        assert_eq!(r.read_u16(), Some(1));
        assert_eq!(decode_snap_entry(&mut r), Some(("s1", 10, 1)));
        assert_eq!(client.store_rollback(&mut sys, "s1"), Ok(()));

        assert_eq!(client.store_seal(&mut sys, "notes.md"), Ok(()));
        assert_eq!(
            client.store_delete(&mut sys, "notes.md"),
            Err(errno::ERR_PERM)
        );

        // Networking: info, DNS, ping, HTTP, HTTPS
        let ni = client.net_info(&mut sys).unwrap();
        assert_eq!(ni.ip, [10, 0, 2, 15]);
        assert_eq!(
            client.net_dns_resolve(&mut sys, "example.com"),
            Ok([93, 184, 216, 34])
        );
        assert_eq!(client.net_ping(&mut sys, [10, 0, 2, 2], 3), Ok(253));
        let n = client
            .net_http_get(&mut sys, [10, 0, 2, 2], 80, false, "10.0.2.2", "/", &mut scratch)
            .unwrap();
        assert_eq!(&scratch[..n], b"HTTP 200 10.0.2.2/");
        let n = client
            .net_http_get(
                &mut sys,
                [93, 184, 216, 34],
                443,
                true,
                "example.com",
                "/tls",
                &mut scratch,
            )
            .unwrap();
        assert_eq!(&scratch[..n], b"HTTPS 200 example.com/tls");

        // User program execution: live, captured, and not-found
        let mut cap_buf = [0u8; 256];
        let ran = client
            .exec_user_program(
                &mut sys,
                "edit",
                &["notes.md"],
                &[("TABSTOP", "2")],
                Some(&mut cap_buf),
            )
            .unwrap();
        let (code, cap_len) = ran.expect("expected edit to run");
        assert_eq!(code, 0);
        let cap_text = core::str::from_utf8(&cap_buf[..cap_len]).unwrap();
        assert!(cap_text.contains("ran edit"));
        assert!(cap_text.contains("TABSTOP"));

        assert_eq!(
            client.exec_user_program(&mut sys, "nonexistent", &[], &[], None),
            Ok(None)
        );

        stop_flag.store(true, Ordering::Release);
        server.join().expect("mock sh_rpc server panicked");

        while let Some(sqe) = sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 88);
        }
        sys_cons.commit_sq();
    }
}
