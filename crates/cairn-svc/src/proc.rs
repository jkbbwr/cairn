//! Zero-copy SPSC standalone program launch and I/O protocol (`cairn.proc.v1`).
//!
//! Connects a standalone Cairn ELF program running as `SPAWN_ROLE_IPC_PRODUCER`
//! (`is_producer = 1`) to its supervisor (`init` / `cairn-sh`) over a peer SPSC
//! `RingProducer`/`RingConsumer` pair, 16-slot shared `BufferSlab`,
//! `peer_doorbell_cap`, and `cap_endpoint_cap`.
//!
//! Launch arguments, flags, and pre-staged capability grants are passed by the
//! supervisor in shared `BufferSlab` slot [`LAUNCH_SLAB_SLOT_IDX`] (`15`).

use core::fmt;
use core::mem::size_of;

use cairn_abi::{CapId, RingProducer, Sqe, errno, opcode};
use cairn_rt::{SlabView, SystemRing, UserBootstrap};

use crate::rpc::RpcClient;
use crate::wire::{WireReader, WireWriter};

/// Shared `BufferSlab` slot index carrying the read-only [`LaunchHeader`] and UTF-8 arguments.
pub const LAUNCH_SLAB_SLOT_IDX: u32 = 15;

/// Default shared `BufferSlab` slot index used for request payloads (stdout, stdin, keys/paths).
pub const PROC_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot index used for secondary data payloads
/// (`STORE_GET`/`STORE_PUT`/`FS_READ`/`FS_WRITE`).
pub const PROC_DATA_SLOT_IDX: u32 = 1;

/// Magic number identifying a valid launch block (`"CARN"` in big-endian ASCII).
pub const LAUNCH_MAGIC: u32 = 0x4341_524E;

/// Maximum number of command-line arguments encoded in a [`LaunchHeader`].
pub const LAUNCH_MAX_ARGS: usize = 16;

/// Maximum number of capability escrow grants encoded in a [`LaunchHeader`].
pub const LAUNCH_MAX_GRANTS: usize = 8;

/// Launch flag indicating the program was started in an interactive session.
pub const LAUNCH_FLAG_INTERACTIVE: u32 = 1 << 0;

/// Launch flag indicating a typed property section follows the argument strings in slot 15.
pub const LAUNCH_FLAG_HAS_PROPS: u32 = 1 << 1;

/// Magic number identifying the typed property section (`"PROP"` in big-endian ASCII).
pub const LAUNCH_PROP_MAGIC: u32 = 0x5052_4F50;

/// Type tags for typed scoped launch properties in a launch block.
pub mod prop_kind {
    pub const STR: u8 = 1;
    pub const INT: u8 = 2;
    pub const BOOL: u8 = 3;
    pub const CAP: u8 = 4;
}

/// Borrowed typed value stored in a launch property record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchPropValue<'a> {
    Str(&'a str),
    Int(i64),
    Bool(bool),
    Cap(CapId),
}

/// Borrowed key-value launch property passed by the supervisor in slot 15.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchProp<'a> {
    pub key: &'a str,
    pub value: LaunchPropValue<'a>,
}

/// Header placed at the 4-byte-aligned offset immediately after the last argument byte
/// in slot 15 when [`LAUNCH_FLAG_HAS_PROPS`] is set.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PropSectionHeader {
    pub magic: u32,
    pub prop_count: u16,
    pub _pad: u16,
}

const _: () = assert!(size_of::<PropSectionHeader>() == 8);

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// child's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0x90C0_0000_0000_0000;

/// Pre-staged capability escrow grant handed to a launched program in [`LaunchHeader`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LaunchGrant {
    pub tag: u32,
    pub grant_id: u32,
    pub seq_token: u64,
}

/// Fixed-size binary header placed at offset 0 of shared `BufferSlab` slot 15.
///
/// Argument UTF-8 bytes are stored sequentially immediately after this header,
/// addressed by `(arg_offsets[i], arg_lens[i])` relative to the start of slot 15.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchHeader {
    pub magic: u32,
    pub flags: u32,
    pub argc: u32,
    pub grant_count: u32,
    pub arg_offsets: [u16; LAUNCH_MAX_ARGS],
    pub arg_lens: [u16; LAUNCH_MAX_ARGS],
    pub grants: [LaunchGrant; LAUNCH_MAX_GRANTS],
}

impl Default for LaunchHeader {
    fn default() -> Self {
        Self {
            magic: 0,
            flags: 0,
            argc: 0,
            grant_count: 0,
            arg_offsets: [0; LAUNCH_MAX_ARGS],
            arg_lens: [0; LAUNCH_MAX_ARGS],
            grants: [LaunchGrant::default(); LAUNCH_MAX_GRANTS],
        }
    }
}

const _: () = assert!(size_of::<LaunchGrant>() == 16);
const _: () = assert!(size_of::<LaunchHeader>() == 208);
const _: () = assert!(size_of::<LaunchHeader>() <= 256);

/// Encodes a [`LaunchHeader`] and UTF-8 argument payload into `dst` (typically slab slot 15).
///
/// Zeroes `dst`, writes [`LaunchHeader`] at offset 0 and each argument sequentially
/// starting at `size_of::<LaunchHeader>()`, and returns total bytes written.
/// Returns [`errno::ERR_INVAL`] if `dst` is too small or `args`/`grants` exceed limits.
pub fn encode_launch_block(
    dst: &mut [u8],
    flags: u32,
    args: &[&str],
    grants: &[LaunchGrant],
) -> Result<usize, i64> {
    encode_launch_block_with_props(dst, flags, args, grants, &[])
}

/// Encodes a [`LaunchHeader`], UTF-8 argument payload, and optional typed launch properties
/// into `dst` (typically slab slot 15).
///
/// When `props` is empty, produces an identical layout to [`encode_launch_block`] without
/// setting [`LAUNCH_FLAG_HAS_PROPS`]. When `props` is non-empty, sets
/// [`LAUNCH_FLAG_HAS_PROPS`], aligns to 4 bytes after the last argument byte, writes a
/// [`PropSectionHeader`], and appends each property record `(kind: u8, key_len: u8,
/// val_len: u16 LE, key_bytes, val_bytes)`.
///
/// Returns [`errno::ERR_INVAL`] without modifying `dst` if any limit or buffer bound is
/// exceeded or a property key is empty.
pub fn encode_launch_block_with_props(
    dst: &mut [u8],
    flags: u32,
    args: &[&str],
    grants: &[LaunchGrant],
    props: &[LaunchProp<'_>],
) -> Result<usize, i64> {
    let header_len = size_of::<LaunchHeader>();
    if dst.len() < header_len || args.len() > LAUNCH_MAX_ARGS || grants.len() > LAUNCH_MAX_GRANTS {
        return Err(errno::ERR_INVAL);
    }

    // Pre-validate that all argument offsets, lengths, and total bytes fit.
    let mut check_cursor = header_len;
    for arg in args {
        let len = arg.len();
        if u16::try_from(check_cursor).is_err() || u16::try_from(len).is_err() {
            return Err(errno::ERR_INVAL);
        }
        check_cursor = check_cursor.checked_add(len).ok_or(errno::ERR_INVAL)?;
        if check_cursor > dst.len() {
            return Err(errno::ERR_INVAL);
        }
    }

    if !props.is_empty() {
        if u16::try_from(props.len()).is_err() {
            return Err(errno::ERR_INVAL);
        }
        check_cursor = check_cursor.checked_add(3).ok_or(errno::ERR_INVAL)? & !3;
        check_cursor = check_cursor
            .checked_add(size_of::<PropSectionHeader>())
            .ok_or(errno::ERR_INVAL)?;
        if check_cursor > dst.len() {
            return Err(errno::ERR_INVAL);
        }
        for prop in props {
            let key_len = prop.key.len();
            if key_len == 0 || key_len > u8::MAX as usize {
                return Err(errno::ERR_INVAL);
            }
            let val_len = match prop.value {
                LaunchPropValue::Str(s) => {
                    if u16::try_from(s.len()).is_err() {
                        return Err(errno::ERR_INVAL);
                    }
                    s.len()
                }
                LaunchPropValue::Int(_) => 8,
                LaunchPropValue::Bool(_) => 1,
                LaunchPropValue::Cap(_) => 4,
            };
            let rec_len = 4usize
                .checked_add(key_len)
                .and_then(|v| v.checked_add(val_len))
                .ok_or(errno::ERR_INVAL)?;
            check_cursor = check_cursor.checked_add(rec_len).ok_or(errno::ERR_INVAL)?;
            if check_cursor > dst.len() {
                return Err(errno::ERR_INVAL);
            }
        }
    }

    dst.fill(0);

    let effective_flags = if props.is_empty() {
        flags & !LAUNCH_FLAG_HAS_PROPS
    } else {
        flags | LAUNCH_FLAG_HAS_PROPS
    };

    let mut header = LaunchHeader {
        magic: LAUNCH_MAGIC,
        flags: effective_flags,
        argc: args.len() as u32,
        grant_count: grants.len() as u32,
        arg_offsets: [0; LAUNCH_MAX_ARGS],
        arg_lens: [0; LAUNCH_MAX_ARGS],
        grants: [LaunchGrant::default(); LAUNCH_MAX_GRANTS],
    };

    for (slot, grant) in header.grants.iter_mut().zip(grants.iter()) {
        *slot = *grant;
    }

    let mut cursor = header_len;
    for (i, arg) in args.iter().enumerate() {
        let bytes = arg.as_bytes();
        header.arg_offsets[i] = cursor as u16;
        header.arg_lens[i] = bytes.len() as u16;
        dst[cursor..cursor + bytes.len()].copy_from_slice(bytes);
        cursor += bytes.len();
    }

    // SAFETY: `LaunchHeader` is `#[repr(C)]` with 0 padding bytes (208 bytes verified at
    // compile time) and `dst.len() >= size_of::<LaunchHeader>()`.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (&header as *const LaunchHeader).cast::<u8>(),
            dst.as_mut_ptr(),
            header_len,
        );
    }

    if !props.is_empty() {
        cursor = (cursor + 3) & !3;
        dst[cursor..cursor + 4].copy_from_slice(&LAUNCH_PROP_MAGIC.to_le_bytes());
        dst[cursor + 4..cursor + 6].copy_from_slice(&(props.len() as u16).to_le_bytes());
        dst[cursor + 6..cursor + 8].copy_from_slice(&0u16.to_le_bytes());
        cursor += size_of::<PropSectionHeader>();

        for prop in props {
            let key_bytes = prop.key.as_bytes();
            let (kind, val_len): (u8, u16) = match prop.value {
                LaunchPropValue::Str(s) => (prop_kind::STR, s.len() as u16),
                LaunchPropValue::Int(_) => (prop_kind::INT, 8),
                LaunchPropValue::Bool(_) => (prop_kind::BOOL, 1),
                LaunchPropValue::Cap(_) => (prop_kind::CAP, 4),
            };
            dst[cursor] = kind;
            dst[cursor + 1] = key_bytes.len() as u8;
            dst[cursor + 2..cursor + 4].copy_from_slice(&val_len.to_le_bytes());
            cursor += 4;

            dst[cursor..cursor + key_bytes.len()].copy_from_slice(key_bytes);
            cursor += key_bytes.len();

            match prop.value {
                LaunchPropValue::Str(s) => {
                    let sb = s.as_bytes();
                    dst[cursor..cursor + sb.len()].copy_from_slice(sb);
                    cursor += sb.len();
                }
                LaunchPropValue::Int(v) => {
                    dst[cursor..cursor + 8].copy_from_slice(&v.to_le_bytes());
                    cursor += 8;
                }
                LaunchPropValue::Bool(b) => {
                    dst[cursor] = u8::from(b);
                    cursor += 1;
                }
                LaunchPropValue::Cap(c) => {
                    dst[cursor..cursor + 4].copy_from_slice(&c.raw().to_le_bytes());
                    cursor += 4;
                }
            }
        }
    }

    Ok(cursor)
}

fn find_prop_section(buf: &[u8], hdr: &LaunchHeader) -> Result<Option<(usize, usize)>, ()> {
    if (hdr.flags & LAUNCH_FLAG_HAS_PROPS) == 0 {
        return Ok(None);
    }
    let mut arg_end = size_of::<LaunchHeader>();
    for i in 0..(hdr.argc as usize) {
        let off = hdr.arg_offsets[i] as usize;
        let len = hdr.arg_lens[i] as usize;
        let end = off.checked_add(len).ok_or(())?;
        if off < size_of::<LaunchHeader>() || end > buf.len() {
            return Err(());
        }
        if end > arg_end {
            arg_end = end;
        }
    }
    let sec_off = arg_end.checked_add(3).ok_or(())? & !3;
    let rec_start = sec_off
        .checked_add(size_of::<PropSectionHeader>())
        .ok_or(())?;
    if rec_start > buf.len() {
        return Err(());
    }
    let magic = u32::from_le_bytes([
        buf[sec_off],
        buf[sec_off + 1],
        buf[sec_off + 2],
        buf[sec_off + 3],
    ]);
    if magic != LAUNCH_PROP_MAGIC {
        return Err(());
    }
    let prop_count = u16::from_le_bytes([buf[sec_off + 4], buf[sec_off + 5]]) as usize;
    Ok(Some((rec_start, prop_count)))
}

fn decode_prop_record<'a>(buf: &'a [u8], pos: usize) -> Option<(LaunchProp<'a>, usize)> {
    let header_end = pos.checked_add(4)?;
    if header_end > buf.len() {
        return None;
    }
    let kind = buf[pos];
    let key_len = buf[pos + 1] as usize;
    let val_len = u16::from_le_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
    if key_len == 0 {
        return None;
    }
    let key_end = header_end.checked_add(key_len)?;
    let val_end = key_end.checked_add(val_len)?;
    if val_end > buf.len() {
        return None;
    }
    let key = core::str::from_utf8(&buf[header_end..key_end]).ok()?;
    let val_bytes = &buf[key_end..val_end];
    let value = match kind {
        prop_kind::STR => {
            let s = core::str::from_utf8(val_bytes).ok()?;
            LaunchPropValue::Str(s)
        }
        prop_kind::INT => {
            let arr: [u8; 8] = val_bytes.try_into().ok()?;
            LaunchPropValue::Int(i64::from_le_bytes(arr))
        }
        prop_kind::BOOL => {
            if val_bytes.len() != 1 {
                return None;
            }
            match val_bytes[0] {
                0 => LaunchPropValue::Bool(false),
                1 => LaunchPropValue::Bool(true),
                _ => return None,
            }
        }
        prop_kind::CAP => {
            let arr: [u8; 4] = val_bytes.try_into().ok()?;
            LaunchPropValue::Cap(CapId(u32::from_le_bytes(arr)))
        }
        _ => return None,
    };
    Some((LaunchProp { key, value }, val_end))
}

/// Bounds-checked read-only view over a launch block in shared `BufferSlab` slot 15.
#[derive(Clone, Copy, Debug)]
pub struct LaunchView<'a>(&'a [u8]);

impl<'a> LaunchView<'a> {
    /// Parses a launch block buffer, validating minimum size, [`LAUNCH_MAGIC`], and counts.
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < size_of::<LaunchHeader>() {
            return None;
        }
        // SAFETY: `buf.len() >= size_of::<LaunchHeader>()` and `read_unaligned` handles
        // arbitrary slice alignment.
        let hdr = unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<LaunchHeader>()) };
        if hdr.magic != LAUNCH_MAGIC
            || (hdr.argc as usize) > LAUNCH_MAX_ARGS
            || (hdr.grant_count as usize) > LAUNCH_MAX_GRANTS
        {
            return None;
        }
        if let Some((mut pos, prop_count)) = find_prop_section(buf, &hdr).ok()? {
            for _ in 0..prop_count {
                let (_, next_pos) = decode_prop_record(buf, pos)?;
                pos = next_pos;
            }
        }
        Some(Self(buf))
    }

    #[inline]
    fn header(&self) -> LaunchHeader {
        // SAFETY: `Self::parse` guarantees `self.0.len() >= size_of::<LaunchHeader>()`.
        unsafe { core::ptr::read_unaligned(self.0.as_ptr().cast::<LaunchHeader>()) }
    }

    /// Returns the launch flags bitmask (e.g. [`LAUNCH_FLAG_INTERACTIVE`]).
    #[inline]
    pub fn flags(&self) -> u32 {
        self.header().flags
    }

    /// Returns the number of launch arguments.
    #[inline]
    pub fn argc(&self) -> usize {
        self.header().argc as usize
    }

    /// Returns the `idx`-th UTF-8 argument string, or `None` if out of bounds or invalid UTF-8.
    pub fn arg(&self, idx: usize) -> Option<&'a str> {
        let hdr = self.header();
        if idx >= (hdr.argc as usize) || idx >= LAUNCH_MAX_ARGS {
            return None;
        }
        let off = hdr.arg_offsets[idx] as usize;
        let len = hdr.arg_lens[idx] as usize;
        let end = off.checked_add(len)?;
        if off < size_of::<LaunchHeader>() || end > self.0.len() {
            return None;
        }
        core::str::from_utf8(&self.0[off..end]).ok()
    }

    /// Returns the number of pre-staged capability grants.
    #[inline]
    pub fn grant_count(&self) -> usize {
        self.header().grant_count as usize
    }

    /// Returns the `idx`-th pre-staged [`LaunchGrant`], or `None` if out of bounds.
    pub fn grant(&self, idx: usize) -> Option<LaunchGrant> {
        let hdr = self.header();
        if idx >= (hdr.grant_count as usize) || idx >= LAUNCH_MAX_GRANTS {
            return None;
        }
        Some(hdr.grants[idx])
    }

    /// Returns the number of typed launch properties in this launch block.
    pub fn prop_count(&self) -> usize {
        let hdr = self.header();
        match find_prop_section(self.0, &hdr) {
            Ok(Some((_, count))) => count,
            _ => 0,
        }
    }

    /// Returns the `idx`-th typed launch property, or `None` if out of bounds.
    pub fn prop(&self, idx: usize) -> Option<LaunchProp<'a>> {
        let hdr = self.header();
        let (mut pos, count) = find_prop_section(self.0, &hdr).ok()??;
        if idx >= count {
            return None;
        }
        for i in 0..=idx {
            let (prop, next_pos) = decode_prop_record(self.0, pos)?;
            if i == idx {
                return Some(prop);
            }
            pos = next_pos;
        }
        None
    }

    /// Returns the first typed launch property value matching `key`, or `None` if absent.
    pub fn prop_by_key(&self, key: &str) -> Option<LaunchPropValue<'a>> {
        let hdr = self.header();
        let (mut pos, count) = find_prop_section(self.0, &hdr).ok()??;
        for _ in 0..count {
            let (prop, next_pos) = decode_prop_record(self.0, pos)?;
            if prop.key == key {
                return Some(prop.value);
            }
            pos = next_pos;
        }
        None
    }

    /// Returns the string value of launch property `key`, or `None` if absent or another type.
    #[inline]
    pub fn prop_str(&self, key: &str) -> Option<&'a str> {
        match self.prop_by_key(key)? {
            LaunchPropValue::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Returns the `i64` value of launch property `key`, or `None` if absent or another type.
    #[inline]
    pub fn prop_int(&self, key: &str) -> Option<i64> {
        match self.prop_by_key(key)? {
            LaunchPropValue::Int(v) => Some(v),
            _ => None,
        }
    }

    /// Returns the `bool` value of launch property `key`, or `None` if absent or another type.
    #[inline]
    pub fn prop_bool(&self, key: &str) -> Option<bool> {
        match self.prop_by_key(key)? {
            LaunchPropValue::Bool(v) => Some(v),
            _ => None,
        }
    }

    /// Returns the [`CapId`] value of launch property `key`, or `None` if absent or another type.
    #[inline]
    pub fn prop_cap(&self, key: &str) -> Option<CapId> {
        match self.prop_by_key(key)? {
            LaunchPropValue::Cap(c) => Some(c),
            _ => None,
        }
    }
}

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

/// Child-side client handle for the `cairn.proc.v1` standalone program protocol.
pub struct ProcClient {
    rpc: RpcClient,
    endpoint: CapId,
}

impl ProcClient {
    /// Creates a new [`ProcClient`] over an established peer SPSC ring, shared
    /// `BufferSlab`, peer wakeup `Doorbell`, and capability transfer `CapEndpoint`.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId, endpoint: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
            endpoint,
        }
    }

    /// Constructs a [`ProcClient`] from a child domain's [`UserBootstrap`] descriptor.
    ///
    /// Returns `None` if the domain was not spawned as `SPAWN_ROLE_IPC_PRODUCER`
    /// (`is_producer != 1`) or if the peer ring / shared slab pointers are unpopulated.
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and shared slab virtual
    /// addresses in `boot` must be valid, properly aligned mappings.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 1)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self {
            rpc,
            endpoint: CapId(boot.cap_endpoint_cap),
        })
    }

    /// Returns the capability transfer endpoint associated with this process.
    #[inline]
    pub fn endpoint(&self) -> CapId {
        self.endpoint
    }

    /// Returns a read-only reference to the underlying shared `SlabView`.
    #[inline]
    pub fn slab(&self) -> &SlabView {
        self.rpc.slab()
    }

    /// Parses and returns the launch block view from shared `BufferSlab` slot 15.
    #[inline]
    pub fn launch_view(&self) -> Option<LaunchView<'_>> {
        let slice = self
            .rpc
            .slab()
            .slot_slice(LAUNCH_SLAB_SLOT_IDX, 0, self.rpc.slab().slot_size())?;
        LaunchView::parse(slice)
    }

    /// Returns the `idx`-th launch argument from slab slot 15, if present.
    #[inline]
    pub fn arg(&self, idx: usize) -> Option<&str> {
        self.launch_view()?.arg(idx)
    }

    /// Returns the number of launch arguments in slab slot 15 (0 if no launch block).
    #[inline]
    pub fn argc(&self) -> usize {
        self.launch_view().map_or(0, |v| v.argc())
    }

    /// Returns the launch flags bitmask from slab slot 15 (0 if no launch block).
    #[inline]
    pub fn launch_flags(&self) -> u32 {
        self.launch_view().map_or(0, |v| v.flags())
    }

    /// Returns the number of pre-staged capability grants in slab slot 15.
    #[inline]
    pub fn grant_count(&self) -> usize {
        self.launch_view().map_or(0, |v| v.grant_count())
    }

    /// Returns the `idx`-th pre-staged capability grant from slab slot 15, if present.
    #[inline]
    pub fn grant(&self, idx: usize) -> Option<LaunchGrant> {
        self.launch_view()?.grant(idx)
    }

    /// Returns the number of typed launch properties in slab slot 15.
    #[inline]
    pub fn prop_count(&self) -> usize {
        self.launch_view().map_or(0, |v| v.prop_count())
    }

    /// Returns the `idx`-th typed launch property from slab slot 15, if present.
    #[inline]
    pub fn prop(&self, idx: usize) -> Option<LaunchProp<'_>> {
        self.launch_view()?.prop(idx)
    }

    /// Returns the first typed launch property value matching `key` from slab slot 15.
    #[inline]
    pub fn prop_by_key(&self, key: &str) -> Option<LaunchPropValue<'_>> {
        self.launch_view()?.prop_by_key(key)
    }

    /// Returns the string value of launch property `key` from slab slot 15.
    #[inline]
    pub fn prop_str(&self, key: &str) -> Option<&str> {
        self.launch_view()?.prop_str(key)
    }

    /// Returns the `i64` value of launch property `key` from slab slot 15.
    #[inline]
    pub fn prop_int(&self, key: &str) -> Option<i64> {
        self.launch_view()?.prop_int(key)
    }

    /// Returns the `bool` value of launch property `key` from slab slot 15.
    #[inline]
    pub fn prop_bool(&self, key: &str) -> Option<bool> {
        self.launch_view()?.prop_bool(key)
    }

    /// Returns the [`CapId`] value of launch property `key` from slab slot 15.
    #[inline]
    pub fn prop_cap(&self, key: &str) -> Option<CapId> {
        self.launch_view()?.prop_cap(key)
    }

    /// Borrows this client and `sys` as a [`ProcStdout`] implementing [`core::fmt::Write`].
    #[inline]
    pub fn stdout<'a, 'b>(&'a mut self, sys: &'b mut SystemRing) -> ProcStdout<'a, 'b> {
        ProcStdout { client: self, sys }
    }

    /// Claims a pre-staged capability grant via `OP_CAP_RECV` on `self.endpoint`
    /// into receiver-chosen `dst_slot`, passing `grant.seq_token`.
    pub fn claim_grant(
        &self,
        sys: &mut SystemRing,
        grant: LaunchGrant,
        dst_slot: CapId,
        ud: u64,
    ) -> Result<CapId, i64> {
        if self.endpoint == CapId::INVALID {
            return Err(errno::ERR_BADCAP);
        }
        let cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_RECV,
            cap_or_grant: self.endpoint.raw(),
            user_data: ud,
            args: [
                grant.grant_id as u64,
                dst_slot.raw() as u64,
                grant.seq_token,
                0,
            ],
            ..Sqe::default()
        })?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(CapId(cqe.result as u32))
        }
    }

    /// Writes `bytes` to supervisor stdout via shared `BufferSlab` slot 0 (chunked to
    /// `slab.slot_size()`), returning total bytes written.
    pub fn write_stdout(&mut self, sys: &mut SystemRing, bytes: &[u8]) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let max_chunk = self.rpc.slab().slot_size() as usize;
        if max_chunk == 0 {
            return Err(errno::ERR_INVAL);
        }

        let mut total_written = 0usize;
        for chunk in bytes.chunks(max_chunk) {
            if !self.rpc.slab_mut().write_from(PROC_REQ_SLOT_IDX, 0, chunk) {
                return Err(errno::ERR_INVAL);
            }

            let ud = self.rpc.next_user_data();
            let sqe = self.rpc.slab_sqe(
                proc_op::WRITE_STDOUT,
                ud,
                PROC_REQ_SLOT_IDX,
                0,
                chunk.len() as u32,
                [0; 4],
            );
            let cqe = self.rpc.submit_sqe(sys, sqe)?;

            if cqe.result < 0 {
                return Err(cqe.result);
            }
            self.rpc.verify_slab_cqe(&cqe, PROC_REQ_SLOT_IDX)?;

            let written = (cqe.result as usize).min(chunk.len());
            total_written += written;
            if written < chunk.len() {
                break;
            }
        }
        Ok(total_written)
    }

    /// Writes a UTF-8 string slice to supervisor stdout, returning total bytes written.
    #[inline]
    pub fn write_str(&mut self, sys: &mut SystemRing, s: &str) -> Result<usize, i64> {
        self.write_stdout(sys, s.as_bytes())
    }

    /// Non-blocking read of up to `out.len()` bytes from supervisor stdin via slab slot 0,
    /// returning the number of bytes read (`0` if none queued).
    pub fn read_stdin(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let req_len = out.len().min(self.rpc.slab().slot_size() as usize) as u32;
        if req_len == 0
            || self
                .rpc
                .slab()
                .validate_range(PROC_REQ_SLOT_IDX, 0, req_len)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::READ_STDIN,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_REQ_SLOT_IDX)?;

        let count = (cqe.result as usize).min(req_len as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_REQ_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Shared two-slot read helper (`key` in slot 0, response bytes in slot 1, optional byte offset).
    fn two_slot_read_at(
        &mut self,
        sys: &mut SystemRing,
        op: u16,
        key: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let key_bytes = key.as_bytes();
        let slot_size = self.rpc.slab().slot_size() as usize;
        if key_bytes.is_empty() || key_bytes.len() > slot_size {
            return Err(errno::ERR_INVAL);
        }
        let dst_max = out.len().min(slot_size) as u32;
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(PROC_REQ_SLOT_IDX, 0, key_bytes)
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            op,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            key_bytes.len() as u32,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, offset, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Shared two-slot write helper (`key` in slot 0, payload in slot 1, mode flags in `args[2]`,
    /// optional byte offset in `args[3]`).
    ///
    /// `mode_flags`: `0` = overwrite/truncate, `1` = append, `2` = write at `offset`.
    fn two_slot_write_raw(
        &mut self,
        sys: &mut SystemRing,
        op: u16,
        key: &str,
        data: &[u8],
        mode_flags: u64,
        offset: u64,
    ) -> Result<(), i64> {
        let key_bytes = key.as_bytes();
        let slot_size = self.rpc.slab().slot_size() as usize;
        if key_bytes.is_empty() || key_bytes.len() > slot_size || data.len() > slot_size {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(PROC_REQ_SLOT_IDX, 0, key_bytes)
        {
            return Err(errno::ERR_INVAL);
        }
        if data.is_empty() {
            if self
                .rpc
                .slab()
                .validate_range(PROC_DATA_SLOT_IDX, 0, 0)
                .is_none()
            {
                return Err(errno::ERR_INVAL);
            }
        } else if !self.rpc.slab_mut().write_from(PROC_DATA_SLOT_IDX, 0, data) {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            op,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            key_bytes.len() as u32,
            [
                PROC_DATA_SLOT_IDX as u64,
                data.len() as u64,
                mode_flags,
                offset,
            ],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;

        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Shared two-slot write helper (`key` in slot 0, payload in slot 1, `append` flag in `args[2]`).
    fn two_slot_write_flags(
        &mut self,
        sys: &mut SystemRing,
        op: u16,
        key: &str,
        data: &[u8],
        append: bool,
    ) -> Result<(), i64> {
        self.two_slot_write_raw(sys, op, key, data, u64::from(append), 0)
    }

    /// Helper: encodes a request payload into `PROC_REQ_SLOT_IDX` (slot 0) via `encode`
    /// and submits `op`, returning `cqe.result` when `>= 0`.
    fn store_req_simple(
        &mut self,
        sys: &mut SystemRing,
        op: u16,
        encode: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<i64, i64> {
        let slot_cap = self.rpc.slab().slot_size();
        let req_len = {
            let Some(dst) = self.rpc.slab_mut().slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_cap)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = encode(dst) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self
            .rpc
            .slab_sqe(op, ud, PROC_REQ_SLOT_IDX, 0, req_len, [0; 4]);
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result)
        }
    }

    /// Reads a named `cairn-store` object into `out` via slab slot 0 (name) and slot 1 (data).
    pub fn store_get(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.two_slot_read_at(sys, proc_op::STORE_GET, name, 0, out)
    }

    /// Reads a chunk of a named `cairn-store` object starting at byte `offset`.
    pub fn store_get_at(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.two_slot_read_at(sys, proc_op::STORE_GET, name, offset, out)
    }

    /// Writes or creates a named `cairn-store` object via slab slot 0 (name) and slot 1 (data).
    pub fn store_put(&mut self, sys: &mut SystemRing, name: &str, data: &[u8]) -> Result<(), i64> {
        self.two_slot_write_flags(sys, proc_op::STORE_PUT, name, data, false)
    }

    /// Writes (`append = false`) or appends (`append = true`) a chunk to a named `cairn-store` object.
    pub fn store_put_chunk(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        data: &[u8],
        append: bool,
    ) -> Result<(), i64> {
        self.two_slot_write_flags(sys, proc_op::STORE_PUT, name, data, append)
    }

    /// Queries `cairn-store` objects matching an optional `"key=value"` `filter` (or all when
    /// `None`), writing wire-encoded [`StoreObjSummary`] records into `out` and returning byte length.
    pub fn store_query(
        &mut self,
        sys: &mut SystemRing,
        filter: Option<&str>,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let dst_max = out.len().min(slot_size) as u32;
        if dst_max == 0
            || self
                .rpc
                .slab()
                .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let req_len = {
            let Some(dst) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_size as u32)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = encode_store_query_req(dst, filter) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::STORE_QUERY,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Sets (`Some(v)`) or removes (`None`) metadata tag `key` on named `cairn-store` object `name`.
    pub fn store_tag(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::STORE_TAG, |dst| {
            encode_store_tag_req(dst, name, key, value)
        })?;
        Ok(())
    }

    /// Permanently seals a named `cairn-store` object immutable.
    pub fn store_seal(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::STORE_SEAL, |dst| {
            encode_store_name_req(dst, name)
        })?;
        Ok(())
    }

    /// Deletes an unsealed named `cairn-store` object.
    pub fn store_delete(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::STORE_DELETE, |dst| {
            encode_store_name_req(dst, name)
        })?;
        Ok(())
    }

    /// Creates an O(1) CoW `cairn-store` snapshot with `label`, returning its snapshot ID.
    pub fn store_snap_create(&mut self, sys: &mut SystemRing, label: &str) -> Result<u64, i64> {
        let id = self.store_req_simple(sys, proc_op::STORE_SNAP_CREATE, |dst| {
            encode_store_name_req(dst, label)
        })?;
        Ok(id as u64)
    }

    /// Lists all `cairn-store` snapshots, writing wire-encoded [`StoreSnapSummary`] records
    /// into `out` and returning byte length.
    pub fn store_snap_list(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let dst_max = out.len().min(slot_size) as u32;
        if dst_max == 0
            || self
                .rpc
                .slab()
                .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::STORE_SNAP_LIST,
            ud,
            PROC_DATA_SLOT_IDX,
            0,
            0,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Atomically rolls back `cairn-store` to the named snapshot `label`.
    pub fn store_rollback(&mut self, sys: &mut SystemRing, label: &str) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::STORE_ROLLBACK, |dst| {
            encode_store_name_req(dst, label)
        })?;
        Ok(())
    }

    /// Reads a `/ext4/...` or `/boot/...` file into `out` via slab slot 0 (path) and slot 1 (data).
    pub fn fs_read(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.two_slot_read_at(sys, proc_op::FS_READ, path, 0, out)
    }

    /// Reads a chunk of a `/ext4/...` or `/boot/...` file starting at byte `offset`.
    pub fn fs_read_at(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.two_slot_read_at(sys, proc_op::FS_READ, path, offset, out)
    }

    /// Writes a `/ext4/...` file via slab slot 0 (path) and slot 1 (data).
    pub fn fs_write(&mut self, sys: &mut SystemRing, path: &str, data: &[u8]) -> Result<(), i64> {
        self.two_slot_write_flags(sys, proc_op::FS_WRITE, path, data, false)
    }

    /// Writes (`append = false`) or appends (`append = true`) a chunk to a `/ext4/...` file.
    pub fn fs_write_chunk(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        data: &[u8],
        append: bool,
    ) -> Result<(), i64> {
        self.two_slot_write_flags(sys, proc_op::FS_WRITE, path, data, append)
    }

    /// Writes `data` into a `/ext4/...` file starting at byte `offset` without truncating bytes
    /// past `offset + data.len()`.
    pub fn fs_write_at(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<(), i64> {
        self.two_slot_write_raw(sys, proc_op::FS_WRITE, path, data, 2, offset)
    }

    /// Lists directory entries at `path`, writing wire-encoded [`FsDirEntrySummary`] records
    /// prefixed with `count: u16` into `out` and returning byte length.
    pub fn fs_list_dir(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let dst_max = out.len().min(slot_size) as u32;
        if dst_max == 0
            || self
                .rpc
                .slab()
                .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let req_len = {
            let Some(dst) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_size as u32)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = encode_fs_path_req(dst, path) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::FS_LIST_DIR,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Creates a directory at `path`.
    pub fn fs_mkdir(&mut self, sys: &mut SystemRing, path: &str) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::FS_MKDIR, |dst| encode_fs_path_req(dst, path))?;
        Ok(())
    }

    /// Removes a file or empty directory at `path`.
    pub fn fs_remove(&mut self, sys: &mut SystemRing, path: &str) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::FS_REMOVE, |dst| {
            encode_fs_path_req(dst, path)
        })?;
        Ok(())
    }

    /// Queries metadata `(exists, is_dir, size)` for `path`.
    pub fn fs_stat(&mut self, sys: &mut SystemRing, path: &str) -> Result<FsStatSummary, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let dst_max = (FS_STAT_WIRE_LEN.min(slot_size)) as u32;
        if (dst_max as usize) < FS_STAT_WIRE_LEN
            || self
                .rpc
                .slab()
                .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let req_len = {
            let Some(dst) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_size as u32)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = encode_fs_path_req(dst, path) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::FS_STAT,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let byte_len = (cqe.result as usize).min(FS_STAT_WIRE_LEN);
        let mut raw = [0u8; FS_STAT_WIRE_LEN];
        if byte_len < FS_STAT_WIRE_LEN
            || !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut raw[..byte_len])
        {
            return Err(errno::ERR_INVAL);
        }
        decode_fs_stat_resp(&raw).ok_or(errno::ERR_INVAL)
    }

    /// Spawns a child program `name` with `args` and `env`, capturing stdout into `stdout_out`
    /// and returning `(exit_code, stdout_bytes_written)`.
    pub fn proc_spawn(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        args: &[&str],
        env: &[(&str, &str)],
        stdout_out: &mut [u8],
    ) -> Result<(i32, usize), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let dst_max = stdout_out.len().min(slot_size) as u32;
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let req_len = {
            let Some(dst) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_size as u32)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = encode_proc_spawn_req(dst, name, args, env) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::PROC_SPAWN,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let exit_code = ((cqe.aux64 >> 32) as u32) as i32;
        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut stdout_out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok((exit_code, count))
    }

    /// Queries the supervisor's tracked domain list into `out`, returning record count.
    pub fn list_domains(
        &mut self,
        sys: &mut SystemRing,
        out: &mut [ProcDomainRecord],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let slot_size = self.rpc.slab().slot_size() as usize;
        let max_bytes = (out.len().saturating_mul(ProcDomainRecord::SIZE)).min(slot_size);
        let max_bytes = max_bytes - (max_bytes % ProcDomainRecord::SIZE);
        if max_bytes == 0 {
            return Ok(0);
        }
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, max_bytes as u32)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::LIST_DOMAINS,
            ud,
            PROC_DATA_SLOT_IDX,
            0,
            0,
            [PROC_DATA_SLOT_IDX as u64, max_bytes as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let byte_len = (cqe.result as usize).min(max_bytes);
        let count = byte_len / ProcDomainRecord::SIZE;
        let mut raw = [0u8; ProcDomainRecord::SIZE];
        for (i, slot) in out.iter_mut().take(count).enumerate() {
            let off = (i * ProcDomainRecord::SIZE) as u32;
            if !self.rpc.slab().read_into(PROC_DATA_SLOT_IDX, off, &mut raw) {
                return Err(errno::ERR_INVAL);
            }
            *slot = ProcDomainRecord::from_bytes(&raw).ok_or(errno::ERR_INVAL)?;
        }
        Ok(count)
    }

    /// Requests the supervisor to revoke a tracked domain capability by slot ID.
    /// Returns the number of CDT nodes torn down on success.
    pub fn revoke_domain(&mut self, sys: &mut SystemRing, cap_id: CapId) -> Result<u64, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::REVOKE_DOMAIN,
                user_data: ud,
                args: [cap_id.raw() as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u64)
        }
    }

    /// Resolves `hostname` to an IPv4 address via the supervisor's DNS/network service.
    pub fn net_dns_resolve(
        &mut self,
        sys: &mut SystemRing,
        hostname: &str,
    ) -> Result<[u8; 4], i64> {
        let bytes = hostname.as_bytes();
        let slot_size = self.rpc.slab().slot_size() as usize;
        if bytes.is_empty() || bytes.len() > slot_size {
            return Err(errno::ERR_INVAL);
        }
        if !self.rpc.slab_mut().write_from(PROC_REQ_SLOT_IDX, 0, bytes) {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::NET_DNS_RESOLVE,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            bytes.len() as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.aux32.to_be_bytes())
        }
    }

    /// Opens an outbound TCP connection to `dst_ip:dst_port`, returning a `conn_id`.
    pub fn net_tcp_connect(
        &mut self,
        sys: &mut SystemRing,
        dst_ip: [u8; 4],
        dst_port: u16,
    ) -> Result<u32, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::NET_TCP_CONNECT,
                user_data: ud,
                args: [u32::from_be_bytes(dst_ip) as u64, dst_port as u64, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Binds a TCP listener on `port`.
    pub fn net_tcp_listen(&mut self, sys: &mut SystemRing, port: u16) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::NET_TCP_LISTEN,
                user_data: ud,
                args: [port as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Accepts one incoming TCP connection on `port`, returning `(conn_id, peer_ip, peer_port)`.
    pub fn net_tcp_accept(
        &mut self,
        sys: &mut SystemRing,
        port: u16,
        max_polls: u32,
    ) -> Result<(u32, [u8; 4], u16), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::NET_TCP_ACCEPT,
                user_data: ud,
                args: [port as u64, max_polls as u64, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok((cqe.result as u32, cqe.aux32.to_be_bytes(), cqe.aux64 as u16))
        }
    }

    /// Sends bytes on an established TCP connection `conn_id`.
    pub fn net_tcp_send(
        &mut self,
        sys: &mut SystemRing,
        conn_id: u32,
        data: &[u8],
    ) -> Result<usize, i64> {
        if data.is_empty() {
            return Ok(0);
        }
        let chunk_len = data.len().min(self.rpc.slab().slot_size() as usize);
        if !self
            .rpc
            .slab_mut()
            .write_from(PROC_REQ_SLOT_IDX, 0, &data[..chunk_len])
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::NET_TCP_SEND,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            chunk_len as u32,
            [conn_id as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Receives bytes from TCP connection `conn_id` into `out` (`Ok(0)` on EOF).
    pub fn net_tcp_recv(
        &mut self,
        sys: &mut SystemRing,
        conn_id: u32,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let dst_max = (out.len() as u32).min(self.rpc.slab().slot_size());
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::NET_TCP_RECV,
            ud,
            PROC_DATA_SLOT_IDX,
            0,
            0,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, conn_id as u64, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Closes TCP connection `conn_id`.
    pub fn net_tcp_close(&mut self, sys: &mut SystemRing, conn_id: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::NET_TCP_CLOSE,
                user_data: ud,
                args: [conn_id as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Sends a UDP datagram to `dst_ip:dst_port` from `src_port`.
    pub fn net_udp_send(
        &mut self,
        sys: &mut SystemRing,
        dst_ip: [u8; 4],
        dst_port: u16,
        src_port: u16,
        data: &[u8],
    ) -> Result<usize, i64> {
        let chunk_len = data.len().min(self.rpc.slab().slot_size() as usize);
        if chunk_len > 0
            && !self
                .rpc
                .slab_mut()
                .write_from(PROC_REQ_SLOT_IDX, 0, &data[..chunk_len])
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::NET_UDP_SEND,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            chunk_len as u32,
            [
                u32::from_be_bytes(dst_ip) as u64,
                dst_port as u64,
                src_port as u64,
                0,
            ],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Receives a UDP datagram on `local_port`, returning `(len, src_ip, src_port)`.
    pub fn net_udp_recv(
        &mut self,
        sys: &mut SystemRing,
        local_port: u16,
        out: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), i64> {
        if out.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let dst_max = (out.len() as u32).min(self.rpc.slab().slot_size());
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::NET_UDP_RECV,
            ud,
            PROC_DATA_SLOT_IDX,
            0,
            0,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, local_port as u64, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok((count, cqe.aux32.to_be_bytes(), cqe.aux64 as u16))
    }

    /// Notifies the supervisor of clean program termination with `code`.
    pub fn exit(&mut self, sys: &mut SystemRing, code: i64) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::EXIT,
                user_data: ud,
                args: [code as u64, 0, 0, 0],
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

/// [`core::fmt::Write`] adapter over [`ProcClient::write_str`] for `write!`/`writeln!` formatting.
pub struct ProcStdout<'a, 'b> {
    pub client: &'a mut ProcClient,
    pub sys: &'b mut SystemRing,
}

impl<'a, 'b> ProcStdout<'a, 'b> {
    #[inline]
    pub fn new(client: &'a mut ProcClient, sys: &'b mut SystemRing) -> Self {
        Self { client, sys }
    }
}

impl fmt::Write for ProcStdout<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.client
            .write_str(self.sys, s)
            .map(|_| ())
            .map_err(|_| fmt::Error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, Cqe, ProducerControl, RingConsumer};
    use cairn_rt::InflightSlotSet;
    use core::fmt::Write as _;
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::collections::BTreeMap;
    use std::string::{String, ToString};
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 5;
    const SLAB_GEN: u16 = 19;
    const SLAB_SLOT_SIZE: u32 = 512;
    const SLAB_SLOT_COUNT: u32 = 16;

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
    fn launch_block_encode_and_parse() {
        let mut buf = [0xAAu8; 4096];
        let grants = [
            LaunchGrant {
                tag: 1,
                grant_id: 42,
                seq_token: 0xDEAD_BEEF_0000_0001,
            },
            LaunchGrant {
                tag: 2,
                grant_id: 99,
                seq_token: 0xCAFE_BABE_0000_0002,
            },
        ];
        let args = ["cat", "/ext4/hello.txt", "", "--verbose"];

        let written = encode_launch_block(&mut buf, LAUNCH_FLAG_INTERACTIVE, &args, &grants)
            .expect("encode_launch_block failed");
        assert_eq!(
            written,
            size_of::<LaunchHeader>() + args.iter().map(|s| s.len()).sum::<usize>()
        );
        // Trailing bytes are zeroed.
        assert!(buf[written..].iter().all(|&b| b == 0));

        let view = LaunchView::parse(&buf).expect("LaunchView::parse failed");
        assert_eq!(view.flags(), LAUNCH_FLAG_INTERACTIVE);
        assert_eq!(view.argc(), 4);
        assert_eq!(view.arg(0), Some("cat"));
        assert_eq!(view.arg(1), Some("/ext4/hello.txt"));
        assert_eq!(view.arg(2), Some(""));
        assert_eq!(view.arg(3), Some("--verbose"));
        assert_eq!(view.arg(4), None);
        assert_eq!(view.grant_count(), 2);
        assert_eq!(view.grant(0), Some(grants[0]));
        assert_eq!(view.grant(1), Some(grants[1]));
        assert_eq!(view.grant(2), None);

        // Error cases: buffer too small, too many args, too many grants, bad magic.
        let mut small = [0u8; 64];
        assert_eq!(
            encode_launch_block(&mut small, 0, &["a"], &[]),
            Err(errno::ERR_INVAL)
        );
        let mut exact_hdr = [0u8; size_of::<LaunchHeader>()];
        assert_eq!(
            encode_launch_block(&mut exact_hdr, 0, &["a"], &[]),
            Err(errno::ERR_INVAL)
        );
        assert_eq!(
            encode_launch_block(&mut exact_hdr, 0, &[], &[]),
            Ok(size_of::<LaunchHeader>())
        );

        let too_many_args = ["x"; LAUNCH_MAX_ARGS + 1];
        assert_eq!(
            encode_launch_block(&mut buf, 0, &too_many_args, &[]),
            Err(errno::ERR_INVAL)
        );
        let too_many_grants = [LaunchGrant::default(); LAUNCH_MAX_GRANTS + 1];
        assert_eq!(
            encode_launch_block(&mut buf, 0, &[], &too_many_grants),
            Err(errno::ERR_INVAL)
        );

        assert!(LaunchView::parse(&small).is_none());
        let mut bad_magic = buf;
        bad_magic[0] ^= 0xFF;
        assert!(LaunchView::parse(&bad_magic).is_none());
    }

    #[test]
    fn launch_block_typed_props_encode_parse_and_bounds() {
        let mut buf = [0xCCu8; 4096];

        // 1. Empty props behaves identically to legacy encode_launch_block.
        let empty_written = encode_launch_block_with_props(
            &mut buf,
            LAUNCH_FLAG_INTERACTIVE,
            &["tool", "arg1"],
            &[],
            &[],
        )
        .expect("empty props encode failed");
        let view_empty = LaunchView::parse(&buf).expect("parse empty props failed");
        assert_eq!(view_empty.flags(), LAUNCH_FLAG_INTERACTIVE);
        assert_eq!(view_empty.flags() & LAUNCH_FLAG_HAS_PROPS, 0);
        assert_eq!(view_empty.prop_count(), 0);
        assert_eq!(view_empty.prop(0), None);
        assert_eq!(view_empty.prop_by_key("theme"), None);
        assert_eq!(
            empty_written,
            size_of::<LaunchHeader>() + "tool".len() + "arg1".len()
        );

        // Legacy encode_launch_block also exposes 0 props.
        let mut legacy = [0u8; 4096];
        encode_launch_block(&mut legacy, 0, &["legacy"], &[]).expect("legacy encode");
        let legacy_view = LaunchView::parse(&legacy).expect("legacy parse");
        assert_eq!(legacy_view.prop_count(), 0);
        assert_eq!(legacy_view.prop(0), None);
        assert_eq!(legacy_view.prop_str("any"), None);

        // 2. All 4 value kinds with non-4-byte-aligned argv length to test alignment padding.
        let props = [
            LaunchProp {
                key: "term.theme",
                value: LaunchPropValue::Str("nord-dark"),
            },
            LaunchProp {
                key: "empty.str",
                value: LaunchPropValue::Str(""),
            },
            LaunchProp {
                key: "net.timeout_ms",
                value: LaunchPropValue::Int(-123_456_789_012),
            },
            LaunchProp {
                key: "ui.color",
                value: LaunchPropValue::Bool(true),
            },
            LaunchProp {
                key: "ui.debug",
                value: LaunchPropValue::Bool(false),
            },
            LaunchProp {
                key: "svc.broker",
                value: LaunchPropValue::Cap(CapId(77)),
            },
        ];
        // "abc" is 3 bytes -> forces 1-byte alignment pad before PropSectionHeader.
        let written = encode_launch_block_with_props(
            &mut buf,
            LAUNCH_FLAG_INTERACTIVE,
            &["abc"],
            &[],
            &props,
        )
        .expect("encode with props failed");
        assert!(written > size_of::<LaunchHeader>() + 3 + size_of::<PropSectionHeader>());
        assert!(buf[written..].iter().all(|&b| b == 0));

        let view = LaunchView::parse(&buf).expect("parse with props failed");
        assert_eq!(
            view.flags(),
            LAUNCH_FLAG_INTERACTIVE | LAUNCH_FLAG_HAS_PROPS
        );
        assert_eq!(view.argc(), 1);
        assert_eq!(view.arg(0), Some("abc"));
        assert_eq!(view.prop_count(), props.len());
        for (i, expected) in props.iter().enumerate() {
            assert_eq!(view.prop(i), Some(*expected));
        }
        assert_eq!(view.prop(props.len()), None);

        // Typed lookups and cross-type mismatch rejection.
        assert_eq!(view.prop_str("term.theme"), Some("nord-dark"));
        assert_eq!(view.prop_int("term.theme"), None);
        assert_eq!(view.prop_str("empty.str"), Some(""));
        assert_eq!(view.prop_int("net.timeout_ms"), Some(-123_456_789_012));
        assert_eq!(view.prop_bool("net.timeout_ms"), None);
        assert_eq!(view.prop_bool("ui.color"), Some(true));
        assert_eq!(view.prop_bool("ui.debug"), Some(false));
        assert_eq!(view.prop_cap("ui.color"), None);
        assert_eq!(view.prop_cap("svc.broker"), Some(CapId(77)));
        assert_eq!(view.prop_str("svc.broker"), None);
        assert_eq!(view.prop_by_key("missing"), None);

        // Exact slice length parses cleanly.
        assert!(LaunchView::parse(&buf[..written]).is_some());

        // 3. Truncation and corruption rejection.
        assert!(LaunchView::parse(&buf[..written - 1]).is_none());
        let sec_off = (size_of::<LaunchHeader>() + 3 + 3) & !3;
        assert!(LaunchView::parse(&buf[..sec_off + 4]).is_none());

        let mut bad_prop_magic = buf;
        bad_prop_magic[sec_off] ^= 0xFF;
        assert!(LaunchView::parse(&bad_prop_magic).is_none());

        // Corrupted prop_count exceeding available records.
        let mut bad_count = buf;
        let inflated = (props.len() as u16) + 1;
        bad_count[sec_off + 4..sec_off + 6].copy_from_slice(&inflated.to_le_bytes());
        assert!(LaunchView::parse(&bad_count).is_none());

        // Corrupted unknown prop_kind.
        let mut bad_kind = buf;
        bad_kind[sec_off + size_of::<PropSectionHeader>()] = 99;
        assert!(LaunchView::parse(&bad_kind).is_none());

        // Corrupted bool byte (neither 0 nor 1).
        let mut bad_bool = buf;
        let mut pos = sec_off + size_of::<PropSectionHeader>();
        for _ in 0..3 {
            let (_, next) = decode_prop_record(&bad_bool, pos).unwrap();
            pos = next;
        }
        // Record 3 is `ui.color` (Bool): 4-byte rec hdr + "ui.color" (8 bytes) + 1-byte val.
        bad_bool[pos + 4 + "ui.color".len()] = 2;
        assert!(LaunchView::parse(&bad_bool).is_none());

        // 4. Encoder validation: empty key, oversized buffer, exact-fit failure.
        let empty_key = [LaunchProp {
            key: "",
            value: LaunchPropValue::Bool(true),
        }];
        assert_eq!(
            encode_launch_block_with_props(&mut buf, 0, &[], &[], &empty_key),
            Err(errno::ERR_INVAL)
        );
        let mut too_small = vec![0xEEu8; written - 1];
        assert_eq!(
            encode_launch_block_with_props(&mut too_small, 0, &["abc"], &[], &props),
            Err(errno::ERR_INVAL)
        );
        // Failed encode leaves destination untouched.
        assert!(too_small.iter().all(|&b| b == 0xEE));
    }

    #[test]
    fn proc_client_reads_launch_props_from_slot15() {
        let mut peer_backing = RingBacking::new();
        let (_peer_prod, _peer_cons) = peer_backing.split();
        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;

        {
            let mut init_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let slot15 = init_slab
                .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, SLAB_SLOT_SIZE)
                .unwrap();
            encode_launch_block_with_props(
                slot15,
                0,
                &["app"],
                &[],
                &[
                    LaunchProp {
                        key: "log.level",
                        value: LaunchPropValue::Str("info"),
                    },
                    LaunchProp {
                        key: "workers",
                        value: LaunchPropValue::Int(4),
                    },
                    LaunchProp {
                        key: "strict",
                        value: LaunchPropValue::Bool(true),
                    },
                    LaunchProp {
                        key: "net.ep",
                        value: LaunchPropValue::Cap(CapId(19)),
                    },
                ],
            )
            .expect("stage launch block with props");
        }

        let boot = UserBootstrap {
            sys_prod_va: 0,
            sys_cons_va: 0,
            sys_sq_va: 0,
            sys_cq_va: 0,
            sys_sq_len: 0,
            sys_cq_len: 0,
            active_bitmap_va: 0,
            peer_prod_va: peer_backing.prod as usize,
            peer_cons_va: peer_backing.cons as usize,
            peer_sq_va: peer_backing.sq.as_mut_ptr() as usize,
            peer_cq_va: peer_backing.cq.as_mut_ptr() as usize,
            peer_ring_len: RING_LEN,
            slab_va: slab_base,
            slab_slot: SLAB_SLOT,
            slab_gen: SLAB_GEN,
            slab_slot_size: SLAB_SLOT_SIZE,
            slab_slot_count: SLAB_SLOT_COUNT,
            peer_doorbell_cap: 88,
            cap_endpoint_cap: 44,
            peer_watch_idx: 0,
            domain_id: 10,
            is_producer: 1,
        };

        let client = unsafe { ProcClient::from_bootstrap(&boot) }.expect("from_bootstrap");
        assert_eq!(client.prop_count(), 4);
        assert_eq!(client.prop_str("log.level"), Some("info"));
        assert_eq!(client.prop_int("workers"), Some(4));
        assert_eq!(client.prop_bool("strict"), Some(true));
        assert_eq!(client.prop_cap("net.ep"), Some(CapId(19)));
        assert_eq!(
            client.prop_by_key("workers"),
            Some(LaunchPropValue::Int(4))
        );
        assert_eq!(
            client.prop(0),
            Some(LaunchProp {
                key: "log.level",
                value: LaunchPropValue::Str("info"),
            })
        );
        assert_eq!(client.prop(4), None);
    }

    #[test]
    fn proc_client_full_protocol_loopback() {
        let mut sys_backing = RingBacking::new();
        let (sys_prod, mut sys_cons) = sys_backing.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_backing = RingBacking::new();
        let (_peer_prod, mut peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;

        // Stage launch block into slot 15 before starting child.
        let launch_grant = LaunchGrant {
            tag: 7,
            grant_id: 123,
            seq_token: 0x1122_3344_5566_7788,
        };
        {
            let mut init_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let slot15 = init_slab
                .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, SLAB_SLOT_SIZE)
                .unwrap();
            encode_launch_block(
                slot15,
                LAUNCH_FLAG_INTERACTIVE,
                &["echo-tool", "alpha", "beta"],
                &[launch_grant],
            )
            .expect("stage launch block");
        }

        // Build a synthetic UserBootstrap to verify `ProcClient::from_bootstrap`.
        let boot = UserBootstrap {
            sys_prod_va: 0,
            sys_cons_va: 0,
            sys_sq_va: 0,
            sys_cq_va: 0,
            sys_sq_len: 0,
            sys_cq_len: 0,
            active_bitmap_va: 0,
            peer_prod_va: peer_backing.prod as usize,
            peer_cons_va: peer_backing.cons as usize,
            peer_sq_va: peer_backing.sq.as_mut_ptr() as usize,
            peer_cq_va: peer_backing.cq.as_mut_ptr() as usize,
            peer_ring_len: RING_LEN,
            slab_va: slab_base,
            slab_slot: SLAB_SLOT,
            slab_gen: SLAB_GEN,
            slab_slot_size: SLAB_SLOT_SIZE,
            slab_slot_count: SLAB_SLOT_COUNT,
            peer_doorbell_cap: 88,
            cap_endpoint_cap: 44,
            peer_watch_idx: 0,
            domain_id: 9,
            is_producer: 1,
        };

        // Consumer role must be rejected by from_bootstrap.
        let mut consumer_boot = boot;
        consumer_boot.is_producer = 0;
        assert!(unsafe { ProcClient::from_bootstrap(&consumer_boot) }.is_none());

        let mut client =
            unsafe { ProcClient::from_bootstrap(&boot) }.expect("from_bootstrap failed");

        // Verify launch view accessors directly through ProcClient.
        assert_eq!(client.launch_flags(), LAUNCH_FLAG_INTERACTIVE);
        assert_eq!(client.argc(), 3);
        assert_eq!(client.arg(0), Some("echo-tool"));
        assert_eq!(client.arg(1), Some("alpha"));
        assert_eq!(client.arg(2), Some("beta"));
        assert_eq!(client.arg(3), None);
        assert_eq!(client.grant_count(), 1);
        assert_eq!(client.grant(0), Some(launch_grant));
        assert_eq!(client.endpoint(), CapId(44));

        let stdout_log: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let stdin_queue: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(b"typed input\n".to_vec()));
        let store_map: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let fs_map: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new({
            let mut m = BTreeMap::new();
            m.insert("/boot/motd".to_string(), b"welcome to cairn\n".to_vec());
            m
        }));
        let exit_seen = Arc::new(AtomicBool::new(false));
        let exit_code = Arc::new(AtomicI64::new(-999));

        let stdout_srv = Arc::clone(&stdout_log);
        let stdin_srv = Arc::clone(&stdin_queue);
        let store_srv = Arc::clone(&store_map);
        let fs_srv = Arc::clone(&fs_map);
        let exit_seen_srv = Arc::clone(&exit_seen);
        let exit_code_srv = Arc::clone(&exit_code);

        let supervisor_thread = thread::spawn(move || {
            let mut server_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let mut inflight = InflightSlotSet::new();

            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut done = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let reply = match sqe.opcode {
                        proc_op::WRITE_STDOUT => {
                            if sqe.slab_slot != SLAB_SLOT
                                || sqe.slab_gen != SLAB_GEN
                                || server_slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_none()
                            {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_INVAL,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else if !inflight.acquire(sqe.slot_idx) {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_DUP_SLOT,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                let res = match server_slab.slot_slice(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    sqe.len,
                                ) {
                                    Some(src) => {
                                        stdout_srv.lock().unwrap().extend_from_slice(src);
                                        src.len() as i64
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                let _ = inflight.release(sqe.slot_idx);
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                        }
                        proc_op::READ_STDIN => {
                            if sqe.slab_slot != SLAB_SLOT
                                || sqe.slab_gen != SLAB_GEN
                                || server_slab
                                    .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                    .is_none()
                            {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_INVAL,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else if !inflight.acquire(sqe.slot_idx) {
                                Cqe::slab(
                                    sqe.user_data,
                                    errno::ERR_DUP_SLOT,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            } else {
                                let res = match server_slab.slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    sqe.len,
                                ) {
                                    Some(dst) => {
                                        let mut q = stdin_srv.lock().unwrap();
                                        let n = q.len().min(dst.len());
                                        dst[..n].copy_from_slice(&q[..n]);
                                        q.drain(..n);
                                        n as i64
                                    }
                                    None => errno::ERR_INVAL,
                                };
                                let _ = inflight.release(sqe.slot_idx);
                                Cqe::slab(
                                    sqe.user_data,
                                    res,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    0,
                                )
                            }
                        }
                        proc_op::STORE_GET | proc_op::FS_READ => {
                            let dst_slot = sqe.args[0] as u32;
                            let dst_max = sqe.args[1] as u32;
                            let map = if sqe.opcode == proc_op::STORE_GET {
                                &store_srv
                            } else {
                                &fs_srv
                            };
                            let key = server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .map(ToString::to_string);
                            match key {
                                Some(k) => {
                                    let guard = map.lock().unwrap();
                                    match guard.get(&k) {
                                        Some(val) => {
                                            let n = val.len().min(dst_max as usize);
                                            if let Some(dst) =
                                                server_slab.slot_slice_mut(dst_slot, 0, n as u32)
                                            {
                                                dst.copy_from_slice(&val[..n]);
                                                Cqe::slab(
                                                    sqe.user_data,
                                                    n as i64,
                                                    0,
                                                    sqe.slab_slot,
                                                    sqe.slab_gen,
                                                    dst_slot,
                                                    0,
                                                )
                                            } else {
                                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                            }
                                        }
                                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                                    }
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        proc_op::STORE_PUT | proc_op::FS_WRITE => {
                            let src_slot = sqe.args[0] as u32;
                            let src_len = sqe.args[1] as u32;
                            let map = if sqe.opcode == proc_op::STORE_PUT {
                                &store_srv
                            } else {
                                &fs_srv
                            };
                            let key = server_slab
                                .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .map(ToString::to_string);
                            let data = server_slab
                                .slot_slice(src_slot, 0, src_len)
                                .map(|b| b.to_vec());
                            match (key, data) {
                                (Some(k), Some(v)) => {
                                    map.lock().unwrap().insert(k, v);
                                    Cqe::simple(sqe.user_data, errno::OK, 0)
                                }
                                _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        proc_op::EXIT => {
                            exit_code_srv.store(sqe.args[0] as i64, Ordering::SeqCst);
                            exit_seen_srv.store(true, Ordering::SeqCst);
                            done = true;
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                    };

                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                    if done {
                        break;
                    }
                }

                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                    if done {
                        break;
                    }
                    continue;
                }

                if peer_cons.arm_notify_and_check_empty() {
                    thread::yield_now();
                }
            }
        });

        // 1. WRITE_STDOUT (direct + multi-chunk + ProcStdout fmt::Write)
        let n = client
            .write_str(&mut sys, "hello ")
            .expect("write_str failed");
        assert_eq!(n, 6);
        {
            let mut out = client.stdout(&mut sys);
            writeln!(out, "cairn #{}", 8).expect("writeln! failed");
        }
        let big = vec![b'Z'; (SLAB_SLOT_SIZE as usize) + 37];
        let big_n = client
            .write_stdout(&mut sys, &big)
            .expect("chunked write_stdout failed");
        assert_eq!(big_n, big.len());

        let mut expected_stdout = b"hello cairn #8\n".to_vec();
        expected_stdout.extend_from_slice(&big);
        assert_eq!(stdout_log.lock().unwrap().as_slice(), expected_stdout.as_slice());

        // 2. READ_STDIN
        let mut rx = [0u8; 32];
        let r1 = client
            .read_stdin(&mut sys, &mut rx[..5])
            .expect("read_stdin 1 failed");
        assert_eq!(&rx[..r1], b"typed");
        let r2 = client
            .read_stdin(&mut sys, &mut rx)
            .expect("read_stdin 2 failed");
        assert_eq!(&rx[..r2], b" input\n");
        let r3 = client
            .read_stdin(&mut sys, &mut rx)
            .expect("read_stdin empty failed");
        assert_eq!(r3, 0);

        // 3. STORE_PUT & STORE_GET
        client
            .store_put(&mut sys, "config/theme", b"nord-dark")
            .expect("store_put failed");
        let mut val_buf = [0u8; 64];
        let vn = client
            .store_get(&mut sys, "config/theme", &mut val_buf)
            .expect("store_get failed");
        assert_eq!(&val_buf[..vn], b"nord-dark");
        assert_eq!(
            client.store_get(&mut sys, "config/missing", &mut val_buf),
            Err(errno::ERR_INVAL)
        );

        // 4. FS_READ & FS_WRITE
        let fn1 = client
            .fs_read(&mut sys, "/boot/motd", &mut val_buf)
            .expect("fs_read failed");
        assert_eq!(&val_buf[..fn1], b"welcome to cairn\n");
        client
            .fs_write(&mut sys, "/ext4/out.txt", b"written by proc\n")
            .expect("fs_write failed");
        let fn2 = client
            .fs_read(&mut sys, "/ext4/out.txt", &mut val_buf)
            .expect("fs_read back failed");
        assert_eq!(&val_buf[..fn2], b"written by proc\n");

        // 5. EXIT
        client.exit(&mut sys, 0).expect("exit failed");

        supervisor_thread.join().expect("mock supervisor panicked");
        assert!(exit_seen.load(Ordering::SeqCst));
        assert_eq!(exit_code.load(Ordering::SeqCst), 0);

        // Drain any doorbell notifications staged on the System SQ.
        while let Some(sqe) = sys_cons.pop_sqe() {
            assert_eq!(sqe.opcode, opcode::OP_DOORBELL_RING);
            assert_eq!(sqe.cap_or_grant, 88);
        }
        sys_cons.commit_sq();

        // 6. Verify claim_grant stages the exact OP_CAP_RECV SQE with seq_token
        // (host ring_enter returns ERR_NOSYS after flushing the SQE).
        let claim_res = client.claim_grant(&mut sys, launch_grant, CapId(64), 0xABCD);
        assert_eq!(claim_res, Err(errno::ERR_NOSYS));
        let recv_sqe = sys_cons.pop_sqe().expect("OP_CAP_RECV SQE not staged");
        sys_cons.commit_sq();
        assert_eq!(recv_sqe.opcode, opcode::OP_CAP_RECV);
        assert_eq!(recv_sqe.cap_or_grant, 44);
        assert_eq!(recv_sqe.user_data, 0xABCD);
        assert_eq!(recv_sqe.args[0], launch_grant.grant_id as u64);
        assert_eq!(recv_sqe.args[1], 64);
        assert_eq!(recv_sqe.args[2], launch_grant.seq_token);
    }

    #[test]
    fn store_wire_codecs_roundtrip_and_bounds() {
        let mut buf = [0u8; 256];

        // 1. STORE_QUERY request (None vs Some filter)
        let n_all = encode_store_query_req(&mut buf, None).expect("encode None filter");
        assert_eq!(decode_store_query_req(&buf[..n_all]), Some(None));
        let n_empty = encode_store_query_req(&mut buf, Some("")).expect("encode empty filter");
        assert_eq!(decode_store_query_req(&buf[..n_empty]), Some(None));
        let n_flt =
            encode_store_query_req(&mut buf, Some("env=prod")).expect("encode Some filter");
        assert_eq!(decode_store_query_req(&buf[..n_flt]), Some(Some("env=prod")));
        assert_eq!(decode_store_query_req(&buf[..1]), None);

        // 2. STORE_QUERY response records (StoreObjSummary + tags + overflow rewind)
        let mut w = WireWriter::new(&mut buf);
        assert!(w.write_u16(0));
        assert!(encode_store_obj_summary(
            &mut w,
            7,
            "cfg/app",
            1024,
            false,
            &[("env", "prod"), ("tier", "web")],
        ));
        assert!(encode_store_obj_summary(&mut w, 8, "cert/root", 512, true, &[]));
        assert!(w.patch_u16(0, 2));
        let len = w.finish();

        let mut r = WireReader::new(&buf[..len]);
        assert_eq!(r.read_u16(), Some(2));
        let s1 = decode_store_obj_summary(&mut r).expect("decode s1");
        assert_eq!(
            s1,
            StoreObjSummary {
                id: 7,
                name: "cfg/app",
                size: 1024,
                sealed: false,
                tag_count: 2,
            }
        );
        assert_eq!(decode_store_tag_pair(&mut r), Some(("env", "prod")));
        assert_eq!(decode_store_tag_pair(&mut r), Some(("tier", "web")));
        let s2 = decode_store_obj_summary(&mut r).expect("decode s2");
        assert_eq!(
            s2,
            StoreObjSummary {
                id: 8,
                name: "cert/root",
                size: 512,
                sealed: true,
                tag_count: 0,
            }
        );
        assert_eq!(r.remaining(), 0);

        let mut tiny = [0u8; 16];
        let mut tw = WireWriter::new(&mut tiny);
        assert!(!encode_store_obj_summary(
            &mut tw,
            1,
            "too-long-for-tiny-buf",
            10,
            false,
            &[("k", "v")],
        ));
        assert_eq!(tw.pos(), 0);

        // 3. STORE_TAG request (set + remove + empty validation)
        let n_set =
            encode_store_tag_req(&mut buf, "cfg/app", "env", Some("staging")).expect("tag set");
        assert_eq!(
            decode_store_tag_req(&buf[..n_set]),
            Some(("cfg/app", "env", Some("staging")))
        );
        let n_del = encode_store_tag_req(&mut buf, "cfg/app", "env", None).expect("tag del");
        assert_eq!(
            decode_store_tag_req(&buf[..n_del]),
            Some(("cfg/app", "env", None))
        );
        assert_eq!(encode_store_tag_req(&mut buf, "", "k", Some("v")), None);
        assert_eq!(encode_store_tag_req(&mut buf, "n", "", Some("v")), None);
        assert_eq!(encode_store_tag_req(&mut [0u8; 4], "name", "key", None), None);

        // 4. Single-name request (STORE_SEAL / STORE_DELETE / STORE_SNAP_CREATE / STORE_ROLLBACK)
        let n_name = encode_store_name_req(&mut buf, "snap-v1").expect("encode name");
        assert_eq!(decode_store_name_req(&buf[..n_name]), Some("snap-v1"));
        assert_eq!(encode_store_name_req(&mut buf, ""), None);
        assert_eq!(decode_store_name_req(&[0, 0]), None);

        // 5. STORE_SNAP_LIST summary records + overflow rewind
        let mut sw = WireWriter::new(&mut buf);
        assert!(sw.write_u16(2));
        assert!(encode_store_snap_summary(&mut sw, 10, "baseline", 3));
        assert!(encode_store_snap_summary(&mut sw, 11, "release-1", 5));
        let slen = sw.finish();

        let mut sr = WireReader::new(&buf[..slen]);
        assert_eq!(sr.read_u16(), Some(2));
        assert_eq!(
            decode_store_snap_summary(&mut sr),
            Some(StoreSnapSummary {
                id: 10,
                name: "baseline",
                object_count: 3,
            })
        );
        assert_eq!(
            decode_store_snap_summary(&mut sr),
            Some(StoreSnapSummary {
                id: 11,
                name: "release-1",
                object_count: 5,
            })
        );
        assert_eq!(sr.remaining(), 0);

        let mut tiny_snap = [0u8; 10];
        let mut tsw = WireWriter::new(&mut tiny_snap);
        assert!(!encode_store_snap_summary(&mut tsw, 1, "baseline", 2));
        assert_eq!(tsw.pos(), 0);
    }

    #[test]
    fn proc_client_store_extended_ops_loopback() {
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

        let srv = thread::spawn(move || {
            let mut srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };

            #[derive(Clone)]
            struct Obj {
                id: u64,
                data: Vec<u8>,
                sealed: bool,
                tags: BTreeMap<String, String>,
            }
            let mut objs: BTreeMap<String, Obj> = BTreeMap::new();
            let mut snaps: Vec<(u64, String, BTreeMap<String, Obj>)> = Vec::new();
            let mut next_id = 1u64;
            let mut next_snap_id = 100u64;

            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut done = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let reply = match sqe.opcode {
                        proc_op::STORE_PUT => {
                            let name = srv_slab
                                .slot_slice(sqe.slot_idx, 0, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .map(ToString::to_string)
                                .unwrap();
                            let data = srv_slab
                                .slot_slice(sqe.args[0] as u32, 0, sqe.args[1] as u32)
                                .unwrap()
                                .to_vec();
                            let id = next_id;
                            next_id += 1;
                            objs.insert(
                                name,
                                Obj {
                                    id,
                                    data,
                                    sealed: false,
                                    tags: BTreeMap::new(),
                                },
                            );
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        proc_op::STORE_QUERY => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let filter = decode_store_query_req(req).unwrap().map(ToString::to_string);
                            let dst_slot = sqe.args[0] as u32;
                            let dst_max = sqe.args[1] as u32;
                            let dst = srv_slab.slot_slice_mut(dst_slot, 0, dst_max).unwrap();
                            let mut w = WireWriter::new(dst);
                            w.write_u16(0);
                            let mut count = 0u16;
                            for (name, obj) in &objs {
                                let matches = match filter.as_deref() {
                                    None => true,
                                    Some(flt) => match flt.split_once('=') {
                                        Some((k, v)) => {
                                            obj.tags.get(k).map(|s| s.as_str()) == Some(v)
                                        }
                                        None => obj.tags.contains_key(flt),
                                    },
                                };
                                if matches {
                                    let tag_refs: Vec<(&str, &str)> = obj
                                        .tags
                                        .iter()
                                        .map(|(k, v)| (k.as_str(), v.as_str()))
                                        .collect();
                                    if encode_store_obj_summary(
                                        &mut w,
                                        obj.id,
                                        name,
                                        obj.data.len() as u64,
                                        obj.sealed,
                                        &tag_refs,
                                    ) {
                                        count += 1;
                                    }
                                }
                            }
                            w.patch_u16(0, count);
                            let n = w.finish();
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                dst_slot,
                                0,
                            )
                        }
                        proc_op::STORE_TAG => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let (name, key, val) = decode_store_tag_req(req).unwrap();
                            let res = match objs.get_mut(name) {
                                Some(o) if o.sealed => errno::ERR_PERM,
                                Some(o) => {
                                    match val {
                                        Some(v) => {
                                            o.tags.insert(key.to_string(), v.to_string());
                                        }
                                        None => {
                                            o.tags.remove(key);
                                        }
                                    }
                                    errno::OK
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::simple(sqe.user_data, res, 0)
                        }
                        proc_op::STORE_SEAL => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let name = decode_store_name_req(req).unwrap();
                            let res = match objs.get_mut(name) {
                                Some(o) => {
                                    o.sealed = true;
                                    errno::OK
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::simple(sqe.user_data, res, 0)
                        }
                        proc_op::STORE_DELETE => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let name = decode_store_name_req(req).unwrap();
                            let res = match objs.get(name) {
                                Some(o) if o.sealed => errno::ERR_PERM,
                                Some(_) => {
                                    objs.remove(name);
                                    errno::OK
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::simple(sqe.user_data, res, 0)
                        }
                        proc_op::STORE_SNAP_CREATE => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let label = decode_store_name_req(req).unwrap().to_string();
                            let sid = next_snap_id;
                            next_snap_id += 1;
                            snaps.push((sid, label, objs.clone()));
                            Cqe::simple(sqe.user_data, sid as i64, 0)
                        }
                        proc_op::STORE_SNAP_LIST => {
                            let dst_slot = sqe.args[0] as u32;
                            let dst_max = sqe.args[1] as u32;
                            let dst = srv_slab.slot_slice_mut(dst_slot, 0, dst_max).unwrap();
                            let mut w = WireWriter::new(dst);
                            w.write_u16(0);
                            let mut count = 0u16;
                            for (sid, label, snap_objs) in &snaps {
                                if encode_store_snap_summary(
                                    &mut w,
                                    *sid,
                                    label,
                                    snap_objs.len() as u64,
                                ) {
                                    count += 1;
                                }
                            }
                            w.patch_u16(0, count);
                            let n = w.finish();
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                dst_slot,
                                0,
                            )
                        }
                        proc_op::STORE_ROLLBACK => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let label = decode_store_name_req(req).unwrap();
                            let res = match snaps.iter().find(|(_, l, _)| l == label) {
                                Some((_, _, saved)) => {
                                    objs = saved.clone();
                                    errno::OK
                                }
                                None => errno::ERR_INVAL,
                            };
                            Cqe::simple(sqe.user_data, res, 0)
                        }
                        proc_op::EXIT => {
                            done = true;
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                    };

                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                    if done {
                        break;
                    }
                }
                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                    if done {
                        break;
                    }
                    continue;
                }
                if peer_cons.arm_notify_and_check_empty() {
                    thread::yield_now();
                }
            }
        });

        let mut client = ProcClient::new(peer_prod, client_slab, CapId(91), CapId::INVALID);

        client.store_put(&mut sys, "a.txt", b"hello").unwrap();
        client.store_put(&mut sys, "b.txt", b"world!").unwrap();
        client
            .store_tag(&mut sys, "a.txt", "env", Some("prod"))
            .unwrap();
        client
            .store_tag(&mut sys, "a.txt", "tmp", Some("1"))
            .unwrap();
        client.store_tag(&mut sys, "a.txt", "tmp", None).unwrap();

        // Snapshot before seal & delete.
        let sid = client.store_snap_create(&mut sys, "before-del").unwrap();
        assert_eq!(sid, 100);

        // Seal a.txt -> deleting it fails with ERR_PERM; deleting unsealed b.txt succeeds.
        client.store_seal(&mut sys, "a.txt").unwrap();
        assert_eq!(client.store_delete(&mut sys, "a.txt"), Err(errno::ERR_PERM));
        client.store_delete(&mut sys, "b.txt").unwrap();

        // Filtered query finds only a.txt (sealed, 1 tag).
        let mut qbuf = [0u8; 512];
        let qn = client
            .store_query(&mut sys, Some("env=prod"), &mut qbuf)
            .unwrap();
        let mut qr = WireReader::new(&qbuf[..qn]);
        assert_eq!(qr.read_u16(), Some(1));
        let summary = decode_store_obj_summary(&mut qr).unwrap();
        assert_eq!(summary.name, "a.txt");
        assert_eq!(summary.size, 5);
        assert!(summary.sealed);
        assert_eq!(summary.tag_count, 1);
        assert_eq!(decode_store_tag_pair(&mut qr), Some(("env", "prod")));

        // List snapshots.
        let sn = client.store_snap_list(&mut sys, &mut qbuf).unwrap();
        let mut sr = WireReader::new(&qbuf[..sn]);
        assert_eq!(sr.read_u16(), Some(1));
        assert_eq!(
            decode_store_snap_summary(&mut sr),
            Some(StoreSnapSummary {
                id: 100,
                name: "before-del",
                object_count: 2,
            })
        );

        // Rollback restores b.txt and unsealed a.txt.
        client.store_rollback(&mut sys, "before-del").unwrap();
        let qn2 = client.store_query(&mut sys, None, &mut qbuf).unwrap();
        let mut qr2 = WireReader::new(&qbuf[..qn2]);
        assert_eq!(qr2.read_u16(), Some(2));

        client.exit(&mut sys, 0).unwrap();
        srv.join().unwrap();
        while sys_cons.pop_sqe().is_some() {}
    }

    #[test]
    fn fs_and_proc_spawn_wire_codecs_roundtrip_and_bounds() {
        let mut buf = [0u8; 256];

        // 1. FS path request codec
        let plen = encode_fs_path_req(&mut buf, "/ext4/docs").expect("encode_fs_path_req");
        assert_eq!(decode_fs_path_req(&buf[..plen]), Some("/ext4/docs"));
        assert_eq!(encode_fs_path_req(&mut buf, ""), None);
        assert_eq!(decode_fs_path_req(&[0, 0]), None);
        assert_eq!(encode_fs_path_req(&mut [0u8; 4], "/ext4/docs"), None);

        // 2. FS_LIST_DIR response codec + overflow rewind
        let mut w = WireWriter::new(&mut buf);
        assert!(w.write_u16(0));
        assert!(encode_fs_dir_entry(&mut w, "notes.txt", false, 128));
        assert!(encode_fs_dir_entry(&mut w, "sub", true, 0));
        assert!(w.patch_u16(0, 2));
        let dlen = w.finish();

        let mut r = WireReader::new(&buf[..dlen]);
        assert_eq!(r.read_u16(), Some(2));
        assert_eq!(
            decode_fs_dir_entry(&mut r),
            Some(FsDirEntrySummary {
                name: "notes.txt",
                is_dir: false,
                size: 128,
            })
        );
        assert_eq!(
            decode_fs_dir_entry(&mut r),
            Some(FsDirEntrySummary {
                name: "sub",
                is_dir: true,
                size: 0,
            })
        );
        assert_eq!(r.remaining(), 0);

        let mut tiny = [0u8; 8];
        let mut tw = WireWriter::new(&mut tiny);
        assert!(!encode_fs_dir_entry(&mut tw, "too-long.txt", false, 42));
        assert_eq!(tw.pos(), 0);

        // 3. FS_STAT response codec
        let stat = FsStatSummary {
            exists: true,
            is_dir: false,
            size: 4096,
        };
        let slen = encode_fs_stat_resp(&mut buf, stat).expect("encode_fs_stat_resp");
        assert_eq!(slen, FS_STAT_WIRE_LEN);
        assert_eq!(decode_fs_stat_resp(&buf[..slen]), Some(stat));
        assert_eq!(decode_fs_stat_resp(&buf[..slen - 1]), None);
        assert_eq!(encode_fs_stat_resp(&mut [0u8; 4], stat), None);

        // 4. PROC_SPAWN request codec
        let req_len = encode_proc_spawn_req(
            &mut buf,
            "stone",
            &["ls", "--sealed"],
            &[("THEME", "dark"), ("COLOR", "1")],
        )
        .expect("encode_proc_spawn_req");
        let mut sr = WireReader::new(&buf[..req_len]);
        assert_eq!(decode_proc_spawn_header(&mut sr), Some(("stone", 2)));
        assert_eq!(decode_proc_spawn_arg(&mut sr), Some("ls"));
        assert_eq!(decode_proc_spawn_arg(&mut sr), Some("--sealed"));
        assert_eq!(decode_proc_spawn_env_count(&mut sr), Some(2));
        assert_eq!(decode_proc_spawn_env_pair(&mut sr), Some(("THEME", "dark")));
        assert_eq!(decode_proc_spawn_env_pair(&mut sr), Some(("COLOR", "1")));
        assert_eq!(sr.remaining(), 0);

        assert_eq!(encode_proc_spawn_req(&mut buf, "", &[], &[]), None);
        assert_eq!(
            encode_proc_spawn_req(&mut buf, "app", &[], &[("", "v")]),
            None
        );
        assert_eq!(
            encode_proc_spawn_req(&mut [0u8; 6], "app", &["longarg"], &[]),
            None
        );
    }

    #[test]
    fn proc_client_fs_extended_and_spawn_loopback() {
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

        let srv = thread::spawn(move || {
            let mut srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };

            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            let mut dirs: Vec<String> = vec![String::from("/ext4")];

            loop {
                peer_cons.clear_notify_on_empty();
                let mut handled = false;
                let mut done = false;

                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let reply = match sqe.opcode {
                        proc_op::FS_MKDIR => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let path = decode_fs_path_req(req).unwrap().to_string();
                            if dirs.contains(&path) {
                                Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                            } else {
                                dirs.push(path);
                                Cqe::simple(sqe.user_data, errno::OK, 0)
                            }
                        }
                        proc_op::FS_WRITE => {
                            let path = srv_slab
                                .slot_slice(sqe.slot_idx, 0, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .unwrap()
                                .to_string();
                            let data = srv_slab
                                .slot_slice(sqe.args[0] as u32, 0, sqe.args[1] as u32)
                                .unwrap()
                                .to_vec();
                            let mode = sqe.args[2];
                            let offset = sqe.args[3] as usize;
                            let entry = files.entry(path).or_default();
                            if mode == 2 {
                                let end = offset + data.len();
                                if entry.len() < end {
                                    entry.resize(end, 0);
                                }
                                entry[offset..end].copy_from_slice(&data);
                            } else if (mode & 1) != 0 {
                                entry.extend_from_slice(&data);
                            } else {
                                *entry = data;
                            }
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        proc_op::FS_READ => {
                            let path = srv_slab
                                .slot_slice(sqe.slot_idx, 0, sqe.len)
                                .and_then(|b| core::str::from_utf8(b).ok())
                                .unwrap()
                                .to_string();
                            let dst_slot = sqe.args[0] as u32;
                            let dst_max = sqe.args[1] as usize;
                            let offset = sqe.args[2] as usize;
                            match files.get(&path) {
                                Some(data) => {
                                    let slice = if offset >= data.len() {
                                        &[][..]
                                    } else {
                                        &data[offset..]
                                    };
                                    let n = slice.len().min(dst_max);
                                    if n > 0 {
                                        srv_slab.write_from(dst_slot, 0, &slice[..n]);
                                    }
                                    Cqe::slab(
                                        sqe.user_data,
                                        n as i64,
                                        0,
                                        SLAB_SLOT,
                                        SLAB_GEN,
                                        dst_slot,
                                        0,
                                    )
                                }
                                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                            }
                        }
                        proc_op::FS_STAT => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let path = decode_fs_path_req(req).unwrap();
                            let dst_slot = sqe.args[0] as u32;
                            let dst_max = sqe.args[1] as usize;
                            let stat = if dirs.iter().any(|d| d == path) {
                                FsStatSummary {
                                    exists: true,
                                    is_dir: true,
                                    size: 0,
                                }
                            } else if let Some(f) = files.get(path) {
                                FsStatSummary {
                                    exists: true,
                                    is_dir: false,
                                    size: f.len() as u64,
                                }
                            } else {
                                FsStatSummary::default()
                            };
                            let mut tmp = [0u8; FS_STAT_WIRE_LEN];
                            let n = encode_fs_stat_resp(&mut tmp, stat).unwrap().min(dst_max);
                            srv_slab.write_from(dst_slot, 0, &tmp[..n]);
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                dst_slot,
                                0,
                            )
                        }
                        proc_op::FS_LIST_DIR => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let path = decode_fs_path_req(req).unwrap().trim_end_matches('/');
                            let dst_slot = sqe.args[0] as u32;
                            let dst_max = sqe.args[1] as usize;
                            let mut tmp = vec![0u8; dst_max];
                            let mut w = WireWriter::new(&mut tmp);
                            w.write_u16(0);
                            let mut count = 0u16;
                            for d in &dirs {
                                if let Some(rest) = d.strip_prefix(path).and_then(|s| s.strip_prefix('/')) {
                                    if !rest.is_empty() && !rest.contains('/')
                                        && encode_fs_dir_entry(&mut w, rest, true, 0)
                                    {
                                        count += 1;
                                    }
                                }
                            }
                            for (p, data) in &files {
                                if let Some(rest) = p.strip_prefix(path).and_then(|s| s.strip_prefix('/')) {
                                    if !rest.is_empty() && !rest.contains('/')
                                        && encode_fs_dir_entry(&mut w, rest, false, data.len() as u64)
                                    {
                                        count += 1;
                                    }
                                }
                            }
                            w.patch_u16(0, count);
                            let n = w.finish();
                            srv_slab.write_from(dst_slot, 0, &tmp[..n]);
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                dst_slot,
                                0,
                            )
                        }
                        proc_op::FS_REMOVE => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let path = decode_fs_path_req(req).unwrap();
                            if files.remove(path).is_some() {
                                Cqe::simple(sqe.user_data, errno::OK, 0)
                            } else if let Some(pos) = dirs.iter().position(|d| d == path) {
                                dirs.remove(pos);
                                Cqe::simple(sqe.user_data, errno::OK, 0)
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        proc_op::PROC_SPAWN => {
                            let req = srv_slab
                                .slot_slice(PROC_REQ_SLOT_IDX, 0, sqe.len)
                                .unwrap();
                            let dst_slot = sqe.args[0] as u32;
                            let dst_max = sqe.args[1] as usize;
                            let mut r = WireReader::new(req);
                            let (prog, argc) = decode_proc_spawn_header(&mut r).unwrap();
                            let mut arg_list = Vec::new();
                            for _ in 0..argc {
                                arg_list.push(decode_proc_spawn_arg(&mut r).unwrap().to_string());
                            }
                            let envc = decode_proc_spawn_env_count(&mut r).unwrap();
                            let mut env_list = Vec::new();
                            for _ in 0..envc {
                                let (k, v) = decode_proc_spawn_env_pair(&mut r).unwrap();
                                env_list.push((k.to_string(), v.to_string()));
                            }
                            let code: i32 = if prog == "fail" { 7 } else { 0 };
                            let out_text = std::format!(
                                "{prog}:{}:{}",
                                arg_list.join(","),
                                env_list
                                    .iter()
                                    .map(|(k, v)| std::format!("{k}={v}"))
                                    .collect::<Vec<_>>()
                                    .join(",")
                            );
                            let bytes = out_text.as_bytes();
                            let n = bytes.len().min(dst_max);
                            if n > 0 {
                                srv_slab.write_from(dst_slot, 0, &bytes[..n]);
                            }
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                dst_slot,
                                code as u32,
                            )
                        }
                        proc_op::EXIT => {
                            done = true;
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                    };

                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                    if done {
                        break;
                    }
                }
                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                    if done {
                        break;
                    }
                    continue;
                }
                if peer_cons.arm_notify_and_check_empty() {
                    thread::yield_now();
                }
            }
        });

        let mut client = ProcClient::new(peer_prod, client_slab, CapId(92), CapId::INVALID);

        client.fs_mkdir(&mut sys, "/ext4/work").unwrap();
        client.fs_write(&mut sys, "/ext4/work/a.txt", b"hello world").unwrap();
        client.fs_write_at(&mut sys, "/ext4/work/a.txt", 6, b"cairn").unwrap();

        let mut fbuf = [0u8; 32];
        let fn_len = client.fs_read(&mut sys, "/ext4/work/a.txt", &mut fbuf).unwrap();
        assert_eq!(&fbuf[..fn_len], b"hello cairn");

        let st_file = client.fs_stat(&mut sys, "/ext4/work/a.txt").unwrap();
        assert_eq!(
            st_file,
            FsStatSummary {
                exists: true,
                is_dir: false,
                size: 11,
            }
        );
        let st_dir = client.fs_stat(&mut sys, "/ext4/work").unwrap();
        assert_eq!(
            st_dir,
            FsStatSummary {
                exists: true,
                is_dir: true,
                size: 0,
            }
        );
        let st_missing = client.fs_stat(&mut sys, "/ext4/missing").unwrap();
        assert!(!st_missing.exists);

        let mut lbuf = [0u8; 256];
        let ln = client.fs_list_dir(&mut sys, "/ext4/work", &mut lbuf).unwrap();
        let mut lr = WireReader::new(&lbuf[..ln]);
        assert_eq!(lr.read_u16(), Some(1));
        assert_eq!(
            decode_fs_dir_entry(&mut lr),
            Some(FsDirEntrySummary {
                name: "a.txt",
                is_dir: false,
                size: 11,
            })
        );

        client.fs_remove(&mut sys, "/ext4/work/a.txt").unwrap();
        assert!(!client.fs_stat(&mut sys, "/ext4/work/a.txt").unwrap().exists);

        // PROC_SPAWN with args, env, and captured stdout + non-zero exit code.
        let mut out = [0u8; 256];
        let (code, n) = client
            .proc_spawn(
                &mut sys,
                "echo",
                &["hi", "cairn"],
                &[("MODE", "fast")],
                &mut out,
            )
            .unwrap();
        assert_eq!(code, 0);
        assert_eq!(&out[..n], b"echo:hi,cairn:MODE=fast");

        let (fail_code, _) = client
            .proc_spawn(&mut sys, "fail", &[], &[], &mut [])
            .unwrap();
        assert_eq!(fail_code, 7);

        client.exit(&mut sys, 0).unwrap();
        srv.join().unwrap();
        while sys_cons.pop_sqe().is_some() {}
    }
}
