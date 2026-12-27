//! Launch block binary header, arguments, capability grants, and typed properties
//! stored in shared `BufferSlab` slot 15 (`cairn.proc.v1`).

use core::mem::size_of;

use cairn_abi::{CapId, errno};

use super::lifecycle::{LIFECYCLE_MAGIC, LIFECYCLE_MAILBOX_SIZE, lifecycle_mailbox_offset};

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
    let mailbox_off = lifecycle_mailbox_offset(dst.len());
    let payload_limit = mailbox_off.unwrap_or(dst.len());
    if payload_limit < header_len
        || args.len() > LAUNCH_MAX_ARGS
        || grants.len() > LAUNCH_MAX_GRANTS
    {
        return Err(errno::ERR_INVAL);
    }

    // Pre-validate that all argument offsets, lengths, and total bytes fit before the
    // optional trailing 64-byte `LifecycleMailbox`.
    let mut check_cursor = header_len;
    for arg in args {
        let len = arg.len();
        if u16::try_from(check_cursor).is_err() || u16::try_from(len).is_err() {
            return Err(errno::ERR_INVAL);
        }
        check_cursor = check_cursor.checked_add(len).ok_or(errno::ERR_INVAL)?;
        if check_cursor > payload_limit {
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
        if check_cursor > payload_limit {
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
            if check_cursor > payload_limit {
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

    if let Some(mb_off) = mailbox_off {
        // Initialize the trailing 64-byte `LifecycleMailbox`: `dst.fill(0)` already zeroed
        // `pending_mask`, `seq`, `grace_ms`, `arg`, `ack_seq`, `state` (`Running = 0`), and
        // `_reserved`; write `LIFECYCLE_MAGIC` via native-endian bytes (alignment-safe).
        debug_assert!(mb_off + LIFECYCLE_MAILBOX_SIZE == dst.len());
        dst[mb_off..mb_off + 4].copy_from_slice(&LIFECYCLE_MAGIC.to_ne_bytes());
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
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

pub(super) fn decode_prop_record<'a>(buf: &'a [u8], pos: usize) -> Option<(LaunchProp<'a>, usize)> {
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

