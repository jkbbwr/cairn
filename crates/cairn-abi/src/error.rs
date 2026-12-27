//! Cairn-native structured diagnostic error vocabulary (`ErrorKind`, `ErrorSubsys`) and
//! compact `#![no_std]` binary TLV [`ErrorDetail`] wire codec for `BufferSlab` error replies
//! (`cqe_flags::ERROR_DETAIL`).
//!
//! Designed to be 100% backwards-compatible with negative `errno::*` fast paths:
//! - Services continue returning a negative `errno::*` in `Cqe.result`.
//! - When rich diagnostics are helpful (e.g., capability rights diffs, ambiguous store
//!   lookups, missing objects, actionable hints, causal chains), the service writes an
//!   encoded [`ErrorDetail`] into the shared `BufferSlab` and sets
//!   `cqe_flags::SLAB | cqe_flags::ERROR_DETAIL`.

#[cfg(any(feature = "alloc", test))]
use alloc::boxed::Box;
#[cfg(any(feature = "alloc", test))]
use alloc::format;
#[cfg(any(feature = "alloc", test))]
use alloc::string::String;
#[cfg(any(feature = "alloc", test))]
use alloc::vec::Vec;
use core::fmt;

#[cfg(any(feature = "alloc", test))]
use crate::opcodes::cap_rights;
use crate::opcodes::errno;

/// 4-byte wire magic prefix identifying an encoded [`ErrorDetail`] TLV record (`"CERR"`).
pub const ERROR_DETAIL_MAGIC: [u8; 4] = *b"CERR";

/// Current wire format version for [`ErrorDetail`].
pub const ERROR_DETAIL_VERSION: u8 = 1;

/// Fixed byte header length for [`ErrorDetail`] (`magic[4] + version + subsys + kind + flags + errno:i64`).
pub const ERROR_DETAIL_HDR_LEN: usize = 16;

/// Maximum causal chain nesting depth accepted by [`ErrorDetail::decode`].
pub const ERROR_DETAIL_MAX_DEPTH: usize = 8;

#[cfg(any(feature = "alloc", test))]
const TLV_RIGHTS: u8 = 1;
#[cfg(any(feature = "alloc", test))]
const TLV_SUMMARY: u8 = 2;
#[cfg(any(feature = "alloc", test))]
const TLV_SUBJECT: u8 = 3;
#[cfg(any(feature = "alloc", test))]
const TLV_HINT: u8 = 4;
#[cfg(any(feature = "alloc", test))]
const TLV_CAUSE: u8 = 5;

/// Semantic category of a Cairn kernel or service error.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    CapDenied = 1,
    CapRevoked = 2,
    CapMissingRight = 3,
    QuotaExhausted = 4,
    NotFound = 5,
    AlreadyExists = 6,
    InvalidArg = 7,
    TimedOut = 8,
    Busy = 9,
    PeerDead = 10,
    HardwareFault = 11,
    ProtocolMismatch = 12,
    NotSupported = 13,
    Io = 14,
    Ambiguous = 15,
    Internal = 16,
}

impl ErrorKind {
    /// Decodes a wire `u8` discriminant into [`ErrorKind`].
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::CapDenied),
            2 => Some(Self::CapRevoked),
            3 => Some(Self::CapMissingRight),
            4 => Some(Self::QuotaExhausted),
            5 => Some(Self::NotFound),
            6 => Some(Self::AlreadyExists),
            7 => Some(Self::InvalidArg),
            8 => Some(Self::TimedOut),
            9 => Some(Self::Busy),
            10 => Some(Self::PeerDead),
            11 => Some(Self::HardwareFault),
            12 => Some(Self::ProtocolMismatch),
            13 => Some(Self::NotSupported),
            14 => Some(Self::Io),
            15 => Some(Self::Ambiguous),
            16 => Some(Self::Internal),
            _ => None,
        }
    }

    /// Canonical lowercase kebab-case label for diagnostics and logs.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CapDenied => "capability denied",
            Self::CapRevoked => "capability revoked",
            Self::CapMissingRight => "missing capability right",
            Self::QuotaExhausted => "quota exhausted",
            Self::NotFound => "not found",
            Self::AlreadyExists => "already exists",
            Self::InvalidArg => "invalid argument",
            Self::TimedOut => "timed out",
            Self::Busy => "resource busy",
            Self::PeerDead => "peer dead",
            Self::HardwareFault => "hardware fault",
            Self::ProtocolMismatch => "protocol mismatch",
            Self::NotSupported => "not supported",
            Self::Io => "i/o error",
            Self::Ambiguous => "ambiguous lookup",
            Self::Internal => "internal error",
        }
    }

    /// Canonical fallback negative `errno::*` code corresponding to this [`ErrorKind`].
    #[inline]
    pub const fn default_errno(self) -> i64 {
        match self {
            Self::CapDenied | Self::CapMissingRight => errno::ERR_PERM,
            Self::CapRevoked => errno::ERR_REVOKED,
            Self::QuotaExhausted => errno::ERR_QUOTA,
            Self::NotFound | Self::InvalidArg | Self::AlreadyExists => errno::ERR_INVAL,
            Self::TimedOut => errno::ERR_TIMEOUT,
            Self::Busy => errno::ERR_BUSY,
            Self::PeerDead => errno::ERR_REVOKED,
            Self::HardwareFault | Self::Io | Self::Internal => errno::ERR_INVAL,
            Self::ProtocolMismatch => errno::ERR_INVAL,
            Self::NotSupported => errno::ERR_NOSYS,
            Self::Ambiguous => -15,
        }
    }

    /// Best-effort mapping from a legacy flat `errno::*` code to a semantic [`ErrorKind`].
    #[inline]
    pub const fn from_errno(code: i64) -> Self {
        match code {
            errno::ERR_PERM => Self::CapDenied,
            errno::ERR_BADCAP => Self::CapDenied,
            errno::ERR_REVOKED => Self::CapRevoked,
            errno::ERR_NOMEM | errno::ERR_QUOTA => Self::QuotaExhausted,
            errno::ERR_AGAIN | errno::ERR_BUSY => Self::Busy,
            errno::ERR_TIMEOUT => Self::TimedOut,
            errno::ERR_NOSYS => Self::NotSupported,
            errno::ERR_GRANT_EXPIRED => Self::CapRevoked,
            errno::ERR_DEADLOCK => Self::Busy,
            errno::ERR_OVERFLOW | errno::ERR_DUP_SLOT | errno::ERR_INVAL => Self::InvalidArg,
            -15 => Self::Ambiguous,
            _ => Self::Internal,
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Originating Cairn subsystem or isolated service domain for a diagnostic error.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorSubsys {
    Kernel = 1,
    Cdt = 2,
    VSpace = 3,
    Iommu = 4,
    Store = 5,
    Fs = 6,
    Net = 7,
    Audio = 8,
    Fb = 9,
    Vault = 10,
    Broker = 11,
    Usb = 12,
    Tls = 13,
    Stone = 14,
    Tty = 15,
    Time = 16,
    Log = 17,
    Session = 18,
    Dns = 19,
    Dev = 20,
    Crash = 21,
    Wg = 22,
    Shell = 23,
    Unknown = 255,
}

impl ErrorSubsys {
    /// Decodes a wire `u8` discriminant into [`ErrorSubsys`].
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Kernel,
            2 => Self::Cdt,
            3 => Self::VSpace,
            4 => Self::Iommu,
            5 => Self::Store,
            6 => Self::Fs,
            7 => Self::Net,
            8 => Self::Audio,
            9 => Self::Fb,
            10 => Self::Vault,
            11 => Self::Broker,
            12 => Self::Usb,
            13 => Self::Tls,
            14 => Self::Stone,
            15 => Self::Tty,
            16 => Self::Time,
            17 => Self::Log,
            18 => Self::Session,
            19 => Self::Dns,
            20 => Self::Dev,
            21 => Self::Crash,
            22 => Self::Wg,
            23 => Self::Shell,
            _ => Self::Unknown,
        }
    }

    /// Short human-readable subsystem tag (e.g. `"audio"`, `"store"`, `"fs"`, `"vault"`).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Cdt => "cdt",
            Self::VSpace => "vspace",
            Self::Iommu => "iommu",
            Self::Store => "store",
            Self::Fs => "fs",
            Self::Net => "net",
            Self::Audio => "audio",
            Self::Fb => "fb",
            Self::Vault => "vault",
            Self::Broker => "broker",
            Self::Usb => "usb",
            Self::Tls => "tls",
            Self::Stone => "stone",
            Self::Tty => "tty",
            Self::Time => "time",
            Self::Log => "log",
            Self::Session => "session",
            Self::Dns => "dns",
            Self::Dev => "dev",
            Self::Crash => "crash",
            Self::Wg => "wg",
            Self::Shell => "shell",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ErrorSubsys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Formats a subsystem-specific rights bitmask into a human-readable symbolic list
/// (e.g. `"PLAY | CAPTURE"` for `ErrorSubsys::Audio`, `"READ | WRITE"` for `ErrorSubsys::Fs`).
#[cfg(any(feature = "alloc", test))]
pub fn format_rights_bits(subsys: ErrorSubsys, bits: u32) -> String {
    if bits == 0 {
        return String::from("NONE");
    }
    let table: &[(u32, &str)] = match subsys {
        ErrorSubsys::Audio => &[(1 << 0, "PLAY"), (1 << 1, "CAPTURE"), (1 << 2, "MIXER")],
        ErrorSubsys::Fs => &[
            (1 << 0, "READ"),
            (1 << 1, "WRITE"),
            (1 << 2, "CREATE"),
            (1 << 3, "DELETE"),
            (1 << 4, "LIST"),
            (1 << 5, "EXEC"),
        ],
        _ => &[
            (cap_rights::READ, "READ"),
            (cap_rights::WRITE, "WRITE"),
            (cap_rights::EXEC, "EXEC"),
            (cap_rights::MAP, "MAP"),
            (cap_rights::GRANT, "GRANT"),
            (cap_rights::REVOKE, "REVOKE"),
            (cap_rights::SIGNAL, "SIGNAL"),
            (cap_rights::WAIT, "WAIT"),
            (cap_rights::DMA, "DMA"),
            (cap_rights::INSPECT, "INSPECT"),
            (cap_rights::TAP, "TAP"),
            (cap_rights::SQPOLL, "SQPOLL"),
        ],
    };

    let mut out = String::new();
    let mut matched_mask = 0u32;
    for &(mask, name) in table {
        if (bits & mask) != 0 {
            if !out.is_empty() {
                out.push_str(" | ");
            }
            out.push_str(name);
            matched_mask |= mask;
        }
    }
    let rem = bits & !matched_mask;
    if rem != 0 {
        if !out.is_empty() {
            out.push_str(" | ");
        }
        out.push_str(&format!("0x{rem:x}"));
    }
    out
}

/// Rich structured error diagnostic transmitted over shared `BufferSlab` memory when
/// `cqe_flags::ERROR_DETAIL` is set.
#[cfg(any(feature = "alloc", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorDetail {
    pub subsys: ErrorSubsys,
    pub kind: ErrorKind,
    pub errno: i64,
    pub missing_rights: u32,
    pub held_rights: u32,
    pub summary: String,
    pub subject: String,
    pub hint: String,
    pub cause: Option<Box<ErrorDetail>>,
}

#[cfg(any(feature = "alloc", test))]
impl ErrorDetail {
    /// Creates a new [`ErrorDetail`] with subsystem, semantic kind, legacy errno, and summary.
    pub fn new(
        subsys: ErrorSubsys,
        kind: ErrorKind,
        errno: i64,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            subsys,
            kind,
            errno,
            missing_rights: 0,
            held_rights: 0,
            summary: summary.into(),
            subject: String::new(),
            hint: String::new(),
            cause: None,
        }
    }

    /// Synthesizes a clean [`ErrorDetail`] from a subsystem and legacy negative `errno::*` code.
    pub fn from_errno(subsys: ErrorSubsys, code: i64) -> Self {
        let kind = ErrorKind::from_errno(code);
        Self::new(subsys, kind, code, kind.as_str())
    }

    /// Attaches the offending object, path, stream label, or target identifier.
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    /// Attaches an actionable recovery hint for the user or developer.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = hint.into();
        self
    }

    /// Attaches capability rights diff metadata (`missing_rights` vs `held_rights`).
    pub const fn with_rights(mut self, missing_rights: u32, held_rights: u32) -> Self {
        self.missing_rights = missing_rights;
        self.held_rights = held_rights;
        self
    }

    /// Attaches a downstream causal error.
    pub fn with_cause(mut self, cause: ErrorDetail) -> Self {
        self.cause = Some(Box::new(cause));
        self
    }

    /// Encodes this [`ErrorDetail`] into a fresh byte vector using the compact binary TLV format.
    pub fn encode_vec(&self) -> Vec<u8> {
        self.encode_vec_depth(0)
    }

    fn encode_vec_depth(&self, depth: usize) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            ERROR_DETAIL_HDR_LEN + self.summary.len() + self.subject.len() + self.hint.len() + 32,
        );
        buf.extend_from_slice(&ERROR_DETAIL_MAGIC);
        buf.push(ERROR_DETAIL_VERSION);
        buf.push(self.subsys as u8);
        buf.push(self.kind as u8);
        buf.push(0); // reserved flags
        buf.extend_from_slice(&self.errno.to_le_bytes());

        if self.missing_rights != 0 || self.held_rights != 0 {
            let mut rv = [0u8; 8];
            rv[0..4].copy_from_slice(&self.missing_rights.to_le_bytes());
            rv[4..8].copy_from_slice(&self.held_rights.to_le_bytes());
            push_tlv(&mut buf, TLV_RIGHTS, &rv);
        }
        if !self.summary.is_empty() {
            push_tlv(&mut buf, TLV_SUMMARY, self.summary.as_bytes());
        }
        if !self.subject.is_empty() {
            push_tlv(&mut buf, TLV_SUBJECT, self.subject.as_bytes());
        }
        if !self.hint.is_empty() {
            push_tlv(&mut buf, TLV_HINT, self.hint.as_bytes());
        }
        if depth < ERROR_DETAIL_MAX_DEPTH
            && let Some(ref cause) = self.cause
        {
            let nested = cause.encode_vec_depth(depth + 1);
            push_tlv(&mut buf, TLV_CAUSE, &nested);
        }
        buf
    }

    /// Encodes this [`ErrorDetail`] directly into `dst`, returning the number of bytes written
    /// or `None` if `dst` is too small.
    pub fn encode(&self, dst: &mut [u8]) -> Option<usize> {
        let encoded = self.encode_vec();
        if encoded.len() > dst.len() {
            return None;
        }
        dst[..encoded.len()].copy_from_slice(&encoded);
        Some(encoded.len())
    }

    /// Decodes a binary TLV [`ErrorDetail`] from `src`, rejecting malformed magic, unknown
    /// versions/kinds, truncated TLVs, invalid UTF-8, or nesting deeper than
    /// [`ERROR_DETAIL_MAX_DEPTH`].
    pub fn decode(src: &[u8]) -> Option<Self> {
        Self::decode_depth(src, 0)
    }

    fn decode_depth(src: &[u8], depth: usize) -> Option<Self> {
        if depth > ERROR_DETAIL_MAX_DEPTH || src.len() < ERROR_DETAIL_HDR_LEN {
            return None;
        }
        if src[0..4] != ERROR_DETAIL_MAGIC || src[4] != ERROR_DETAIL_VERSION {
            return None;
        }
        let subsys = ErrorSubsys::from_u8(src[5]);
        let kind = ErrorKind::from_u8(src[6])?;
        let errno_val = i64::from_le_bytes(src[8..16].try_into().ok()?);

        let mut detail = Self {
            subsys,
            kind,
            errno: errno_val,
            missing_rights: 0,
            held_rights: 0,
            summary: String::new(),
            subject: String::new(),
            hint: String::new(),
            cause: None,
        };

        let mut pos = ERROR_DETAIL_HDR_LEN;
        while pos < src.len() {
            if pos + 3 > src.len() {
                return None;
            }
            let tag = src[pos];
            let len = u16::from_le_bytes([src[pos + 1], src[pos + 2]]) as usize;
            pos += 3;
            if pos + len > src.len() {
                return None;
            }
            let val = &src[pos..pos + len];
            pos += len;

            match tag {
                TLV_RIGHTS => {
                    if val.len() != 8 {
                        return None;
                    }
                    detail.missing_rights = u32::from_le_bytes(val[0..4].try_into().ok()?);
                    detail.held_rights = u32::from_le_bytes(val[4..8].try_into().ok()?);
                }
                TLV_SUMMARY => {
                    detail.summary = String::from(core::str::from_utf8(val).ok()?);
                }
                TLV_SUBJECT => {
                    detail.subject = String::from(core::str::from_utf8(val).ok()?);
                }
                TLV_HINT => {
                    detail.hint = String::from(core::str::from_utf8(val).ok()?);
                }
                TLV_CAUSE => {
                    if depth >= ERROR_DETAIL_MAX_DEPTH {
                        return None;
                    }
                    let nested = Self::decode_depth(val, depth + 1)?;
                    detail.cause = Some(Box::new(nested));
                }
                _ => {
                    // Forward-compatible: skip unknown optional TLV tags.
                }
            }
        }

        Some(detail)
    }
}

#[cfg(any(feature = "alloc", test))]
fn push_tlv(dst: &mut Vec<u8>, tag: u8, val: &[u8]) {
    let clamped_len = val.len().min(u16::MAX as usize);
    dst.push(tag);
    dst.extend_from_slice(&(clamped_len as u16).to_le_bytes());
    dst.extend_from_slice(&val[..clamped_len]);
}

#[cfg(any(feature = "alloc", test))]
impl fmt::Display for ErrorDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.subsys, self.kind)?;
        if !self.summary.is_empty() && self.summary != self.kind.as_str() {
            write!(f, ": {}", self.summary)?;
        }
        if !self.subject.is_empty() {
            write!(f, " ({})", self.subject)?;
        }
        if self.missing_rights != 0 || self.held_rights != 0 {
            write!(
                f,
                "\n  rights: missing {} (held: {})",
                format_rights_bits(self.subsys, self.missing_rights),
                format_rights_bits(self.subsys, self.held_rights),
            )?;
        }
        if !self.hint.is_empty() {
            write!(f, "\n  hint: {}", self.hint)?;
        }
        if let Some(ref cause) = self.cause {
            write!(f, "\n  caused by: {cause}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_detail_tlv_roundtrip_with_rights_and_causal_chain() {
        let root = ErrorDetail::new(
            ErrorSubsys::Iommu,
            ErrorKind::HardwareFault,
            errno::ERR_INVAL,
            "DMA descriptor ring fault",
        )
        .with_subject("hda0");

        let mid = ErrorDetail::new(
            ErrorSubsys::Audio,
            ErrorKind::CapMissingRight,
            errno::ERR_PERM,
            "capture stream denied on PLAY-only channel",
        )
        .with_subject("mic-in")
        .with_rights(1 << 1, 1 << 0)
        .with_hint("request CAPTURE right when attaching to audio-svc")
        .with_cause(root);

        let top = ErrorDetail::new(
            ErrorSubsys::Shell,
            ErrorKind::CapDenied,
            errno::ERR_PERM,
            "audio capture failed",
        )
        .with_cause(mid);

        let mut buf = [0u8; 1024];
        let n = top.encode(&mut buf).expect("encode fits in 1 KiB");
        assert!(n > ERROR_DETAIL_HDR_LEN);
        assert_eq!(&buf[0..4], &ERROR_DETAIL_MAGIC);

        let decoded = ErrorDetail::decode(&buf[..n]).expect("decode roundtrip");
        assert_eq!(decoded, top);

        let rendered = format!("{decoded}");
        assert!(rendered.contains("[shell] capability denied: audio capture failed"));
        assert!(rendered.contains("[audio] missing capability right: capture stream denied on PLAY-only channel (mic-in)"));
        assert!(rendered.contains("rights: missing CAPTURE (held: PLAY)"));
        assert!(rendered.contains("hint: request CAPTURE right when attaching to audio-svc"));
        assert!(rendered.contains("caused by: [iommu] hardware fault: DMA descriptor ring fault (hda0)"));
    }

    #[test]
    fn error_detail_decode_rejects_corrupt_and_too_deep_payloads() {
        assert_eq!(ErrorDetail::decode(&[]), None);
        assert_eq!(ErrorDetail::decode(b"BAD!123456789012"), None);

        let simple = ErrorDetail::from_errno(ErrorSubsys::Store, errno::ERR_PERM);
        let bytes = simple.encode_vec();
        assert_eq!(ErrorDetail::decode(&bytes), Some(simple));
        // Truncate TLV length -> rejected.
        assert_eq!(ErrorDetail::decode(&bytes[..bytes.len() - 1]), None);

        // Buffer too small returns None cleanly.
        let mut tiny = [0u8; 8];
        let full = ErrorDetail::new(ErrorSubsys::Fs, ErrorKind::NotFound, errno::ERR_INVAL, "missing");
        assert_eq!(full.encode(&mut tiny), None);
    }

    #[test]
    fn error_kind_and_subsys_enum_roundtrips() {
        for v in 1u8..=16 {
            let kind = ErrorKind::from_u8(v).expect("valid ErrorKind");
            assert_eq!(kind as u8, v);
            assert!(!kind.as_str().is_empty());
        }
        assert_eq!(ErrorKind::from_u8(0), None);
        assert_eq!(ErrorKind::from_u8(99), None);

        for v in 1u8..=23 {
            let sub = ErrorSubsys::from_u8(v);
            assert_eq!(sub as u8, v);
            assert!(!sub.as_str().is_empty());
        }
        assert_eq!(ErrorSubsys::from_u8(255), ErrorSubsys::Unknown);
        assert_eq!(ErrorSubsys::from_u8(200), ErrorSubsys::Unknown);
    }
}
