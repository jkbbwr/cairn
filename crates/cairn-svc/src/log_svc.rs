//! Out-of-process Structured Log & Security Audit Service protocol (`log-svc`,
//! protocol `cairn.log.v1`), pure `#![no_std]` [`LogEngine`] bounded ring buffer +
//! tamper-evident SHA-256 hash-chained audit trail, segment rotation serializer, and
//! [`LogServiceClient`].
//!
//! Connects any Cairn domain to an isolated `log-svc` domain over a direct SPSC
//! `RingProducer`/`RingConsumer` pair, shared `BufferSlab`, and Dekker
//! `Doorbell`/`ActiveBitmap` wakeup channel.
//!
//! Security & audit properties:
//! - **Tamper-evident SHA-256 audit hash chain**: Every security audit entry links to the
//!   previous digest via:
//!   `chain_hash = SHA-256(prev_chain_hash || seq || mono_ns || event_kind || service || msg)`
//!   and `VERIFY_AUDIT_CHAIN` re-hashes the entire retained chain from anchor/genesis.
//! - **Admin-gated segment rotation**: `ROTATE_SEGMENT` freezes the current log or audit
//!   segment for persistence into `cairn-store` under pathless names:
//!   - `(owner: "log", kind: "log", name: "segment-<epoch>")`
//!   - `(owner: "log", kind: "audit", name: "audit-<epoch>")` (sealed on rotation!)
//! - **Bounded memory**: Fixed-capacity ring buffers (`512` structured log entries +
//!   `256` audit entries) with bounded message length (`LOG_MAX_MESSAGE_LEN = 256`) prevent
//!   unbounded heap growth under log floods.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, errno};
use cairn_crypto::Sha256;
use cairn_rt::{InflightSlotSet, SlabView, UserBootstrap};

use crate::rpc::{
    DEFAULT_DESCRIBE_MAX_LEN, RpcClient, RpcServer, ServerAction, SysRingOps,
};
use crate::wire::{TextWriter, WireReader, WireWriter};

/// Wire protocol identifier advertised by `log-svc` in `broker-svc` and `SVC_OP_DESCRIBE`.
pub const LOG_SVC_PROTOCOL: &str = "cairn.log.v1";

/// Completion marker emitted via `OP_NOP` by `log-svc` before parking cleanly on
/// [`log_op::SHUTDOWN`].
pub const LOG_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0025;

/// Default shared `BufferSlab` slot used for outbound client RPC requests.
pub const LOG_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot used for inbound server RPC responses.
pub const LOG_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Fixed UTF-8 byte buffer capacity for service names in [`LogEntry`].
pub const LOG_SERVICE_NAME_LEN: usize = 24;

/// Maximum UTF-8 byte length of a single log/audit message.
pub const LOG_MAX_MESSAGE_LEN: usize = 256;

/// Bounded ring buffer capacity for general structured log entries.
pub const LOG_RING_CAPACITY: usize = 512;

/// Bounded ring buffer capacity for tamper-evident security audit entries.
pub const AUDIT_RING_CAPACITY: usize = 256;

/// Genesis SHA-256 hash (`[0u8; 32]`) anchoring the start of the security audit hash chain.
pub const AUDIT_GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Binary magic header for rotated structured log segments (`"CLOG"`).
pub const LOG_SEGMENT_MAGIC: [u8; 4] = *b"CLOG";

/// Binary magic header for rotated sealed security audit segments (`"CAUD"`).
pub const AUDIT_SEGMENT_MAGIC: [u8; 4] = *b"CAUD";

/// Current binary format version for exported log/audit segments.
pub const LOG_SEGMENT_VERSION: u32 = 1;

/// Canonical pathless `cairn-store` owner for `log-svc` persisted segments.
pub const LOG_STORE_OWNER: &str = "log";

/// Canonical pathless `cairn-store` kind for persisted structured log segments.
pub const LOG_STORE_KIND_LOG: &str = "log";

/// Canonical pathless `cairn-store` kind for persisted sealed security audit segments.
pub const LOG_STORE_KIND_AUDIT: &str = "audit";

/// Canonical pathless `cairn-store` schema tag for structured log segments.
pub const LOG_STORE_SCHEMA_LOG: &str = "cairn.log.v1";

/// Canonical pathless `cairn-store` schema tag for sealed security audit segments.
pub const LOG_STORE_SCHEMA_AUDIT: &str = "cairn.log.audit.v1";

/// Fixed wire byte size of [`AuditAppendReceipt`] (`seq: u64` + `chain_hash: [u8; 32]`).
pub const AUDIT_RECEIPT_WIRE_SIZE: usize = 40;

/// Fixed wire byte size of [`AuditChainVerify`] (`valid: u8` + `count: u64` + `head_hash: [u8; 32]`).
pub const AUDIT_VERIFY_WIRE_SIZE: usize = 41;

/// Fixed wire byte size of [`LogStats`].
pub const LOG_STATS_WIRE_SIZE: usize = 96;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing`.
const SYS_DOORBELL_UD_TAG: u64 = 0x4C4F_0000_0000_0000;

/// Enables hardware-accelerated SHA-256 dispatch inside `cairn-crypto` using the
/// `ClockVdsoPage::hwcap` mask provided by Ring-0.
#[inline]
pub fn init_crypto_hwcap(hwcap: u64) {
    cairn_crypto::set_hwcap(hwcap);
}

/// Formats the canonical pathless `cairn-store` object name for a rotated structured log
/// segment (`"segment-<epoch>"`).
#[inline]
pub fn log_segment_store_name(epoch: u64) -> String {
    format!("segment-{epoch}")
}

/// Formats the canonical pathless `cairn-store` object name for a rotated sealed security
/// audit segment (`"audit-<epoch>"`).
#[inline]
pub fn audit_segment_store_name(epoch: u64) -> String {
    format!("audit-{epoch}")
}

/// Wire opcodes for the Cairn Structured Log & Security Audit Service (`cairn.log.v1`).
pub mod log_op {
    /// Append a structured log record; stamps monotonic `seq` + `mono_ns`.
    /// - Request (`slot 0`): `[level: u8][domain_id: u32][wall_unix_ns: u64][event_kind: u8][service: str16][message: str16]`.
    /// - Response: `Cqe::simple(ud, seq as i64, 0)`.
    pub const APPEND: u16 = 1;

    /// Append a tamper-evident SHA-256 hash-chained security audit entry.
    /// - Request (`slot 0`): `[domain_id: u32][wall_unix_ns: u64][event_kind: u8][service: str16][message: str16]`.
    /// - Response (`slot 1`): 40-byte [`AuditAppendReceipt`](super::AuditAppendReceipt).
    pub const APPEND_AUDIT: u16 = 2;

    /// Query structured log or security audit records with filters.
    /// - Request (`slot 0`): `[min_level: u8][audit_only: u8][since_seq: u64][max_entries: u16][service_filter: opt_str16]`,
    ///   `args[0] = max_resp_bytes`.
    /// - Response (`slot 1`): `[count: u16][total_matched: u32][LogEntry...]`.
    pub const QUERY: u16 = 3;

    /// Re-verify the entire retained security audit SHA-256 hash chain from genesis/anchor.
    /// - Response (`slot 1`): 41-byte [`AuditChainVerify`](super::AuditChainVerify).
    pub const VERIFY_AUDIT_CHAIN: u16 = 4;

    /// Admin-gated segment rotation: freezes current log or audit segment for `cairn-store`
    /// persistence and returns serialized segment bytes + epoch metadata.
    /// - Request: `args[0] = flags` (`rotate_flags::AUDIT` = audit segment, `0` = log segment),
    ///   `args[1] = max_resp_bytes`.
    /// - Response (`slot 1`): `[epoch: u64][sealed: u8][store_kind: str16][store_name: str16][segment_bytes: bytes16]`.
    pub const ROTATE_SEGMENT: u16 = 5;

    /// Query log/audit buffer counters, epochs, and audit chain head hash (`LogStats`).
    /// - Response (`slot 1`): 96-byte [`LogStats`](super::LogStats).
    pub const STATS: u16 = 6;

    /// Cleanly shut down and park `log-svc`.
    pub const SHUTDOWN: u16 = 7;

    /// Universal service self-description (`0xFFFF`).
    pub const DESCRIBE: u16 = crate::SVC_OP_DESCRIBE;
}

/// Flags for [`log_op::ROTATE_SEGMENT`] (`Sqe.args[0]`).
pub mod rotate_flags {
    /// Rotate the structured log ring buffer (`kind: "log"`, `name: "segment-<epoch>"`).
    pub const LOG: u64 = 0;
    /// Rotate and seal the security audit ring buffer (`kind: "audit"`, `name: "audit-<epoch>"`).
    pub const AUDIT: u64 = 1 << 0;
}

/// Structured log severity level (ordered from least to most severe).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Audit = 5,
}

impl LogLevel {
    /// Decodes a wire discriminant into a [`LogLevel`].
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Trace),
            1 => Some(Self::Debug),
            2 => Some(Self::Info),
            3 => Some(Self::Warn),
            4 => Some(Self::Error),
            5 => Some(Self::Audit),
            _ => None,
        }
    }

    /// Human-readable uppercase severity label.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Audit => "AUDIT",
        }
    }
}

/// Categorized security audit event kind.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuditKind {
    None = 0,
    SakEscalation = 1,
    CapDenied = 2,
    VaultUnlock = 3,
    VaultLock = 4,
    SshAuthOk = 5,
    SshAuthFail = 6,
    ServiceRestart = 7,
    ConfigChange = 8,
    MountChange = 9,
}

impl AuditKind {
    /// Decodes a wire discriminant into an [`AuditKind`].
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::SakEscalation),
            2 => Some(Self::CapDenied),
            3 => Some(Self::VaultUnlock),
            4 => Some(Self::VaultLock),
            5 => Some(Self::SshAuthOk),
            6 => Some(Self::SshAuthFail),
            7 => Some(Self::ServiceRestart),
            8 => Some(Self::ConfigChange),
            9 => Some(Self::MountChange),
            _ => None,
        }
    }

    /// Human-readable security audit kind label.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SakEscalation => "sak_escalation",
            Self::CapDenied => "cap_denied",
            Self::VaultUnlock => "vault_unlock",
            Self::VaultLock => "vault_lock",
            Self::SshAuthOk => "ssh_auth_ok",
            Self::SshAuthFail => "ssh_auth_fail",
            Self::ServiceRestart => "service_restart",
            Self::ConfigChange => "config_change",
            Self::MountChange => "mount_change",
        }
    }
}

/// Packs a UTF-8 service name into a NUL-padded `[u8; LOG_SERVICE_NAME_LEN]`, truncating
/// cleanly at a UTF-8 character boundary if needed.
pub fn pack_service_name(name: &str) -> [u8; LOG_SERVICE_NAME_LEN] {
    let mut out = [0u8; LOG_SERVICE_NAME_LEN];
    let clipped = truncate_utf8(name, LOG_SERVICE_NAME_LEN);
    out[..clipped.len()].copy_from_slice(clipped.as_bytes());
    out
}

/// Extracts the UTF-8 prefix before the first NUL byte in a fixed service name buffer.
#[inline]
pub fn service_name_str(buf: &[u8; LOG_SERVICE_NAME_LEN]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

/// Truncates `s` to at most `max_bytes` on a valid UTF-8 character boundary.
fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[inline]
fn write_fixed<const N: usize>(w: &mut WireWriter<'_>, bytes: &[u8; N]) -> bool {
    let mark = w.checkpoint();
    for &b in bytes {
        if !w.write_u8(b) {
            w.rewind(mark);
            return false;
        }
    }
    true
}

#[inline]
fn read_fixed<const N: usize>(r: &mut WireReader<'_>) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    for slot in &mut out {
        *slot = r.read_u8()?;
    }
    Some(out)
}

/// Structured log or security audit record stored by [`LogEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: u64,
    pub mono_ns: u64,
    pub wall_unix_ns: u64,
    pub level: LogLevel,
    pub domain_id: u32,
    pub service: [u8; LOG_SERVICE_NAME_LEN],
    pub event_kind: AuditKind,
    pub message: String,
}

impl LogEntry {
    /// Returns the service name as a UTF-8 string slice.
    #[inline]
    pub fn service_str(&self) -> &str {
        service_name_str(&self.service)
    }

    /// Encodes this [`LogEntry`] into a [`WireWriter`] with atomic rollback on overflow.
    pub fn encode(&self, w: &mut WireWriter<'_>) -> bool {
        let mark = w.checkpoint();
        if !w.write_u64(self.seq)
            || !w.write_u64(self.mono_ns)
            || !w.write_u64(self.wall_unix_ns)
            || !w.write_u8(self.level as u8)
            || !w.write_u32(self.domain_id)
            || !write_fixed(w, &self.service)
            || !w.write_u8(self.event_kind as u8)
            || !w.write_str16(&self.message)
        {
            w.rewind(mark);
            return false;
        }
        true
    }

    /// Decodes a [`LogEntry`] from a [`WireReader`].
    pub fn decode(r: &mut WireReader<'_>) -> Option<Self> {
        let seq = r.read_u64()?;
        let mono_ns = r.read_u64()?;
        let wall_unix_ns = r.read_u64()?;
        let level = LogLevel::from_u8(r.read_u8()?)?;
        let domain_id = r.read_u32()?;
        let service = read_fixed::<LOG_SERVICE_NAME_LEN>(r)?;
        let event_kind = AuditKind::from_u8(r.read_u8()?)?;
        let message = String::from(r.read_str16()?);
        Some(Self {
            seq,
            mono_ns,
            wall_unix_ns,
            level,
            domain_id,
            service,
            event_kind,
            message,
        })
    }
}

/// Tamper-evident hash-chained security audit entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub entry: LogEntry,
    pub prev_hash: [u8; 32],
    pub chain_hash: [u8; 32],
}

/// Computes the deterministic SHA-256 audit hash-chain link:
/// `SHA-256(prev_chain_hash || seq_le || mono_ns_le || event_kind || service[24] || message_utf8)`.
pub fn compute_audit_chain_hash(
    prev_chain_hash: &[u8; 32],
    seq: u64,
    mono_ns: u64,
    event_kind: AuditKind,
    service: &[u8; LOG_SERVICE_NAME_LEN],
    message: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prev_chain_hash);
    hasher.update(&seq.to_le_bytes());
    hasher.update(&mono_ns.to_le_bytes());
    hasher.update(&[event_kind as u8]);
    hasher.update(service);
    hasher.update(message.as_bytes());
    hasher.finalize()
}

/// Receipt returned by [`log_op::APPEND_AUDIT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditAppendReceipt {
    pub seq: u64,
    pub chain_hash: [u8; 32],
}

impl AuditAppendReceipt {
    /// Serializes into [`AUDIT_RECEIPT_WIRE_SIZE`] little-endian bytes.
    pub fn to_bytes(&self) -> [u8; AUDIT_RECEIPT_WIRE_SIZE] {
        let mut out = [0u8; AUDIT_RECEIPT_WIRE_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_u64(self.seq);
        let _ = write_fixed(&mut w, &self.chain_hash);
        out
    }

    /// Deserializes from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < AUDIT_RECEIPT_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Some(Self {
            seq: r.read_u64()?,
            chain_hash: read_fixed(&mut r)?,
        })
    }
}

/// Result returned by [`log_op::VERIFY_AUDIT_CHAIN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditChainVerify {
    pub valid: bool,
    pub count: u64,
    pub head_hash: [u8; 32],
}

impl AuditChainVerify {
    /// Serializes into [`AUDIT_VERIFY_WIRE_SIZE`] little-endian bytes.
    pub fn to_bytes(&self) -> [u8; AUDIT_VERIFY_WIRE_SIZE] {
        let mut out = [0u8; AUDIT_VERIFY_WIRE_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_bool(self.valid);
        let _ = w.write_u64(self.count);
        let _ = write_fixed(&mut w, &self.head_hash);
        out
    }

    /// Deserializes from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < AUDIT_VERIFY_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Some(Self {
            valid: r.read_bool()?,
            count: r.read_u64()?,
            head_hash: read_fixed(&mut r)?,
        })
    }
}

/// Filter criteria for [`log_op::QUERY`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogQuery {
    pub min_level: LogLevel,
    pub service: Option<String>,
    pub since_seq: u64,
    pub max_entries: u16,
    pub audit_only: bool,
}

impl Default for LogQuery {
    fn default() -> Self {
        Self {
            min_level: LogLevel::Trace,
            service: None,
            since_seq: 0,
            max_entries: 64,
            audit_only: false,
        }
    }
}

/// Frozen rotated segment returned by [`LogEngine::rotate_segment`] and
/// [`LogServiceClient::rotate_segment`] for pathless `cairn-store` persistence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotatedSegment {
    pub epoch: u64,
    pub sealed: bool,
    pub store_kind: String,
    pub store_name: String,
    pub bytes: Vec<u8>,
}

/// Telemetry counters returned by [`log_op::STATS`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LogStats {
    pub total_appended: u64,
    pub total_audit_appended: u64,
    pub log_buffered: u32,
    pub audit_buffered: u32,
    pub log_dropped: u64,
    pub audit_dropped: u64,
    pub log_epoch: u64,
    pub audit_epoch: u64,
    pub requests_served: u64,
    pub audit_head_hash: [u8; 32],
}

impl LogStats {
    /// Serializes into [`LOG_STATS_WIRE_SIZE`] little-endian bytes.
    pub fn to_bytes(&self) -> [u8; LOG_STATS_WIRE_SIZE] {
        let mut out = [0u8; LOG_STATS_WIRE_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_u64(self.total_appended);
        let _ = w.write_u64(self.total_audit_appended);
        let _ = w.write_u32(self.log_buffered);
        let _ = w.write_u32(self.audit_buffered);
        let _ = w.write_u64(self.log_dropped);
        let _ = w.write_u64(self.audit_dropped);
        let _ = w.write_u64(self.log_epoch);
        let _ = w.write_u64(self.audit_epoch);
        let _ = w.write_u64(self.requests_served);
        let _ = write_fixed(&mut w, &self.audit_head_hash);
        out
    }

    /// Deserializes from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < LOG_STATS_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Some(Self {
            total_appended: r.read_u64()?,
            total_audit_appended: r.read_u64()?,
            log_buffered: r.read_u32()?,
            audit_buffered: r.read_u32()?,
            log_dropped: r.read_u64()?,
            audit_dropped: r.read_u64()?,
            log_epoch: r.read_u64()?,
            audit_epoch: r.read_u64()?,
            requests_served: r.read_u64()?,
            audit_head_hash: read_fixed(&mut r)?,
        })
    }
}

// ============================================================================
// Wire Request/Response Codecs
// ============================================================================

/// Encodes a [`log_op::APPEND`] request payload.
pub fn encode_append_req(
    dst: &mut [u8],
    level: LogLevel,
    domain_id: u32,
    wall_unix_ns: u64,
    event_kind: AuditKind,
    service: &str,
    message: &str,
) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    let svc = truncate_utf8(service, LOG_SERVICE_NAME_LEN);
    let msg = truncate_utf8(message, LOG_MAX_MESSAGE_LEN);
    if !w.write_u8(level as u8)
        || !w.write_u32(domain_id)
        || !w.write_u64(wall_unix_ns)
        || !w.write_u8(event_kind as u8)
        || !w.write_str16(svc)
        || !w.write_str16(msg)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`log_op::APPEND`] request payload.
pub fn decode_append_req(src: &[u8]) -> Option<(LogLevel, u32, u64, AuditKind, &str, &str)> {
    let mut r = WireReader::new(src);
    let level = LogLevel::from_u8(r.read_u8()?)?;
    let domain_id = r.read_u32()?;
    let wall_unix_ns = r.read_u64()?;
    let event_kind = AuditKind::from_u8(r.read_u8()?)?;
    let service = r.read_str16()?;
    let message = r.read_str16()?;
    if r.remaining() != 0 {
        return None;
    }
    Some((level, domain_id, wall_unix_ns, event_kind, service, message))
}

/// Encodes a [`log_op::APPEND_AUDIT`] request payload.
pub fn encode_append_audit_req(
    dst: &mut [u8],
    domain_id: u32,
    wall_unix_ns: u64,
    event_kind: AuditKind,
    service: &str,
    message: &str,
) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    let svc = truncate_utf8(service, LOG_SERVICE_NAME_LEN);
    let msg = truncate_utf8(message, LOG_MAX_MESSAGE_LEN);
    if !w.write_u32(domain_id)
        || !w.write_u64(wall_unix_ns)
        || !w.write_u8(event_kind as u8)
        || !w.write_str16(svc)
        || !w.write_str16(msg)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`log_op::APPEND_AUDIT`] request payload.
pub fn decode_append_audit_req(src: &[u8]) -> Option<(u32, u64, AuditKind, &str, &str)> {
    let mut r = WireReader::new(src);
    let domain_id = r.read_u32()?;
    let wall_unix_ns = r.read_u64()?;
    let event_kind = AuditKind::from_u8(r.read_u8()?)?;
    let service = r.read_str16()?;
    let message = r.read_str16()?;
    if r.remaining() != 0 {
        return None;
    }
    Some((domain_id, wall_unix_ns, event_kind, service, message))
}

/// Encodes a [`log_op::QUERY`] request payload.
pub fn encode_query_req(dst: &mut [u8], query: &LogQuery) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u8(query.min_level as u8)
        || !w.write_bool(query.audit_only)
        || !w.write_u64(query.since_seq)
        || !w.write_u16(query.max_entries)
        || !w.write_opt_str16(query.service.as_deref())
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`log_op::QUERY`] request payload.
pub fn decode_query_req(src: &[u8]) -> Option<LogQuery> {
    let mut r = WireReader::new(src);
    let min_level = LogLevel::from_u8(r.read_u8()?)?;
    let audit_only = r.read_bool()?;
    let since_seq = r.read_u64()?;
    let max_entries = r.read_u16()?;
    let service = r.read_opt_str16()?.map(String::from);
    if r.remaining() != 0 {
        return None;
    }
    Some(LogQuery {
        min_level,
        service,
        since_seq,
        max_entries,
        audit_only,
    })
}

/// Decodes a [`log_op::QUERY`] response payload into `(entries, total_matched)`.
pub fn decode_query_resp(src: &[u8]) -> Option<(Vec<LogEntry>, u32)> {
    let mut r = WireReader::new(src);
    let count = r.read_u16()? as usize;
    let total_matched = r.read_u32()?;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(LogEntry::decode(&mut r)?);
    }
    Some((entries, total_matched))
}

/// Encodes a [`RotatedSegment`] for wire transport in [`log_op::ROTATE_SEGMENT`].
pub fn encode_rotated_segment_resp(dst: &mut [u8], seg: &RotatedSegment) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u64(seg.epoch)
        || !w.write_bool(seg.sealed)
        || !w.write_str16(&seg.store_kind)
        || !w.write_str16(&seg.store_name)
        || !w.write_bytes16(&seg.bytes)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`RotatedSegment`] wire response.
pub fn decode_rotated_segment_resp(src: &[u8]) -> Option<RotatedSegment> {
    let mut r = WireReader::new(src);
    let epoch = r.read_u64()?;
    let sealed = r.read_bool()?;
    let store_kind = String::from(r.read_str16()?);
    let store_name = String::from(r.read_str16()?);
    let bytes = r.read_bytes16()?.to_vec();
    if r.remaining() != 0 {
        return None;
    }
    Some(RotatedSegment {
        epoch,
        sealed,
        store_kind,
        store_name,
        bytes,
    })
}

/// Independently verifies a rotated sealed `CAUD` audit segment blob exported for
/// `cairn-store` persistence, returning `(epoch, entry_count, head_hash)`.
///
/// Returns `Err(errno::ERR_PERM)` if the SHA-256 hash chain fails verification, or
/// `Err(errno::ERR_INVAL)` if the binary framing is malformed.
pub fn verify_audit_segment_bytes(bytes: &[u8]) -> Result<(u64, u32, [u8; 32]), i64> {
    let mut r = WireReader::new(bytes);
    let magic = read_fixed::<4>(&mut r).ok_or(errno::ERR_INVAL)?;
    if magic != AUDIT_SEGMENT_MAGIC {
        return Err(errno::ERR_INVAL);
    }
    let version = r.read_u32().ok_or(errno::ERR_INVAL)?;
    if version != LOG_SEGMENT_VERSION {
        return Err(errno::ERR_INVAL);
    }
    let epoch = r.read_u64().ok_or(errno::ERR_INVAL)?;
    let sealed = r.read_bool().ok_or(errno::ERR_INVAL)?;
    if !sealed {
        return Err(errno::ERR_PERM);
    }
    let anchor_hash = read_fixed::<32>(&mut r).ok_or(errno::ERR_INVAL)?;
    let expected_head = read_fixed::<32>(&mut r).ok_or(errno::ERR_INVAL)?;
    let count = r.read_u32().ok_or(errno::ERR_INVAL)?;

    let mut prev = anchor_hash;
    for _ in 0..count {
        let entry = LogEntry::decode(&mut r).ok_or(errno::ERR_INVAL)?;
        let stored_prev = read_fixed::<32>(&mut r).ok_or(errno::ERR_INVAL)?;
        let stored_hash = read_fixed::<32>(&mut r).ok_or(errno::ERR_INVAL)?;
        if stored_prev != prev {
            return Err(errno::ERR_PERM);
        }
        let recomputed = compute_audit_chain_hash(
            &prev,
            entry.seq,
            entry.mono_ns,
            entry.event_kind,
            &entry.service,
            &entry.message,
        );
        if recomputed != stored_hash {
            return Err(errno::ERR_PERM);
        }
        prev = stored_hash;
    }

    if r.remaining() != 0 {
        return Err(errno::ERR_INVAL);
    }
    if prev != expected_head {
        return Err(errno::ERR_PERM);
    }
    Ok((epoch, count, prev))
}

// ============================================================================
// Pure `#![no_std]` Log & Audit Engine
// ============================================================================

/// Pure `#![no_std]` + `alloc` Structured Log & Tamper-Evident Security Audit engine
/// shared by `userspace/log-svc` and host unit tests.
pub struct LogEngine {
    log_entries: VecDeque<LogEntry>,
    audit_entries: VecDeque<AuditEntry>,
    log_capacity: usize,
    audit_capacity: usize,
    next_seq: u64,
    audit_anchor_hash: [u8; 32],
    audit_head_hash: [u8; 32],
    log_epoch: u64,
    audit_epoch: u64,
    total_appended: u64,
    total_audit_appended: u64,
    log_dropped: u64,
    audit_dropped: u64,
    requests_served: u64,
}

impl Default for LogEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl LogEngine {
    /// Creates a new [`LogEngine`] with default ring capacities (`512` logs, `256` audits).
    pub fn new() -> Self {
        Self::with_capacities(LOG_RING_CAPACITY, AUDIT_RING_CAPACITY)
    }

    /// Creates a new [`LogEngine`] with explicit bounded ring capacities.
    pub fn with_capacities(log_capacity: usize, audit_capacity: usize) -> Self {
        let lc = log_capacity.max(1);
        let ac = audit_capacity.max(1);
        Self {
            log_entries: VecDeque::with_capacity(lc.min(LOG_RING_CAPACITY)),
            audit_entries: VecDeque::with_capacity(ac.min(AUDIT_RING_CAPACITY)),
            log_capacity: lc,
            audit_capacity: ac,
            next_seq: 1,
            audit_anchor_hash: AUDIT_GENESIS_HASH,
            audit_head_hash: AUDIT_GENESIS_HASH,
            log_epoch: 1,
            audit_epoch: 1,
            total_appended: 0,
            total_audit_appended: 0,
            log_dropped: 0,
            audit_dropped: 0,
            requests_served: 0,
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    fn push_log_entry(&mut self, entry: LogEntry) {
        if self.log_entries.len() >= self.log_capacity {
            let _ = self.log_entries.pop_front();
            self.log_dropped = self.log_dropped.saturating_add(1);
        }
        self.log_entries.push_back(entry);
    }

    /// Appends a structured log record stamped with monotonic `seq` and `mono_ns`.
    pub fn append(
        &mut self,
        mono_ns: u64,
        wall_unix_ns: u64,
        level: LogLevel,
        domain_id: u32,
        service: &str,
        event_kind: AuditKind,
        message: &str,
    ) -> u64 {
        let seq = self.alloc_seq();
        let entry = LogEntry {
            seq,
            mono_ns,
            wall_unix_ns,
            level,
            domain_id,
            service: pack_service_name(service),
            event_kind,
            message: String::from(truncate_utf8(message, LOG_MAX_MESSAGE_LEN)),
        };
        self.push_log_entry(entry);
        self.total_appended = self.total_appended.saturating_add(1);
        seq
    }

    /// Appends a tamper-evident SHA-256 hash-chained security audit entry.
    ///
    /// Also mirrors the record into the general structured log ring at [`LogLevel::Audit`]
    /// so unified log queries observe security events alongside regular logs.
    pub fn append_audit(
        &mut self,
        mono_ns: u64,
        wall_unix_ns: u64,
        domain_id: u32,
        service: &str,
        event_kind: AuditKind,
        message: &str,
    ) -> AuditAppendReceipt {
        let seq = self.alloc_seq();
        let packed_service = pack_service_name(service);
        let clipped_msg = String::from(truncate_utf8(message, LOG_MAX_MESSAGE_LEN));

        let prev_hash = self.audit_head_hash;
        let chain_hash = compute_audit_chain_hash(
            &prev_hash,
            seq,
            mono_ns,
            event_kind,
            &packed_service,
            &clipped_msg,
        );

        let entry = LogEntry {
            seq,
            mono_ns,
            wall_unix_ns,
            level: LogLevel::Audit,
            domain_id,
            service: packed_service,
            event_kind,
            message: clipped_msg,
        };

        if self.audit_entries.len() >= self.audit_capacity
            && let Some(evicted) = self.audit_entries.pop_front()
        {
            self.audit_anchor_hash = evicted.chain_hash;
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }

        self.push_log_entry(entry.clone());
        self.audit_entries.push_back(AuditEntry {
            entry,
            prev_hash,
            chain_hash,
        });
        self.audit_head_hash = chain_hash;
        self.total_appended = self.total_appended.saturating_add(1);
        self.total_audit_appended = self.total_audit_appended.saturating_add(1);

        AuditAppendReceipt { seq, chain_hash }
    }

    /// Queries buffered structured logs or audit records matching `query`, returning
    /// `(matched_slice, total_matched)`.
    pub fn query(&self, query: &LogQuery) -> (Vec<LogEntry>, u32) {
        let max = if query.max_entries == 0 {
            usize::MAX
        } else {
            query.max_entries as usize
        };
        let filter_svc = query.service.as_deref().filter(|s| !s.is_empty());

        let mut results = Vec::new();
        let mut total_matched = 0u32;

        let matches_entry = |entry: &LogEntry| -> bool {
            if entry.level < query.min_level {
                return false;
            }
            if entry.seq < query.since_seq {
                return false;
            }
            if let Some(svc) = filter_svc {
                let s = entry.service_str();
                if s != svc && !s.contains(svc) {
                    return false;
                }
            }
            true
        };

        if query.audit_only {
            for ae in &self.audit_entries {
                if matches_entry(&ae.entry) {
                    total_matched = total_matched.saturating_add(1);
                    if results.len() < max {
                        results.push(ae.entry.clone());
                    }
                }
            }
        } else {
            for entry in &self.log_entries {
                if matches_entry(entry) {
                    total_matched = total_matched.saturating_add(1);
                    if results.len() < max {
                        results.push(entry.clone());
                    }
                }
            }
        }

        (results, total_matched)
    }

    /// Re-verifies the entire retained security audit SHA-256 hash chain from
    /// genesis/anchor to [`Self::audit_head_hash`].
    pub fn verify_audit_chain(&self) -> AuditChainVerify {
        let mut expected_prev = self.audit_anchor_hash;
        let mut valid = true;

        for ae in &self.audit_entries {
            if ae.prev_hash != expected_prev {
                valid = false;
                break;
            }
            let recomputed = compute_audit_chain_hash(
                &expected_prev,
                ae.entry.seq,
                ae.entry.mono_ns,
                ae.entry.event_kind,
                &ae.entry.service,
                &ae.entry.message,
            );
            if recomputed != ae.chain_hash {
                valid = false;
                break;
            }
            expected_prev = ae.chain_hash;
        }

        if expected_prev != self.audit_head_hash {
            valid = false;
        }

        AuditChainVerify {
            valid,
            count: self.audit_entries.len() as u64,
            head_hash: self.audit_head_hash,
        }
    }

    /// Serializes the active log or audit segment without mutating state yet.
    fn serialize_segment_preview(&self, is_audit: bool) -> RotatedSegment {
        if is_audit {
            let epoch = self.audit_epoch;
            let est_len = 4 + 4 + 8 + 1 + 32 + 32 + 4 + self.audit_entries.len() * 192;
            let mut buf = vec![0u8; est_len.max(256)];
            loop {
                let mut w = WireWriter::new(&mut buf);
                let ok = write_fixed(&mut w, &AUDIT_SEGMENT_MAGIC)
                    && w.write_u32(LOG_SEGMENT_VERSION)
                    && w.write_u64(epoch)
                    && w.write_bool(true) // sealed on rotation!
                    && write_fixed(&mut w, &self.audit_anchor_hash)
                    && write_fixed(&mut w, &self.audit_head_hash)
                    && w.write_u32(self.audit_entries.len() as u32)
                    && self.audit_entries.iter().all(|ae| {
                        ae.entry.encode(&mut w)
                            && write_fixed(&mut w, &ae.prev_hash)
                            && write_fixed(&mut w, &ae.chain_hash)
                    });
                if ok {
                    let len = w.finish();
                    buf.truncate(len);
                    break;
                }
                let new_len = buf.len().saturating_mul(2);
                buf.resize(new_len, 0);
            }
            RotatedSegment {
                epoch,
                sealed: true,
                store_kind: String::from(LOG_STORE_KIND_AUDIT),
                store_name: audit_segment_store_name(epoch),
                bytes: buf,
            }
        } else {
            let epoch = self.log_epoch;
            let est_len = 4 + 4 + 8 + 1 + 4 + self.log_entries.len() * 128;
            let mut buf = vec![0u8; est_len.max(256)];
            loop {
                let mut w = WireWriter::new(&mut buf);
                let ok = write_fixed(&mut w, &LOG_SEGMENT_MAGIC)
                    && w.write_u32(LOG_SEGMENT_VERSION)
                    && w.write_u64(epoch)
                    && w.write_bool(false)
                    && w.write_u32(self.log_entries.len() as u32)
                    && self.log_entries.iter().all(|e| e.encode(&mut w));
                if ok {
                    let len = w.finish();
                    buf.truncate(len);
                    break;
                }
                let new_len = buf.len().saturating_mul(2);
                buf.resize(new_len, 0);
            }
            RotatedSegment {
                epoch,
                sealed: false,
                store_kind: String::from(LOG_STORE_KIND_LOG),
                store_name: log_segment_store_name(epoch),
                bytes: buf,
            }
        }
    }

    fn commit_rotation(&mut self, is_audit: bool) {
        if is_audit {
            self.audit_entries.clear();
            self.audit_anchor_hash = self.audit_head_hash;
            self.audit_epoch = self.audit_epoch.saturating_add(1);
        } else {
            self.log_entries.clear();
            self.log_epoch = self.log_epoch.saturating_add(1);
        }
    }

    /// Freezes and rotates the active log (`is_audit = false`) or sealed security audit
    /// (`is_audit = true`) segment, advancing the epoch and preserving cross-epoch hash
    /// chain continuity for audit segments.
    pub fn rotate_segment(&mut self, is_audit: bool) -> RotatedSegment {
        let seg = self.serialize_segment_preview(is_audit);
        self.commit_rotation(is_audit);
        seg
    }

    /// Returns current telemetry counters and active audit chain head hash.
    pub fn stats(&self) -> LogStats {
        LogStats {
            total_appended: self.total_appended,
            total_audit_appended: self.total_audit_appended,
            log_buffered: self.log_entries.len() as u32,
            audit_buffered: self.audit_entries.len() as u32,
            log_dropped: self.log_dropped,
            audit_dropped: self.audit_dropped,
            log_epoch: self.log_epoch,
            audit_epoch: self.audit_epoch,
            requests_served: self.requests_served,
            audit_head_hash: self.audit_head_hash,
        }
    }

    /// Formats `SVC_OP_DESCRIBE` human-readable service introspection text.
    pub fn write_describe(&self, dst: &mut [u8]) -> usize {
        let mut w = TextWriter::new(dst);
        w.write_str("service  : log-svc\n");
        w.write_str("protocol : ");
        w.write_str(LOG_SVC_PROTOCOL);
        w.write_str("\nops      : APPEND(1) APPEND_AUDIT(2) QUERY(3) VERIFY_AUDIT_CHAIN(4) ROTATE_SEGMENT(5) STATS(6) SHUTDOWN(7) DESCRIBE(65535)\n");
        w.write_str("logs     : ");
        w.write_u64(self.log_entries.len() as u64);
        w.write_str("/");
        w.write_u64(self.log_capacity as u64);
        w.write_str(" (epoch ");
        w.write_u64(self.log_epoch);
        w.write_str(")\naudit    : ");
        w.write_u64(self.audit_entries.len() as u64);
        w.write_str("/");
        w.write_u64(self.audit_capacity as u64);
        w.write_str(" (epoch ");
        w.write_u64(self.audit_epoch);
        w.write_str(")\nrequests : ");
        w.write_u64(self.requests_served);
        w.write_str("\n");
        w.written()
    }

    /// Prepares an incoming SQE for `RpcServer::poll_batch`, acquiring a slab slot for
    /// operations carrying a request payload in shared `BufferSlab` memory.
    pub fn prepare_sqe(sqe: &Sqe, slab: &SlabView, inflight: &mut InflightSlotSet) -> i64 {
        match sqe.opcode {
            log_op::APPEND | log_op::APPEND_AUDIT | log_op::QUERY => {
                RpcServer::acquire_slab_range(slab, inflight, sqe, true)
            }
            _ => errno::OK,
        }
    }

    /// Dispatches a single `cairn.log.v1` SQE and returns a [`ServerAction`].
    pub fn handle_sqe(
        &mut self,
        srv: &mut RpcServer,
        sqe: &Sqe,
        acquire_err: i64,
        mono_ns: u64,
        is_admin: bool,
    ) -> ServerAction {
        self.requests_served = self.requests_served.saturating_add(1);

        if sqe.opcode == crate::SVC_OP_DESCRIBE {
            let cqe = srv.handle_describe(sqe, acquire_err, DEFAULT_DESCRIBE_MAX_LEN, |dst| {
                self.write_describe(dst)
            });
            return ServerAction::Reply(cqe);
        }

        let slot_size = srv.slab().slot_size() as usize;

        match sqe.opcode {
            log_op::APPEND => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_append_req) {
                        Some((level, domain_id, wall_unix_ns, event_kind, service, message)) => {
                            let seq = self.append(
                                mono_ns,
                                wall_unix_ns,
                                level,
                                domain_id,
                                service,
                                event_kind,
                                message,
                            );
                            Cqe::simple(sqe.user_data, seq as i64, 0)
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                ServerAction::Reply(cqe)
            }

            log_op::APPEND_AUDIT => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_append_audit_req) {
                        Some((domain_id, wall_unix_ns, event_kind, service, message)) => {
                            let receipt = self.append_audit(
                                mono_ns,
                                wall_unix_ns,
                                domain_id,
                                service,
                                event_kind,
                                message,
                            );
                            write_slab_resp(srv, sqe.user_data, &receipt.to_bytes())
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                ServerAction::Reply(cqe)
            }

            log_op::QUERY => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_query_req) {
                        Some(query) => {
                            let max_resp = if sqe.args[0] == 0 {
                                slot_size
                            } else {
                                (sqe.args[0] as usize).min(slot_size)
                            };
                            let (entries, total_matched) = self.query(&query);
                            let mut out = vec![0u8; max_resp];
                            let mut w = WireWriter::new(&mut out);
                            if !w.write_u16(0) || !w.write_u32(total_matched) {
                                Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                            } else {
                                let mut written_count = 0u16;
                                for entry in &entries {
                                    if written_count == u16::MAX || !entry.encode(&mut w) {
                                        break;
                                    }
                                    written_count += 1;
                                }
                                let _ = w.patch_u16(0, written_count);
                                let len = w.finish();
                                write_slab_resp(srv, sqe.user_data, &out[..len])
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                ServerAction::Reply(cqe)
            }

            log_op::VERIFY_AUDIT_CHAIN => {
                let verify = self.verify_audit_chain();
                let cqe = write_slab_resp(srv, sqe.user_data, &verify.to_bytes());
                ServerAction::Reply(cqe)
            }

            log_op::ROTATE_SEGMENT => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let is_audit = (sqe.args[0] & rotate_flags::AUDIT) != 0;
                let max_resp = if sqe.args[1] == 0 {
                    slot_size
                } else {
                    (sqe.args[1] as usize).min(slot_size)
                };
                let preview = self.serialize_segment_preview(is_audit);
                let mut out = vec![0u8; max_resp];
                match encode_rotated_segment_resp(&mut out, &preview) {
                    Some(len) => {
                        self.commit_rotation(is_audit);
                        ServerAction::Reply(write_slab_resp(srv, sqe.user_data, &out[..len]))
                    }
                    None => ServerAction::Reply(Cqe::simple(
                        sqe.user_data,
                        errno::ERR_OVERFLOW,
                        0,
                    )),
                }
            }

            log_op::STATS => {
                let bytes = self.stats().to_bytes();
                ServerAction::Reply(write_slab_resp(srv, sqe.user_data, &bytes))
            }

            log_op::SHUTDOWN => {
                ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
            }

            _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
        }
    }
}

fn write_slab_resp(srv: &mut RpcServer, user_data: u64, payload: &[u8]) -> Cqe {
    if srv
        .slab_mut()
        .write_from(LOG_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, payload)
    {
        Cqe::slab(
            user_data,
            payload.len() as i64,
            0,
            srv.slab().slab_slot(),
            srv.slab().slab_gen(),
            LOG_RESP_SLOT_IDX,
            0,
        )
    } else {
        Cqe::simple(user_data, errno::ERR_OVERFLOW, 0)
    }
}

// ============================================================================
// SPSC Client (`LogServiceClient`)
// ============================================================================

/// Out-of-process SPSC RPC client for `log-svc` (`cairn.log.v1`).
pub struct LogServiceClient {
    rpc: RpcClient,
}

impl LogServiceClient {
    /// Creates a new [`LogServiceClient`] over an established peer SPSC ring, shared
    /// `BufferSlab`, and peer wakeup `Doorbell`.
    #[inline]
    pub const fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`LogServiceClient`] from a producer domain's [`UserBootstrap`].
    ///
    /// # Safety
    /// Same safety contract as [`RpcClient::from_bootstrap`].
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 2)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self { rpc })
    }

    /// Returns a shared reference to the underlying [`RpcClient`].
    #[inline]
    pub const fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    /// Appends a structured log record (`log_op::APPEND`), returning the assigned `seq`.
    #[allow(clippy::too_many_arguments)]
    pub fn append<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        level: LogLevel,
        domain_id: u32,
        wall_unix_ns: u64,
        event_kind: AuditKind,
        service: &str,
        message: &str,
    ) -> Result<u64, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(LOG_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_append_req(
                dst,
                level,
                domain_id,
                wall_unix_ns,
                event_kind,
                service,
                message,
            )
            .ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            log_op::APPEND,
            ud,
            LOG_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u64)
        }
    }

    /// Appends a tamper-evident SHA-256 hash-chained security audit entry (`log_op::APPEND_AUDIT`).
    pub fn append_audit<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        domain_id: u32,
        wall_unix_ns: u64,
        event_kind: AuditKind,
        service: &str,
        message: &str,
    ) -> Result<AuditAppendReceipt, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(LOG_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_append_audit_req(
                dst,
                domain_id,
                wall_unix_ns,
                event_kind,
                service,
                message,
            )
            .ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            log_op::APPEND_AUDIT,
            ud,
            LOG_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, LOG_RESP_SLOT_IDX)?;
        let resp_len = cqe.result as usize;
        let mut buf = [0u8; AUDIT_RECEIPT_WIRE_SIZE];
        if resp_len < AUDIT_RECEIPT_WIRE_SIZE
            || !self
                .rpc
                .slab()
                .read_into(LOG_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        AuditAppendReceipt::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Queries structured logs or security audit entries (`log_op::QUERY`).
    pub fn query<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        query: &LogQuery,
    ) -> Result<(Vec<LogEntry>, u32), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(LOG_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_query_req(dst, query).ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            log_op::QUERY,
            ud,
            LOG_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [slot_size as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, LOG_RESP_SLOT_IDX)?;
        let resp_len = cqe.result as usize;
        let resp = self
            .rpc
            .slab()
            .slot_slice(LOG_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, resp_len as u32)
            .ok_or(errno::ERR_INVAL)?;
        decode_query_resp(resp).ok_or(errno::ERR_INVAL)
    }

    /// Re-verifies the entire security audit SHA-256 hash chain (`log_op::VERIFY_AUDIT_CHAIN`).
    pub fn verify_audit_chain<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
    ) -> Result<AuditChainVerify, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: log_op::VERIFY_AUDIT_CHAIN,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, LOG_RESP_SLOT_IDX)?;
        let resp_len = cqe.result as usize;
        let mut buf = [0u8; AUDIT_VERIFY_WIRE_SIZE];
        if resp_len < AUDIT_VERIFY_WIRE_SIZE
            || !self
                .rpc
                .slab()
                .read_into(LOG_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        AuditChainVerify::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Admin-gated segment rotation (`log_op::ROTATE_SEGMENT`).
    pub fn rotate_segment<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        is_audit: bool,
    ) -> Result<RotatedSegment, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let ud = self.rpc.next_user_data();
        let flags = if is_audit {
            rotate_flags::AUDIT
        } else {
            rotate_flags::LOG
        };
        let sqe = Sqe {
            opcode: log_op::ROTATE_SEGMENT,
            user_data: ud,
            args: [flags, slot_size as u64, 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, LOG_RESP_SLOT_IDX)?;
        let resp_len = cqe.result as usize;
        let resp = self
            .rpc
            .slab()
            .slot_slice(LOG_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, resp_len as u32)
            .ok_or(errno::ERR_INVAL)?;
        decode_rotated_segment_resp(resp).ok_or(errno::ERR_INVAL)
    }

    /// Queries log/audit buffer statistics (`log_op::STATS`).
    pub fn stats<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<LogStats, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: log_op::STATS,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, LOG_RESP_SLOT_IDX)?;
        let resp_len = cqe.result as usize;
        let mut buf = [0u8; LOG_STATS_WIRE_SIZE];
        if resp_len < LOG_STATS_WIRE_SIZE
            || !self
                .rpc
                .slab()
                .read_into(LOG_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        LogStats::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Queries universal service self-description (`SVC_OP_DESCRIBE`).
    pub fn describe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, LOG_RESP_SLOT_IDX, out)
    }

    /// Instructs `log-svc` to shut down and park cleanly (`log_op::SHUTDOWN`).
    pub fn shutdown_service<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: log_op::SHUTDOWN,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer};
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread;

    struct DummySysRing;

    impl SysRingOps for DummySysRing {
        fn drain_cq_discard(&mut self) {}
        fn ring_doorbell(&mut self, _doorbell: CapId, _user_data: u64) {}
        fn yield_vcore(&mut self) {
            thread::yield_now();
        }
        fn wait_any_self(&mut self, _timeout_ns: u64, _user_data: u64) {
            thread::yield_now();
        }
    }

    #[test]
    fn structured_append_and_query_filters() {
        let mut engine = LogEngine::with_capacities(4, 4);

        let s1 = engine.append(100, 1000, LogLevel::Debug, 2, "net-svc", AuditKind::None, "dhcp discover");
        let s2 = engine.append(200, 2000, LogLevel::Info, 3, "fs-svc", AuditKind::None, "mounted /ext4");
        let s3 = engine.append(300, 3000, LogLevel::Warn, 4, "sshd", AuditKind::SshAuthFail, "bad pubkey");
        let s4 = engine.append(400, 4000, LogLevel::Error, 2, "net-svc", AuditKind::None, "tx ring full");
        assert_eq!((s1, s2, s3, s4), (1, 2, 3, 4));

        // Filter by min_level >= Warn.
        let (warns, total) = engine.query(&LogQuery {
            min_level: LogLevel::Warn,
            ..LogQuery::default()
        });
        assert_eq!(total, 2);
        assert_eq!(warns.len(), 2);
        assert_eq!(warns[0].seq, 3);
        assert_eq!(warns[1].seq, 4);

        // Filter by service exact & substring.
        let (net_exact, _) = engine.query(&LogQuery {
            service: Some(String::from("net-svc")),
            ..LogQuery::default()
        });
        assert_eq!(net_exact.len(), 2);

        let (svc_substr, _) = engine.query(&LogQuery {
            service: Some(String::from("svc")),
            ..LogQuery::default()
        });
        assert_eq!(svc_substr.len(), 3); // net-svc (2) + fs-svc (1)

        // Filter by since_seq + max_entries.
        let (since, total_since) = engine.query(&LogQuery {
            since_seq: 2,
            max_entries: 2,
            ..LogQuery::default()
        });
        assert_eq!(total_since, 3);
        assert_eq!(since.len(), 2);
        assert_eq!(since[0].seq, 2);
        assert_eq!(since[1].seq, 3);

        // Ring eviction when capacity (4) exceeded.
        let s5 = engine.append(500, 5000, LogLevel::Info, 5, "time-svc", AuditKind::None, "synced");
        assert_eq!(s5, 5);
        assert_eq!(engine.stats().log_buffered, 4);
        assert_eq!(engine.stats().log_dropped, 1);
        let (all, _) = engine.query(&LogQuery::default());
        assert_eq!(all[0].seq, 2);
        assert_eq!(all[3].seq, 5);
    }

    #[test]
    fn audit_sha256_hash_chain_verification_and_tamper_detection() {
        let mut engine = LogEngine::new();

        // Empty chain is valid at genesis.
        let v0 = engine.verify_audit_chain();
        assert!(v0.valid);
        assert_eq!(v0.count, 0);
        assert_eq!(v0.head_hash, AUDIT_GENESIS_HASH);

        let r1 = engine.append_audit(
            1_000,
            1_700_000_000_000_000_000,
            1,
            "init",
            AuditKind::SakEscalation,
            "SAK escalated admin console",
        );
        let r2 = engine.append_audit(
            2_000,
            1_700_000_001_000_000_000,
            6,
            "vault-svc",
            AuditKind::VaultUnlock,
            "vault unlocked via Argon2id slot 0",
        );
        let r3 = engine.append_audit(
            3_000,
            1_700_000_002_000_000_000,
            9,
            "sshd",
            AuditKind::SshAuthOk,
            "ed25519 user=root",
        );

        // Independently recompute expected chain from genesis.
        let h1 = compute_audit_chain_hash(
            &AUDIT_GENESIS_HASH,
            r1.seq,
            1_000,
            AuditKind::SakEscalation,
            &pack_service_name("init"),
            "SAK escalated admin console",
        );
        assert_eq!(r1.chain_hash, h1);
        let h2 = compute_audit_chain_hash(
            &h1,
            r2.seq,
            2_000,
            AuditKind::VaultUnlock,
            &pack_service_name("vault-svc"),
            "vault unlocked via Argon2id slot 0",
        );
        assert_eq!(r2.chain_hash, h2);
        let h3 = compute_audit_chain_hash(
            &h2,
            r3.seq,
            3_000,
            AuditKind::SshAuthOk,
            &pack_service_name("sshd"),
            "ed25519 user=root",
        );
        assert_eq!(r3.chain_hash, h3);

        let v_ok = engine.verify_audit_chain();
        assert!(v_ok.valid);
        assert_eq!(v_ok.count, 3);
        assert_eq!(v_ok.head_hash, h3);

        // Tamper with a single character in entry 2's message -> MUST fail verification!
        engine.audit_entries[1].entry.message = String::from("vault unlocked via Argon2id slot 1");
        let v_tampered = engine.verify_audit_chain();
        assert!(!v_tampered.valid);
        assert_eq!(v_tampered.count, 3);
    }

    #[test]
    fn segment_rotation_and_offline_sealed_audit_verification() {
        let mut engine = LogEngine::new();
        engine.append(10, 100, LogLevel::Info, 1, "init", AuditKind::None, "boot ok");
        let r1 = engine.append_audit(
            20,
            200,
            7,
            "vault-svc",
            AuditKind::VaultLock,
            "vault locked by idle timer",
        );
        let r2 = engine.append_audit(
            30,
            300,
            8,
            "fs-svc",
            AuditKind::MountChange,
            "mounted /ext4 rw",
        );

        // Rotate sealed audit segment -> pathless name "audit-1", kind "audit", sealed = true.
        let audit_seg = engine.rotate_segment(true);
        assert_eq!(audit_seg.epoch, 1);
        assert!(audit_seg.sealed);
        assert_eq!(audit_seg.store_kind, LOG_STORE_KIND_AUDIT);
        assert_eq!(audit_seg.store_name, "audit-1");
        assert!(!audit_seg.store_name.contains('.'));

        // Independently verify rotated sealed audit segment bytes!
        let (ep, cnt, head) =
            verify_audit_segment_bytes(&audit_seg.bytes).expect("sealed audit segment valid");
        assert_eq!(ep, 1);
        assert_eq!(cnt, 2);
        assert_eq!(head, r2.chain_hash);
        assert_ne!(r1.chain_hash, r2.chain_hash);

        // Flipping any byte in the exported audit segment payload MUST fail verification!
        let mut tampered_bytes = audit_seg.bytes.clone();
        let last = tampered_bytes.len() - 1;
        tampered_bytes[last] ^= 0x01;
        assert!(verify_audit_segment_bytes(&tampered_bytes).is_err());

        // Subsequent audit entries in epoch 2 cryptographically chain from epoch 1's head_hash!
        let r3 = engine.append_audit(
            40,
            400,
            1,
            "init",
            AuditKind::ConfigChange,
            "updated time config",
        );
        let expected_h3 = compute_audit_chain_hash(
            &r2.chain_hash,
            r3.seq,
            40,
            AuditKind::ConfigChange,
            &pack_service_name("init"),
            "updated time config",
        );
        assert_eq!(r3.chain_hash, expected_h3);
        assert!(engine.verify_audit_chain().valid);

        let audit_seg2 = engine.rotate_segment(true);
        assert_eq!(audit_seg2.epoch, 2);
        assert_eq!(audit_seg2.store_name, "audit-2");
        let (ep2, cnt2, head2) = verify_audit_segment_bytes(&audit_seg2.bytes).unwrap();
        assert_eq!((ep2, cnt2, head2), (2, 1, r3.chain_hash));

        // Rotate structured log segment -> pathless name "segment-1", kind "log", sealed = false.
        let log_seg = engine.rotate_segment(false);
        assert_eq!(log_seg.epoch, 1);
        assert!(!log_seg.sealed);
        assert_eq!(log_seg.store_kind, LOG_STORE_KIND_LOG);
        assert_eq!(log_seg.store_name, "segment-1");
        assert_eq!(&log_seg.bytes[..4], &LOG_SEGMENT_MAGIC);
        assert_eq!(engine.stats().log_buffered, 0);
        assert_eq!(engine.stats().log_epoch, 2);
    }

    #[test]
    fn log_client_engine_spsc_loopback_lifecycle() {
        const RING_LEN: u32 = 16;
        const SLOT_SIZE: u32 = 4096;
        const SLOT_COUNT: u32 = 4;
        const SLAB_SLOT: u16 = 9;
        const SLAB_GEN: u16 = 4;

        let prod_ctrl = Box::into_raw(Box::new(ProducerControl::new()));
        let cons_ctrl = Box::into_raw(Box::new(ConsumerControl::new()));
        let sq_mem = Box::into_raw(vec![Sqe::default(); RING_LEN as usize].into_boxed_slice())
            as *mut Sqe;
        let cq_mem = Box::into_raw(vec![Cqe::default(); RING_LEN as usize].into_boxed_slice())
            as *mut Cqe;
        let slab_mem = Box::into_raw(
            vec![0u8; (SLOT_SIZE * SLOT_COUNT) as usize].into_boxed_slice(),
        ) as *mut u8;

        let prod_addr = prod_ctrl as usize;
        let cons_addr = cons_ctrl as usize;
        let sq_addr = sq_mem as usize;
        let cq_addr = cq_mem as usize;
        let slab_addr = slab_mem as usize;

        let peer_prod = unsafe {
            RingProducer::new(
                NonNull::new_unchecked(prod_ctrl),
                NonNull::new_unchecked(cons_ctrl),
                NonNull::new_unchecked(sq_mem),
                RING_LEN,
                NonNull::new_unchecked(cq_mem),
                RING_LEN,
            )
        };
        let client_slab =
            unsafe { SlabView::new(slab_mem, SLAB_SLOT, SLAB_GEN, SLOT_SIZE, SLOT_COUNT) };

        let clock_mono = Arc::new(AtomicU64::new(1_000_000));
        let clock_srv = Arc::clone(&clock_mono);
        let admin_flag = Arc::new(AtomicBool::new(false));
        let admin_srv = Arc::clone(&admin_flag);

        let srv_thread = thread::spawn(move || {
            let peer_cons = unsafe {
                RingConsumer::new(
                    NonNull::new_unchecked(prod_addr as *mut ProducerControl),
                    NonNull::new_unchecked(cons_addr as *mut ConsumerControl),
                    NonNull::new_unchecked(sq_addr as *mut Sqe),
                    RING_LEN,
                    NonNull::new_unchecked(cq_addr as *mut Cqe),
                    RING_LEN,
                )
            };
            let srv_slab = unsafe {
                SlabView::new(
                    slab_addr as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLOT_SIZE,
                    SLOT_COUNT,
                )
            };
            let mut srv = RpcServer::new(peer_cons, srv_slab, CapId::INVALID, 1);
            let mut engine = LogEngine::new();
            let mut done = false;

            loop {
                let (batch, len) = srv.poll_batch::<8>(
                    |op| op == log_op::SHUTDOWN,
                    LogEngine::prepare_sqe,
                );
                if len > 0 {
                    for &(sqe, err) in &batch[..len] {
                        let mono = clock_srv.fetch_add(1_000, Ordering::AcqRel);
                        let is_admin = admin_srv.load(Ordering::Acquire);
                        let action = engine.handle_sqe(&mut srv, &sqe, err, mono, is_admin);
                        let reply = match action {
                            ServerAction::Reply(c) => c,
                            ServerAction::Shutdown(c) => {
                                done = true;
                                c
                            }
                        };
                        srv.push_cqe_retry(reply);
                    }
                    srv.peer_mut().commit_sq();
                    srv.peer_mut().flush_cq();
                    if done {
                        break;
                    }
                }
                thread::yield_now();
            }
        });

        let mut sys = DummySysRing;
        let mut client = LogServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        // 1. Append regular structured logs and security audit events.
        let s1 = client
            .append(
                &mut sys,
                LogLevel::Info,
                1,
                1_700_000_000_000_000_000,
                AuditKind::None,
                "time-svc",
                "clock synchronized stratum=2",
            )
            .expect("APPEND");
        assert_eq!(s1, 1);

        let a1 = client
            .append_audit(
                &mut sys,
                4,
                1_700_000_001_000_000_000,
                AuditKind::CapDenied,
                "fs-svc",
                "write denied on read-only DirCap",
            )
            .expect("APPEND_AUDIT 1");
        assert_eq!(a1.seq, 2);

        let a2 = client
            .append_audit(
                &mut sys,
                5,
                1_700_000_002_000_000_000,
                AuditKind::ServiceRestart,
                "init",
                "restarted net-svc after fault",
            )
            .expect("APPEND_AUDIT 2");
        assert_eq!(a2.seq, 3);

        // 2. Query audit-only and general logs with filters.
        let (audits, total_audits) = client
            .query(
                &mut sys,
                &LogQuery {
                    audit_only: true,
                    ..LogQuery::default()
                },
            )
            .expect("QUERY audit_only");
        assert_eq!(total_audits, 2);
        assert_eq!(audits.len(), 2);
        assert_eq!(audits[0].event_kind, AuditKind::CapDenied);
        assert_eq!(audits[1].event_kind, AuditKind::ServiceRestart);

        let (time_logs, _) = client
            .query(
                &mut sys,
                &LogQuery {
                    service: Some(String::from("time")),
                    ..LogQuery::default()
                },
            )
            .expect("QUERY service");
        assert_eq!(time_logs.len(), 1);
        assert_eq!(time_logs[0].service_str(), "time-svc");

        // 3. VERIFY_AUDIT_CHAIN over IPC.
        let verify = client
            .verify_audit_chain(&mut sys)
            .expect("VERIFY_AUDIT_CHAIN");
        assert!(verify.valid);
        assert_eq!(verify.count, 2);
        assert_eq!(verify.head_hash, a2.chain_hash);

        // 4. ROTATE_SEGMENT must be Admin-gated!
        assert_eq!(client.rotate_segment(&mut sys, true), Err(errno::ERR_PERM));

        admin_flag.store(true, Ordering::Release);
        let rot = client
            .rotate_segment(&mut sys, true)
            .expect("ROTATE_SEGMENT audit");
        assert_eq!(rot.epoch, 1);
        assert!(rot.sealed);
        assert_eq!(rot.store_name, "audit-1");
        let (ep, cnt, head) = verify_audit_segment_bytes(&rot.bytes).expect("verify rotated");
        assert_eq!((ep, cnt, head), (1, 2, a2.chain_hash));

        // 5. STATS, DESCRIBE, SHUTDOWN.
        let st = client.stats(&mut sys).expect("STATS");
        assert_eq!(st.total_appended, 3);
        assert_eq!(st.total_audit_appended, 2);
        assert_eq!(st.audit_buffered, 0);
        assert_eq!(st.audit_epoch, 2);
        assert_eq!(st.audit_head_hash, a2.chain_hash);

        let mut dbuf = [0u8; 512];
        let dlen = client.describe(&mut sys, &mut dbuf).expect("DESCRIBE");
        let desc = core::str::from_utf8(&dbuf[..dlen]).unwrap();
        assert!(desc.contains(LOG_SVC_PROTOCOL));

        client.shutdown_service(&mut sys).expect("SHUTDOWN");
        srv_thread.join().unwrap();

        unsafe {
            drop(Box::from_raw(prod_ctrl));
            drop(Box::from_raw(cons_ctrl));
            drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                sq_mem,
                RING_LEN as usize,
            )));
            drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                cq_mem,
                RING_LEN as usize,
            )));
            drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                slab_mem,
                (SLOT_SIZE * SLOT_COUNT) as usize,
            )));
        }
    }
}
