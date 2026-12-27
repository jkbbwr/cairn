//! Out-of-process Time Synchronization Service protocol (`time-svc`,
//! protocol `cairn.time.v1`), pure `#![no_std]` [`TimeEngine`] RFC 5905 SNTP/NTP clock
//! discipline state machine, monotonic slew interpolation, ISO-8601 local timezone
//! formatter, and [`TimeServiceClient`].
//!
//! Connects any Cairn domain to an isolated `time-svc` domain over a direct SPSC
//! `RingProducer`/`RingConsumer` pair, shared `BufferSlab`, and Dekker
//! `Doorbell`/`ActiveBitmap` wakeup channel.
//!
//! Security & reliability properties:
//! - **Admin-gated clock mutations**: Explicit offset stepping (`SET_OFFSET`), manual
//!   slew discipline (`SLEW_ADJUST`), and timezone changes (`SET_TZ`) require Admin
//!   privilege (`errno::ERR_PERM` otherwise).
//! - **RFC 5905 SNTP/NTP filtering**: Ingests 4-timestamp `(t1, t2, t3, t4)` samples,
//!   computes offset `((t2 - t1) + (t3 - t4)) / 2` and round-trip delay
//!   `(t4 - t1) - (t3 - t2)` in overflow-free `i128` arithmetic, rejects invalid,
//!   high-delay, or high-jitter outlier samples, smoothly slews small offsets (`< 128 ms`,
//!   clamped to `±500 ppm`), and steps large offsets (`>= 128 ms`).
//! - **Pathless `cairn-store` configuration**: Persisted under
//!   `(owner: "time", kind: "config", name: "config", schema: "cairn.time.v1")`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, errno};
use cairn_rt::{InflightSlotSet, SlabView, UserBootstrap};

use crate::rpc::{
    DEFAULT_DESCRIBE_MAX_LEN, RpcClient, RpcServer, ServerAction, SysRingOps,
};
use crate::wire::{TextWriter, WireReader, WireWriter};

/// Wire protocol identifier advertised by `time-svc` in `broker-svc` and `SVC_OP_DESCRIBE`.
pub const TIME_SVC_PROTOCOL: &str = "cairn.time.v1";

/// Completion marker emitted via `OP_NOP` by `time-svc` before parking cleanly on
/// [`time_op::SHUTDOWN`].
pub const TIME_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0024;

/// Default shared `BufferSlab` slot used for outbound client RPC requests.
pub const TIME_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot used for inbound server RPC responses.
pub const TIME_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Fixed UTF-8 byte buffer capacity for IANA timezone names (e.g. `"America/New_York"`).
pub const TIME_TZ_NAME_LEN: usize = 32;

/// Maximum permitted clock slew rate in parts-per-billion (`±500 ppm = ±500,000 ppb`).
pub const TIME_MAX_SLEW_PPB: i32 = 500_000;

/// Offset threshold in nanoseconds separating smooth slewing (`< 128 ms`) from
/// immediate stepping (`>= 128 ms`), per RFC 5905.
pub const TIME_STEP_THRESHOLD_NS: i64 = 128_000_000;

/// Default maximum acceptable SNTP/NTP round-trip delay (`1 s`).
pub const TIME_DEFAULT_MAX_DELAY_NS: i64 = 1_000_000_000;

/// Default maximum acceptable round-trip delay jitter above the observed minimum
/// baseline (`250 ms`) before rejecting a sample as a congested/asymmetric outlier.
pub const TIME_DEFAULT_MAX_JITTER_NS: i64 = 250_000_000;

/// Maximum absolute UTC timezone offset in seconds (`±14 hours = ±50,400 s`).
pub const TIME_MAX_TZ_OFFSET_SECS: i32 = 14 * 3600;

/// Wire byte size of [`TimeSnapshot`].
pub const TIME_SNAPSHOT_WIRE_SIZE: usize = 74;

/// Wire byte size of [`TimeZoneInfo`].
pub const TIME_TZ_WIRE_SIZE: usize = 36;

/// Wire byte size of [`SyncSample`].
pub const SYNC_SAMPLE_WIRE_SIZE: usize = 33;

/// Wire byte size of [`SyncSampleOutcome`].
pub const SYNC_OUTCOME_WIRE_SIZE: usize = 23;

/// Wire byte size of [`TimeStatus`].
pub const TIME_STATUS_WIRE_SIZE: usize = 78;

/// Canonical pathless `cairn-store` owner for `time-svc` configuration.
pub const TIME_STORE_OWNER: &str = "time";

/// Canonical pathless `cairn-store` kind for `time-svc` configuration.
pub const TIME_STORE_KIND: &str = "config";

/// Canonical pathless `cairn-store` object name for `time-svc` configuration.
pub const TIME_STORE_NAME: &str = "config";

/// Canonical pathless `cairn-store` schema tag for `time-svc` configuration.
pub const TIME_STORE_SCHEMA: &str = "cairn.time.v1";

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing`.
const SYS_DOORBELL_UD_TAG: u64 = 0x5449_0000_0000_0000;

/// Maximum sliding history of accepted SNTP/NTP sample delays used for outlier filtering.
const SAMPLE_HISTORY_CAP: usize = 8;

/// Wire opcodes for the Cairn Time Synchronization Service (`cairn.time.v1`).
pub mod time_op {
    /// Read current wall-clock/monotonic time snapshot (`TimeSnapshot`).
    /// - Response (`slot 1`): 74-byte [`TimeSnapshot`](super::TimeSnapshot).
    pub const NOW: u16 = 1;

    /// Admin-gated explicit clock offset / step calibration.
    /// - Request: `args[0] = offset_ns as u64`, `args[1] = flags`
    ///   (bit 0: `1` = relative delta to current offset, `0` = absolute `wall_unix_ns - mono_ns` offset).
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const SET_OFFSET: u16 = 2;

    /// Admin-gated smooth clock discipline in ppb + optional target delta_ns.
    /// - Request: `args[0] = slew_ppb as i64 as u64`, `args[1] = target_delta_ns as u64`.
    /// - Response: `Cqe { result: errno::OK, aux32: applied_slew_ppb as u32, .. }`.
    pub const SLEW_ADJUST: u16 = 3;

    /// Ingest an RFC 5905 SNTP/NTP 4-timestamp `(t1, t2, t3, t4)` sample.
    /// - Request (`slot 0`): 33-byte [`SyncSample`](super::SyncSample).
    /// - Response (`slot 1`): 23-byte [`SyncSampleOutcome`](super::SyncSampleOutcome).
    pub const SYNC_SAMPLE: u16 = 4;

    /// Query active timezone name and UTC offset.
    /// - Response (`slot 1`): 36-byte [`TimeZoneInfo`](super::TimeZoneInfo).
    pub const GET_TZ: u16 = 5;

    /// Admin-gated timezone update.
    /// - Request (`slot 0`): `[utc_offset_secs: i32][tz_name: str16]`.
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const SET_TZ: u16 = 6;

    /// Query synchronization telemetry and discipline status (`TimeStatus`).
    /// - Response (`slot 1`): 78-byte [`TimeStatus`](super::TimeStatus).
    pub const GET_STATUS: u16 = 7;

    /// Cleanly shut down and park `time-svc`.
    pub const SHUTDOWN: u16 = 8;

    /// Admin-gated: set the configured default SNTP upstream hostname (from `net.conf`).
    /// - Request (`slot 0`): UTF-8 hostname (`len` bytes, 1..=253).
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const SET_SNTP_HOST: u16 = 9;

    /// Query the configured default SNTP upstream hostname.
    /// - Response (`slot 1`): UTF-8 hostname bytes (`result = len`).
    pub const GET_SNTP_HOST: u16 = 10;

    /// Universal service self-description (`0xFFFF`).
    pub const DESCRIBE: u16 = crate::SVC_OP_DESCRIBE;
}

/// Flags for [`time_op::SET_OFFSET`] (`Sqe.args[1]`).
pub mod set_offset_flags {
    /// Set absolute offset (`wall_unix_ns = mono_ns + offset_ns`).
    pub const ABSOLUTE: u64 = 0;
    /// Apply relative step (`offset_ns += delta_ns`).
    pub const RELATIVE: u64 = 1 << 0;
}

/// Rejection reason codes reported in [`SyncSampleOutcome::reject_reason`].
pub mod sync_reject {
    pub const NONE: u8 = 0;
    pub const BAD_STRATUM: u8 = 1;
    pub const INVALID_TIMESTAMPS: u8 = 2;
    pub const HIGH_DELAY: u8 = 3;
    pub const HIGH_JITTER: u8 = 4;
}

/// Packs a UTF-8 string into a NUL-padded fixed `[u8; N]` buffer (rejecting strings
/// longer than `N` or containing embedded NUL bytes).
fn pack_fixed_str<const N: usize>(s: &str) -> Option<[u8; N]> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > N || bytes.contains(&0) {
        return None;
    }
    let mut out = [0u8; N];
    out[..bytes.len()].copy_from_slice(bytes);
    Some(out)
}

/// Extracts the UTF-8 string prefix before the first NUL byte in a fixed array.
fn fixed_str_slice(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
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

/// Point-in-time clock snapshot returned by [`time_op::NOW`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeSnapshot {
    pub wall_unix_ns: u64,
    pub mono_ns: u64,
    pub offset_ns: i64,
    pub slew_ppb: i32,
    pub synced: bool,
    pub stratum: u8,
    pub last_sync_mono_ns: u64,
    pub tz_offset_secs: i32,
    pub tz_name: [u8; TIME_TZ_NAME_LEN],
}

impl TimeSnapshot {
    /// Returns the active timezone name as a UTF-8 string slice.
    #[inline]
    pub fn tz_name_str(&self) -> &str {
        fixed_str_slice(&self.tz_name)
    }

    /// Formats this snapshot's wall-clock timestamp in the active local timezone as ISO-8601.
    pub fn format_iso8601_local(&self) -> String {
        format_iso8601_local(self.wall_unix_ns, self.tz_offset_secs)
    }

    /// Serializes this snapshot into [`TIME_SNAPSHOT_WIRE_SIZE`] little-endian bytes.
    pub fn to_bytes(&self) -> [u8; TIME_SNAPSHOT_WIRE_SIZE] {
        let mut out = [0u8; TIME_SNAPSHOT_WIRE_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_u64(self.wall_unix_ns);
        let _ = w.write_u64(self.mono_ns);
        let _ = w.write_i64(self.offset_ns);
        let _ = w.write_u32(self.slew_ppb as u32);
        let _ = w.write_bool(self.synced);
        let _ = w.write_u8(self.stratum);
        let _ = w.write_u64(self.last_sync_mono_ns);
        let _ = w.write_u32(self.tz_offset_secs as u32);
        let _ = write_fixed(&mut w, &self.tz_name);
        out
    }

    /// Deserializes a [`TimeSnapshot`] from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < TIME_SNAPSHOT_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Some(Self {
            wall_unix_ns: r.read_u64()?,
            mono_ns: r.read_u64()?,
            offset_ns: r.read_i64()?,
            slew_ppb: r.read_u32()? as i32,
            synced: r.read_bool()?,
            stratum: r.read_u8()?,
            last_sync_mono_ns: r.read_u64()?,
            tz_offset_secs: r.read_u32()? as i32,
            tz_name: read_fixed(&mut r)?,
        })
    }
}

/// Active timezone descriptor returned by [`time_op::GET_TZ`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeZoneInfo {
    pub utc_offset_secs: i32,
    pub tz_name: [u8; TIME_TZ_NAME_LEN],
}

impl TimeZoneInfo {
    /// Creates a UTC timezone descriptor (`"UTC"`, offset `0`).
    pub fn utc() -> Self {
        let mut tz_name = [0u8; TIME_TZ_NAME_LEN];
        tz_name[..3].copy_from_slice(b"UTC");
        Self {
            utc_offset_secs: 0,
            tz_name,
        }
    }

    /// Validates and constructs a [`TimeZoneInfo`].
    pub fn new(name: &str, utc_offset_secs: i32) -> Option<Self> {
        if !(-TIME_MAX_TZ_OFFSET_SECS..=TIME_MAX_TZ_OFFSET_SECS).contains(&utc_offset_secs) {
            return None;
        }
        let tz_name = pack_fixed_str::<TIME_TZ_NAME_LEN>(name)?;
        Some(Self {
            utc_offset_secs,
            tz_name,
        })
    }

    /// Returns the timezone name as a UTF-8 string slice.
    #[inline]
    pub fn tz_name_str(&self) -> &str {
        fixed_str_slice(&self.tz_name)
    }

    /// Serializes into [`TIME_TZ_WIRE_SIZE`] little-endian bytes.
    pub fn to_bytes(&self) -> [u8; TIME_TZ_WIRE_SIZE] {
        let mut out = [0u8; TIME_TZ_WIRE_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_u32(self.utc_offset_secs as u32);
        let _ = write_fixed(&mut w, &self.tz_name);
        out
    }

    /// Deserializes from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < TIME_TZ_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Some(Self {
            utc_offset_secs: r.read_u32()? as i32,
            tz_name: read_fixed(&mut r)?,
        })
    }
}

/// RFC 5905 SNTP/NTP 4-timestamp sample submitted to [`time_op::SYNC_SAMPLE`].
///
/// All timestamps are Unix nanoseconds:
/// - `t1_ns`: Client originate timestamp (when request left client).
/// - `t2_ns`: Server receive timestamp (when request arrived at server).
/// - `t3_ns`: Server transmit timestamp (when reply left server).
/// - `t4_ns`: Client destination timestamp (when reply arrived at client).
/// - `stratum`: Upstream server stratum (`1..=15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncSample {
    pub t1_ns: u64,
    pub t2_ns: u64,
    pub t3_ns: u64,
    pub t4_ns: u64,
    pub stratum: u8,
}

impl SyncSample {
    /// Serializes this sample into [`SYNC_SAMPLE_WIRE_SIZE`] little-endian bytes.
    pub fn to_bytes(&self) -> [u8; SYNC_SAMPLE_WIRE_SIZE] {
        let mut out = [0u8; SYNC_SAMPLE_WIRE_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_u64(self.t1_ns);
        let _ = w.write_u64(self.t2_ns);
        let _ = w.write_u64(self.t3_ns);
        let _ = w.write_u64(self.t4_ns);
        let _ = w.write_u8(self.stratum);
        out
    }

    /// Deserializes a [`SyncSample`] from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < SYNC_SAMPLE_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Some(Self {
            t1_ns: r.read_u64()?,
            t2_ns: r.read_u64()?,
            t3_ns: r.read_u64()?,
            t4_ns: r.read_u64()?,
            stratum: r.read_u8()?,
        })
    }
}

/// Result of ingesting a [`SyncSample`] into [`TimeEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncSampleOutcome {
    pub offset_ns: i64,
    pub delay_ns: i64,
    pub applied: bool,
    pub stepped: bool,
    pub slew_ppb: i32,
    pub reject_reason: u8,
}

impl SyncSampleOutcome {
    /// Serializes into [`SYNC_OUTCOME_WIRE_SIZE`] little-endian bytes.
    pub fn to_bytes(&self) -> [u8; SYNC_OUTCOME_WIRE_SIZE] {
        let mut out = [0u8; SYNC_OUTCOME_WIRE_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_i64(self.offset_ns);
        let _ = w.write_i64(self.delay_ns);
        let _ = w.write_bool(self.applied);
        let _ = w.write_bool(self.stepped);
        let _ = w.write_u32(self.slew_ppb as u32);
        let _ = w.write_u8(self.reject_reason);
        out
    }

    /// Deserializes from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < SYNC_OUTCOME_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Some(Self {
            offset_ns: r.read_i64()?,
            delay_ns: r.read_i64()?,
            applied: r.read_bool()?,
            stepped: r.read_bool()?,
            slew_ppb: r.read_u32()? as i32,
            reject_reason: r.read_u8()?,
        })
    }
}

/// Telemetry & discipline status returned by [`time_op::GET_STATUS`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimeStatus {
    pub synced: bool,
    pub stratum: u8,
    pub slew_ppb: i32,
    pub remaining_slew_ns: i64,
    pub samples_accepted: u64,
    pub samples_rejected: u64,
    pub steps_applied: u64,
    pub slews_applied: u64,
    pub last_delay_ns: i64,
    pub last_offset_ns: i64,
    pub jitter_ns: u64,
    pub requests_served: u64,
}

impl TimeStatus {
    /// Serializes into [`TIME_STATUS_WIRE_SIZE`] little-endian bytes.
    pub fn to_bytes(&self) -> [u8; TIME_STATUS_WIRE_SIZE] {
        let mut out = [0u8; TIME_STATUS_WIRE_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_bool(self.synced);
        let _ = w.write_u8(self.stratum);
        let _ = w.write_u32(self.slew_ppb as u32);
        let _ = w.write_i64(self.remaining_slew_ns);
        let _ = w.write_u64(self.samples_accepted);
        let _ = w.write_u64(self.samples_rejected);
        let _ = w.write_u64(self.steps_applied);
        let _ = w.write_u64(self.slews_applied);
        let _ = w.write_i64(self.last_delay_ns);
        let _ = w.write_i64(self.last_offset_ns);
        let _ = w.write_u64(self.jitter_ns);
        let _ = w.write_u64(self.requests_served);
        out
    }

    /// Deserializes from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < TIME_STATUS_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Some(Self {
            synced: r.read_bool()?,
            stratum: r.read_u8()?,
            slew_ppb: r.read_u32()? as i32,
            remaining_slew_ns: r.read_i64()?,
            samples_accepted: r.read_u64()?,
            samples_rejected: r.read_u64()?,
            steps_applied: r.read_u64()?,
            slews_applied: r.read_u64()?,
            last_delay_ns: r.read_i64()?,
            last_offset_ns: r.read_i64()?,
            jitter_ns: r.read_u64()?,
            requests_served: r.read_u64()?,
        })
    }
}

/// Encodes a [`time_op::SET_TZ`] request payload (`[utc_offset_secs: i32][tz_name: str16]`).
pub fn encode_set_tz_req(dst: &mut [u8], tz_name: &str, utc_offset_secs: i32) -> Option<usize> {
    let _ = TimeZoneInfo::new(tz_name, utc_offset_secs)?;
    let mut w = WireWriter::new(dst);
    if !w.write_u32(utc_offset_secs as u32) || !w.write_str16(tz_name) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`time_op::SET_TZ`] request payload.
pub fn decode_set_tz_req(src: &[u8]) -> Option<(i32, &str)> {
    let mut r = WireReader::new(src);
    let utc_offset_secs = r.read_u32()? as i32;
    let tz_name = r.read_str16()?;
    if r.remaining() != 0 {
        return None;
    }
    let _ = TimeZoneInfo::new(tz_name, utc_offset_secs)?;
    Some((utc_offset_secs, tz_name))
}

/// Formats a Unix nanosecond timestamp in a local timezone offset (`tz_offset_secs`) as an
/// RFC 3339 / ISO-8601 string (e.g. `"2026-12-27T07:36:44.123456789Z"` or
/// `"2026-12-27T02:36:44.123456789-05:00"`).
pub fn format_iso8601_local(wall_unix_ns: u64, tz_offset_secs: i32) -> String {
    let unix_secs = (wall_unix_ns / 1_000_000_000) as i128;
    let subsec_ns = (wall_unix_ns % 1_000_000_000) as u32;
    let local_secs = unix_secs + (tz_offset_secs as i128);

    let days = local_secs.div_euclid(86_400) as i64;
    let sec_of_day = local_secs.rem_euclid(86_400) as u32;

    let (year, month, day) = civil_from_days(days);
    let hour = sec_of_day / 3600;
    let minute = (sec_of_day % 3600) / 60;
    let second = sec_of_day % 60;

    if tz_offset_secs == 0 {
        format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{subsec_ns:09}Z"
        )
    } else {
        let sign = if tz_offset_secs >= 0 { '+' } else { '-' };
        let abs = tz_offset_secs.unsigned_abs();
        let tz_h = abs / 3600;
        let tz_m = (abs % 3600) / 60;
        let tz_s = abs % 60;
        if tz_s == 0 {
            format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{subsec_ns:09}{sign}{tz_h:02}:{tz_m:02}"
            )
        } else {
            format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{subsec_ns:09}{sign}{tz_h:02}:{tz_m:02}:{tz_s:02}"
            )
        }
    }
}

/// Converts days since 1970-01-01 to proleptic Gregorian `(year, month, day)`.
///
/// Implements Howard Hinnant's exact integer civil-from-days algorithm.
#[inline]
const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

/// Computes RFC 5905 SNTP/NTP `(offset_ns, delay_ns)` from 4 Unix nanosecond timestamps
/// using overflow-free `i128` arithmetic:
/// - `offset_ns = ((t2 - t1) + (t3 - t4)) / 2`
/// - `delay_ns  = (t4 - t1) - (t3 - t2)`
pub fn compute_ntp_offset_delay(sample: &SyncSample) -> Result<(i64, i64), u8> {
    if sample.stratum == 0 || sample.stratum > 15 {
        return Err(sync_reject::BAD_STRATUM);
    }
    if sample.t1_ns == 0
        || sample.t2_ns == 0
        || sample.t3_ns == 0
        || sample.t4_ns == 0
        || sample.t4_ns < sample.t1_ns
        || sample.t3_ns < sample.t2_ns
    {
        return Err(sync_reject::INVALID_TIMESTAMPS);
    }

    let t1 = sample.t1_ns as i128;
    let t2 = sample.t2_ns as i128;
    let t3 = sample.t3_ns as i128;
    let t4 = sample.t4_ns as i128;

    let delay_i128 = (t4 - t1) - (t3 - t2);
    if delay_i128 < 0 {
        return Err(sync_reject::INVALID_TIMESTAMPS);
    }
    let offset_i128 = ((t2 - t1) + (t3 - t4)) / 2;

    let offset_ns = i64::try_from(offset_i128).map_err(|_| sync_reject::INVALID_TIMESTAMPS)?;
    let delay_ns = i64::try_from(delay_i128).map_err(|_| sync_reject::HIGH_DELAY)?;
    Ok((offset_ns, delay_ns))
}

/// Formats `time-svc` configuration for pathless `cairn-store` persistence under
/// `(owner: "time", kind: "config", name: "config", schema: "cairn.time.v1")`.
pub fn format_time_config(tz: &TimeZoneInfo) -> String {
    format!(
        "tz_name={}\ntz_offset_secs={}\n",
        tz.tz_name_str(),
        tz.utc_offset_secs
    )
}

/// Parses `time-svc` configuration stored in `cairn-store`.
pub fn parse_time_config(text: &str) -> Option<TimeZoneInfo> {
    let mut name: Option<&str> = None;
    let mut offset: Option<i32> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        match k.trim() {
            "tz_name" => name = Some(v.trim()),
            "tz_offset_secs" => offset = Some(v.trim().parse::<i32>().ok()?),
            _ => {}
        }
    }
    TimeZoneInfo::new(name?, offset?)
}

/// Default SNTP upstream hostname used when `net.conf` has not configured one.
pub const DEFAULT_SNTP_HOST: &str = "pool.ntp.org";

/// Pure `#![no_std]` + `alloc` Time Synchronization & Clock Discipline state machine
/// shared by `userspace/time-svc` and host unit tests.
pub struct TimeEngine {
    base_offset_ns: i64,
    slew_start_mono_ns: u64,
    slew_ppb: i32,
    slew_target_delta_ns: i64,
    synced: bool,
    stratum: u8,
    last_sync_mono_ns: u64,
    tz: TimeZoneInfo,
    sntp_host: String,
    max_delay_ns: i64,
    max_jitter_ns: i64,
    delay_history: Vec<i64>,
    last_delay_ns: i64,
    last_offset_ns: i64,
    jitter_ns: u64,
    samples_accepted: u64,
    samples_rejected: u64,
    steps_applied: u64,
    slews_applied: u64,
    requests_served: u64,
}

impl Default for TimeEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TimeEngine {
    /// Creates a new unsynchronized [`TimeEngine`] defaulting to UTC (`stratum = 16`).
    pub fn new() -> Self {
        Self {
            base_offset_ns: 0,
            slew_start_mono_ns: 0,
            slew_ppb: 0,
            slew_target_delta_ns: 0,
            synced: false,
            stratum: 16,
            last_sync_mono_ns: 0,
            tz: TimeZoneInfo::utc(),
            sntp_host: String::from(DEFAULT_SNTP_HOST),
            max_delay_ns: TIME_DEFAULT_MAX_DELAY_NS,
            max_jitter_ns: TIME_DEFAULT_MAX_JITTER_NS,
            delay_history: Vec::with_capacity(SAMPLE_HISTORY_CAP),
            last_delay_ns: 0,
            last_offset_ns: 0,
            jitter_ns: 0,
            samples_accepted: 0,
            samples_rejected: 0,
            steps_applied: 0,
            slews_applied: 0,
            requests_served: 0,
        }
    }

    /// Returns the configured default SNTP upstream hostname.
    #[inline]
    pub fn sntp_host(&self) -> &str {
        &self.sntp_host
    }

    /// Sets the configured default SNTP upstream hostname (e.g. from `net.conf`).
    pub fn set_sntp_host(&mut self, host: &str) -> Result<(), i64> {
        let trimmed = host.trim();
        if trimmed.is_empty()
            || trimmed.len() > 253
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(errno::ERR_INVAL);
        }
        self.sntp_host = String::from(trimmed);
        Ok(())
    }

    /// Seeds initial coarse wall-clock time from a boot RTC / kernel vDSO snapshot
    /// without marking the clock as NTP-synchronized.
    pub fn seed_wall_clock(&mut self, wall_unix_ns: u64, mono_ns: u64) {
        if wall_unix_ns > 0 {
            let offset = (wall_unix_ns as i128) - (mono_ns as i128);
            self.base_offset_ns = offset.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
            self.slew_start_mono_ns = mono_ns;
            self.slew_ppb = 0;
            self.slew_target_delta_ns = 0;
        }
    }

    /// Computes `(applied_slew_ns, remaining_slew_ns, active_slew_ppb)` at `mono_ns`
    /// without mutating engine state.
    fn evaluate_slew(&self, mono_ns: u64) -> (i64, i64, i32) {
        if self.slew_ppb == 0 {
            return (0, 0, 0);
        }
        let elapsed_ns = mono_ns.saturating_sub(self.slew_start_mono_ns) as i128;
        let raw_delta = (elapsed_ns * (self.slew_ppb as i128)) / 1_000_000_000i128;

        if self.slew_target_delta_ns == 0 {
            // Unbounded continuous frequency discipline.
            let applied = raw_delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
            return (applied, 0, self.slew_ppb);
        }

        let target = self.slew_target_delta_ns as i128;
        if (target > 0 && raw_delta >= target) || (target < 0 && raw_delta <= target) {
            // Bounded target reached; slew complete without overshoot.
            (self.slew_target_delta_ns, 0, 0)
        } else {
            let applied = raw_delta as i64;
            let remaining = self.slew_target_delta_ns - applied;
            (applied, remaining, self.slew_ppb)
        }
    }

    /// Folds any elapsed slew up to `mono_ns` into `base_offset_ns` and advances
    /// `slew_start_mono_ns`.
    fn settle_slew(&mut self, mono_ns: u64) {
        if self.slew_ppb == 0 {
            self.slew_start_mono_ns = mono_ns;
            return;
        }
        let (applied, remaining, active_ppb) = self.evaluate_slew(mono_ns);
        self.base_offset_ns = self.base_offset_ns.saturating_add(applied);
        self.slew_start_mono_ns = mono_ns;
        self.slew_target_delta_ns = remaining;
        self.slew_ppb = active_ppb;
    }

    /// Returns a point-in-time [`TimeSnapshot`] evaluated at monotonic timestamp `mono_ns`.
    pub fn snapshot(&self, mono_ns: u64) -> TimeSnapshot {
        let (applied_slew, _remaining, active_ppb) = self.evaluate_slew(mono_ns);
        let eff_offset = self.base_offset_ns.saturating_add(applied_slew);
        let wall_i128 = (mono_ns as i128) + (eff_offset as i128);
        let wall_unix_ns = if wall_i128 <= 0 {
            0
        } else if wall_i128 > u64::MAX as i128 {
            u64::MAX
        } else {
            wall_i128 as u64
        };
        TimeSnapshot {
            wall_unix_ns,
            mono_ns,
            offset_ns: eff_offset,
            slew_ppb: active_ppb,
            synced: self.synced,
            stratum: self.stratum,
            last_sync_mono_ns: self.last_sync_mono_ns,
            tz_offset_secs: self.tz.utc_offset_secs,
            tz_name: self.tz.tz_name,
        }
    }

    /// Returns current synchronization & discipline telemetry evaluated at `mono_ns`.
    pub fn status(&self, mono_ns: u64) -> TimeStatus {
        let (_applied, remaining, active_ppb) = self.evaluate_slew(mono_ns);
        TimeStatus {
            synced: self.synced,
            stratum: self.stratum,
            slew_ppb: active_ppb,
            remaining_slew_ns: remaining,
            samples_accepted: self.samples_accepted,
            samples_rejected: self.samples_rejected,
            steps_applied: self.steps_applied,
            slews_applied: self.slews_applied,
            last_delay_ns: self.last_delay_ns,
            last_offset_ns: self.last_offset_ns,
            jitter_ns: self.jitter_ns,
            requests_served: self.requests_served,
        }
    }

    /// Returns the active [`TimeZoneInfo`].
    #[inline]
    pub const fn timezone(&self) -> TimeZoneInfo {
        self.tz
    }

    /// Admin-gated explicit clock offset calibration (absolute or relative step).
    pub fn set_offset(&mut self, mono_ns: u64, offset_ns: i64, relative: bool) {
        self.settle_slew(mono_ns);
        if relative {
            self.base_offset_ns = self.base_offset_ns.saturating_add(offset_ns);
        } else {
            self.base_offset_ns = offset_ns;
        }
        self.slew_ppb = 0;
        self.slew_target_delta_ns = 0;
        self.slew_start_mono_ns = mono_ns;
        self.synced = true;
        if self.stratum > 1 {
            self.stratum = 1;
        }
        self.last_sync_mono_ns = mono_ns;
        self.last_offset_ns = offset_ns;
        self.steps_applied = self.steps_applied.saturating_add(1);
    }

    /// Admin-gated smooth clock discipline in parts-per-billion (`slew_ppb`) with an
    /// optional bounded target adjustment (`target_delta_ns`).
    ///
    /// - Clamps `slew_ppb` to `[-TIME_MAX_SLEW_PPB, +TIME_MAX_SLEW_PPB]` (`±500 ppm`).
    /// - If `target_delta_ns != 0` and `slew_ppb == 0`, selects `±TIME_MAX_SLEW_PPB`
    ///   matching the sign of `target_delta_ns`.
    /// - Rejects mismatched signs when both `slew_ppb` and `target_delta_ns` are non-zero.
    pub fn slew_adjust(
        &mut self,
        mono_ns: u64,
        slew_ppb: i32,
        target_delta_ns: i64,
    ) -> Result<i32, i64> {
        self.settle_slew(mono_ns);

        if target_delta_ns != 0 && slew_ppb != 0 && (slew_ppb > 0) != (target_delta_ns > 0) {
            return Err(errno::ERR_INVAL);
        }

        let effective_ppb = if target_delta_ns != 0 && slew_ppb == 0 {
            if target_delta_ns > 0 {
                TIME_MAX_SLEW_PPB
            } else {
                -TIME_MAX_SLEW_PPB
            }
        } else {
            slew_ppb.clamp(-TIME_MAX_SLEW_PPB, TIME_MAX_SLEW_PPB)
        };

        self.slew_start_mono_ns = mono_ns;
        self.slew_ppb = effective_ppb;
        self.slew_target_delta_ns = target_delta_ns;
        if effective_ppb != 0 {
            self.slews_applied = self.slews_applied.saturating_add(1);
        }
        Ok(effective_ppb)
    }

    /// Admin-gated timezone update.
    pub fn set_timezone(&mut self, name: &str, utc_offset_secs: i32) -> Result<(), i64> {
        let tz = TimeZoneInfo::new(name, utc_offset_secs).ok_or(errno::ERR_INVAL)?;
        self.tz = tz;
        Ok(())
    }

    /// Ingests an RFC 5905 SNTP/NTP 4-timestamp sample at monotonic timestamp `mono_ns`.
    ///
    /// Computes `(offset_ns, delay_ns)`, rejects invalid/high-delay/high-jitter outlier
    /// samples, smoothly slews small offsets (`< 128 ms`), and steps large offsets
    /// (`>= 128 ms`).
    pub fn ingest_sync_sample(&mut self, mono_ns: u64, sample: SyncSample) -> SyncSampleOutcome {
        let (offset_ns, delay_ns) = match compute_ntp_offset_delay(&sample) {
            Ok(v) => v,
            Err(reason) => {
                self.samples_rejected = self.samples_rejected.saturating_add(1);
                return SyncSampleOutcome {
                    offset_ns: 0,
                    delay_ns: 0,
                    applied: false,
                    stepped: false,
                    slew_ppb: self.slew_ppb,
                    reject_reason: reason,
                };
            }
        };

        if delay_ns > self.max_delay_ns {
            self.samples_rejected = self.samples_rejected.saturating_add(1);
            return SyncSampleOutcome {
                offset_ns,
                delay_ns,
                applied: false,
                stepped: false,
                slew_ppb: self.slew_ppb,
                reject_reason: sync_reject::HIGH_DELAY,
            };
        }

        // Outlier / high-jitter rejection against baseline minimum RTT in recent history.
        if let Some(&min_delay) = self.delay_history.iter().min() {
            let delay_jitter = delay_ns.saturating_sub(min_delay);
            if delay_jitter > self.max_jitter_ns {
                self.samples_rejected = self.samples_rejected.saturating_add(1);
                self.jitter_ns = delay_jitter as u64;
                return SyncSampleOutcome {
                    offset_ns,
                    delay_ns,
                    applied: false,
                    stepped: false,
                    slew_ppb: self.slew_ppb,
                    reject_reason: sync_reject::HIGH_JITTER,
                };
            }
        }

        // Accept sample: update delay history and jitter estimate.
        if self.delay_history.len() >= SAMPLE_HISTORY_CAP {
            self.delay_history.remove(0);
        }
        let prev_delay = self.last_delay_ns;
        self.delay_history.push(delay_ns);
        if self.samples_accepted > 0 {
            self.jitter_ns = delay_ns.abs_diff(prev_delay);
        }

        self.settle_slew(mono_ns);

        let stepped;
        let applied_ppb;
        if offset_ns.unsigned_abs() >= (TIME_STEP_THRESHOLD_NS as u64) {
            self.base_offset_ns = self.base_offset_ns.saturating_add(offset_ns);
            self.slew_ppb = 0;
            self.slew_target_delta_ns = 0;
            self.slew_start_mono_ns = mono_ns;
            self.steps_applied = self.steps_applied.saturating_add(1);
            stepped = true;
            applied_ppb = 0;
        } else if offset_ns != 0 {
            let rate = if offset_ns > 0 {
                TIME_MAX_SLEW_PPB
            } else {
                -TIME_MAX_SLEW_PPB
            };
            self.slew_start_mono_ns = mono_ns;
            self.slew_ppb = rate;
            self.slew_target_delta_ns = offset_ns;
            self.slews_applied = self.slews_applied.saturating_add(1);
            stepped = false;
            applied_ppb = rate;
        } else {
            self.slew_ppb = 0;
            self.slew_target_delta_ns = 0;
            self.slew_start_mono_ns = mono_ns;
            stepped = false;
            applied_ppb = 0;
        }

        self.synced = true;
        self.stratum = sample.stratum.saturating_add(1).min(15);
        self.last_sync_mono_ns = mono_ns;
        self.last_delay_ns = delay_ns;
        self.last_offset_ns = offset_ns;
        self.samples_accepted = self.samples_accepted.saturating_add(1);

        SyncSampleOutcome {
            offset_ns,
            delay_ns,
            applied: true,
            stepped,
            slew_ppb: applied_ppb,
            reject_reason: sync_reject::NONE,
        }
    }

    /// Formats `SVC_OP_DESCRIBE` human-readable service introspection text.
    pub fn write_describe(&self, mono_ns: u64, dst: &mut [u8]) -> usize {
        let snap = self.snapshot(mono_ns);
        let mut w = TextWriter::new(dst);
        w.write_str("service  : time-svc\n");
        w.write_str("protocol : ");
        w.write_str(TIME_SVC_PROTOCOL);
        w.write_str("\nops      : NOW(1) SET_OFFSET(2) SLEW_ADJUST(3) SYNC_SAMPLE(4) GET_TZ(5) SET_TZ(6) GET_STATUS(7) SHUTDOWN(8) SET_SNTP_HOST(9) GET_SNTP_HOST(10) DESCRIBE(65535)\n");
        w.write_str("synced   : ");
        w.write_str(if snap.synced { "yes" } else { "no" });
        w.write_str("\nstratum  : ");
        w.write_u64(snap.stratum as u64);
        w.write_str("\ntz       : ");
        w.write_str(snap.tz_name_str());
        w.write_str("\nsntp     : ");
        w.write_str(&self.sntp_host);
        w.write_str("\nstore    : ");
        w.write_str(TIME_STORE_OWNER);
        w.write_str("/");
        w.write_str(TIME_STORE_KIND);
        w.write_str("/");
        w.write_str(TIME_STORE_NAME);
        w.write_str("\nrequests : ");
        w.write_u64(self.requests_served);
        w.write_str("\n");
        w.written()
    }

    /// Prepares an incoming SQE for `RpcServer::poll_batch`, acquiring a slab slot
    /// for operations that read request payloads from shared `BufferSlab` memory.
    pub fn prepare_sqe(sqe: &Sqe, slab: &SlabView, inflight: &mut InflightSlotSet) -> i64 {
        match sqe.opcode {
            time_op::SYNC_SAMPLE | time_op::SET_TZ | time_op::SET_SNTP_HOST => {
                RpcServer::acquire_slab_range(slab, inflight, sqe, true)
            }
            _ => errno::OK,
        }
    }

    /// Dispatches a single `cairn.time.v1` SQE and returns a [`ServerAction`].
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
                self.write_describe(mono_ns, dst)
            });
            return ServerAction::Reply(cqe);
        }

        match sqe.opcode {
            time_op::NOW => {
                let bytes = self.snapshot(mono_ns).to_bytes();
                let cqe = write_slab_resp(srv, sqe.user_data, &bytes);
                ServerAction::Reply(cqe)
            }

            time_op::SET_OFFSET => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let offset_ns = sqe.args[0] as i64;
                let relative = (sqe.args[1] & set_offset_flags::RELATIVE) != 0;
                self.set_offset(mono_ns, offset_ns, relative);
                ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
            }

            time_op::SLEW_ADJUST => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let slew_ppb = (sqe.args[0] as i64)
                    .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
                let target_delta_ns = sqe.args[1] as i64;
                let cqe = match self.slew_adjust(mono_ns, slew_ppb, target_delta_ns) {
                    Ok(applied_ppb) => Cqe {
                        user_data: sqe.user_data,
                        result: errno::OK,
                        flags: 0,
                        aux32: applied_ppb as u32,
                        aux64: 0,
                    },
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                ServerAction::Reply(cqe)
            }

            time_op::SYNC_SAMPLE => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(SyncSample::from_bytes) {
                        Some(sample) => {
                            let outcome = self.ingest_sync_sample(mono_ns, sample);
                            write_slab_resp(srv, sqe.user_data, &outcome.to_bytes())
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                ServerAction::Reply(cqe)
            }

            time_op::GET_TZ => {
                let bytes = self.timezone().to_bytes();
                let cqe = write_slab_resp(srv, sqe.user_data, &bytes);
                ServerAction::Reply(cqe)
            }

            time_op::SET_TZ => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else if !is_admin {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let req = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_set_tz_req) {
                        Some((utc_offset_secs, tz_name)) => {
                            match self.set_timezone(tz_name, utc_offset_secs) {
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
                ServerAction::Reply(cqe)
            }

            time_op::GET_STATUS => {
                let bytes = self.status(mono_ns).to_bytes();
                let cqe = write_slab_resp(srv, sqe.user_data, &bytes);
                ServerAction::Reply(cqe)
            }

            time_op::SHUTDOWN => {
                ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
            }

            time_op::SET_SNTP_HOST => {
                let cqe = if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else if !is_admin {
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else {
                    let host_str = srv
                        .slab()
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .and_then(|b| core::str::from_utf8(b).ok())
                        .map(String::from);
                    match host_str {
                        Some(h) => match self.set_sntp_host(&h) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                };
                if acquire_err == errno::OK {
                    let _ = srv.release_slot(sqe.slot_idx);
                }
                ServerAction::Reply(cqe)
            }

            time_op::GET_SNTP_HOST => {
                let bytes = self.sntp_host.as_bytes().to_vec();
                let cqe = write_slab_resp(srv, sqe.user_data, &bytes);
                ServerAction::Reply(cqe)
            }

            _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
        }
    }
}

fn write_slab_resp(srv: &mut RpcServer, user_data: u64, payload: &[u8]) -> Cqe {
    if srv
        .slab_mut()
        .write_from(TIME_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, payload)
    {
        Cqe::slab(
            user_data,
            payload.len() as i64,
            0,
            srv.slab().slab_slot(),
            srv.slab().slab_gen(),
            TIME_RESP_SLOT_IDX,
            0,
        )
    } else {
        Cqe::simple(user_data, errno::ERR_OVERFLOW, 0)
    }
}

// ============================================================================
// SPSC Client (`TimeServiceClient`)
// ============================================================================

/// Out-of-process SPSC RPC client for `time-svc` (`cairn.time.v1`).
pub struct TimeServiceClient {
    rpc: RpcClient,
}

impl TimeServiceClient {
    /// Creates a new [`TimeServiceClient`] over an established peer SPSC ring, shared
    /// `BufferSlab`, and peer wakeup `Doorbell`.
    #[inline]
    pub const fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`TimeServiceClient`] from a producer domain's [`UserBootstrap`].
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

    /// Queries the current [`TimeSnapshot`] (`time_op::NOW`).
    pub fn now<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<TimeSnapshot, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: time_op::NOW,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, TIME_RESP_SLOT_IDX)?;
        let len = cqe.result as usize;
        let mut buf = [0u8; TIME_SNAPSHOT_WIRE_SIZE];
        if len < TIME_SNAPSHOT_WIRE_SIZE
            || !self
                .rpc
                .slab()
                .read_into(TIME_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        TimeSnapshot::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Admin-gated explicit clock offset step (`time_op::SET_OFFSET`).
    pub fn set_offset<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        offset_ns: i64,
        relative: bool,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let flags = if relative {
            set_offset_flags::RELATIVE
        } else {
            set_offset_flags::ABSOLUTE
        };
        let sqe = Sqe {
            opcode: time_op::SET_OFFSET,
            user_data: ud,
            args: [offset_ns as u64, flags, 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Admin-gated smooth clock slew discipline (`time_op::SLEW_ADJUST`), returning the
    /// clamped slew rate in ppb actually applied.
    pub fn slew_adjust<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        slew_ppb: i32,
        target_delta_ns: i64,
    ) -> Result<i32, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: time_op::SLEW_ADJUST,
            user_data: ud,
            args: [slew_ppb as i64 as u64, target_delta_ns as u64, 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.aux32 as i32)
        }
    }

    /// Submits an RFC 5905 4-timestamp SNTP/NTP sample (`time_op::SYNC_SAMPLE`).
    pub fn sync_sample<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        sample: SyncSample,
    ) -> Result<SyncSampleOutcome, i64> {
        let encoded = sample.to_bytes();
        if !self.rpc.slab_mut().write_from(
            TIME_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            &encoded,
        ) {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            time_op::SYNC_SAMPLE,
            ud,
            TIME_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            encoded.len() as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, TIME_RESP_SLOT_IDX)?;
        let len = cqe.result as usize;
        let mut buf = [0u8; SYNC_OUTCOME_WIRE_SIZE];
        if len < SYNC_OUTCOME_WIRE_SIZE
            || !self
                .rpc
                .slab()
                .read_into(TIME_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        SyncSampleOutcome::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Queries the active timezone (`time_op::GET_TZ`).
    pub fn get_tz<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<TimeZoneInfo, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: time_op::GET_TZ,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, TIME_RESP_SLOT_IDX)?;
        let len = cqe.result as usize;
        let mut buf = [0u8; TIME_TZ_WIRE_SIZE];
        if len < TIME_TZ_WIRE_SIZE
            || !self
                .rpc
                .slab()
                .read_into(TIME_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        TimeZoneInfo::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Admin-gated timezone update (`time_op::SET_TZ`).
    pub fn set_tz<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        tz_name: &str,
        utc_offset_secs: i32,
    ) -> Result<(), i64> {
        let mut tmp = [0u8; 64];
        let len = encode_set_tz_req(&mut tmp, tz_name, utc_offset_secs).ok_or(errno::ERR_INVAL)?;
        if !self.rpc.slab_mut().write_from(
            TIME_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            &tmp[..len],
        ) {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            time_op::SET_TZ,
            ud,
            TIME_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Queries synchronization telemetry (`time_op::GET_STATUS`).
    pub fn get_status<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<TimeStatus, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: time_op::GET_STATUS,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, TIME_RESP_SLOT_IDX)?;
        let len = cqe.result as usize;
        let mut buf = [0u8; TIME_STATUS_WIRE_SIZE];
        if len < TIME_STATUS_WIRE_SIZE
            || !self
                .rpc
                .slab()
                .read_into(TIME_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        TimeStatus::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Admin-gated: sets the default SNTP upstream hostname (`time_op::SET_SNTP_HOST`).
    pub fn set_sntp_host<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        host: &str,
    ) -> Result<(), i64> {
        let bytes = host.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 253
            || !self.rpc.slab_mut().write_from(
                TIME_REQ_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                bytes,
            )
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            time_op::SET_SNTP_HOST,
            ud,
            TIME_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            bytes.len() as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Queries the configured default SNTP upstream hostname (`time_op::GET_SNTP_HOST`).
    pub fn get_sntp_host<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<String, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: time_op::GET_SNTP_HOST,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, TIME_RESP_SLOT_IDX)?;
        let len = cqe.result as usize;
        let mut buf = alloc::vec![0u8; len];
        if !self
            .rpc
            .slab()
            .read_into(TIME_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        String::from_utf8(buf).map_err(|_| errno::ERR_INVAL)
    }

    /// Queries universal service self-description (`SVC_OP_DESCRIBE`).
    pub fn describe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, TIME_RESP_SLOT_IDX, out)
    }

    /// Instructs `time-svc` to shut down and park cleanly (`time_op::SHUTDOWN`).
    pub fn shutdown_service<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: time_op::SHUTDOWN,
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
    use alloc::vec;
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
    fn rfc5905_offset_and_delay_math() {
        // Server clock is +50 ms ahead of client; symmetric 10 ms one-way latency; 2 ms server processing.
        // t1 = 1_700_000_000_000_000_000
        // t2 = t1 + 10ms + 50ms = t1 + 60ms
        // t3 = t2 + 2ms = t1 + 62ms
        // t4 = t1 + 10ms + 2ms + 10ms = t1 + 22ms
        let t1 = 1_700_000_000_000_000_000u64;
        let ms = 1_000_000u64;
        let sample = SyncSample {
            t1_ns: t1,
            t2_ns: t1 + 60 * ms,
            t3_ns: t1 + 62 * ms,
            t4_ns: t1 + 22 * ms,
            stratum: 1,
        };
        let (offset, delay) = compute_ntp_offset_delay(&sample).expect("valid sample");
        assert_eq!(offset, 50 * ms as i64);
        assert_eq!(delay, 20 * ms as i64);

        // Negative offset (-300 ms): server clock is 300 ms behind client.
        let neg_sample = SyncSample {
            t1_ns: t1,
            t2_ns: t1 - 295 * ms, // +5ms flight - 300ms clock diff
            t3_ns: t1 - 294 * ms, // +1ms server proc
            t4_ns: t1 + 11 * ms,  // 5ms + 1ms + 5ms
            stratum: 2,
        };
        let (neg_offset, neg_delay) = compute_ntp_offset_delay(&neg_sample).expect("valid neg");
        assert_eq!(neg_offset, -300 * ms as i64);
        assert_eq!(neg_delay, 10 * ms as i64);

        // Reject invalid stratum 0 and stratum 16.
        assert_eq!(
            compute_ntp_offset_delay(&SyncSample { stratum: 0, ..sample }),
            Err(sync_reject::BAD_STRATUM)
        );
        assert_eq!(
            compute_ntp_offset_delay(&SyncSample { stratum: 16, ..sample }),
            Err(sync_reject::BAD_STRATUM)
        );

        // Reject negative RTT / non-monotonic timestamps.
        assert_eq!(
            compute_ntp_offset_delay(&SyncSample {
                t4_ns: t1 - 1,
                ..sample
            }),
            Err(sync_reject::INVALID_TIMESTAMPS)
        );
        assert_eq!(
            compute_ntp_offset_delay(&SyncSample {
                t3_ns: sample.t2_ns + 50 * ms, // server processing > total elapsed
                ..sample
            }),
            Err(sync_reject::INVALID_TIMESTAMPS)
        );
    }

    #[test]
    fn small_offset_slews_monotonically_and_large_offset_steps() {
        let mut engine = TimeEngine::new();
        let base_wall = 1_700_000_000_000_000_000u64;
        let t0_mono = 1_000_000_000u64; // 1 s uptime
        engine.seed_wall_clock(base_wall, t0_mono);

        let ms = 1_000_000u64;
        // 1. Small offset (+10 ms < 128 ms) -> must SLEW smoothly at +500 ppm (+500_000 ppb).
        let small = SyncSample {
            t1_ns: base_wall,
            t2_ns: base_wall + 15 * ms, // 5ms flight + 10ms offset
            t3_ns: base_wall + 16 * ms, // 1ms server proc
            t4_ns: base_wall + 11 * ms, // 10ms RTT + 1ms proc
            stratum: 1,
        };
        let out_small = engine.ingest_sync_sample(t0_mono, small);
        assert!(out_small.applied);
        assert!(!out_small.stepped);
        assert_eq!(out_small.offset_ns, 10 * ms as i64);
        assert_eq!(out_small.delay_ns, 10 * ms as i64);
        assert_eq!(out_small.slew_ppb, TIME_MAX_SLEW_PPB);

        // Halfway through 20s slew (at +10s): +5 ms applied, still slewing.
        let s_mid = engine.snapshot(t0_mono + 10_000_000_000);
        assert_eq!(s_mid.wall_unix_ns, base_wall + 10_000_000_000 + 5 * ms);
        assert_eq!(s_mid.slew_ppb, TIME_MAX_SLEW_PPB);
        assert!(s_mid.synced);
        assert_eq!(s_mid.stratum, 2);

        // Past completion (+25s): capped cleanly at +10 ms with no overshoot, slew_ppb == 0.
        let s_done = engine.snapshot(t0_mono + 25_000_000_000);
        assert_eq!(s_done.wall_unix_ns, base_wall + 25_000_000_000 + 10 * ms);
        assert_eq!(s_done.slew_ppb, 0);

        // 2. High-delay sample (> 1s RTT) rejected!
        let high_delay = SyncSample {
            t1_ns: s_done.wall_unix_ns,
            t2_ns: s_done.wall_unix_ns + 600 * ms,
            t3_ns: s_done.wall_unix_ns + 600 * ms,
            t4_ns: s_done.wall_unix_ns + 1_200 * ms,
            stratum: 1,
        };
        let out_hd = engine.ingest_sync_sample(t0_mono + 26_000_000_000, high_delay);
        assert!(!out_hd.applied);
        assert_eq!(out_hd.reject_reason, sync_reject::HIGH_DELAY);

        // 3. High-jitter outlier (400 ms RTT vs 10 ms baseline -> 390 ms > 250 ms jitter cap) rejected!
        let high_jitter = SyncSample {
            t1_ns: s_done.wall_unix_ns,
            t2_ns: s_done.wall_unix_ns + 250 * ms,
            t3_ns: s_done.wall_unix_ns + 250 * ms,
            t4_ns: s_done.wall_unix_ns + 400 * ms,
            stratum: 1,
        };
        let out_hj = engine.ingest_sync_sample(t0_mono + 27_000_000_000, high_jitter);
        assert!(!out_hj.applied);
        assert_eq!(out_hj.reject_reason, sync_reject::HIGH_JITTER);

        // 4. Clean low-delay large offset (+500 ms >= 128 ms) -> must STEP immediately!
        let t_step_mono = t0_mono + 30_000_000_000;
        let pre_step = engine.snapshot(t_step_mono).wall_unix_ns;
        let large = SyncSample {
            t1_ns: pre_step,
            t2_ns: pre_step + 505 * ms, // 5ms flight + 500ms offset
            t3_ns: pre_step + 506 * ms,
            t4_ns: pre_step + 11 * ms,
            stratum: 1,
        };
        let out_large = engine.ingest_sync_sample(t_step_mono, large);
        assert!(out_large.applied);
        assert!(out_large.stepped);
        assert_eq!(out_large.offset_ns, 500 * ms as i64);
        assert_eq!(out_large.slew_ppb, 0);
        assert_eq!(
            engine.snapshot(t_step_mono).wall_unix_ns,
            pre_step + 500 * ms
        );

        let st = engine.status(t_step_mono);
        assert_eq!(st.samples_accepted, 2);
        assert_eq!(st.samples_rejected, 2);
        assert_eq!(st.slews_applied, 1);
        assert_eq!(st.steps_applied, 1);
    }

    #[test]
    fn slew_clamping_and_monotonic_backward_slew() {
        let mut engine = TimeEngine::new();
        let t0 = 10_000_000_000u64;
        engine.set_offset(t0, 1_700_000_000_000_000_000, false);

        // Requesting +2_000_000 ppb (2000 ppm) clamps to +500_000 ppb (+500 ppm).
        let applied = engine.slew_adjust(t0, 2_000_000, 10_000_000).unwrap();
        assert_eq!(applied, TIME_MAX_SLEW_PPB);

        // Sign mismatch between slew_ppb and target_delta_ns rejected.
        assert_eq!(engine.slew_adjust(t0, -100_000, 5_000_000), Err(errno::ERR_INVAL));

        // Negative slew slows wall clock by 0.05% without ever moving wall_unix_ns backward.
        let neg_applied = engine.slew_adjust(t0, -900_000, -5_000_000).unwrap();
        assert_eq!(neg_applied, -TIME_MAX_SLEW_PPB);
        let mut prev_wall = engine.snapshot(t0).wall_unix_ns;
        for step in 1..=15 {
            let cur_wall = engine.snapshot(t0 + step * 1_000_000_000).wall_unix_ns;
            assert!(cur_wall > prev_wall, "wall clock must remain strictly monotonic");
            prev_wall = cur_wall;
        }
    }

    #[test]
    fn tz_formatting_and_config_roundtrip() {
        // 1970-01-01T00:00:00.000000000Z
        assert_eq!(format_iso8601_local(0, 0), "1970-01-01T00:00:00.000000000Z");

        // 2024-02-29T23:30:15.123456789Z (leap day!)
        // Days from 1970-01-01 to 2024-02-29 = 19782
        let leap_secs = 19_782u64 * 86_400 + 23 * 3600 + 30 * 60 + 15;
        let leap_ns = leap_secs * 1_000_000_000 + 123_456_789;
        assert_eq!(
            format_iso8601_local(leap_ns, 0),
            "2024-02-29T23:30:15.123456789Z"
        );
        // America/New_York (UTC-05:00): 18:30:15 same day
        assert_eq!(
            format_iso8601_local(leap_ns, -5 * 3600),
            "2024-02-29T18:30:15.123456789-05:00"
        );
        // Asia/Kolkata (UTC+05:30): crosses midnight into 2024-03-01T05:00:15
        assert_eq!(
            format_iso8601_local(leap_ns, 5 * 3600 + 30 * 60),
            "2024-03-01T05:00:15.123456789+05:30"
        );

        // Pathless cairn-store config serialization roundtrip.
        let tz = TimeZoneInfo::new("Europe/London", 3600).expect("valid tz");
        let cfg = format_time_config(&tz);
        let parsed = parse_time_config(&cfg).expect("parse cfg");
        assert_eq!(parsed, tz);
        assert_eq!(TIME_STORE_OWNER, "time");
        assert_eq!(TIME_STORE_KIND, "config");
        assert_eq!(TIME_STORE_NAME, "config");
        assert!(!TIME_STORE_NAME.contains('.'));
    }

    #[test]
    fn time_client_engine_spsc_loopback_and_admin_gating() {
        const RING_LEN: u32 = 16;
        const SLOT_SIZE: u32 = 4096;
        const SLOT_COUNT: u32 = 4;
        const SLAB_SLOT: u16 = 5;
        const SLAB_GEN: u16 = 2;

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

        let clock_mono = Arc::new(AtomicU64::new(5_000_000_000));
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
            let mut engine = TimeEngine::new();
            let mut done = false;

            loop {
                let (batch, len) = srv.poll_batch::<8>(
                    |op| op == time_op::SHUTDOWN,
                    TimeEngine::prepare_sqe,
                );
                if len > 0 {
                    for &(sqe, err) in &batch[..len] {
                        let now_mono = clock_srv.load(Ordering::Acquire);
                        let is_admin = admin_srv.load(Ordering::Acquire);
                        let action = engine.handle_sqe(&mut srv, &sqe, err, now_mono, is_admin);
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
        let mut client = TimeServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        // Non-admin caller must be denied SET_OFFSET, SLEW_ADJUST, SET_TZ with ERR_PERM.
        assert_eq!(
            client.set_offset(&mut sys, 1_700_000_000_000_000_000, false),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.slew_adjust(&mut sys, 100_000, 1_000_000),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.set_tz(&mut sys, "America/New_York", -5 * 3600),
            Err(errno::ERR_PERM)
        );

        // Grant admin privilege and calibrate clock + timezone.
        admin_flag.store(true, Ordering::Release);
        let base_off = 1_700_000_000_000_000_000i64;
        client.set_offset(&mut sys, base_off, false).expect("SET_OFFSET");
        client
            .set_tz(&mut sys, "America/New_York", -5 * 3600)
            .expect("SET_TZ");

        let tz = client.get_tz(&mut sys).expect("GET_TZ");
        assert_eq!(tz.tz_name_str(), "America/New_York");
        assert_eq!(tz.utc_offset_secs, -5 * 3600);

        let snap0 = client.now(&mut sys).expect("NOW");
        assert_eq!(snap0.mono_ns, 5_000_000_000);
        assert_eq!(snap0.wall_unix_ns, (base_off as u64) + 5_000_000_000);
        assert_eq!(snap0.tz_name_str(), "America/New_York");
        assert!(snap0.synced);

        // Submit small SNTP sample (+20 ms) over IPC -> slewed!
        let ms = 1_000_000u64;
        let outcome = client
            .sync_sample(
                &mut sys,
                SyncSample {
                    t1_ns: snap0.wall_unix_ns,
                    t2_ns: snap0.wall_unix_ns + 25 * ms,
                    t3_ns: snap0.wall_unix_ns + 26 * ms,
                    t4_ns: snap0.wall_unix_ns + 11 * ms,
                    stratum: 1,
                },
            )
            .expect("SYNC_SAMPLE");
        assert!(outcome.applied);
        assert!(!outcome.stepped);
        assert_eq!(outcome.offset_ns, 20 * ms as i64);

        // Advance monotonic clock by 20s -> +10 ms of the +20 ms slew applied.
        clock_mono.store(25_000_000_000, Ordering::Release);
        let snap1 = client.now(&mut sys).expect("NOW after 20s");
        assert_eq!(
            snap1.wall_unix_ns,
            (base_off as u64) + 25_000_000_000 + 10 * ms
        );

        let status = client.get_status(&mut sys).expect("GET_STATUS");
        assert!(status.synced);
        assert_eq!(status.samples_accepted, 1);
        assert_eq!(status.remaining_slew_ns, 10 * ms as i64);

        // Verify negative SLEW_ADJUST (including -2 ppb, which collides numerically with ERR_PERM
        // if stuffed in Cqe.result) round-trips cleanly via Cqe.aux32.
        assert_eq!(client.slew_adjust(&mut sys, -2, 0).expect("SLEW -2"), -2);
        assert_eq!(
            client.slew_adjust(&mut sys, -1_000_000, -5 * ms as i64).expect("SLEW clamp"),
            -TIME_MAX_SLEW_PPB
        );

        // Verify SNTP host configuration round-trip (`net.conf` integration).
        assert_eq!(client.get_sntp_host(&mut sys).expect("default SNTP host"), DEFAULT_SNTP_HOST);
        client.set_sntp_host(&mut sys, "time.cloudflare.com").expect("SET_SNTP_HOST");
        assert_eq!(
            client.get_sntp_host(&mut sys).expect("updated SNTP host"),
            "time.cloudflare.com"
        );

        // SVC_OP_DESCRIBE + SHUTDOWN.
        let mut dbuf = [0u8; 512];
        let dlen = client.describe(&mut sys, &mut dbuf).expect("DESCRIBE");
        let desc = core::str::from_utf8(&dbuf[..dlen]).unwrap();
        assert!(desc.contains(TIME_SVC_PROTOCOL));
        assert!(desc.contains("America/New_York"));
        assert!(desc.contains("time.cloudflare.com"));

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
