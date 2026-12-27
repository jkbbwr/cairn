//! Out-of-process Caching, DNS-over-TLS (DoT), and mDNS Resolver Service protocol
//! (`dns-svc`, protocol `cairn.dns.v1`), pure `#![no_std]` [`DnsEngine`], RFC 1035 /
//! RFC 7858 (DoT) / RFC 6762 (mDNS) wire codecs, pathless `cairn-store` config codecs,
//! and [`DnsServiceClient`].
//!
//! Resolution precedence in [`DnsEngine`]:
//! 1. **Local Hosts overrides** (`hosts` config object: `(owner:"dns", kind:"config",
//!    name:"hosts", schema:"cairn.hosts.v1")`) — ALWAYS consulted before cache, mDNS,
//!    and upstream!
//! 2. **Local mDNS advertisements** (for `.local` names registered via `REGISTER_MDNS`).
//! 3. **Bounded LRU TTL cache** (256 entries, TTL clamped to `[5s, 86400s]`, negative
//!    NXDOMAIN cache `30s`).
//! 4. **Upstream / mDNS hook** (`.local` over `224.0.0.251:5353` / `ff02::fb:5353`, or
//!    configured upstream server over DoT port `853` / UDP port `53`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, errno};
use cairn_rt::{InflightSlotSet, SlabView, UserBootstrap};

use crate::rpc::{DEFAULT_DESCRIBE_MAX_LEN, RpcClient, RpcServer, ServerAction, SysRingOps};
use crate::wire::{TextWriter, WireReader, WireWriter};

/// Wire protocol identifier advertised by `dns-svc` in `broker-svc` and `SVC_OP_DESCRIBE`.
pub const DNS_SVC_PROTOCOL: &str = "cairn.dns.v1";

/// Completion marker emitted via `OP_NOP` by `dns-svc` upon clean shutdown.
pub const DNS_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0025;

/// Default shared `BufferSlab` slot used for outbound client RPC requests.
pub const DNS_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot used for inbound server RPC responses.
pub const DNS_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values on the client `SystemRing`.
const SYS_DOORBELL_UD_TAG: u64 = 0xD450_0000_0000_0000;

/// Pathless `cairn-store` owner for local hosts overrides.
pub const HOSTS_STORE_OWNER: &str = "dns";
/// Pathless `cairn-store` kind for local hosts overrides.
pub const HOSTS_STORE_KIND: &str = "config";
/// Pathless `cairn-store` object name for local hosts overrides (no dotted path!).
pub const HOSTS_STORE_NAME: &str = "hosts";
/// Pathless `cairn-store` schema for local hosts overrides.
pub const HOSTS_STORE_SCHEMA: &str = "cairn.hosts.v1";

/// Pathless `cairn-store` owner for resolver configuration.
pub const DNS_CONFIG_STORE_OWNER: &str = "dns";
/// Pathless `cairn-store` kind for resolver configuration.
pub const DNS_CONFIG_STORE_KIND: &str = "config";
/// Pathless `cairn-store` object name for resolver configuration (no dotted path!).
pub const DNS_CONFIG_STORE_NAME: &str = "config";
/// Pathless `cairn-store` schema for resolver configuration.
pub const DNS_CONFIG_STORE_SCHEMA: &str = "cairn.dns.v1";

/// Default maximum bounded LRU cache entries in [`DnsEngine`].
pub const DNS_CACHE_CAPACITY: usize = 256;

/// Minimum clamped positive DNS record TTL in seconds (`5s`).
pub const DNS_TTL_MIN_SECS: u32 = 5;

/// Maximum clamped positive DNS record TTL in seconds (`86400s` = 24 hours).
pub const DNS_TTL_MAX_SECS: u32 = 86_400;

/// Negative NXDOMAIN cache TTL in seconds (`30s`).
pub const DNS_NEGATIVE_TTL_SECS: u32 = 30;

/// Default mDNS advertisement TTL in seconds (`120s`, RFC 6762 §10).
pub const MDNS_DEFAULT_TTL_SECS: u32 = 120;

/// Standard plain UDP DNS port (`53`).
pub const DNS_PORT_UDP: u16 = 53;

/// Standard DNS-over-TLS (DoT, RFC 7858) port (`853`).
pub const DNS_PORT_DOT: u16 = 853;

/// Standard mDNS (RFC 6762) UDP multicast port (`5353`).
pub const MDNS_PORT: u16 = 5353;

/// IPv4 mDNS multicast group (`224.0.0.251`, RFC 6762).
pub const MDNS_MULTICAST_V4: [u8; 4] = [224, 0, 0, 251];

/// IPv6 mDNS multicast group (`ff02::fb`, RFC 6762).
pub const MDNS_MULTICAST_V6: [u8; 16] = [
    0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfb,
];

/// RFC 1035 QTYPE `A` (IPv4 host address).
pub const DNS_QTYPE_A: u16 = 1;

/// RFC 3596 QTYPE `AAAA` (IPv6 host address).
pub const DNS_QTYPE_AAAA: u16 = 28;

/// RFC 1035 QCLASS `IN` (Internet).
pub const DNS_QCLASS_IN: u16 = 1;

/// RFC 6762 §5.4 unicast-response bit (`QU`) in mDNS question QCLASS.
pub const MDNS_QU_BIT: u16 = 0x8000;

/// RFC 6762 §10.2 cache-flush bit in mDNS answer RR CLASS.
pub const MDNS_CACHE_FLUSH_BIT: u16 = 0x8000;

/// RFC 1035 RCODE `NOERROR`.
pub const DNS_RCODE_NOERROR: u8 = 0;

/// RFC 1035 RCODE `NXDOMAIN` (non-existent domain).
pub const DNS_RCODE_NXDOMAIN: u8 = 3;

/// Maximum canonical DNS hostname length in bytes (RFC 1035).
pub const DNS_MAX_NAME_LEN: usize = 253;

/// Maximum single DNS label length in bytes (RFC 1035).
pub const DNS_MAX_LABEL_LEN: usize = 63;

/// Maximum RFC 1035/7858 DNS wire message accepted by framing helpers.
pub const DNS_MAX_WIRE_MSG: usize = 4096;

/// Maximum local hosts overrides stored in [`DnsEngine`].
pub const DNS_MAX_HOSTS: usize = 256;

/// Maximum local mDNS host advertisements stored in [`DnsEngine`].
pub const DNS_MAX_MDNS_RECORDS: usize = 128;

/// Nanoseconds per second.
const NS_PER_SEC: u64 = 1_000_000_000;

/// Wire opcodes for Cairn's Caching/DoT/mDNS Resolver Service (`cairn.dns.v1`).
pub mod dns_op {
    /// Resolve `hostname` to an IPv4 `A` record.
    /// - Request (`slot 0`): `[hostname: str16]`.
    /// - Response (`slot 1`): `[ip: 4][ttl_secs: u32][source: u8]` (9 bytes).
    pub const RESOLVE_A: u16 = 1;

    /// Resolve `hostname` to an IPv6 `AAAA` record.
    /// - Request (`slot 0`): `[hostname: str16]`.
    /// - Response (`slot 1`): `[ip: 16][ttl_secs: u32][source: u8]` (21 bytes).
    pub const RESOLVE_AAAA: u16 = 2;

    /// Resolve `hostname` for both `A` and `AAAA` records.
    /// - Request (`slot 0`): `[hostname: str16]`, `args[0] = max_resp_bytes`.
    /// - Response (`slot 1`): `[count: u16]([family: u8][ip: 4|16][ttl_secs: u32][source: u8])*`.
    pub const RESOLVE_DUAL: u16 = 3;

    /// Admin-gated manual cache insertion (positive or negative NXDOMAIN).
    /// - Request (`slot 0`): `[hostname: str16][qtype: u16][negative: bool][ttl_secs: u32][source: u8][count: u16]([family: u8][ip: 4|16])*`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const CACHE_INSERT: u16 = 4;

    /// Admin-gated full cache flush.
    /// - Request: no slab payload.
    /// - Response: `Cqe::simple(ud, flushed_count as i64, 0)`.
    pub const CACHE_FLUSH: u16 = 5;

    /// Query resolver cache & table telemetry ([`DnsCacheStats`](super::DnsCacheStats)).
    /// - Request (`slot 1`): `len = max_resp_bytes`.
    /// - Response (`slot 1`): 44-byte encoded [`DnsCacheStats`](super::DnsCacheStats).
    pub const CACHE_STATS: u16 = 6;

    /// Admin-gated local hosts override insertion.
    /// - Request (`slot 0`): `[hostname: str16][family: u8][ip: 4|16]`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const ADD_HOST: u16 = 7;

    /// Admin-gated local hosts override removal.
    /// - Request (`slot 0`): `[hostname: str16][family: u8 (0 = all, 4 = IPv4, 6 = IPv6)]`.
    /// - Response: `Cqe::simple(ud, removed_count as i64, 0)`.
    pub const REMOVE_HOST: u16 = 8;

    /// List all local hosts overrides.
    /// - Request (`slot 1`): `len = max_resp_bytes`.
    /// - Response (`slot 1`): `[count: u16]([hostname: str16][family: u8][ip: 4|16])*`.
    pub const LIST_HOSTS: u16 = 9;

    /// Admin-gated upstream resolver configuration (IP + port + `use_tls` for DoT).
    /// - Request (`slot 0`): `[family: u8][ip: 4|16][port: u16][use_tls: bool][tls_hostname: str16]`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const SET_UPSTREAM: u16 = 10;

    /// Register a local `.local` mDNS host/address advertisement.
    /// - Request (`slot 0`): `[hostname: str16][family: u8][ip: 4|16][ttl_secs: u32]`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const REGISTER_MDNS: u16 = 11;

    /// Admin-gated clean daemon shutdown.
    /// - Request: no slab payload.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const SHUTDOWN: u16 = 12;

    /// Universal service self-description (`0xFFFF`).
    pub const DESCRIBE: u16 = crate::SVC_OP_DESCRIBE;
}

/// Origin of a DNS resolution answer.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsSource {
    /// Answered from local hosts override table (highest precedence).
    Hosts = 1,
    /// Answered from the bounded TTL cache.
    Cache = 2,
    /// Answered via mDNS (`.local` table or multicast query).
    Mdns = 3,
    /// Answered by upstream resolver over DNS-over-TLS (RFC 7858, port 853).
    Dot = 4,
    /// Answered by upstream resolver over UDP (RFC 1035, port 53).
    Udp = 5,
}

impl DnsSource {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Hosts),
            2 => Some(Self::Cache),
            3 => Some(Self::Mdns),
            4 => Some(Self::Dot),
            5 => Some(Self::Udp),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hosts => "hosts",
            Self::Cache => "cache",
            Self::Mdns => "mdns",
            Self::Dot => "dot",
            Self::Udp => "udp",
        }
    }
}

/// IPv4 or IPv6 network address carried in DNS records and upstream configurations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DnsAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl DnsAddr {
    /// Wire address-family tag (`4` for IPv4, `6` for IPv6).
    #[inline]
    pub const fn family(self) -> u8 {
        match self {
            Self::V4(_) => 4,
            Self::V6(_) => 6,
        }
    }

    /// Corresponding RFC 1035/3596 QTYPE (`1` for A, `28` for AAAA).
    #[inline]
    pub const fn qtype(self) -> u16 {
        match self {
            Self::V4(_) => DNS_QTYPE_A,
            Self::V6(_) => DNS_QTYPE_AAAA,
        }
    }

    /// Encodes `[family: u8][ip: 4|16]` into `w`.
    pub fn write_wire(self, w: &mut WireWriter<'_>) -> bool {
        let mark = w.checkpoint();
        match self {
            Self::V4(ip) => {
                if !w.write_u8(4) || ip.iter().any(|&b| !w.write_u8(b)) {
                    w.rewind(mark);
                    return false;
                }
            }
            Self::V6(ip) => {
                if !w.write_u8(6) || ip.iter().any(|&b| !w.write_u8(b)) {
                    w.rewind(mark);
                    return false;
                }
            }
        }
        true
    }

    /// Decodes `[family: u8][ip: 4|16]` from `r`.
    pub fn read_wire(r: &mut WireReader<'_>) -> Option<Self> {
        match r.read_u8()? {
            4 => {
                let mut ip = [0u8; 4];
                for b in &mut ip {
                    *b = r.read_u8()?;
                }
                Some(Self::V4(ip))
            }
            6 => {
                let mut ip = [0u8; 16];
                for b in &mut ip {
                    *b = r.read_u8()?;
                }
                Some(Self::V6(ip))
            }
            _ => None,
        }
    }
}

/// Single resolved DNS address answer with remaining TTL and provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsAnswer {
    pub addr: DnsAddr,
    pub ttl_secs: u32,
    pub source: DnsSource,
}

impl DnsAnswer {
    pub fn write_wire(&self, w: &mut WireWriter<'_>) -> bool {
        let mark = w.checkpoint();
        if !self.addr.write_wire(w)
            || !w.write_u32(self.ttl_secs)
            || !w.write_u8(self.source as u8)
        {
            w.rewind(mark);
            return false;
        }
        true
    }

    pub fn read_wire(r: &mut WireReader<'_>) -> Option<Self> {
        let addr = DnsAddr::read_wire(r)?;
        let ttl_secs = r.read_u32()?;
        let source = DnsSource::from_u8(r.read_u8()?)?;
        Some(Self {
            addr,
            ttl_secs,
            source,
        })
    }
}

/// Typed IPv4 (`A`) resolution response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsResolveV4 {
    pub ip: [u8; 4],
    pub ttl_secs: u32,
    pub source: DnsSource,
}

/// Typed IPv6 (`AAAA`) resolution response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsResolveV6 {
    pub ip: [u8; 16],
    pub ttl_secs: u32,
    pub source: DnsSource,
}

/// Local static host override entry (`hostname -> IPv4/IPv6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostEntry {
    pub hostname: String,
    pub addr: DnsAddr,
}

/// Local `.local` mDNS host advertisement record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdnsRecord {
    pub hostname: String,
    pub addr: DnsAddr,
    pub ttl_secs: u32,
}

/// Configured upstream DNS server (DoT port 853 or plain UDP port 53).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsUpstream {
    pub addr: DnsAddr,
    pub port: u16,
    pub use_tls: bool,
    pub tls_hostname: String,
}

impl DnsUpstream {
    /// Creates a DNS-over-TLS (DoT, port `853`) upstream server configuration.
    pub fn dot(addr: DnsAddr, tls_hostname: &str) -> Self {
        Self {
            addr,
            port: DNS_PORT_DOT,
            use_tls: true,
            tls_hostname: String::from(tls_hostname),
        }
    }

    /// Creates a plain UDP (port `53`) upstream server configuration.
    pub fn udp(addr: DnsAddr) -> Self {
        Self {
            addr,
            port: DNS_PORT_UDP,
            use_tls: false,
            tls_hostname: String::new(),
        }
    }
}

impl Default for DnsUpstream {
    fn default() -> Self {
        Self::udp(DnsAddr::V4([10, 0, 2, 3]))
    }
}

/// Telemetry counters returned by [`dns_op::CACHE_STATS`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub negative_hits: u64,
    pub evictions: u64,
    pub entries: u32,
    pub overrides: u32,
    pub mdns_records: u32,
}

/// Wire byte length of [`DnsCacheStats`] (`4 * 8 + 3 * 4 = 44`).
pub const DNS_CACHE_STATS_WIRE_SIZE: usize = 44;

impl DnsCacheStats {
    pub fn write_wire(&self, w: &mut WireWriter<'_>) -> bool {
        let mark = w.checkpoint();
        if !w.write_u64(self.hits)
            || !w.write_u64(self.misses)
            || !w.write_u64(self.negative_hits)
            || !w.write_u64(self.evictions)
            || !w.write_u32(self.entries)
            || !w.write_u32(self.overrides)
            || !w.write_u32(self.mdns_records)
        {
            w.rewind(mark);
            return false;
        }
        true
    }

    pub fn read_wire(r: &mut WireReader<'_>) -> Option<Self> {
        Some(Self {
            hits: r.read_u64()?,
            misses: r.read_u64()?,
            negative_hits: r.read_u64()?,
            evictions: r.read_u64()?,
            entries: r.read_u32()?,
            overrides: r.read_u32()?,
            mdns_records: r.read_u32()?,
        })
    }
}

/// Outcome returned by an upstream or mDNS transport hook supplied to [`DnsEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamLookupResult {
    /// Positive resolution yielding one or more addresses and an upstream TTL in seconds.
    Answers { addrs: Vec<DnsAddr>, ttl_secs: u32 },
    /// Authoritative `NXDOMAIN` (cached negatively for [`DNS_NEGATIVE_TTL_SECS`]).
    NxDomain,
}

/// Parsed answer record decoded from an RFC 1035 / DoT / mDNS wire response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDnsRecord {
    pub name: String,
    pub qtype: u16,
    pub class: u16,
    pub cache_flush: bool,
    pub ttl_secs: u32,
    pub addr: DnsAddr,
}

/// Decoded RFC 1035 / DoT / mDNS wire response message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDnsResponse {
    pub id: u16,
    pub rcode: u8,
    pub authoritative: bool,
    pub answers: Vec<ParsedDnsRecord>,
}

// ============================================================================
// Hostname, IPv4/IPv6, Hosts Config, and Resolver Config Helpers
// ============================================================================

/// Normalizes and validates a DNS hostname (lowercase ASCII, strips one trailing dot).
pub fn normalize_hostname(raw: &str) -> Result<String, i64> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() > DNS_MAX_NAME_LEN {
        return Err(errno::ERR_INVAL);
    }
    let mut out = String::with_capacity(stripped.len());
    for (idx, label) in stripped.split('.').enumerate() {
        if label.is_empty() || label.len() > DNS_MAX_LABEL_LEN {
            return Err(errno::ERR_INVAL);
        }
        if idx > 0 {
            out.push('.');
        }
        for &b in label.as_bytes() {
            let valid = b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
            if !valid {
                return Err(errno::ERR_INVAL);
            }
            out.push(b.to_ascii_lowercase() as char);
        }
    }
    Ok(out)
}

/// Returns `true` if `hostname` falls under the RFC 6762 `.local` mDNS namespace
/// (case-insensitive, with or without a trailing dot, excluding bare `".local"`).
pub fn is_mdns_name(hostname: &str) -> bool {
    let Ok(norm) = normalize_hostname(hostname) else {
        return false;
    };
    norm.len() > ".local".len() && norm.ends_with(".local")
}

/// Clamps a positive DNS TTL to `[DNS_TTL_MIN_SECS, DNS_TTL_MAX_SECS]`.
#[inline]
pub const fn clamp_ttl_secs(ttl_secs: u32) -> u32 {
    if ttl_secs < DNS_TTL_MIN_SECS {
        DNS_TTL_MIN_SECS
    } else if ttl_secs > DNS_TTL_MAX_SECS {
        DNS_TTL_MAX_SECS
    } else {
        ttl_secs
    }
}

/// Parses a dotted-quad IPv4 literal (`a.b.c.d`).
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4 || part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
            return None;
        }
        let v = part.parse::<u8>().ok()?;
        octets[count] = v;
        count += 1;
    }
    if count == 4 { Some(octets) } else { None }
}

/// Formats an IPv4 address in canonical dotted-quad notation.
pub fn format_ipv4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// Parses a standard IPv6 literal (full 8-group or `::`-compressed notation).
pub fn parse_ipv6(s: &str) -> Option<[u8; 16]> {
    if s.is_empty() || s.contains(":::") {
        return None;
    }
    let mut groups = [0u16; 8];
    if let Some((left, right)) = s.split_once("::") {
        if right.contains("::") {
            return None;
        }
        let mut head = Vec::new();
        if !left.is_empty() {
            for part in left.split(':') {
                if part.is_empty() || part.len() > 4 {
                    return None;
                }
                head.push(u16::from_str_radix(part, 16).ok()?);
            }
        }
        let mut tail = Vec::new();
        if !right.is_empty() {
            for part in right.split(':') {
                if part.is_empty() || part.len() > 4 {
                    return None;
                }
                tail.push(u16::from_str_radix(part, 16).ok()?);
            }
        }
        if head.len() + tail.len() >= 8 {
            return None;
        }
        for (i, &g) in head.iter().enumerate() {
            groups[i] = g;
        }
        let tail_start = 8 - tail.len();
        for (i, &g) in tail.iter().enumerate() {
            groups[tail_start + i] = g;
        }
    } else {
        let mut idx = 0usize;
        for part in s.split(':') {
            if idx >= 8 || part.is_empty() || part.len() > 4 {
                return None;
            }
            groups[idx] = u16::from_str_radix(part, 16).ok()?;
            idx += 1;
        }
        if idx != 8 {
            return None;
        }
    }

    let mut out = [0u8; 16];
    for (i, &g) in groups.iter().enumerate() {
        let be = g.to_be_bytes();
        out[i * 2] = be[0];
        out[i * 2 + 1] = be[1];
    }
    Some(out)
}

/// Formats an IPv6 address using RFC 5952 zero-compression (`::`).
pub fn format_ipv6(ip: [u8; 16]) -> String {
    let mut groups = [0u16; 8];
    for i in 0..8 {
        groups[i] = u16::from_be_bytes([ip[i * 2], ip[i * 2 + 1]]);
    }

    // Find longest run of >= 2 consecutive zero groups.
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;
    for (i, &g) in groups.iter().enumerate() {
        if g == 0 {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }

    let mut out = String::new();
    let mut i = 0usize;
    while i < 8 {
        if best_len >= 2 && i == best_start {
            out.push_str("::");
            i += best_len;
            continue;
        }
        if i > 0 && !(best_len >= 2 && i == best_start + best_len) {
            out.push(':');
        }
        out.push_str(&format!("{:x}", groups[i]));
        i += 1;
    }
    out
}

/// Parses either an IPv4 or IPv6 literal into [`DnsAddr`].
pub fn parse_ip(s: &str) -> Option<DnsAddr> {
    if let Some(v4) = parse_ipv4(s) {
        Some(DnsAddr::V4(v4))
    } else {
        parse_ipv6(s).map(DnsAddr::V6)
    }
}

/// Formats a [`DnsAddr`] into its canonical string form.
pub fn format_ip(addr: DnsAddr) -> String {
    match addr {
        DnsAddr::V4(ip) => format_ipv4(ip),
        DnsAddr::V6(ip) => format_ipv6(ip),
    }
}

/// Parses Cairn hosts override text (`(owner:"dns", kind:"config", name:"hosts",
/// schema:"cairn.hosts.v1")`) into normalized [`HostEntry`] records.
///
/// Format: `<ip> <hostname1> [hostname2 ...]` with `#` comments and blank lines ignored.
pub fn parse_hosts_conf(text: &str) -> Result<Vec<HostEntry>, i64> {
    let mut entries = Vec::new();
    for raw_line in text.lines() {
        let line = match raw_line.split_once('#') {
            Some((before, _)) => before.trim(),
            None => raw_line.trim(),
        };
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(ip_tok) = tokens.next() else {
            continue;
        };
        let addr = parse_ip(ip_tok).ok_or(errno::ERR_INVAL)?;
        let mut saw_name = false;
        for host_tok in tokens {
            let hostname = normalize_hostname(host_tok)?;
            saw_name = true;
            if !entries
                .iter()
                .any(|e: &HostEntry| e.hostname == hostname && e.addr == addr)
            {
                entries.push(HostEntry { hostname, addr });
            }
        }
        if !saw_name {
            return Err(errno::ERR_INVAL);
        }
    }
    Ok(entries)
}

/// Formats local hosts overrides into deterministic text for `cairn-store` persistence
/// under `(owner:"dns", kind:"config", name:"hosts", schema:"cairn.hosts.v1")`.
pub fn format_hosts_conf(entries: &[HostEntry]) -> String {
    let mut out = String::from("# Cairn dns-svc hosts (schema cairn.hosts.v1)\n");
    for e in entries {
        out.push_str(&format_ip(e.addr));
        out.push(' ');
        out.push_str(&e.hostname);
        out.push('\n');
    }
    out
}

/// Parses resolver configuration text (`(owner:"dns", kind:"config", name:"config",
/// schema:"cairn.dns.v1")`) into a list of [`DnsUpstream`] servers.
///
/// Format: `upstream <ip> [port=<u16>] [tls=true|false] [sni=<hostname>]`.
pub fn parse_dns_conf(text: &str) -> Result<Vec<DnsUpstream>, i64> {
    let mut upstreams = Vec::new();
    for raw_line in text.lines() {
        let line = match raw_line.split_once('#') {
            Some((before, _)) => before.trim(),
            None => raw_line.trim(),
        };
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() != Some("upstream") {
            return Err(errno::ERR_INVAL);
        }
        let ip_tok = parts.next().ok_or(errno::ERR_INVAL)?;
        let addr = parse_ip(ip_tok).ok_or(errno::ERR_INVAL)?;
        let mut use_tls = false;
        let mut port_opt: Option<u16> = None;
        let mut tls_hostname = String::new();
        for kv in parts {
            let (k, v) = kv.split_once('=').ok_or(errno::ERR_INVAL)?;
            match k {
                "port" => {
                    let p = v.parse::<u16>().map_err(|_| errno::ERR_INVAL)?;
                    if p == 0 {
                        return Err(errno::ERR_INVAL);
                    }
                    port_opt = Some(p);
                }
                "tls" => {
                    use_tls = match v {
                        "true" | "1" | "yes" => true,
                        "false" | "0" | "no" => false,
                        _ => return Err(errno::ERR_INVAL),
                    };
                }
                "sni" => {
                    tls_hostname = normalize_hostname(v)?;
                }
                _ => return Err(errno::ERR_INVAL),
            }
        }
        let port = port_opt.unwrap_or(if use_tls { DNS_PORT_DOT } else { DNS_PORT_UDP });
        upstreams.push(DnsUpstream {
            addr,
            port,
            use_tls,
            tls_hostname,
        });
    }
    Ok(upstreams)
}

/// Formats resolver upstream configuration for `cairn-store` persistence under
/// `(owner:"dns", kind:"config", name:"config", schema:"cairn.dns.v1")`.
pub fn format_dns_conf(upstreams: &[DnsUpstream]) -> String {
    let mut out = String::from("# Cairn dns-svc config (schema cairn.dns.v1)\n");
    for u in upstreams {
        out.push_str("upstream ");
        out.push_str(&format_ip(u.addr));
        out.push_str(&format!(" port={} tls={}", u.port, u.use_tls));
        if !u.tls_hostname.is_empty() {
            out.push_str(" sni=");
            out.push_str(&u.tls_hostname);
        }
        out.push('\n');
    }
    out
}

// ============================================================================
// RFC 1035 DNS Wire, RFC 7858 DoT Framing, and RFC 6762 mDNS Helpers
// ============================================================================

/// Encodes a canonical hostname into RFC 1035 wire label format (terminating NUL label).
pub fn encode_dns_name(hostname: &str, out: &mut Vec<u8>) -> Result<(), i64> {
    let norm = normalize_hostname(hostname)?;
    for label in norm.split('.') {
        let len = label.len();
        if len == 0 || len > DNS_MAX_LABEL_LEN {
            return Err(errno::ERR_INVAL);
        }
        out.push(len as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Decodes an RFC 1035 wire domain name starting at `offset` with full compression pointer
/// (`0xC0`) support and jump-limit loop defense. Returns `(name, next_offset_after_name)`.
pub fn decode_dns_name(packet: &[u8], start_offset: usize) -> Result<(String, usize), i64> {
    if start_offset >= packet.len() {
        return Err(errno::ERR_INVAL);
    }
    let mut out = String::new();
    let mut pos = start_offset;
    let mut end_pos = start_offset;
    let mut jumped = false;
    let mut jumps = 0usize;

    loop {
        if pos >= packet.len() {
            return Err(errno::ERR_INVAL);
        }
        let len = packet[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err(errno::ERR_INVAL);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if ptr >= packet.len() || jumps >= 16 {
                return Err(errno::ERR_INVAL);
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(errno::ERR_INVAL);
        }
        let label_len = len as usize;
        pos += 1;
        if pos + label_len > packet.len() {
            return Err(errno::ERR_INVAL);
        }
        if !out.is_empty() {
            out.push('.');
        }
        let label_str = core::str::from_utf8(&packet[pos..pos + label_len])
            .map_err(|_| errno::ERR_INVAL)?;
        for b in label_str.bytes() {
            out.push(b.to_ascii_lowercase() as char);
        }
        if out.len() > DNS_MAX_NAME_LEN {
            return Err(errno::ERR_INVAL);
        }
        pos += label_len;
    }

    Ok((out, end_pos))
}

/// Encodes an RFC 1035 DNS query packet for `(hostname, qtype)`.
///
/// Set `rd = true` for standard recursive queries (UDP/DoT) and `rd = false,
/// unicast_response = true` (with `id = 0`) for RFC 6762 mDNS queries.
pub fn encode_dns_query(
    id: u16,
    hostname: &str,
    qtype: u16,
    rd: bool,
    unicast_response: bool,
) -> Result<Vec<u8>, i64> {
    if qtype != DNS_QTYPE_A && qtype != DNS_QTYPE_AAAA {
        return Err(errno::ERR_INVAL);
    }
    let mut pkt = Vec::with_capacity(64);
    let flags: u16 = if rd { 0x0100 } else { 0x0000 };
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    encode_dns_name(hostname, &mut pkt)?;
    pkt.extend_from_slice(&qtype.to_be_bytes());
    let qclass = DNS_QCLASS_IN | if unicast_response { MDNS_QU_BIT } else { 0 };
    pkt.extend_from_slice(&qclass.to_be_bytes());
    Ok(pkt)
}

/// Decodes an RFC 1035 / DoT / mDNS wire response message, extracting all `A` and `AAAA` answers.
pub fn decode_dns_response(
    packet: &[u8],
    expected_id: Option<u16>,
) -> Result<ParsedDnsResponse, i64> {
    if packet.len() < 12 || packet.len() > DNS_MAX_WIRE_MSG {
        return Err(errno::ERR_INVAL);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if let Some(exp) = expected_id
        && id != exp
    {
        return Err(errno::ERR_INVAL);
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qr = (flags >> 15) & 1;
    if qr != 1 {
        return Err(errno::ERR_INVAL);
    }
    let authoritative = ((flags >> 10) & 1) != 0;
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(packet, pos)?;
        if next + 4 > packet.len() {
            return Err(errno::ERR_INVAL);
        }
        pos = next + 4; // QTYPE (2) + QCLASS (2)
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (name, next) = decode_dns_name(packet, pos)?;
        if next + 10 > packet.len() {
            return Err(errno::ERR_INVAL);
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let raw_class = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        let cache_flush = (raw_class & MDNS_CACHE_FLUSH_BIT) != 0;
        let class = raw_class & !MDNS_CACHE_FLUSH_BIT;
        let ttl_secs = u32::from_be_bytes([
            packet[next + 4],
            packet[next + 5],
            packet[next + 6],
            packet[next + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start.checked_add(rdlength).ok_or(errno::ERR_INVAL)?;
        if rdata_end > packet.len() {
            return Err(errno::ERR_INVAL);
        }
        if class == DNS_QCLASS_IN {
            if rtype == DNS_QTYPE_A && rdlength == 4 {
                let mut ip = [0u8; 4];
                ip.copy_from_slice(&packet[rdata_start..rdata_end]);
                answers.push(ParsedDnsRecord {
                    name,
                    qtype: rtype,
                    class,
                    cache_flush,
                    ttl_secs,
                    addr: DnsAddr::V4(ip),
                });
            } else if rtype == DNS_QTYPE_AAAA && rdlength == 16 {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&packet[rdata_start..rdata_end]);
                answers.push(ParsedDnsRecord {
                    name,
                    qtype: rtype,
                    class,
                    cache_flush,
                    ttl_secs,
                    addr: DnsAddr::V6(ip),
                });
            }
        }
        pos = rdata_end;
    }

    Ok(ParsedDnsResponse {
        id,
        rcode,
        authoritative,
        answers,
    })
}

/// Wraps a raw RFC 1035 DNS wire message in an RFC 7858 DNS-over-TLS (DoT) TCP frame
/// (`[2-byte big-endian length][dns_msg]`).
pub fn encode_dot_frame(dns_msg: &[u8]) -> Result<Vec<u8>, i64> {
    if dns_msg.is_empty() || dns_msg.len() > DNS_MAX_WIRE_MSG {
        return Err(errno::ERR_INVAL);
    }
    let len = u16::try_from(dns_msg.len()).map_err(|_| errno::ERR_INVAL)?;
    let mut framed = Vec::with_capacity(2 + dns_msg.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(dns_msg);
    Ok(framed)
}

/// Decodes one RFC 7858 DNS-over-TLS (DoT) length-prefixed frame from `stream_buf`.
///
/// Returns `(dns_msg_slice, total_consumed_bytes)` on success, `Err(ERR_AGAIN)` if more
/// TLS stream bytes are needed, or `Err(ERR_INVAL)` if the declared length is invalid.
pub fn decode_dot_frame(stream_buf: &[u8]) -> Result<(&[u8], usize), i64> {
    if stream_buf.len() < 2 {
        return Err(errno::ERR_AGAIN);
    }
    let msg_len = u16::from_be_bytes([stream_buf[0], stream_buf[1]]) as usize;
    if msg_len == 0 || msg_len > DNS_MAX_WIRE_MSG {
        return Err(errno::ERR_INVAL);
    }
    let total = 2 + msg_len;
    if stream_buf.len() < total {
        return Err(errno::ERR_AGAIN);
    }
    Ok((&stream_buf[2..total], total))
}

/// Builds a complete RFC 7858 DoT query frame (2-byte BE length prefix + RFC 1035 query).
pub fn build_dot_query_frame(id: u16, hostname: &str, qtype: u16) -> Result<Vec<u8>, i64> {
    let query = encode_dns_query(id, hostname, qtype, true, false)?;
    encode_dot_frame(&query)
}

/// Builds an RFC 6762 mDNS query packet (`id = 0`, `RD = 0`, optional `QU` bit `0x8000`
/// requesting a unicast response on `224.0.0.251:5353` / `ff02::fb:5353`).
pub fn build_mdns_query(
    hostname: &str,
    qtype: u16,
    unicast_response: bool,
) -> Result<Vec<u8>, i64> {
    if !is_mdns_name(hostname) {
        return Err(errno::ERR_INVAL);
    }
    encode_dns_query(0, hostname, qtype, false, unicast_response)
}

/// Builds an RFC 6762 authoritative mDNS response packet (`id = 0`, `QR|AA = 0x8400`,
/// cache-flush bit set on the `IN` answer RR).
pub fn build_mdns_response(
    hostname: &str,
    addr: DnsAddr,
    ttl_secs: u32,
) -> Result<Vec<u8>, i64> {
    if !is_mdns_name(hostname) {
        return Err(errno::ERR_INVAL);
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ID = 0 (RFC 6762 §18.1)
    pkt.extend_from_slice(&0x8400u16.to_be_bytes()); // QR=1, AA=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT = 0
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    encode_dns_name(hostname, &mut pkt)?;
    pkt.extend_from_slice(&addr.qtype().to_be_bytes());
    let rr_class = DNS_QCLASS_IN | MDNS_CACHE_FLUSH_BIT;
    pkt.extend_from_slice(&rr_class.to_be_bytes());
    pkt.extend_from_slice(&ttl_secs.to_be_bytes());
    match addr {
        DnsAddr::V4(ip) => {
            pkt.extend_from_slice(&4u16.to_be_bytes());
            pkt.extend_from_slice(&ip);
        }
        DnsAddr::V6(ip) => {
            pkt.extend_from_slice(&16u16.to_be_bytes());
            pkt.extend_from_slice(&ip);
        }
    }
    Ok(pkt)
}

/// Parses an RFC 6762 mDNS response packet (`id == 0` accepted, cache-flush bit masked).
pub fn parse_mdns_response(packet: &[u8]) -> Result<ParsedDnsResponse, i64> {
    decode_dns_response(packet, None)
}

// ============================================================================
// Pure `#![no_std]` Caching / DoT / mDNS Resolver Engine
// ============================================================================

#[derive(Clone, Debug)]
struct CacheEntry {
    hostname: String,
    qtype: u16,
    addrs: Vec<DnsAddr>,
    negative: bool,
    expires_mono_ns: u64,
    last_used_seq: u64,
}

/// Pure `#![no_std]` caching, DoT-ready, and mDNS resolver engine backing `dns-svc`.
pub struct DnsEngine {
    capacity: usize,
    cache: Vec<CacheEntry>,
    hosts: Vec<HostEntry>,
    mdns_hosts: Vec<MdnsRecord>,
    upstreams: Vec<DnsUpstream>,
    lru_seq: u64,
    hits: u64,
    misses: u64,
    negative_hits: u64,
    evictions: u64,
}

impl Default for DnsEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsEngine {
    /// Creates an empty [`DnsEngine`] with default capacity (`256`) and default upstream.
    pub fn new() -> Self {
        Self::with_capacity(DNS_CACHE_CAPACITY)
    }

    /// Creates a [`DnsEngine`] with a custom bounded LRU cache capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            cache: Vec::new(),
            hosts: Vec::new(),
            mdns_hosts: Vec::new(),
            upstreams: vec![DnsUpstream::default()],
            lru_seq: 0,
            hits: 0,
            misses: 0,
            negative_hits: 0,
            evictions: 0,
        }
    }

    /// Seeds standard loopback hosts overrides (`127.0.0.1 localhost`, `::1 localhost`).
    pub fn seed_default_hosts(&mut self) {
        let _ = self.add_host("localhost", DnsAddr::V4([127, 0, 0, 1]));
        let _ = self.add_host("localhost", DnsAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    }

    /// Returns the active primary upstream server.
    pub fn primary_upstream(&self) -> &DnsUpstream {
        &self.upstreams[0]
    }

    /// Returns all configured upstream servers.
    pub fn upstreams(&self) -> &[DnsUpstream] {
        &self.upstreams
    }

    /// Configures the primary upstream server (replacing the list with a single server).
    pub fn set_upstream(&mut self, upstream: DnsUpstream) -> Result<(), i64> {
        if upstream.port == 0 {
            return Err(errno::ERR_INVAL);
        }
        if !upstream.tls_hostname.is_empty() {
            let _ = normalize_hostname(&upstream.tls_hostname)?;
        }
        self.upstreams.clear();
        self.upstreams.push(upstream);
        Ok(())
    }

    /// Loads hosts overrides from a `cairn.hosts.v1` config string, replacing existing entries.
    pub fn load_hosts_conf(&mut self, text: &str) -> Result<usize, i64> {
        let parsed = parse_hosts_conf(text)?;
        if parsed.len() > DNS_MAX_HOSTS {
            return Err(errno::ERR_NOMEM);
        }
        self.hosts = parsed;
        Ok(self.hosts.len())
    }

    /// Exports current local hosts overrides in `cairn.hosts.v1` text format.
    pub fn export_hosts_conf(&self) -> String {
        format_hosts_conf(&self.hosts)
    }

    /// Adds (or updates) a local hosts override entry.
    pub fn add_host(&mut self, hostname: &str, addr: DnsAddr) -> Result<(), i64> {
        let norm = normalize_hostname(hostname)?;
        if self
            .hosts
            .iter()
            .any(|h| h.hostname == norm && h.addr == addr)
        {
            return Ok(());
        }
        if self.hosts.len() >= DNS_MAX_HOSTS {
            return Err(errno::ERR_NOMEM);
        }
        self.hosts.push(HostEntry {
            hostname: norm,
            addr,
        });
        Ok(())
    }

    /// Removes local hosts overrides for `hostname` (optionally filtered by address family
    /// `Some(4)` / `Some(6)`). Returns the number of entries removed.
    pub fn remove_host(&mut self, hostname: &str, family_filter: Option<u8>) -> Result<usize, i64> {
        let norm = normalize_hostname(hostname)?;
        let before = self.hosts.len();
        self.hosts.retain(|h| {
            if h.hostname != norm {
                return true;
            }
            match family_filter {
                Some(fam) => h.addr.family() != fam,
                None => false,
            }
        });
        Ok(before - self.hosts.len())
    }

    /// Returns all currently configured local hosts overrides.
    pub fn list_hosts(&self) -> &[HostEntry] {
        &self.hosts
    }

    /// Registers (or updates) a local `.local` mDNS host advertisement.
    pub fn register_mdns_host(
        &mut self,
        hostname: &str,
        addr: DnsAddr,
        ttl_secs: u32,
    ) -> Result<(), i64> {
        if !is_mdns_name(hostname) {
            return Err(errno::ERR_INVAL);
        }
        let norm = normalize_hostname(hostname)?;
        let clamped = if ttl_secs == 0 {
            MDNS_DEFAULT_TTL_SECS
        } else {
            clamp_ttl_secs(ttl_secs)
        };
        if let Some(existing) = self
            .mdns_hosts
            .iter_mut()
            .find(|r| r.hostname == norm && r.addr.family() == addr.family())
        {
            existing.addr = addr;
            existing.ttl_secs = clamped;
            return Ok(());
        }
        if self.mdns_hosts.len() >= DNS_MAX_MDNS_RECORDS {
            return Err(errno::ERR_NOMEM);
        }
        self.mdns_hosts.push(MdnsRecord {
            hostname: norm,
            addr,
            ttl_secs: clamped,
        });
        Ok(())
    }

    /// Returns all registered local `.local` mDNS advertisements.
    pub fn mdns_records(&self) -> &[MdnsRecord] {
        &self.mdns_hosts
    }

    /// Builds RFC 6762 mDNS response packets for any local advertisements matching `(hostname, qtype)`.
    pub fn answer_mdns_query(&self, hostname: &str, qtype: u16) -> Result<Vec<Vec<u8>>, i64> {
        if !is_mdns_name(hostname) {
            return Err(errno::ERR_INVAL);
        }
        let norm = normalize_hostname(hostname)?;
        let mut packets = Vec::new();
        for rec in &self.mdns_hosts {
            if rec.hostname == norm && rec.addr.qtype() == qtype {
                packets.push(build_mdns_response(&rec.hostname, rec.addr, rec.ttl_secs)?);
            }
        }
        Ok(packets)
    }

    /// Inserts a positive TTL-clamped cache entry into the bounded LRU table.
    pub fn cache_insert_positive(
        &mut self,
        hostname: &str,
        qtype: u16,
        addrs: Vec<DnsAddr>,
        ttl_secs: u32,
        now_mono_ns: u64,
    ) -> Result<(), i64> {
        if (qtype != DNS_QTYPE_A && qtype != DNS_QTYPE_AAAA) || addrs.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        for a in &addrs {
            if a.qtype() != qtype {
                return Err(errno::ERR_INVAL);
            }
        }
        let norm = normalize_hostname(hostname)?;
        let clamped = clamp_ttl_secs(ttl_secs);
        let expires = now_mono_ns.saturating_add((clamped as u64).saturating_mul(NS_PER_SEC));
        self.insert_cache_entry(norm, qtype, addrs, false, expires);
        Ok(())
    }

    /// Inserts a negative (`NXDOMAIN`) cache entry with [`DNS_NEGATIVE_TTL_SECS`] (`30s`) TTL.
    pub fn cache_insert_negative(
        &mut self,
        hostname: &str,
        qtype: u16,
        now_mono_ns: u64,
    ) -> Result<(), i64> {
        if qtype != DNS_QTYPE_A && qtype != DNS_QTYPE_AAAA {
            return Err(errno::ERR_INVAL);
        }
        let norm = normalize_hostname(hostname)?;
        let expires =
            now_mono_ns.saturating_add((DNS_NEGATIVE_TTL_SECS as u64).saturating_mul(NS_PER_SEC));
        self.insert_cache_entry(norm, qtype, Vec::new(), true, expires);
        Ok(())
    }

    fn insert_cache_entry(
        &mut self,
        hostname: String,
        qtype: u16,
        addrs: Vec<DnsAddr>,
        negative: bool,
        expires_mono_ns: u64,
    ) {
        self.lru_seq = self.lru_seq.wrapping_add(1);
        let seq = self.lru_seq;
        if let Some(existing) = self
            .cache
            .iter_mut()
            .find(|e| e.hostname == hostname && e.qtype == qtype)
        {
            existing.addrs = addrs;
            existing.negative = negative;
            existing.expires_mono_ns = expires_mono_ns;
            existing.last_used_seq = seq;
            return;
        }
        if self.cache.len() >= self.capacity {
            // Evict least-recently-used entry.
            if let Some((victim_idx, _)) = self
                .cache
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_used_seq)
            {
                self.cache.swap_remove(victim_idx);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        self.cache.push(CacheEntry {
            hostname,
            qtype,
            addrs,
            negative,
            expires_mono_ns,
            last_used_seq: seq,
        });
    }

    /// Purges all entries from the TTL cache and returns the number removed.
    pub fn cache_flush(&mut self) -> usize {
        let n = self.cache.len();
        self.cache.clear();
        n
    }

    /// Purges entries whose `expires_mono_ns <= now_mono_ns`.
    pub fn purge_expired(&mut self, now_mono_ns: u64) -> usize {
        let before = self.cache.len();
        self.cache.retain(|e| e.expires_mono_ns > now_mono_ns);
        before - self.cache.len()
    }

    /// Returns live resolver telemetry statistics.
    pub fn stats(&self) -> DnsCacheStats {
        DnsCacheStats {
            hits: self.hits,
            misses: self.misses,
            negative_hits: self.negative_hits,
            evictions: self.evictions,
            entries: self.cache.len() as u32,
            overrides: self.hosts.len() as u32,
            mdns_records: self.mdns_hosts.len() as u32,
        }
    }

    /// Core resolution helper for a single `qtype` (`DNS_QTYPE_A` or `DNS_QTYPE_AAAA`).
    pub fn resolve_qtype<F>(
        &mut self,
        hostname: &str,
        qtype: u16,
        now_mono_ns: u64,
        on_upstream: &mut F,
    ) -> Result<Vec<DnsAnswer>, i64>
    where
        F: FnMut(&str, u16, &DnsUpstream, bool) -> Result<UpstreamLookupResult, i64>,
    {
        if qtype != DNS_QTYPE_A && qtype != DNS_QTYPE_AAAA {
            return Err(errno::ERR_INVAL);
        }
        let norm = normalize_hostname(hostname)?;

        // 1. Local hosts overrides ALWAYS take precedence over cache, mDNS, and upstream!
        let host_matches: Vec<DnsAnswer> = self
            .hosts
            .iter()
            .filter(|h| h.hostname == norm && h.addr.qtype() == qtype)
            .map(|h| DnsAnswer {
                addr: h.addr,
                ttl_secs: DNS_TTL_MAX_SECS,
                source: DnsSource::Hosts,
            })
            .collect();
        if !host_matches.is_empty() {
            return Ok(host_matches);
        }

        // 2. Local mDNS advertisement table for `.local` names.
        let is_local = is_mdns_name(&norm);
        if is_local {
            let mdns_matches: Vec<DnsAnswer> = self
                .mdns_hosts
                .iter()
                .filter(|r| r.hostname == norm && r.addr.qtype() == qtype)
                .map(|r| DnsAnswer {
                    addr: r.addr,
                    ttl_secs: r.ttl_secs,
                    source: DnsSource::Mdns,
                })
                .collect();
            if !mdns_matches.is_empty() {
                return Ok(mdns_matches);
            }
        }

        // 3. Persistent bounded TTL cache lookup (handles expiration & negative NXDOMAIN).
        if let Some(idx) = self
            .cache
            .iter()
            .position(|e| e.hostname == norm && e.qtype == qtype)
        {
            if self.cache[idx].expires_mono_ns <= now_mono_ns {
                self.cache.swap_remove(idx);
            } else {
                self.lru_seq = self.lru_seq.wrapping_add(1);
                let seq = self.lru_seq;
                let entry = &mut self.cache[idx];
                entry.last_used_seq = seq;
                self.hits = self.hits.saturating_add(1);
                if entry.negative {
                    self.negative_hits = self.negative_hits.saturating_add(1);
                    return Err(errno::ERR_INVAL);
                }
                let rem_ns = entry.expires_mono_ns.saturating_sub(now_mono_ns);
                let rem_secs = (rem_ns / NS_PER_SEC).max(1) as u32;
                let answers = entry
                    .addrs
                    .iter()
                    .copied()
                    .map(|addr| DnsAnswer {
                        addr,
                        ttl_secs: rem_secs,
                        source: DnsSource::Cache,
                    })
                    .collect();
                return Ok(answers);
            }
        }

        // 4. Cache miss -> invoke mDNS multicast or upstream DoT/UDP hook.
        self.misses = self.misses.saturating_add(1);
        let upstream = self.upstreams[0].clone();
        match on_upstream(&norm, qtype, &upstream, is_local)? {
            UpstreamLookupResult::NxDomain => {
                let _ = self.cache_insert_negative(&norm, qtype, now_mono_ns);
                Err(errno::ERR_INVAL)
            }
            UpstreamLookupResult::Answers { addrs, ttl_secs } => {
                let filtered: Vec<DnsAddr> = addrs
                    .into_iter()
                    .filter(|a| a.qtype() == qtype)
                    .collect();
                if filtered.is_empty() {
                    return Err(errno::ERR_AGAIN);
                }
                let clamped = clamp_ttl_secs(ttl_secs);
                let expires =
                    now_mono_ns.saturating_add((clamped as u64).saturating_mul(NS_PER_SEC));
                self.insert_cache_entry(norm, qtype, filtered.clone(), false, expires);
                let source = if is_local {
                    DnsSource::Mdns
                } else if upstream.use_tls {
                    DnsSource::Dot
                } else {
                    DnsSource::Udp
                };
                Ok(filtered
                    .into_iter()
                    .map(|addr| DnsAnswer {
                        addr,
                        ttl_secs: clamped,
                        source,
                    })
                    .collect())
            }
        }
    }

    /// Resolves `hostname` to its primary IPv4 `A` record.
    pub fn resolve_a<F>(
        &mut self,
        hostname: &str,
        now_mono_ns: u64,
        on_upstream: &mut F,
    ) -> Result<DnsResolveV4, i64>
    where
        F: FnMut(&str, u16, &DnsUpstream, bool) -> Result<UpstreamLookupResult, i64>,
    {
        let answers = self.resolve_qtype(hostname, DNS_QTYPE_A, now_mono_ns, on_upstream)?;
        for a in answers {
            if let DnsAddr::V4(ip) = a.addr {
                return Ok(DnsResolveV4 {
                    ip,
                    ttl_secs: a.ttl_secs,
                    source: a.source,
                });
            }
        }
        Err(errno::ERR_AGAIN)
    }

    /// Resolves `hostname` to its primary IPv6 `AAAA` record.
    pub fn resolve_aaaa<F>(
        &mut self,
        hostname: &str,
        now_mono_ns: u64,
        on_upstream: &mut F,
    ) -> Result<DnsResolveV6, i64>
    where
        F: FnMut(&str, u16, &DnsUpstream, bool) -> Result<UpstreamLookupResult, i64>,
    {
        let answers = self.resolve_qtype(hostname, DNS_QTYPE_AAAA, now_mono_ns, on_upstream)?;
        for a in answers {
            if let DnsAddr::V6(ip) = a.addr {
                return Ok(DnsResolveV6 {
                    ip,
                    ttl_secs: a.ttl_secs,
                    source: a.source,
                });
            }
        }
        Err(errno::ERR_AGAIN)
    }

    /// Resolves both `A` and `AAAA` records for `hostname`. Succeeds if at least one family resolves.
    pub fn resolve_dual<F>(
        &mut self,
        hostname: &str,
        now_mono_ns: u64,
        on_upstream: &mut F,
    ) -> Result<Vec<DnsAnswer>, i64>
    where
        F: FnMut(&str, u16, &DnsUpstream, bool) -> Result<UpstreamLookupResult, i64>,
    {
        let v4 = self.resolve_qtype(hostname, DNS_QTYPE_A, now_mono_ns, on_upstream);
        let v6 = self.resolve_qtype(hostname, DNS_QTYPE_AAAA, now_mono_ns, on_upstream);
        let mut combined = Vec::new();
        let mut first_err = None;
        match v4 {
            Ok(list) => combined.extend(list),
            Err(e) => first_err = Some(e),
        }
        match v6 {
            Ok(list) => combined.extend(list),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if !combined.is_empty() {
            Ok(combined)
        } else {
            Err(first_err.unwrap_or(errno::ERR_AGAIN))
        }
    }

    /// Formats the universal `SVC_OP_DESCRIBE` payload for `dns-svc`.
    pub fn write_describe(&self, dst: &mut [u8]) -> usize {
        let mut tw = TextWriter::new(dst);
        tw.write_str("service  : dns-svc\n");
        tw.write_str("protocol : ");
        tw.write_str(DNS_SVC_PROTOCOL);
        tw.write_str("\nupstream : ");
        let u = self.primary_upstream();
        tw.write_str(&format_ip(u.addr));
        tw.write_str(":");
        tw.write_u64(u.port as u64);
        tw.write_str(if u.use_tls { " (DoT)\n" } else { " (UDP)\n" });
        tw.write_str("cache    : ");
        tw.write_u64(self.cache.len() as u64);
        tw.write_str("/");
        tw.write_u64(self.capacity as u64);
        tw.write_str(" entries, hits=");
        tw.write_u64(self.hits);
        tw.write_str(", misses=");
        tw.write_u64(self.misses);
        tw.write_str("\nhosts    : ");
        tw.write_u64(self.hosts.len() as u64);
        tw.write_str(" overrides, mdns=");
        tw.write_u64(self.mdns_hosts.len() as u64);
        tw.write_str("\n");
        tw.written()
    }

    /// Returns `true` if `op` acquires a shared `BufferSlab` slot up-front.
    #[inline]
    pub const fn op_uses_slab(op: u16) -> bool {
        matches!(
            op,
            dns_op::RESOLVE_A
                | dns_op::RESOLVE_AAAA
                | dns_op::RESOLVE_DUAL
                | dns_op::CACHE_INSERT
                | dns_op::CACHE_STATS
                | dns_op::ADD_HOST
                | dns_op::REMOVE_HOST
                | dns_op::LIST_HOSTS
                | dns_op::SET_UPSTREAM
                | dns_op::REGISTER_MDNS
        )
    }

    /// `RpcServer::poll_batch` SQE preparation callback for `cairn.dns.v1`.
    pub fn prepare_sqe(sqe: &Sqe, slab: &SlabView, inflight: &mut InflightSlotSet) -> i64 {
        if Self::op_uses_slab(sqe.opcode) {
            RpcServer::acquire_slab_range(slab, inflight, sqe, true)
        } else {
            errno::OK
        }
    }

    /// Dispatches one `cairn.dns.v1` SQE through [`DnsEngine`].
    pub fn handle_sqe<F>(
        &mut self,
        server: &mut RpcServer,
        sqe: &Sqe,
        acquire_err: i64,
        is_admin: bool,
        now_mono_ns: u64,
        on_upstream: &mut F,
    ) -> ServerAction
    where
        F: FnMut(&str, u16, &DnsUpstream, bool) -> Result<UpstreamLookupResult, i64>,
    {
        if sqe.opcode == dns_op::DESCRIBE {
            return ServerAction::Reply(server.handle_describe(
                sqe,
                acquire_err,
                DEFAULT_DESCRIBE_MAX_LEN,
                |dst| self.write_describe(dst),
            ));
        }

        let uses_slab = Self::op_uses_slab(sqe.opcode);
        let action = if uses_slab && acquire_err != errno::OK {
            ServerAction::Reply(Cqe::slab(
                sqe.user_data,
                acquire_err,
                0,
                sqe.slab_slot,
                sqe.slab_gen,
                sqe.slot_idx,
                0,
            ))
        } else {
            self.dispatch_inner(server.slab_mut(), sqe, is_admin, now_mono_ns, on_upstream)
        };

        if uses_slab && acquire_err == errno::OK {
            let _ = server.release_slot(sqe.slot_idx);
        }
        action
    }

    fn dispatch_inner<F>(
        &mut self,
        slab: &mut SlabView,
        sqe: &Sqe,
        is_admin: bool,
        now_mono_ns: u64,
        on_upstream: &mut F,
    ) -> ServerAction
    where
        F: FnMut(&str, u16, &DnsUpstream, bool) -> Result<UpstreamLookupResult, i64>,
    {
        match sqe.opcode {
            dns_op::RESOLVE_A => {
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(host) = r.read_str16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let ans = match self.resolve_a(host, now_mono_ns, on_upstream) {
                    Ok(a) => a,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                ServerAction::Reply(write_resp_slot(slab, sqe, DNS_RESP_SLOT_IDX, 9, |w| {
                    for b in ans.ip {
                        if !w.write_u8(b) {
                            return false;
                        }
                    }
                    w.write_u32(ans.ttl_secs) && w.write_u8(ans.source as u8)
                }))
            }
            dns_op::RESOLVE_AAAA => {
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(host) = r.read_str16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let ans = match self.resolve_aaaa(host, now_mono_ns, on_upstream) {
                    Ok(a) => a,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                ServerAction::Reply(write_resp_slot(slab, sqe, DNS_RESP_SLOT_IDX, 21, |w| {
                    for b in ans.ip {
                        if !w.write_u8(b) {
                            return false;
                        }
                    }
                    w.write_u32(ans.ttl_secs) && w.write_u8(ans.source as u8)
                }))
            }
            dns_op::RESOLVE_DUAL => {
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(host) = r.read_str16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let answers = match self.resolve_dual(host, now_mono_ns, on_upstream) {
                    Ok(a) => a,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let max_resp = if sqe.args[0] == 0 {
                    slab.slot_size()
                } else {
                    (sqe.args[0] as u32).min(slab.slot_size())
                };
                ServerAction::Reply(write_resp_slot(
                    slab,
                    sqe,
                    DNS_RESP_SLOT_IDX,
                    max_resp,
                    |w| {
                        let Ok(count) = u16::try_from(answers.len()) else {
                            return false;
                        };
                        if !w.write_u16(count) {
                            return false;
                        }
                        for a in &answers {
                            if !a.write_wire(w) {
                                return false;
                            }
                        }
                        true
                    },
                ))
            }
            dns_op::CACHE_INSERT => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(host) = r.read_str16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(qtype) = r.read_u16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(negative) = r.read_bool() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(ttl_secs) = r.read_u32() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(_source) = r.read_u8().and_then(DnsSource::from_u8) else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(count) = r.read_u16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let res = if negative {
                    self.cache_insert_negative(host, qtype, now_mono_ns)
                } else {
                    let mut addrs = Vec::with_capacity(count as usize);
                    for _ in 0..count {
                        let Some(addr) = DnsAddr::read_wire(&mut r) else {
                            return ServerAction::Reply(Cqe::simple(
                                sqe.user_data,
                                errno::ERR_INVAL,
                                0,
                            ));
                        };
                        addrs.push(addr);
                    }
                    self.cache_insert_positive(host, qtype, addrs, ttl_secs, now_mono_ns)
                };
                let code = match res {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            dns_op::CACHE_FLUSH => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let flushed = self.cache_flush();
                ServerAction::Reply(Cqe::simple(sqe.user_data, flushed as i64, 0))
            }
            dns_op::CACHE_STATS => {
                let st = self.stats();
                let limit = sqe.len.min(slab.slot_size());
                ServerAction::Reply(write_resp_slot(slab, sqe, sqe.slot_idx, limit, |w| {
                    st.write_wire(w)
                }))
            }
            dns_op::ADD_HOST => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(host) = r.read_str16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(addr) = DnsAddr::read_wire(&mut r) else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let code = match self.add_host(host, addr) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            dns_op::REMOVE_HOST => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(host) = r.read_str16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(fam) = r.read_u8() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let filter = match fam {
                    0 => None,
                    4 | 6 => Some(fam),
                    _ => {
                        return ServerAction::Reply(Cqe::simple(
                            sqe.user_data,
                            errno::ERR_INVAL,
                            0,
                        ));
                    }
                };
                let code = match self.remove_host(host, filter) {
                    Ok(n) => n as i64,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            dns_op::LIST_HOSTS => {
                let limit = sqe.len.min(slab.slot_size());
                let hosts = &self.hosts;
                ServerAction::Reply(write_resp_slot(slab, sqe, sqe.slot_idx, limit, |w| {
                    let Ok(count) = u16::try_from(hosts.len()) else {
                        return false;
                    };
                    if !w.write_u16(count) {
                        return false;
                    }
                    for h in hosts {
                        if !w.write_str16(&h.hostname) || !h.addr.write_wire(w) {
                            return false;
                        }
                    }
                    true
                }))
            }
            dns_op::SET_UPSTREAM => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(addr) = DnsAddr::read_wire(&mut r) else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(port) = r.read_u16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(use_tls) = r.read_bool() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(tls_hostname) = r.read_str16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let up = DnsUpstream {
                    addr,
                    port,
                    use_tls,
                    tls_hostname: tls_hostname.to_string(),
                };
                let code = match self.set_upstream(up) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            dns_op::REGISTER_MDNS => {
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(host) = r.read_str16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(addr) = DnsAddr::read_wire(&mut r) else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(ttl_secs) = r.read_u32() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let code = match self.register_mdns_host(host, addr, ttl_secs) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            dns_op::SHUTDOWN => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
            }
            _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
        }
    }
}

fn read_req_copy(slab: &SlabView, sqe: &Sqe) -> Result<Vec<u8>, i64> {
    let mut buf = vec![0u8; sqe.len as usize];
    if !slab.read_into(sqe.slot_idx, sqe.slab_offset, &mut buf) {
        return Err(errno::ERR_INVAL);
    }
    Ok(buf)
}

fn write_resp_slot(
    slab: &mut SlabView,
    sqe: &Sqe,
    resp_slot: u32,
    max_len: u32,
    encode: impl FnOnce(&mut WireWriter<'_>) -> bool,
) -> Cqe {
    let Some(dst) = slab.slot_slice_mut(resp_slot, DEFAULT_IO_SLAB_OFFSET, max_len) else {
        return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
    };
    let mut w = WireWriter::new(dst);
    if !encode(&mut w) {
        return Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0);
    }
    let written = w.finish() as i64;
    Cqe::slab(
        sqe.user_data,
        written,
        0,
        slab.slab_slot(),
        slab.slab_gen(),
        resp_slot,
        0,
    )
}

// ============================================================================
// Typed SPSC RPC Client (`DnsServiceClient`)
// ============================================================================

/// Out-of-process `cairn.dns.v1` client handle backed by [`RpcClient`].
pub struct DnsServiceClient {
    rpc: RpcClient,
}

impl DnsServiceClient {
    /// Creates a new [`DnsServiceClient`] over an established peer SPSC ring and shared slab.
    #[inline]
    pub const fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`DnsServiceClient`] from a producer domain's [`UserBootstrap`].
    ///
    /// # Safety
    /// Same safety invariants as [`RpcClient::from_bootstrap`].
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 2)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self { rpc })
    }

    #[inline]
    pub const fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    #[inline]
    pub fn rpc_mut(&mut self) -> &mut RpcClient {
        &mut self.rpc
    }

    fn write_req(&mut self, encode: impl FnOnce(&mut WireWriter<'_>) -> bool) -> Result<u32, i64> {
        let slot_size = self.rpc.slab().slot_size();
        let Some(dst) =
            self.rpc
                .slab_mut()
                .slot_slice_mut(DNS_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size)
        else {
            return Err(errno::ERR_INVAL);
        };
        let mut w = WireWriter::new(dst);
        if !encode(&mut w) {
            return Err(errno::ERR_OVERFLOW);
        }
        Ok(w.finish() as u32)
    }

    fn read_resp_bytes(&self, cqe: &Cqe, expected_slot: u32) -> Result<Vec<u8>, i64> {
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(cqe, expected_slot)?;
        let len = cqe.result as usize;
        let mut buf = vec![0u8; len];
        if len > 0 && !self.rpc.slab().read_into(expected_slot, DEFAULT_IO_SLAB_OFFSET, &mut buf) {
            return Err(errno::ERR_INVAL);
        }
        Ok(buf)
    }

    /// Resolves `hostname` to an IPv4 `A` record.
    pub fn resolve_a<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        hostname: &str,
    ) -> Result<DnsResolveV4, i64> {
        let req_len = self.write_req(|w| w.write_str16(hostname))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dns_op::RESOLVE_A,
            ud,
            DNS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, DNS_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        let mut ip = [0u8; 4];
        for b in &mut ip {
            *b = r.read_u8().ok_or(errno::ERR_INVAL)?;
        }
        let ttl_secs = r.read_u32().ok_or(errno::ERR_INVAL)?;
        let source = r
            .read_u8()
            .and_then(DnsSource::from_u8)
            .ok_or(errno::ERR_INVAL)?;
        Ok(DnsResolveV4 {
            ip,
            ttl_secs,
            source,
        })
    }

    /// Resolves `hostname` to an IPv6 `AAAA` record.
    pub fn resolve_aaaa<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        hostname: &str,
    ) -> Result<DnsResolveV6, i64> {
        let req_len = self.write_req(|w| w.write_str16(hostname))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dns_op::RESOLVE_AAAA,
            ud,
            DNS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, DNS_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        let mut ip = [0u8; 16];
        for b in &mut ip {
            *b = r.read_u8().ok_or(errno::ERR_INVAL)?;
        }
        let ttl_secs = r.read_u32().ok_or(errno::ERR_INVAL)?;
        let source = r
            .read_u8()
            .and_then(DnsSource::from_u8)
            .ok_or(errno::ERR_INVAL)?;
        Ok(DnsResolveV6 {
            ip,
            ttl_secs,
            source,
        })
    }

    /// Resolves both `A` and `AAAA` records for `hostname`.
    pub fn resolve_dual<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        hostname: &str,
    ) -> Result<Vec<DnsAnswer>, i64> {
        let req_len = self.write_req(|w| w.write_str16(hostname))?;
        let max_resp = self.rpc.slab().slot_size() as u64;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dns_op::RESOLVE_DUAL,
            ud,
            DNS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [max_resp, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, DNS_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(DnsAnswer::read_wire(&mut r).ok_or(errno::ERR_INVAL)?);
        }
        Ok(out)
    }

    /// Admin-gated manual cache insertion (positive or negative NXDOMAIN).
    #[allow(clippy::too_many_arguments)]
    pub fn cache_insert<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        hostname: &str,
        qtype: u16,
        negative: bool,
        ttl_secs: u32,
        source: DnsSource,
        addrs: &[DnsAddr],
    ) -> Result<(), i64> {
        let req_len = self.write_req(|w| {
            let Ok(count) = u16::try_from(addrs.len()) else {
                return false;
            };
            if !w.write_str16(hostname)
                || !w.write_u16(qtype)
                || !w.write_bool(negative)
                || !w.write_u32(ttl_secs)
                || !w.write_u8(source as u8)
                || !w.write_u16(count)
            {
                return false;
            }
            for &a in addrs {
                if !a.write_wire(w) {
                    return false;
                }
            }
            true
        })?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dns_op::CACHE_INSERT,
            ud,
            DNS_REQ_SLOT_IDX,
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

    /// Admin-gated full cache flush, returning the number of flushed entries.
    pub fn cache_flush<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<usize, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: dns_op::CACHE_FLUSH,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Fetches resolver cache & table telemetry counters.
    pub fn cache_stats<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
    ) -> Result<DnsCacheStats, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dns_op::CACHE_STATS,
            ud,
            DNS_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            DNS_CACHE_STATS_WIRE_SIZE as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, DNS_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        DnsCacheStats::read_wire(&mut r).ok_or(errno::ERR_INVAL)
    }

    /// Admin-gated local hosts override addition.
    pub fn add_host<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        hostname: &str,
        addr: DnsAddr,
    ) -> Result<(), i64> {
        let req_len = self.write_req(|w| w.write_str16(hostname) && addr.write_wire(w))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dns_op::ADD_HOST,
            ud,
            DNS_REQ_SLOT_IDX,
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

    /// Admin-gated local hosts override removal.
    pub fn remove_host<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        hostname: &str,
        family_filter: Option<u8>,
    ) -> Result<usize, i64> {
        let fam = family_filter.unwrap_or(0);
        let req_len = self.write_req(|w| w.write_str16(hostname) && w.write_u8(fam))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dns_op::REMOVE_HOST,
            ud,
            DNS_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Lists all configured local hosts overrides.
    pub fn list_hosts<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
    ) -> Result<Vec<HostEntry>, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dns_op::LIST_HOSTS,
            ud,
            DNS_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, DNS_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let hostname = r.read_str16().ok_or(errno::ERR_INVAL)?.to_string();
            let addr = DnsAddr::read_wire(&mut r).ok_or(errno::ERR_INVAL)?;
            out.push(HostEntry { hostname, addr });
        }
        Ok(out)
    }

    /// Admin-gated upstream resolver configuration (DoT or UDP).
    pub fn set_upstream<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        upstream: &DnsUpstream,
    ) -> Result<(), i64> {
        let req_len = self.write_req(|w| {
            upstream.addr.write_wire(w)
                && w.write_u16(upstream.port)
                && w.write_bool(upstream.use_tls)
                && w.write_str16(&upstream.tls_hostname)
        })?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dns_op::SET_UPSTREAM,
            ud,
            DNS_REQ_SLOT_IDX,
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

    /// Registers a `.local` mDNS host/address advertisement.
    pub fn register_mdns<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        hostname: &str,
        addr: DnsAddr,
        ttl_secs: u32,
    ) -> Result<(), i64> {
        let req_len =
            self.write_req(|w| w.write_str16(hostname) && addr.write_wire(w) && w.write_u32(ttl_secs))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            dns_op::REGISTER_MDNS,
            ud,
            DNS_REQ_SLOT_IDX,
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

    /// Queries the universal `SVC_OP_DESCRIBE` self-description payload.
    pub fn describe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, DNS_RESP_SLOT_IDX, out)
    }

    /// Requests clean shutdown of `dns-svc` (Admin-gated).
    pub fn shutdown_service<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: dns_op::SHUTDOWN,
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

// ============================================================================
// Host Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::thread;

    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer};
    use cairn_rt::SystemRing;

    const RING_LEN: usize = 32;
    const SLAB_SLOT_SIZE: u32 = 4096;
    const SLAB_SLOT_COUNT: u32 = 4;
    const SLAB_SLOT: u16 = 5;
    const SLAB_GEN: u16 = 2;

    struct RingBacking {
        prod: Box<ProducerControl>,
        cons: Box<ConsumerControl>,
        sq: Box<[Sqe; RING_LEN]>,
        cq: Box<[Cqe; RING_LEN]>,
    }

    impl RingBacking {
        fn new() -> Self {
            Self {
                prod: Box::new(ProducerControl::new()),
                cons: Box::new(ConsumerControl::new()),
                sq: Box::new([Sqe::default(); RING_LEN]),
                cq: Box::new([Cqe::default(); RING_LEN]),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            let p_ptr = NonNull::from(&mut *self.prod);
            let c_ptr = NonNull::from(&mut *self.cons);
            let sq_ptr = NonNull::new(self.sq.as_mut_ptr()).unwrap();
            let cq_ptr = NonNull::new(self.cq.as_mut_ptr()).unwrap();
            unsafe {
                (
                    RingProducer::new(p_ptr, c_ptr, sq_ptr, RING_LEN as u32, cq_ptr, RING_LEN as u32),
                    RingConsumer::new(p_ptr, c_ptr, sq_ptr, RING_LEN as u32, cq_ptr, RING_LEN as u32),
                )
            }
        }
    }

    #[test]
    fn hosts_override_precedence_and_conf_roundtrip() {
        let conf = "\
# local overrides
127.0.0.1   localhost cairn.local
::1         localhost
10.20.30.40 api.internal.
";
        let entries = parse_hosts_conf(conf).expect("parse hosts conf");
        assert_eq!(entries.len(), 4);
        let formatted = format_hosts_conf(&entries);
        let reparsed = parse_hosts_conf(&formatted).expect("reparse hosts conf");
        assert_eq!(entries, reparsed);

        // Verify resolver config parse/format roundtrip too.
        let dns_conf = "upstream 1.1.1.1 port=853 tls=true sni=cloudflare-dns.com\n";
        let ups = parse_dns_conf(dns_conf).expect("parse dns conf");
        assert_eq!(ups.len(), 1);
        assert!(ups[0].use_tls);
        assert_eq!(ups[0].port, DNS_PORT_DOT);
        assert_eq!(ups[0].tls_hostname, "cloudflare-dns.com");
        assert_eq!(parse_dns_conf(&format_dns_conf(&ups)).unwrap(), ups);

        // Hosts override MUST beat both pre-populated cache and upstream.
        let mut engine = DnsEngine::new();
        engine
            .cache_insert_positive(
                "api.internal",
                DNS_QTYPE_A,
                vec![DnsAddr::V4([99, 99, 99, 99])],
                600,
                1_000,
            )
            .unwrap();
        engine.load_hosts_conf(conf).unwrap();

        let mut upstream_called = false;
        let ans = engine
            .resolve_a("API.INTERNAL.", 2_000, &mut |_, _, _, _| {
                upstream_called = true;
                Ok(UpstreamLookupResult::Answers {
                    addrs: vec![DnsAddr::V4([1, 2, 3, 4])],
                    ttl_secs: 60,
                })
            })
            .expect("hosts override resolve");
        assert!(!upstream_called);
        assert_eq!(ans.ip, [10, 20, 30, 40]);
        assert_eq!(ans.source, DnsSource::Hosts);

        // Removing the override falls back to cache!
        assert_eq!(engine.remove_host("api.internal", Some(4)).unwrap(), 1);
        let cached = engine
            .resolve_a("api.internal", 2_000, &mut |_, _, _, _| {
                upstream_called = true;
                Err(errno::ERR_AGAIN)
            })
            .expect("cached fallback");
        assert!(!upstream_called);
        assert_eq!(cached.ip, [99, 99, 99, 99]);
        assert_eq!(cached.source, DnsSource::Cache);
    }

    #[test]
    fn ttl_cache_hit_clamping_expiration_and_lru_eviction() {
        let mut engine = DnsEngine::with_capacity(2);
        engine
            .set_upstream(DnsUpstream::dot(DnsAddr::V4([1, 1, 1, 1]), "one.one.one.one"))
            .unwrap();

        let t0: u64 = 100 * NS_PER_SEC;
        let mut calls = 0u32;

        // First lookup misses cache, calls DoT upstream, clamps TTL=1s up to min 5s.
        let r1 = engine
            .resolve_a("a.example", t0, &mut |host, qtype, up, is_mdns| {
                calls += 1;
                assert_eq!(host, "a.example");
                assert_eq!(qtype, DNS_QTYPE_A);
                assert!(up.use_tls);
                assert_eq!(up.port, 853);
                assert!(!is_mdns);
                Ok(UpstreamLookupResult::Answers {
                    addrs: vec![DnsAddr::V4([93, 184, 216, 34])],
                    ttl_secs: 1, // clamped to DNS_TTL_MIN_SECS (5s)
                })
            })
            .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(r1.source, DnsSource::Dot);
        assert_eq!(r1.ttl_secs, DNS_TTL_MIN_SECS);

        // Hit at t0 + 2s: remaining TTL = 3s, upstream not called.
        let r2 = engine
            .resolve_a("a.example", t0 + 2 * NS_PER_SEC, &mut |_, _, _, _| {
                calls += 1;
                Err(errno::ERR_AGAIN)
            })
            .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(r2.source, DnsSource::Cache);
        assert_eq!(r2.ttl_secs, 3);

        // At t0 + 5s: entry expired -> re-queries upstream.
        let r3 = engine
            .resolve_a("a.example", t0 + 5 * NS_PER_SEC, &mut |_, _, _, _| {
                calls += 1;
                Ok(UpstreamLookupResult::Answers {
                    addrs: vec![DnsAddr::V4([93, 184, 216, 35])],
                    ttl_secs: 999_999, // clamped to DNS_TTL_MAX_SECS (86400s)
                })
            })
            .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(r3.ip, [93, 184, 216, 35]);
        assert_eq!(r3.ttl_secs, DNS_TTL_MAX_SECS);

        // Fill capacity=2 with b.example, touch a.example so b.example is LRU, insert c.example.
        engine
            .cache_insert_positive("b.example", DNS_QTYPE_A, vec![DnsAddr::V4([2, 2, 2, 2])], 60, t0 + 6 * NS_PER_SEC)
            .unwrap();
        let _ = engine
            .resolve_a("a.example", t0 + 7 * NS_PER_SEC, &mut |_, _, _, _| {
                Err(errno::ERR_AGAIN)
            })
            .unwrap();
        engine
            .cache_insert_positive("c.example", DNS_QTYPE_A, vec![DnsAddr::V4([3, 3, 3, 3])], 60, t0 + 8 * NS_PER_SEC)
            .unwrap();
        let st = engine.stats();
        assert_eq!(st.entries, 2);
        assert_eq!(st.evictions, 1);
        // b.example was evicted; a.example & c.example remain.
        assert!(
            engine
                .resolve_a("b.example", t0 + 9 * NS_PER_SEC, &mut |_, _, _, _| Err(errno::ERR_AGAIN))
                .is_err()
        );
        assert!(
            engine
                .resolve_a("a.example", t0 + 9 * NS_PER_SEC, &mut |_, _, _, _| Err(errno::ERR_AGAIN))
                .is_ok()
        );
    }

    #[test]
    fn nxdomain_negative_cache_30s() {
        let mut engine = DnsEngine::new();
        let t0: u64 = 10 * NS_PER_SEC;
        let mut calls = 0u32;

        // First query gets NXDOMAIN and populates negative cache for 30s.
        let err1 = engine
            .resolve_a("missing.example", t0, &mut |_, _, _, _| {
                calls += 1;
                Ok(UpstreamLookupResult::NxDomain)
            })
            .unwrap_err();
        assert_eq!(err1, errno::ERR_INVAL);
        assert_eq!(calls, 1);

        // Within 30s, negative cache answers without hitting upstream.
        let err2 = engine
            .resolve_a("missing.example", t0 + 29 * NS_PER_SEC, &mut |_, _, _, _| {
                calls += 1;
                Ok(UpstreamLookupResult::Answers {
                    addrs: vec![DnsAddr::V4([8, 8, 8, 8])],
                    ttl_secs: 60,
                })
            })
            .unwrap_err();
        assert_eq!(err2, errno::ERR_INVAL);
        assert_eq!(calls, 1);
        assert_eq!(engine.stats().negative_hits, 1);

        // At t0 + 30s, negative entry expires and upstream is re-queried.
        let ok = engine
            .resolve_a("missing.example", t0 + 30 * NS_PER_SEC, &mut |_, _, _, _| {
                calls += 1;
                Ok(UpstreamLookupResult::Answers {
                    addrs: vec![DnsAddr::V4([8, 8, 8, 8])],
                    ttl_secs: 60,
                })
            })
            .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(ok.ip, [8, 8, 8, 8]);
        assert_eq!(ok.source, DnsSource::Udp);
    }

    #[test]
    fn dot_rfc7858_two_byte_framing_and_rfc1035_roundtrip() {
        let frame = build_dot_query_frame(0xBEEF, "cairn.os", DNS_QTYPE_A).expect("build dot frame");
        assert!(frame.len() > 14);
        let declared_len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
        assert_eq!(declared_len + 2, frame.len());

        // Partial buffer yields ERR_AGAIN.
        assert_eq!(decode_dot_frame(&frame[..1]), Err(errno::ERR_AGAIN));
        assert_eq!(decode_dot_frame(&frame[..frame.len() - 1]), Err(errno::ERR_AGAIN));
        // Zero-length frame is invalid.
        assert_eq!(decode_dot_frame(&[0, 0]), Err(errno::ERR_INVAL));

        // Complete frame decodes cleanly, even with trailing bytes from a second pipelined frame.
        let mut pipelined = frame.clone();
        pipelined.extend_from_slice(&frame);
        let (msg1, consumed1) = decode_dot_frame(&pipelined).expect("decode frame 1");
        assert_eq!(consumed1, frame.len());
        assert_eq!(u16::from_be_bytes([msg1[0], msg1[1]]), 0xBEEF);
        let (msg2, consumed2) = decode_dot_frame(&pipelined[consumed1..]).expect("decode frame 2");
        assert_eq!(consumed2, frame.len());
        assert_eq!(msg1, msg2);

        // Construct an RFC 1035 response with a 0xC0 compression pointer and decode it through DoT framing.
        let mut resp = msg1.to_vec();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT=1
        resp.extend_from_slice(&[0xC0, 0x0C]); // compressed name pointer to QNAME at offset 12
        resp.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&300u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[198, 51, 100, 7]);

        let resp_frame = encode_dot_frame(&resp).unwrap();
        let (raw_resp, _) = decode_dot_frame(&resp_frame).unwrap();
        let parsed = decode_dns_response(raw_resp, Some(0xBEEF)).expect("parse dns resp");
        assert_eq!(parsed.rcode, DNS_RCODE_NOERROR);
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.answers[0].name, "cairn.os");
        assert_eq!(parsed.answers[0].ttl_secs, 300);
        assert_eq!(parsed.answers[0].addr, DnsAddr::V4([198, 51, 100, 7]));
    }

    #[test]
    fn mdns_local_query_response_and_advertisement() {
        assert!(is_mdns_name("printer.local"));
        assert!(is_mdns_name("MY-NAS.LOCAL."));
        assert!(!is_mdns_name("local"));
        assert!(!is_mdns_name(".local"));
        assert!(!is_mdns_name("example.com"));

        // mDNS query must have id=0, RD=0, and QU bit set when unicast_response=true.
        let q = build_mdns_query("cairn-box.local", DNS_QTYPE_A, true).expect("mdns query");
        assert_eq!(u16::from_be_bytes([q[0], q[1]]), 0);
        assert_eq!(u16::from_be_bytes([q[2], q[3]]), 0);
        let qclass = u16::from_be_bytes([q[q.len() - 2], q[q.len() - 1]]);
        assert_eq!(qclass, DNS_QCLASS_IN | MDNS_QU_BIT);

        // Local advertisement + response packet roundtrip.
        let mut engine = DnsEngine::new();
        assert_eq!(
            engine.register_mdns_host("notlocal.org", DnsAddr::V4([10, 0, 0, 1]), 120),
            Err(errno::ERR_INVAL)
        );
        engine
            .register_mdns_host("cairn-box.local", DnsAddr::V4([192, 168, 1, 42]), 120)
            .unwrap();
        engine
            .register_mdns_host(
                "cairn-box.local",
                DnsAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42]),
                120,
            )
            .unwrap();

        let pkts = engine
            .answer_mdns_query("cairn-box.local", DNS_QTYPE_A)
            .unwrap();
        assert_eq!(pkts.len(), 1);
        let parsed = parse_mdns_response(&pkts[0]).expect("parse mdns response");
        assert_eq!(parsed.id, 0);
        assert!(parsed.authoritative);
        assert_eq!(parsed.answers.len(), 1);
        assert!(parsed.answers[0].cache_flush);
        assert_eq!(parsed.answers[0].name, "cairn-box.local");
        assert_eq!(parsed.answers[0].addr, DnsAddr::V4([192, 168, 1, 42]));

        // Resolving `.local` hits local advertisement table with DnsSource::Mdns.
        let dual = engine
            .resolve_dual("cairn-box.local", 1_000, &mut |_, _, _, _| Err(errno::ERR_AGAIN))
            .expect("mdns dual resolve");
        assert_eq!(dual.len(), 2);
        assert!(dual.iter().all(|a| a.source == DnsSource::Mdns));
    }

    #[test]
    fn loopback_spsc_client_and_admin_gating() {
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
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId::INVALID, 1);
            let mut engine = DnsEngine::new();
            engine.seed_default_hosts();
            let now_ns = 50 * NS_PER_SEC;

            loop {
                let (batch, n) =
                    server.poll_batch::<4>(|op| op == dns_op::SHUTDOWN, DnsEngine::prepare_sqe);
                let mut stop = false;
                for &(sqe, err) in &batch[..n] {
                    let action = engine.handle_sqe(
                        &mut server,
                        &sqe,
                        err,
                        true,
                        now_ns,
                        &mut |host, qtype, _up, _is_mdns| match (host, qtype) {
                            ("dual.cairn.test", DNS_QTYPE_A) => Ok(UpstreamLookupResult::Answers {
                                addrs: vec![DnsAddr::V4([203, 0, 113, 10])],
                                ttl_secs: 120,
                            }),
                            ("dual.cairn.test", DNS_QTYPE_AAAA) => {
                                Ok(UpstreamLookupResult::Answers {
                                    addrs: vec![DnsAddr::V6([
                                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                        0x10,
                                    ])],
                                    ttl_secs: 120,
                                })
                            }
                            _ => Ok(UpstreamLookupResult::NxDomain),
                        },
                    );
                    let cqe = match action {
                        ServerAction::Reply(c) => c,
                        ServerAction::Shutdown(c) => {
                            stop = true;
                            c
                        }
                    };
                    server.push_cqe_retry(cqe);
                }
                if n > 0 {
                    server.commit_and_notify(&mut srv_sys);
                } else {
                    thread::yield_now();
                }
                if stop {
                    break;
                }
            }
        });

        let mut client = DnsServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        // Configure DoT upstream.
        client
            .set_upstream(
                &mut client_sys,
                &DnsUpstream::dot(DnsAddr::V4([9, 9, 9, 9]), "dns.quad9.net"),
            )
            .expect("set dot upstream");

        // Hosts add / list / resolve / remove.
        client
            .add_host(&mut client_sys, "db.local.net", DnsAddr::V4([10, 0, 0, 5]))
            .expect("add host");
        let hosts = client.list_hosts(&mut client_sys).expect("list hosts");
        assert!(hosts.iter().any(|h| h.hostname == "db.local.net"));
        let r_host = client.resolve_a(&mut client_sys, "db.local.net").unwrap();
        assert_eq!(r_host.ip, [10, 0, 0, 5]);
        assert_eq!(r_host.source, DnsSource::Hosts);
        assert_eq!(
            client
                .remove_host(&mut client_sys, "db.local.net", Some(4))
                .unwrap(),
            1
        );

        // Dual resolve via DoT upstream, then cache hit.
        let dual = client
            .resolve_dual(&mut client_sys, "dual.cairn.test")
            .expect("resolve dual");
        assert_eq!(dual.len(), 2);
        assert!(dual.iter().all(|a| a.source == DnsSource::Dot));

        let v6 = client
            .resolve_aaaa(&mut client_sys, "dual.cairn.test")
            .expect("cached aaaa");
        assert_eq!(v6.source, DnsSource::Cache);
        assert_eq!(v6.ip[15], 0x10);

        // Manual cache insert & flush.
        client
            .cache_insert(
                &mut client_sys,
                "injected.test",
                DNS_QTYPE_A,
                false,
                60,
                DnsSource::Cache,
                &[DnsAddr::V4([192, 0, 2, 9])],
            )
            .expect("cache insert");
        let inj = client.resolve_a(&mut client_sys, "injected.test").unwrap();
        assert_eq!(inj.ip, [192, 0, 2, 9]);

        // mDNS registration and resolve.
        client
            .register_mdns(
                &mut client_sys,
                "devboard.local",
                DnsAddr::V4([192, 168, 50, 7]),
                120,
            )
            .expect("register mdns");
        let mdns = client.resolve_a(&mut client_sys, "devboard.local").unwrap();
        assert_eq!(mdns.ip, [192, 168, 50, 7]);
        assert_eq!(mdns.source, DnsSource::Mdns);

        let stats = client.cache_stats(&mut client_sys).expect("cache stats");
        assert!(stats.hits >= 2);
        assert!(stats.entries >= 3);
        assert_eq!(stats.mdns_records, 1);

        let flushed = client.cache_flush(&mut client_sys).expect("cache flush");
        assert!(flushed >= 3);
        assert_eq!(client.cache_stats(&mut client_sys).unwrap().entries, 0);

        // Universal SVC_OP_DESCRIBE.
        let mut desc_buf = [0u8; 512];
        let dlen = client
            .describe(&mut client_sys, &mut desc_buf)
            .expect("describe");
        let desc = core::str::from_utf8(&desc_buf[..dlen]).unwrap();
        assert!(desc.contains("dns-svc"));
        assert!(desc.contains(DNS_SVC_PROTOCOL));
        assert!(desc.contains("DoT"));

        client.shutdown_service(&mut client_sys).expect("shutdown");
        server_thread.join().expect("dns server thread panicked");
    }

    #[test]
    fn non_admin_mutations_rejected() {
        let mut engine = DnsEngine::new();
        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr();
        let mut peer_backing = RingBacking::new();
        let (_prod, cons) = peer_backing.split();
        let srv_slab = unsafe {
            SlabView::new(slab_base, SLAB_SLOT, SLAB_GEN, SLAB_SLOT_SIZE, SLAB_SLOT_COUNT)
        };
        let mut server = RpcServer::new(cons, srv_slab, CapId::INVALID, 1);

        for op in [
            dns_op::CACHE_FLUSH,
            dns_op::SHUTDOWN,
        ] {
            let sqe = Sqe {
                opcode: op,
                user_data: 1,
                ..Sqe::default()
            };
            let act = engine.handle_sqe(&mut server, &sqe, errno::OK, false, 0, &mut |_, _, _, _| {
                Err(errno::ERR_AGAIN)
            });
            match act {
                ServerAction::Reply(cqe) => assert_eq!(cqe.result, errno::ERR_PERM),
                ServerAction::Shutdown(_) => panic!("non-admin must not shutdown"),
            }
        }
    }
}
