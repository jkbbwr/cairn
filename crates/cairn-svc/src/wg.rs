//! Out-of-process isolated WireGuard Tunnel Service protocol (`wg-svc`, protocol
//! `cairn.wg.v1`), pure `#![no_std]` [`WgServiceEngine`], [`WgServiceClient`] over
//! [`RpcClient`], and RFC 4648 base64 helpers for 32-byte Curve25519 keys.
//!
//! Security & isolation properties:
//! - **Private key containment**: By default (`wg_op::GEN_KEY` with flags `0`), `wg-svc`
//!   generates a clamped X25519 keypair from Ring-0 CSPRNG (`OP_RANDOM`), installs the
//!   private key inside its isolated `VSpace`, and returns only the 32-byte public key.
//!   Private keys are only exported when explicitly requested via
//!   [`WG_GEN_KEY_FLAG_EXPORT_SECRET`] (e.g. standalone `wg genkey`).
//! - **Admin-gated control plane**: `SET_INTERFACE`, `ADD_PEER`, `REMOVE_PEER`,
//!   interface-installing `GEN_KEY`, and `SHUTDOWN` require `is_admin == true` (`ERR_PERM`
//!   otherwise).
//! - **Volatile zeroization**: All static private keys, PSKs, ephemeral DH secrets, and
//!   transport session keys are scrubbed on `Drop`, peer removal, key rotation, and
//!   `SHUTDOWN`.
//! - **Pure `#![no_std]` sans-I/O engine**: Wraps [`cairn_net::wireguard::WgInterface`]
//!   (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, RFC 6479 2048-bit anti-replay window,
//!   longest-prefix dual-stack IPv4/IPv6 cryptokey routing).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, errno};
use cairn_crypto::{x25519_public_key, zeroize_bytes};
use cairn_net::proto::IpAddr;
use cairn_net::wireguard::{
    EncapsulatedPacket, MSG_HANDSHAKE_INITIATION, PeerConfig, PeerStats, Tai64n, WgEndpoint,
    WgError, WgEvent, WgInterface, WgTimerAction,
};
use cairn_rt::{InflightSlotSet, SlabView, UserBootstrap};

use crate::rpc::{DEFAULT_DESCRIBE_MAX_LEN, RpcClient, RpcServer, ServerAction, SysRingOps};
use crate::wire::{TextWriter, WireReader, WireWriter};

/// Wire protocol identifier advertised by `wg-svc` in `broker-svc` and `SVC_OP_DESCRIBE`.
pub const WG_SVC_PROTOCOL: &str = "cairn.wg.v1";

/// Completion marker emitted via `OP_NOP` by `wg-svc` upon clean shutdown after scrubbing
/// all key material.
pub const WG_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0029;

/// Default shared `BufferSlab` slot used for outbound client RPC requests.
pub const WG_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot used for inbound server RPC responses.
pub const WG_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Default WireGuard UDP listening port (`51820`).
pub const WG_DEFAULT_LISTEN_PORT: u16 = 51820;

/// Maximum `AllowedIPs` CIDR prefixes accepted per peer in a single `ADD_PEER` RPC.
pub const WG_MAX_ALLOWED_IPS_PER_PEER: usize = 64;

/// Exact UTF-8 byte length of a base64-encoded 32-byte WireGuard key (44 ASCII chars).
pub const WG_BASE64_KEY_LEN: usize = 44;

/// Flag for [`wg_op::GEN_KEY`] (`args[0]`): generate a standalone clamped X25519 keypair
/// and return both public and private keys without mutating the active interface.
///
/// When unset (`0`), `GEN_KEY` is Admin-gated, installs the new private key directly into
/// `wg-svc`'s isolated interface, and returns ONLY the 32-byte public key.
pub const WG_GEN_KEY_FLAG_EXPORT_SECRET: u64 = 1 << 0;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values on the client `SystemRing`.
const SYS_DOORBELL_UD_TAG: u64 = 0x5747_0000_0000_0000;

/// Nanoseconds per second.
const NS_PER_SEC: u64 = 1_000_000_000;

/// Wire opcodes for Cairn's isolated WireGuard Tunnel Service (`cairn.wg.v1`).
pub mod wg_op {
    /// Generate a fresh clamped X25519 keypair via Ring-0/caller CSPRNG.
    /// - Request (`slot 1`, `len = max_resp_bytes`): `args[0]` = flags
    ///   (`0` = Admin-gated install inside `wg-svc` returning pubkey only;
    ///    `WG_GEN_KEY_FLAG_EXPORT_SECRET` = standalone keygen returning pubkey + privkey).
    /// - Response (`slot 1`): `[has_secret: bool][pubkey: 32][privkey: 32 (if has_secret)]`.
    pub const GEN_KEY: u16 = 1;

    /// Admin-gated local interface configuration (optional private key, listen port,
    /// optional local IPv4 CIDR, optional local IPv6 CIDR).
    /// - Request (`slot 0`): `[has_privkey: bool][privkey: 32?][listen_port: u16]`
    ///   `[has_v4: bool][v4: 4, prefix: u8?][has_v6: bool][v6: 16, prefix: u8?]`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const SET_INTERFACE: u16 = 2;

    /// Admin-gated peer addition or replacement.
    /// - Request (`slot 0`): `[pubkey: 32][has_psk: bool][psk: 32?][has_ep: bool][ep?]`
    ///   `[keepalive_secs: u16][allowed_count: u16]([family: u8][ip: 4|16][prefix: u8])*`.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const ADD_PEER: u16 = 3;

    /// Admin-gated peer removal by 32-byte static public key.
    /// - Request (`slot 0`): `[pubkey: 32]`.
    /// - Response: `Cqe::simple(ud, removed (0 or 1), 0)`.
    pub const REMOVE_PEER: u16 = 4;

    /// Query interface public key, listen port, local tunnel IPs, and per-peer stats.
    /// - Request (`slot 1`): `len = max_resp_bytes`.
    /// - Response (`slot 1`): encoded [`WgInterfaceStatus`](super::WgInterfaceStatus).
    pub const GET_STATUS: u16 = 5;

    /// Build a 148-byte Type 1 `HandshakeInitiation` datagram for `peer_pubkey`.
    /// - Request (`slot 0`): `[peer_pubkey: 32]`, `args[0] = max_resp_bytes`.
    /// - Response (`slot 1`): `[has_ep: bool][ep?][datagram: bytes16]`.
    pub const INITIATE_HANDSHAKE: u16 = 6;

    /// Route and encrypt a plaintext IPv4/IPv6 packet into a Type 4 WireGuard datagram.
    /// - Request (`slot 0`): `[ip_packet: bytes16]`, `args[0] = max_resp_bytes`.
    /// - Response (`slot 1`): `[peer_pubkey: 32][has_ep: bool][ep?][needs_rekey: bool][datagram: bytes16]`.
    pub const ENCAPSULATE: u16 = 7;

    /// Process an inbound WireGuard UDP datagram (Type 1, 2, 3, or 4).
    /// - Request (`slot 0`): `[has_src_ep: bool][src_ep?][datagram: bytes16]`,
    ///   `args[0] = max_resp_bytes`.
    /// - Response (`slot 1`): encoded [`WgReceiveResult`](super::WgReceiveResult).
    pub const RECEIVE_DATAGRAM: u16 = 8;

    /// Evaluate periodic keepalive, rekey, and session expiry timers.
    /// - Request (`slot 1`): `len = max_resp_bytes`, `args[0] = optional override_now_ns (0 = clock)`.
    /// - Response (`slot 1`): `[count: u16]([kind: u8][peer_pubkey: 32][has_ep: bool][ep?][datagram: bytes16])*`.
    pub const POLL_TIMERS: u16 = 9;

    /// Admin-gated clean daemon shutdown (scrubs all keys and parks).
    /// - Request: no slab payload.
    /// - Response: `Cqe::simple(ud, OK, 0)`.
    pub const SHUTDOWN: u16 = 10;

    /// Universal service self-description (`0xFFFF`).
    pub const DESCRIBE: u16 = crate::SVC_OP_DESCRIBE;
}

// ============================================================================
// WireGuard Key Clamping & RFC 4648 Base64 Codecs
// ============================================================================

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Clamps a 32-byte random buffer into a canonical Curve25519 private key (RFC 7748 §5).
#[inline]
pub fn clamp_x25519_private_key(key: &mut [u8; 32]) {
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
}

/// Encodes a 32-byte WireGuard key (public, private, or PSK) into its exact 44-byte
/// standard RFC 4648 base64 representation (`43` base64 digits + `'='`).
pub fn wg_base64_encode_32(key: &[u8; 32]) -> [u8; WG_BASE64_KEY_LEN] {
    let mut out = [b'='; WG_BASE64_KEY_LEN];
    let mut oi = 0usize;
    let mut i = 0usize;
    while i < 30 {
        let b0 = key[i] as u32;
        let b1 = key[i + 1] as u32;
        let b2 = key[i + 2] as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out[oi] = B64_ALPHABET[((triple >> 18) & 0x3F) as usize];
        out[oi + 1] = B64_ALPHABET[((triple >> 12) & 0x3F) as usize];
        out[oi + 2] = B64_ALPHABET[((triple >> 6) & 0x3F) as usize];
        out[oi + 3] = B64_ALPHABET[(triple & 0x3F) as usize];
        i += 3;
        oi += 4;
    }
    // Final 2 bytes (bytes 30..32) -> 3 base64 digits + '='
    let b0 = key[30] as u32;
    let b1 = key[31] as u32;
    let pair = (b0 << 16) | (b1 << 8);
    out[40] = B64_ALPHABET[((pair >> 18) & 0x3F) as usize];
    out[41] = B64_ALPHABET[((pair >> 12) & 0x3F) as usize];
    out[42] = B64_ALPHABET[((pair >> 6) & 0x3F) as usize];
    out[43] = b'=';
    out
}

/// Encodes a 32-byte WireGuard key into a newly allocated 44-character base64 [`String`].
pub fn wg_base64_encode_string(key: &[u8; 32]) -> String {
    let raw = wg_base64_encode_32(key);
    // SAFETY: `B64_ALPHABET` and `b'='` are strictly ASCII / valid UTF-8.
    String::from(core::str::from_utf8(&raw).unwrap_or(""))
}

#[inline]
const fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decodes a 44-character standard RFC 4648 base64 WireGuard key into 32 bytes.
///
/// Trims leading/trailing ASCII whitespace and rejects non-canonical trailing pad bits.
pub fn wg_base64_decode_32(input: &str) -> Option<[u8; 32]> {
    let s = input.trim().as_bytes();
    if s.len() != WG_BASE64_KEY_LEN || s[43] != b'=' {
        return None;
    }
    let mut out = [0u8; 32];
    let mut oi = 0usize;
    let mut i = 0usize;
    while i < 40 {
        let v0 = b64_val(s[i])? as u32;
        let v1 = b64_val(s[i + 1])? as u32;
        let v2 = b64_val(s[i + 2])? as u32;
        let v3 = b64_val(s[i + 3])? as u32;
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out[oi] = ((triple >> 16) & 0xFF) as u8;
        out[oi + 1] = ((triple >> 8) & 0xFF) as u8;
        out[oi + 2] = (triple & 0xFF) as u8;
        i += 4;
        oi += 3;
    }
    let v0 = b64_val(s[40])? as u32;
    let v1 = b64_val(s[41])? as u32;
    let v2 = b64_val(s[42])? as u32;
    // Canonical RFC 4648 §3.5: bottom 2 bits of the final 6-bit digit must be zero.
    if (v2 & 0x03) != 0 {
        return None;
    }
    let pair = (v0 << 18) | (v1 << 12) | (v2 << 6);
    out[30] = ((pair >> 16) & 0xFF) as u8;
    out[31] = ((pair >> 8) & 0xFF) as u8;
    Some(out)
}

// ============================================================================
// Error Mapping & Protocol Data Structures
// ============================================================================

/// Maps a [`WgError`] from `cairn_net::wireguard` into a Cairn ABI `errno::*` code.
#[inline]
pub const fn wg_error_to_errno(err: WgError) -> i64 {
    match err {
        WgError::InvalidMessageLength
        | WgError::InvalidMessageType
        | WgError::MalformedIpPacket
        | WgError::InvalidPrefixLen
        | WgError::LowOrderPoint => errno::ERR_INVAL,
        WgError::InvalidMac1
        | WgError::InvalidMac2
        | WgError::DecryptionFailed
        | WgError::UnknownPeer
        | WgError::AllowedIpMismatch
        | WgError::ReplayedTimestamp
        | WgError::ReplayedCounter => errno::ERR_PERM,
        WgError::UnknownSession | WgError::NoActiveSession | WgError::NoRoute => errno::ERR_AGAIN,
        WgError::SessionExpired => errno::ERR_TIMEOUT,
        WgError::TooManyPeers => errno::ERR_QUOTA,
    }
}

/// Result of [`wg_op::GEN_KEY`].
///
/// `privkey` is `None` unless the caller explicitly passed [`WG_GEN_KEY_FLAG_EXPORT_SECRET`].
/// Any exported `privkey` is volatile-zeroized automatically on `Drop`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgGeneratedKey {
    pub pubkey: [u8; 32],
    pub privkey: Option<[u8; 32]>,
}

impl Drop for WgGeneratedKey {
    fn drop(&mut self) {
        if let Some(ref mut sk) = self.privkey {
            zeroize_bytes(sk);
        }
    }
}

/// Configuration update passed to [`wg_op::SET_INTERFACE`].
///
/// Any `private_key` buffer is volatile-zeroized automatically on `Drop`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgInterfaceConfig {
    /// Optional 32-byte Curve25519 private key. When `None`, preserves the existing
    /// key installed inside `wg-svc` (useful for updating listen port or local IPs).
    pub private_key: Option<[u8; 32]>,
    /// UDP listening port (e.g. `51820`).
    pub listen_port: u16,
    /// Optional local tunnel IPv4 CIDR `(addr, prefix_len)`.
    pub local_ipv4: Option<([u8; 4], u8)>,
    /// Optional local tunnel IPv6 CIDR `(addr, prefix_len)`.
    pub local_ipv6: Option<([u8; 16], u8)>,
}

impl Drop for WgInterfaceConfig {
    fn drop(&mut self) {
        if let Some(ref mut sk) = self.private_key {
            zeroize_bytes(sk);
        }
    }
}

/// Observable per-peer status returned by [`wg_op::GET_STATUS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgPeerStatus {
    pub pubkey: [u8; 32],
    pub endpoint: Option<WgEndpoint>,
    pub allowed_ips: Vec<(IpAddr, u8)>,
    pub persistent_keepalive_secs: u16,
    pub latest_handshake_secs: Option<u64>,
    pub last_handshake_age_secs: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub has_active_session: bool,
}

impl WgPeerStatus {
    fn from_stats(s: PeerStats, now_secs: u64) -> Self {
        let last_handshake_age_secs = s
            .latest_handshake_secs
            .map(|hs| now_secs.saturating_sub(hs));
        Self {
            pubkey: s.pubkey,
            endpoint: s.endpoint,
            allowed_ips: s.allowed_ips,
            persistent_keepalive_secs: s.persistent_keepalive_secs,
            latest_handshake_secs: s.latest_handshake_secs,
            last_handshake_age_secs,
            tx_bytes: s.tx_bytes,
            rx_bytes: s.rx_bytes,
            has_active_session: s.has_active_session,
        }
    }
}

/// Observable interface and peer status snapshot returned by [`wg_op::GET_STATUS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgInterfaceStatus {
    pub configured: bool,
    pub pubkey: [u8; 32],
    pub listen_port: u16,
    pub local_ipv4: Option<([u8; 4], u8)>,
    pub local_ipv6: Option<([u8; 16], u8)>,
    pub now_secs: u64,
    pub peers: Vec<WgPeerStatus>,
}

/// Outbound Type 1 Handshake Initiation returned by [`wg_op::INITIATE_HANDSHAKE`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgHandshakeInit {
    pub endpoint: Option<WgEndpoint>,
    pub datagram: Vec<u8>,
}

/// Decoded result of [`wg_op::RECEIVE_DATAGRAM`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WgReceiveResult {
    /// Valid Type 1 initiation received; transmit `response` (92B Type 2) to `endpoint`.
    HandshakeResponse {
        peer_pubkey: [u8; 32],
        endpoint: Option<WgEndpoint>,
        response: Vec<u8>,
    },
    /// Valid Type 2 response received; transport session is now active.
    HandshakeComplete { peer_pubkey: [u8; 32] },
    /// Valid Type 3 cookie reply processed.
    CookieUpdated { peer_pubkey: [u8; 32] },
    /// Authenticated Type 4 transport packet decrypted and reverse-path verified.
    Packet {
        peer_pubkey: [u8; 32],
        ip_packet: Vec<u8>,
    },
    /// Authenticated empty Type 4 keepalive packet received.
    Keepalive { peer_pubkey: [u8; 32] },
}

/// Kind of timer maintenance action emitted by [`wg_op::POLL_TIMERS`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WgTimerKind {
    SendKeepalive = 1,
    InitiateRekey = 2,
}

impl WgTimerKind {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::SendKeepalive),
            2 => Some(Self::InitiateRekey),
            _ => None,
        }
    }
}

/// Ready-to-transmit maintenance datagram emitted by [`wg_op::POLL_TIMERS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgTimerEvent {
    pub kind: WgTimerKind,
    pub peer_pubkey: [u8; 32],
    pub endpoint: Option<WgEndpoint>,
    pub datagram: Vec<u8>,
}

// ============================================================================
// Wire Encoding Helpers (IpAddr, WgEndpoint, Key32, Status, Events)
// ============================================================================

fn write_key32(w: &mut WireWriter<'_>, key: &[u8; 32]) -> bool {
    for &b in key {
        if !w.write_u8(b) {
            return false;
        }
    }
    true
}

fn read_key32(r: &mut WireReader<'_>) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    for b in &mut out {
        *b = r.read_u8()?;
    }
    Some(out)
}

fn write_ip_addr(w: &mut WireWriter<'_>, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(b) => {
            if !w.write_u8(4) {
                return false;
            }
            for oct in b {
                if !w.write_u8(oct) {
                    return false;
                }
            }
            true
        }
        IpAddr::V6(b) => {
            if !w.write_u8(6) {
                return false;
            }
            for oct in b {
                if !w.write_u8(oct) {
                    return false;
                }
            }
            true
        }
    }
}

fn read_ip_addr(r: &mut WireReader<'_>) -> Option<IpAddr> {
    match r.read_u8()? {
        4 => {
            let mut b = [0u8; 4];
            for oct in &mut b {
                *oct = r.read_u8()?;
            }
            Some(IpAddr::V4(b))
        }
        6 => {
            let mut b = [0u8; 16];
            for oct in &mut b {
                *oct = r.read_u8()?;
            }
            Some(IpAddr::V6(b))
        }
        _ => None,
    }
}

fn write_opt_endpoint(w: &mut WireWriter<'_>, ep: Option<WgEndpoint>) -> bool {
    match ep {
        None => w.write_bool(false),
        Some(e) => w.write_bool(true) && write_ip_addr(w, e.ip) && w.write_u16(e.port),
    }
}

fn read_opt_endpoint(r: &mut WireReader<'_>) -> Option<Option<WgEndpoint>> {
    if !r.read_bool()? {
        return Some(None);
    }
    let ip = read_ip_addr(r)?;
    let port = r.read_u16()?;
    Some(Some(WgEndpoint::new(ip, port)))
}

fn write_opt_u64(w: &mut WireWriter<'_>, v: Option<u64>) -> bool {
    match v {
        None => w.write_bool(false),
        Some(n) => w.write_bool(true) && w.write_u64(n),
    }
}

fn read_opt_u64(r: &mut WireReader<'_>) -> Option<Option<u64>> {
    if !r.read_bool()? {
        return Some(None);
    }
    Some(Some(r.read_u64()?))
}

fn write_opt_v4_cidr(w: &mut WireWriter<'_>, cidr: Option<([u8; 4], u8)>) -> bool {
    match cidr {
        None => w.write_bool(false),
        Some((ip, pfx)) => {
            if !w.write_bool(true) {
                return false;
            }
            for b in ip {
                if !w.write_u8(b) {
                    return false;
                }
            }
            w.write_u8(pfx)
        }
    }
}

fn read_opt_v4_cidr(r: &mut WireReader<'_>) -> Option<Option<([u8; 4], u8)>> {
    if !r.read_bool()? {
        return Some(None);
    }
    let mut ip = [0u8; 4];
    for b in &mut ip {
        *b = r.read_u8()?;
    }
    let pfx = r.read_u8()?;
    Some(Some((ip, pfx)))
}

fn write_opt_v6_cidr(w: &mut WireWriter<'_>, cidr: Option<([u8; 16], u8)>) -> bool {
    match cidr {
        None => w.write_bool(false),
        Some((ip, pfx)) => {
            if !w.write_bool(true) {
                return false;
            }
            for b in ip {
                if !w.write_u8(b) {
                    return false;
                }
            }
            w.write_u8(pfx)
        }
    }
}

fn read_opt_v6_cidr(r: &mut WireReader<'_>) -> Option<Option<([u8; 16], u8)>> {
    if !r.read_bool()? {
        return Some(None);
    }
    let mut ip = [0u8; 16];
    for b in &mut ip {
        *b = r.read_u8()?;
    }
    let pfx = r.read_u8()?;
    Some(Some((ip, pfx)))
}

fn write_status(w: &mut WireWriter<'_>, st: &WgInterfaceStatus) -> bool {
    let Ok(peer_count) = u16::try_from(st.peers.len()) else {
        return false;
    };
    if !w.write_bool(st.configured)
        || !write_key32(w, &st.pubkey)
        || !w.write_u16(st.listen_port)
        || !write_opt_v4_cidr(w, st.local_ipv4)
        || !write_opt_v6_cidr(w, st.local_ipv6)
        || !w.write_u64(st.now_secs)
        || !w.write_u16(peer_count)
    {
        return false;
    }
    for p in &st.peers {
        let Ok(aip_count) = u16::try_from(p.allowed_ips.len()) else {
            return false;
        };
        if !write_key32(w, &p.pubkey)
            || !write_opt_endpoint(w, p.endpoint)
            || !w.write_u16(p.persistent_keepalive_secs)
            || !write_opt_u64(w, p.latest_handshake_secs)
            || !write_opt_u64(w, p.last_handshake_age_secs)
            || !w.write_u64(p.tx_bytes)
            || !w.write_u64(p.rx_bytes)
            || !w.write_bool(p.has_active_session)
            || !w.write_u16(aip_count)
        {
            return false;
        }
        for &(ip, pfx) in &p.allowed_ips {
            if !write_ip_addr(w, ip) || !w.write_u8(pfx) {
                return false;
            }
        }
    }
    true
}

fn read_status(r: &mut WireReader<'_>) -> Option<WgInterfaceStatus> {
    let configured = r.read_bool()?;
    let pubkey = read_key32(r)?;
    let listen_port = r.read_u16()?;
    let local_ipv4 = read_opt_v4_cidr(r)?;
    let local_ipv6 = read_opt_v6_cidr(r)?;
    let now_secs = r.read_u64()?;
    let peer_count = r.read_u16()? as usize;
    let mut peers = Vec::with_capacity(peer_count);
    for _ in 0..peer_count {
        let peer_pub = read_key32(r)?;
        let endpoint = read_opt_endpoint(r)?;
        let persistent_keepalive_secs = r.read_u16()?;
        let latest_handshake_secs = read_opt_u64(r)?;
        let last_handshake_age_secs = read_opt_u64(r)?;
        let tx_bytes = r.read_u64()?;
        let rx_bytes = r.read_u64()?;
        let has_active_session = r.read_bool()?;
        let aip_count = r.read_u16()? as usize;
        if aip_count > WG_MAX_ALLOWED_IPS_PER_PEER {
            return None;
        }
        let mut allowed_ips = Vec::with_capacity(aip_count);
        for _ in 0..aip_count {
            let ip = read_ip_addr(r)?;
            let pfx = r.read_u8()?;
            allowed_ips.push((ip, pfx));
        }
        peers.push(WgPeerStatus {
            pubkey: peer_pub,
            endpoint,
            allowed_ips,
            persistent_keepalive_secs,
            latest_handshake_secs,
            last_handshake_age_secs,
            tx_bytes,
            rx_bytes,
            has_active_session,
        });
    }
    Some(WgInterfaceStatus {
        configured,
        pubkey,
        listen_port,
        local_ipv4,
        local_ipv6,
        now_secs,
        peers,
    })
}

fn write_receive_result(w: &mut WireWriter<'_>, ev: &WgReceiveResult) -> bool {
    match ev {
        WgReceiveResult::HandshakeResponse {
            peer_pubkey,
            endpoint,
            response,
        } => {
            w.write_u8(1)
                && write_key32(w, peer_pubkey)
                && write_opt_endpoint(w, *endpoint)
                && w.write_bytes16(response)
        }
        WgReceiveResult::HandshakeComplete { peer_pubkey } => {
            w.write_u8(2) && write_key32(w, peer_pubkey)
        }
        WgReceiveResult::CookieUpdated { peer_pubkey } => {
            w.write_u8(3) && write_key32(w, peer_pubkey)
        }
        WgReceiveResult::Packet {
            peer_pubkey,
            ip_packet,
        } => w.write_u8(4) && write_key32(w, peer_pubkey) && w.write_bytes16(ip_packet),
        WgReceiveResult::Keepalive { peer_pubkey } => w.write_u8(5) && write_key32(w, peer_pubkey),
    }
}

fn read_receive_result(r: &mut WireReader<'_>) -> Option<WgReceiveResult> {
    match r.read_u8()? {
        1 => {
            let peer_pubkey = read_key32(r)?;
            let endpoint = read_opt_endpoint(r)?;
            let response = r.read_bytes16()?.to_vec();
            Some(WgReceiveResult::HandshakeResponse {
                peer_pubkey,
                endpoint,
                response,
            })
        }
        2 => Some(WgReceiveResult::HandshakeComplete {
            peer_pubkey: read_key32(r)?,
        }),
        3 => Some(WgReceiveResult::CookieUpdated {
            peer_pubkey: read_key32(r)?,
        }),
        4 => {
            let peer_pubkey = read_key32(r)?;
            let ip_packet = r.read_bytes16()?.to_vec();
            Some(WgReceiveResult::Packet {
                peer_pubkey,
                ip_packet,
            })
        }
        5 => Some(WgReceiveResult::Keepalive {
            peer_pubkey: read_key32(r)?,
        }),
        _ => None,
    }
}

fn read_req_copy(slab: &SlabView, sqe: &Sqe) -> Result<Vec<u8>, i64> {
    let slice = slab
        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
        .ok_or(errno::ERR_INVAL)?;
    Ok(slice.to_vec())
}

fn write_resp_slot<F>(
    slab: &mut SlabView,
    sqe: &Sqe,
    resp_slot: u32,
    max_len: u32,
    encode: F,
) -> Cqe
where
    F: FnOnce(&mut WireWriter<'_>) -> bool,
{
    let cap = max_len.min(slab.slot_size());
    let Some(dst) = slab.slot_slice_mut(resp_slot, DEFAULT_IO_SLAB_OFFSET, cap) else {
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
// Pure `#![no_std]` WireGuard Service Engine (`WgServiceEngine`)
// ============================================================================

/// Pure `#![no_std]` state machine backing Cairn's isolated `wg-svc` daemon (`cairn.wg.v1`).
///
/// Wraps [`WgInterface`] with interface metadata (`listen_port`, `local_ipv4`, `local_ipv6`),
/// strictly monotonic TAI64N timestamp generation, peer configuration preservation on key
/// rotation, and SPSC RPC dispatch.
pub struct WgServiceEngine {
    iface: Option<WgInterface>,
    listen_port: u16,
    local_ipv4: Option<([u8; 4], u8)>,
    local_ipv6: Option<([u8; 16], u8)>,
    /// Retained peer configs (including PSKs) so key rotation / `GEN_KEY` preserves peers.
    peer_configs: Vec<PeerConfig>,
    /// Last monotonic nanosecond value used for TAI64N handshake timestamps (ensures strict monotonicity).
    last_tai64n_ns: u64,
    /// Optional Unix epoch base offset added to monotonic timestamps for TAI64N encoding.
    tai64n_unix_base_secs: u64,
}

impl Default for WgServiceEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WgServiceEngine {
    /// Creates an unconfigured [`WgServiceEngine`] defaulting to UDP port `51820`.
    pub fn new() -> Self {
        Self {
            iface: None,
            listen_port: WG_DEFAULT_LISTEN_PORT,
            local_ipv4: None,
            local_ipv6: None,
            peer_configs: Vec::new(),
            last_tai64n_ns: 0,
            // Default base timestamp (2025-01-01T00:00:00Z) so TAI64N values are realistic
            // even before an NTP sync, while remaining strictly monotonic.
            tai64n_unix_base_secs: 1_735_689_600,
        }
    }

    /// Returns `true` if a local WireGuard static private key is installed.
    #[inline]
    pub fn is_configured(&self) -> bool {
        self.iface.is_some()
    }

    /// Returns the active local 32-byte Curve25519 public key, if configured.
    #[inline]
    pub fn public_key(&self) -> Option<[u8; 32]> {
        self.iface.as_ref().map(WgInterface::public_key)
    }

    /// Returns the configured UDP listen port.
    #[inline]
    pub const fn listen_port(&self) -> u16 {
        self.listen_port
    }

    /// Scrubs and drops the active [`WgInterface`] and all retained peer PSKs.
    pub fn zeroize_all(&mut self) {
        self.iface = None;
        self.peer_configs.clear();
    }

    /// Produces a strictly increasing 12-byte TAI64N timestamp from monotonic `now_ns`.
    fn next_tai64n(&mut self, now_ns: u64) -> Tai64n {
        let effective_ns = if now_ns > self.last_tai64n_ns {
            now_ns
        } else {
            self.last_tai64n_ns.saturating_add(1)
        };
        self.last_tai64n_ns = effective_ns;
        let unix_secs = self
            .tai64n_unix_base_secs
            .saturating_add(effective_ns / NS_PER_SEC);
        let nanos = (effective_ns % NS_PER_SEC) as u32;
        Tai64n::from_unix(unix_secs, nanos)
    }

    /// Installs a new private key into `WgInterface`, re-attaching any configured peers
    /// (freshly without stale transport sessions).
    fn install_private_key(&mut self, mut private_key: [u8; 32]) {
        clamp_x25519_private_key(&mut private_key);
        let mut new_iface = WgInterface::new(private_key);
        zeroize_bytes(&mut private_key);
        for cfg in &self.peer_configs {
            let _ = new_iface.add_peer(cfg.clone());
        }
        self.iface = Some(new_iface);
    }

    /// Generates a fresh clamped X25519 keypair using `fill_random`.
    ///
    /// When `export_secret` is `false`, installs the private key directly inside `wg-svc`
    /// and returns only the 32-byte public key (`privkey: None`).
    /// When `export_secret` is `true`, leaves the active interface untouched and returns
    /// both `pubkey` and `privkey`.
    pub fn gen_key<R>(
        &mut self,
        export_secret: bool,
        fill_random: &mut R,
    ) -> Result<WgGeneratedKey, i64>
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        let mut privkey = [0u8; 32];
        fill_random(&mut privkey)?;
        clamp_x25519_private_key(&mut privkey);
        let pubkey = x25519_public_key(privkey);
        if export_secret {
            Ok(WgGeneratedKey {
                pubkey,
                privkey: Some(privkey),
            })
        } else {
            self.install_private_key(privkey);
            zeroize_bytes(&mut privkey);
            Ok(WgGeneratedKey {
                pubkey,
                privkey: None,
            })
        }
    }

    /// Updates interface configuration (private key, listen port, local IPv4/IPv6 tunnel CIDRs).
    pub fn set_interface(&mut self, cfg: &WgInterfaceConfig) -> Result<(), i64> {
        if let Some((_, pfx)) = cfg.local_ipv4
            && pfx > 32
        {
            return Err(errno::ERR_INVAL);
        }
        if let Some((_, pfx)) = cfg.local_ipv6
            && pfx > 128
        {
            return Err(errno::ERR_INVAL);
        }
        if let Some(sk) = cfg.private_key {
            self.install_private_key(sk);
        }
        self.listen_port = cfg.listen_port;
        self.local_ipv4 = cfg.local_ipv4;
        self.local_ipv6 = cfg.local_ipv6;
        Ok(())
    }

    /// Adds or replaces a peer configuration.
    pub fn add_peer(&mut self, config: PeerConfig) -> Result<(), i64> {
        if config.allowed_ips.len() > WG_MAX_ALLOWED_IPS_PER_PEER {
            return Err(errno::ERR_INVAL);
        }
        let iface = self.iface.as_mut().ok_or(errno::ERR_AGAIN)?;
        iface
            .add_peer(config.clone())
            .map_err(wg_error_to_errno)?;
        if let Some(existing) = self
            .peer_configs
            .iter_mut()
            .find(|p| p.pubkey == config.pubkey)
        {
            *existing = config;
        } else {
            self.peer_configs.push(config);
        }
        Ok(())
    }

    /// Removes a peer by 32-byte public key, zeroizing all keys and sessions.
    pub fn remove_peer(&mut self, pubkey: &[u8; 32]) -> Result<bool, i64> {
        let iface = self.iface.as_mut().ok_or(errno::ERR_AGAIN)?;
        let removed = iface.remove_peer(pubkey);
        if let Some(pos) = self.peer_configs.iter().position(|p| &p.pubkey == pubkey) {
            self.peer_configs.swap_remove(pos);
        }
        Ok(removed)
    }

    /// Returns a snapshot of interface configuration and per-peer statistics at `now_ns`.
    pub fn status(&self, now_ns: u64) -> WgInterfaceStatus {
        let now_secs = now_ns / NS_PER_SEC;
        match &self.iface {
            Some(iface) => {
                let peers = iface
                    .peers()
                    .into_iter()
                    .map(|s| WgPeerStatus::from_stats(s, now_secs))
                    .collect();
                WgInterfaceStatus {
                    configured: true,
                    pubkey: iface.public_key(),
                    listen_port: self.listen_port,
                    local_ipv4: self.local_ipv4,
                    local_ipv6: self.local_ipv6,
                    now_secs,
                    peers,
                }
            }
            None => WgInterfaceStatus {
                configured: false,
                pubkey: [0u8; 32],
                listen_port: self.listen_port,
                local_ipv4: self.local_ipv4,
                local_ipv6: self.local_ipv6,
                now_secs,
                peers: Vec::new(),
            },
        }
    }

    /// Creates a 148-byte Type 1 `HandshakeInitiation` datagram for `peer_pubkey`.
    pub fn initiate_handshake<R>(
        &mut self,
        peer_pubkey: &[u8; 32],
        now_ns: u64,
        fill_random: &mut R,
    ) -> Result<WgHandshakeInit, i64>
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        if self.iface.is_none() {
            return Err(errno::ERR_AGAIN);
        }
        let mut eph = [0u8; 32];
        fill_random(&mut eph)?;
        clamp_x25519_private_key(&mut eph);
        let tai64n = self.next_tai64n(now_ns);
        let now_secs = now_ns / NS_PER_SEC;
        let iface = self.iface.as_mut().ok_or(errno::ERR_AGAIN)?;
        let res = iface.create_initiation(peer_pubkey, eph, tai64n, now_secs);
        zeroize_bytes(&mut eph);
        let datagram = res.map_err(wg_error_to_errno)?;
        let endpoint = iface.peer_stats(peer_pubkey).and_then(|s| s.endpoint);
        Ok(WgHandshakeInit { endpoint, datagram })
    }

    /// Routes and encrypts a plaintext IPv4/IPv6 packet into a Type 4 datagram.
    pub fn encapsulate(&mut self, ip_packet: &[u8], now_ns: u64) -> Result<EncapsulatedPacket, i64> {
        let iface = self.iface.as_mut().ok_or(errno::ERR_AGAIN)?;
        let now_secs = now_ns / NS_PER_SEC;
        iface
            .encapsulate(ip_packet, now_secs)
            .map_err(wg_error_to_errno)
    }

    /// Processes an inbound WireGuard UDP datagram (Type 1, 2, 3, or 4).
    pub fn receive_datagram<R>(
        &mut self,
        src: Option<WgEndpoint>,
        datagram: &[u8],
        now_ns: u64,
        fill_random: &mut R,
    ) -> Result<WgReceiveResult, i64>
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        if self.iface.is_none() {
            return Err(errno::ERR_AGAIN);
        }
        let mut eph = [0u8; 32];
        if datagram.first() == Some(&MSG_HANDSHAKE_INITIATION) {
            fill_random(&mut eph)?;
            clamp_x25519_private_key(&mut eph);
        }
        let now_secs = now_ns / NS_PER_SEC;
        let iface = self.iface.as_mut().ok_or(errno::ERR_AGAIN)?;
        let ev = iface.receive_datagram(src, datagram, now_secs, eph);
        zeroize_bytes(&mut eph);
        match ev.map_err(wg_error_to_errno)? {
            WgEvent::HandshakeResponse {
                peer_pubkey,
                response,
            } => {
                let endpoint = src.or_else(|| iface.peer_stats(&peer_pubkey).and_then(|s| s.endpoint));
                Ok(WgReceiveResult::HandshakeResponse {
                    peer_pubkey,
                    endpoint,
                    response,
                })
            }
            WgEvent::HandshakeComplete { peer_pubkey } => {
                Ok(WgReceiveResult::HandshakeComplete { peer_pubkey })
            }
            WgEvent::CookieUpdated { peer_pubkey } => {
                Ok(WgReceiveResult::CookieUpdated { peer_pubkey })
            }
            WgEvent::Packet {
                peer_pubkey,
                ip_packet,
            } => Ok(WgReceiveResult::Packet {
                peer_pubkey,
                ip_packet,
            }),
            WgEvent::Keepalive { peer_pubkey } => Ok(WgReceiveResult::Keepalive { peer_pubkey }),
        }
    }

    /// Runs `WgInterface::poll_timers(now_secs)` and materializes ready-to-send keepalive
    /// (Type 4 empty) and rekey (Type 1 initiation) datagrams.
    pub fn poll_timers<R>(
        &mut self,
        now_ns: u64,
        fill_random: &mut R,
    ) -> Result<Vec<WgTimerEvent>, i64>
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        let Some(iface) = self.iface.as_mut() else {
            return Ok(Vec::new());
        };
        let now_secs = now_ns / NS_PER_SEC;
        let actions = iface.poll_timers(now_secs);
        let mut events = Vec::with_capacity(actions.len());
        for action in actions {
            match action {
                WgTimerAction::SendKeepalive { peer_pubkey } => {
                    if let Some(iface) = self.iface.as_mut()
                        && let Ok(enc) = iface.encapsulate_keepalive(&peer_pubkey, now_secs)
                    {
                        events.push(WgTimerEvent {
                            kind: WgTimerKind::SendKeepalive,
                            peer_pubkey,
                            endpoint: enc.endpoint,
                            datagram: enc.datagram,
                        });
                    }
                }
                WgTimerAction::InitiateRekey { peer_pubkey } => {
                    if let Ok(init) = self.initiate_handshake(&peer_pubkey, now_ns, fill_random) {
                        events.push(WgTimerEvent {
                            kind: WgTimerKind::InitiateRekey,
                            peer_pubkey,
                            endpoint: init.endpoint,
                            datagram: init.datagram,
                        });
                    }
                }
            }
        }
        Ok(events)
    }

    /// Idle housekeeping hook: drops and volatile-zeroizes expired sessions/cookies without
    /// consuming CSPRNG entropy.
    pub fn purge_expired(&mut self, now_ns: u64) {
        if let Some(iface) = self.iface.as_mut() {
            let _ = iface.poll_timers(now_ns / NS_PER_SEC);
        }
    }

    /// Formats the universal `SVC_OP_DESCRIBE` self-description payload for `wg-svc`.
    pub fn write_describe(&self, dst: &mut [u8]) -> usize {
        let mut tw = TextWriter::new(dst);
        tw.write_str("service  : wg-svc\n");
        tw.write_str("protocol : ");
        tw.write_str(WG_SVC_PROTOCOL);
        tw.write_str("\ncipher   : Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s\n");
        tw.write_str("pubkey   : ");
        if let Some(pk) = self.public_key() {
            let b64 = wg_base64_encode_32(&pk);
            tw.write_bytes(&b64);
        } else {
            tw.write_str("(unconfigured)");
        }
        tw.write_str("\nlisten   : ");
        tw.write_u64(self.listen_port as u64);
        let (peer_count, active_count, tx_total, rx_total) = match &self.iface {
            Some(iface) => {
                let peers = iface.peers();
                let mut active = 0u64;
                let mut tx = 0u64;
                let mut rx = 0u64;
                for p in &peers {
                    if p.has_active_session {
                        active += 1;
                    }
                    tx = tx.saturating_add(p.tx_bytes);
                    rx = rx.saturating_add(p.rx_bytes);
                }
                (peers.len() as u64, active, tx, rx)
            }
            None => (0, 0, 0, 0),
        };
        tw.write_str("\npeers    : ");
        tw.write_u64(peer_count);
        tw.write_str(" (active=");
        tw.write_u64(active_count);
        tw.write_str(")\ntraffic  : tx=");
        tw.write_u64(tx_total);
        tw.write_str("B rx=");
        tw.write_u64(rx_total);
        tw.write_str("B\n");
        tw.written()
    }

    /// Returns `true` if `op` acquires a shared `BufferSlab` slot up-front.
    #[inline]
    pub const fn op_uses_slab(op: u16) -> bool {
        matches!(
            op,
            wg_op::GEN_KEY
                | wg_op::SET_INTERFACE
                | wg_op::ADD_PEER
                | wg_op::REMOVE_PEER
                | wg_op::GET_STATUS
                | wg_op::INITIATE_HANDSHAKE
                | wg_op::ENCAPSULATE
                | wg_op::RECEIVE_DATAGRAM
                | wg_op::POLL_TIMERS
        )
    }

    /// `RpcServer::poll_batch` SQE preparation callback for `cairn.wg.v1`.
    pub fn prepare_sqe(sqe: &Sqe, slab: &SlabView, inflight: &mut InflightSlotSet) -> i64 {
        if Self::op_uses_slab(sqe.opcode) {
            RpcServer::acquire_slab_range(slab, inflight, sqe, true)
        } else {
            errno::OK
        }
    }

    /// Dispatches one `cairn.wg.v1` SQE through [`WgServiceEngine`].
    pub fn handle_sqe<R>(
        &mut self,
        server: &mut RpcServer,
        sqe: &Sqe,
        acquire_err: i64,
        is_admin: bool,
        now_ns: u64,
        fill_random: &mut R,
    ) -> ServerAction
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        if sqe.opcode == wg_op::DESCRIBE {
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
            self.dispatch_inner(server.slab_mut(), sqe, is_admin, now_ns, fill_random)
        };

        if uses_slab && acquire_err == errno::OK {
            let _ = server.release_slot(sqe.slot_idx);
        }
        action
    }

    fn dispatch_inner<R>(
        &mut self,
        slab: &mut SlabView,
        sqe: &Sqe,
        is_admin: bool,
        now_ns: u64,
        fill_random: &mut R,
    ) -> ServerAction
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        match sqe.opcode {
            wg_op::GEN_KEY => {
                let export_secret = (sqe.args[0] & WG_GEN_KEY_FLAG_EXPORT_SECRET) != 0;
                if !export_secret && !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let generated = match self.gen_key(export_secret, fill_random) {
                    Ok(g) => g,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let resp_slot = sqe.slot_idx;
                let max_len = if sqe.len == 0 {
                    slab.slot_size()
                } else {
                    sqe.len
                };
                ServerAction::Reply(write_resp_slot(slab, sqe, resp_slot, max_len, |w| {
                    match generated.privkey {
                        Some(ref sk) => {
                            w.write_bool(true)
                                && write_key32(w, &generated.pubkey)
                                && write_key32(w, sk)
                        }
                        None => w.write_bool(false) && write_key32(w, &generated.pubkey),
                    }
                }))
            }
            wg_op::SET_INTERFACE => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let mut req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let parsed = (|| -> Option<WgInterfaceConfig> {
                    let mut r = WireReader::new(&req);
                    let has_priv = r.read_bool()?;
                    let private_key = if has_priv {
                        Some(read_key32(&mut r)?)
                    } else {
                        None
                    };
                    let listen_port = r.read_u16()?;
                    let local_ipv4 = read_opt_v4_cidr(&mut r)?;
                    let local_ipv6 = read_opt_v6_cidr(&mut r)?;
                    Some(WgInterfaceConfig {
                        private_key,
                        listen_port,
                        local_ipv4,
                        local_ipv6,
                    })
                })();
                zeroize_bytes(&mut req);
                let Some(cfg) = parsed else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let code = match self.set_interface(&cfg) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            wg_op::ADD_PEER => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let mut req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let parsed = (|| -> Option<PeerConfig> {
                    let mut r = WireReader::new(&req);
                    let pubkey = read_key32(&mut r)?;
                    let has_psk = r.read_bool()?;
                    let psk = if has_psk {
                        read_key32(&mut r)?
                    } else {
                        [0u8; 32]
                    };
                    let endpoint = read_opt_endpoint(&mut r)?;
                    let persistent_keepalive_secs = r.read_u16()?;
                    let count = r.read_u16()? as usize;
                    if count > WG_MAX_ALLOWED_IPS_PER_PEER {
                        return None;
                    }
                    let mut allowed_ips = Vec::with_capacity(count);
                    for _ in 0..count {
                        let ip = read_ip_addr(&mut r)?;
                        let pfx = r.read_u8()?;
                        allowed_ips.push((ip, pfx));
                    }
                    Some(PeerConfig {
                        pubkey,
                        psk,
                        endpoint,
                        allowed_ips,
                        persistent_keepalive_secs,
                    })
                })();
                zeroize_bytes(&mut req);
                let Some(cfg) = parsed else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let code = match self.add_peer(cfg) {
                    Ok(()) => errno::OK,
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            wg_op::REMOVE_PEER => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(pubkey) = read_key32(&mut r) else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let code = match self.remove_peer(&pubkey) {
                    Ok(removed) => i64::from(removed),
                    Err(e) => e,
                };
                ServerAction::Reply(Cqe::simple(sqe.user_data, code, 0))
            }
            wg_op::GET_STATUS => {
                let st = self.status(now_ns);
                let max_len = if sqe.len == 0 {
                    slab.slot_size()
                } else {
                    sqe.len
                };
                ServerAction::Reply(write_resp_slot(slab, sqe, sqe.slot_idx, max_len, |w| {
                    write_status(w, &st)
                }))
            }
            wg_op::INITIATE_HANDSHAKE => {
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(peer_pubkey) = read_key32(&mut r) else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let init = match self.initiate_handshake(&peer_pubkey, now_ns, fill_random) {
                    Ok(v) => v,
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
                    WG_RESP_SLOT_IDX,
                    max_resp,
                    |w| write_opt_endpoint(w, init.endpoint) && w.write_bytes16(&init.datagram),
                ))
            }
            wg_op::ENCAPSULATE => {
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(ip_packet) = r.read_bytes16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let enc = match self.encapsulate(ip_packet, now_ns) {
                    Ok(v) => v,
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
                    WG_RESP_SLOT_IDX,
                    max_resp,
                    |w| {
                        write_key32(w, &enc.peer_pubkey)
                            && write_opt_endpoint(w, enc.endpoint)
                            && w.write_bool(enc.needs_rekey)
                            && w.write_bytes16(&enc.datagram)
                    },
                ))
            }
            wg_op::RECEIVE_DATAGRAM => {
                let req = match read_req_copy(slab, sqe) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let mut r = WireReader::new(&req);
                let Some(src_ep) = read_opt_endpoint(&mut r) else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let Some(datagram) = r.read_bytes16() else {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
                };
                let ev = match self.receive_datagram(src_ep, datagram, now_ns, fill_random) {
                    Ok(v) => v,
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
                    WG_RESP_SLOT_IDX,
                    max_resp,
                    |w| write_receive_result(w, &ev),
                ))
            }
            wg_op::POLL_TIMERS => {
                let effective_now_ns = if sqe.args[0] != 0 {
                    sqe.args[0]
                } else {
                    now_ns
                };
                let events = match self.poll_timers(effective_now_ns, fill_random) {
                    Ok(v) => v,
                    Err(e) => return ServerAction::Reply(Cqe::simple(sqe.user_data, e, 0)),
                };
                let max_len = if sqe.len == 0 {
                    slab.slot_size()
                } else {
                    sqe.len
                };
                ServerAction::Reply(write_resp_slot(slab, sqe, sqe.slot_idx, max_len, |w| {
                    let Ok(count) = u16::try_from(events.len()) else {
                        return false;
                    };
                    if !w.write_u16(count) {
                        return false;
                    }
                    for ev in &events {
                        if !w.write_u8(ev.kind as u8)
                            || !write_key32(w, &ev.peer_pubkey)
                            || !write_opt_endpoint(w, ev.endpoint)
                            || !w.write_bytes16(&ev.datagram)
                        {
                            return false;
                        }
                    }
                    true
                }))
            }
            wg_op::SHUTDOWN => {
                if !is_admin {
                    return ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_PERM, 0));
                }
                self.zeroize_all();
                ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
            }
            _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
        }
    }
}

impl Drop for WgServiceEngine {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

// ============================================================================
// Client Handle (`WgServiceClient`) over `RpcClient`
// ============================================================================

/// `#![no_std]` SPSC RPC client for Cairn's isolated WireGuard service (`cairn.wg.v1`).
pub struct WgServiceClient {
    rpc: RpcClient,
}

impl WgServiceClient {
    /// Creates a new [`WgServiceClient`] over an established peer SPSC ring, shared
    /// `BufferSlab`, and peer wakeup `Doorbell`.
    #[inline]
    pub const fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`WgServiceClient`] from a domain's [`UserBootstrap`] descriptor.
    ///
    /// # Safety
    /// Same safety requirements as [`RpcClient::from_bootstrap`].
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

    fn write_req<F>(&mut self, encode: F) -> Result<u32, i64>
    where
        F: FnOnce(&mut WireWriter<'_>) -> bool,
    {
        let cap = self.rpc.slab().slot_size();
        let dst = self
            .rpc
            .slab_mut()
            .slot_slice_mut(WG_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, cap)
            .ok_or(errno::ERR_INVAL)?;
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
        if len > 0
            && !self
                .rpc
                .slab()
                .read_into(expected_slot, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(buf)
    }

    /// Generates a fresh X25519 keypair via `wg-svc`'s CSPRNG.
    ///
    /// - `export_secret = false` (default): Admin-gated; installs private key inside
    ///   `wg-svc` and returns only `pubkey` (`privkey = None`).
    /// - `export_secret = true`: Standalone keygen (does not alter interface) returning
    ///   both `pubkey` and `privkey`.
    pub fn gen_key<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        export_secret: bool,
    ) -> Result<WgGeneratedKey, i64> {
        let max_len = self.rpc.slab().slot_size();
        let flags = if export_secret {
            WG_GEN_KEY_FLAG_EXPORT_SECRET
        } else {
            0
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            wg_op::GEN_KEY,
            ud,
            WG_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [flags, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let mut buf = self.read_resp_bytes(&cqe, WG_RESP_SLOT_IDX)?;
        let parsed = (|| -> Option<WgGeneratedKey> {
            let mut r = WireReader::new(&buf);
            let has_secret = r.read_bool()?;
            let pubkey = read_key32(&mut r)?;
            let privkey = if has_secret {
                Some(read_key32(&mut r)?)
            } else {
                None
            };
            Some(WgGeneratedKey { pubkey, privkey })
        })();
        zeroize_bytes(&mut buf);
        parsed.ok_or(errno::ERR_INVAL)
    }

    /// Admin-gated interface configuration (`SET_INTERFACE`).
    pub fn set_interface<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        cfg: &WgInterfaceConfig,
    ) -> Result<(), i64> {
        let req_len = self.write_req(|w| {
            let key_ok = match cfg.private_key {
                Some(ref sk) => w.write_bool(true) && write_key32(w, sk),
                None => w.write_bool(false),
            };
            key_ok
                && w.write_u16(cfg.listen_port)
                && write_opt_v4_cidr(w, cfg.local_ipv4)
                && write_opt_v6_cidr(w, cfg.local_ipv6)
        })?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            wg_op::SET_INTERFACE,
            ud,
            WG_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        // Scrub request slot after RPC completes if it contained a private key.
        if cfg.private_key.is_some()
            && let Some(slot) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(WG_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
        {
            zeroize_bytes(slot);
        }
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Admin-gated peer addition or replacement (`ADD_PEER`).
    pub fn add_peer<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        peer: &PeerConfig,
    ) -> Result<(), i64> {
        let has_psk = peer.psk != [0u8; 32];
        let req_len = self.write_req(|w| {
            let Ok(count) = u16::try_from(peer.allowed_ips.len()) else {
                return false;
            };
            if !write_key32(w, &peer.pubkey) {
                return false;
            }
            if has_psk {
                if !w.write_bool(true) || !write_key32(w, &peer.psk) {
                    return false;
                }
            } else if !w.write_bool(false) {
                return false;
            }
            if !write_opt_endpoint(w, peer.endpoint)
                || !w.write_u16(peer.persistent_keepalive_secs)
                || !w.write_u16(count)
            {
                return false;
            }
            for &(ip, pfx) in &peer.allowed_ips {
                if !write_ip_addr(w, ip) || !w.write_u8(pfx) {
                    return false;
                }
            }
            true
        })?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            wg_op::ADD_PEER,
            ud,
            WG_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if has_psk
            && let Some(slot) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(WG_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, req_len)
        {
            zeroize_bytes(slot);
        }
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Admin-gated peer removal (`REMOVE_PEER`). Returns `true` if the peer existed.
    pub fn remove_peer<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        pubkey: &[u8; 32],
    ) -> Result<bool, i64> {
        let req_len = self.write_req(|w| write_key32(w, pubkey))?;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            wg_op::REMOVE_PEER,
            ud,
            WG_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result != 0)
        }
    }

    /// Queries interface configuration and peer counters (`GET_STATUS`).
    pub fn get_status<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
    ) -> Result<WgInterfaceStatus, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            wg_op::GET_STATUS,
            ud,
            WG_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, WG_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        read_status(&mut r).ok_or(errno::ERR_INVAL)
    }

    /// Builds a 148-byte Type 1 `HandshakeInitiation` datagram for `peer_pubkey`.
    pub fn initiate_handshake<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        peer_pubkey: &[u8; 32],
    ) -> Result<WgHandshakeInit, i64> {
        let req_len = self.write_req(|w| write_key32(w, peer_pubkey))?;
        let max_resp = self.rpc.slab().slot_size() as u64;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            wg_op::INITIATE_HANDSHAKE,
            ud,
            WG_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [max_resp, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, WG_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        let endpoint = read_opt_endpoint(&mut r).ok_or(errno::ERR_INVAL)?;
        let datagram = r.read_bytes16().ok_or(errno::ERR_INVAL)?.to_vec();
        Ok(WgHandshakeInit { endpoint, datagram })
    }

    /// Routes and encrypts a plaintext IPv4/IPv6 packet into an encrypted WireGuard datagram.
    pub fn encapsulate<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        ip_packet: &[u8],
    ) -> Result<EncapsulatedPacket, i64> {
        let req_len = self.write_req(|w| w.write_bytes16(ip_packet))?;
        let max_resp = self.rpc.slab().slot_size() as u64;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            wg_op::ENCAPSULATE,
            ud,
            WG_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [max_resp, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, WG_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        let peer_pubkey = read_key32(&mut r).ok_or(errno::ERR_INVAL)?;
        let endpoint = read_opt_endpoint(&mut r).ok_or(errno::ERR_INVAL)?;
        let needs_rekey = r.read_bool().ok_or(errno::ERR_INVAL)?;
        let datagram = r.read_bytes16().ok_or(errno::ERR_INVAL)?.to_vec();
        Ok(EncapsulatedPacket {
            peer_pubkey,
            endpoint,
            datagram,
            needs_rekey,
        })
    }

    /// Delivers a raw inbound WireGuard UDP datagram (Types 1..4) to `wg-svc`.
    pub fn receive_datagram<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        src_endpoint: Option<WgEndpoint>,
        datagram: &[u8],
    ) -> Result<WgReceiveResult, i64> {
        let req_len =
            self.write_req(|w| write_opt_endpoint(w, src_endpoint) && w.write_bytes16(datagram))?;
        let max_resp = self.rpc.slab().slot_size() as u64;
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            wg_op::RECEIVE_DATAGRAM,
            ud,
            WG_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [max_resp, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, WG_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        read_receive_result(&mut r).ok_or(errno::ERR_INVAL)
    }

    /// Evaluates periodic keepalive/rekey/expiry timers (`POLL_TIMERS`).
    ///
    /// Pass `override_now_ns = None` (`0`) in production to use `wg-svc`'s `ClockVdsoPage`,
    /// or `Some(ns)` in deterministic tests.
    pub fn poll_timers<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        override_now_ns: Option<u64>,
    ) -> Result<Vec<WgTimerEvent>, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            wg_op::POLL_TIMERS,
            ud,
            WG_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [override_now_ns.unwrap_or(0), 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        let buf = self.read_resp_bytes(&cqe, WG_RESP_SLOT_IDX)?;
        let mut r = WireReader::new(&buf);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = r
                .read_u8()
                .and_then(WgTimerKind::from_u8)
                .ok_or(errno::ERR_INVAL)?;
            let peer_pubkey = read_key32(&mut r).ok_or(errno::ERR_INVAL)?;
            let endpoint = read_opt_endpoint(&mut r).ok_or(errno::ERR_INVAL)?;
            let datagram = r.read_bytes16().ok_or(errno::ERR_INVAL)?.to_vec();
            out.push(WgTimerEvent {
                kind,
                peer_pubkey,
                endpoint,
                datagram,
            });
        }
        Ok(out)
    }

    /// Queries the universal `SVC_OP_DESCRIBE` self-description payload.
    pub fn describe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, WG_RESP_SLOT_IDX, out)
    }

    /// Requests clean shutdown of `wg-svc` (Admin-gated).
    pub fn shutdown_service<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: wg_op::SHUTDOWN,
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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer};
    use cairn_net::ipv6::{IPV6_NEXT_UDP, Ipv6Addr, encode_ipv6};
    use cairn_net::proto::{IP_PROTO_UDP, Ipv4Addr, encode_ipv4};
    use cairn_net::wireguard::{
        HANDSHAKE_INITIATION_LEN, HANDSHAKE_RESPONSE_LEN, TRANSPORT_MIN_LEN,
    };
    use cairn_rt::SystemRing;

    const RING_LEN: usize = 32;
    const SLAB_SLOT_SIZE: u32 = 4096;
    const SLAB_SLOT_COUNT: u32 = 4;
    const SLAB_SLOT: u16 = 7;
    const SLAB_GEN: u16 = 3;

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
                    RingProducer::new(
                        p_ptr,
                        c_ptr,
                        sq_ptr,
                        RING_LEN as u32,
                        cq_ptr,
                        RING_LEN as u32,
                    ),
                    RingConsumer::new(
                        p_ptr,
                        c_ptr,
                        sq_ptr,
                        RING_LEN as u32,
                        cq_ptr,
                        RING_LEN as u32,
                    ),
                )
            }
        }
    }

    struct DeterministicRng {
        seed: u64,
    }

    impl DeterministicRng {
        fn new(seed: u64) -> Self {
            Self { seed }
        }

        fn fill(&mut self, dst: &mut [u8]) -> Result<(), i64> {
            for b in dst.iter_mut() {
                self.seed = self
                    .seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (self.seed >> 33) as u8;
            }
            Ok(())
        }
    }

    /// Spawns a live SPSC loopback `WgServiceEngine` server thread and returns its
    /// `(WgServiceClient, SystemRing, clock_ns, join_handle)` + backing allocations.
    struct LoopbackWgNode {
        client: WgServiceClient,
        client_sys: SystemRing,
        clock_ns: Arc<AtomicU64>,
        handle: Option<thread::JoinHandle<()>>,
        _client_sys_backing: Box<RingBacking>,
        _peer_backing: Box<RingBacking>,
        _slab_mem: Box<[u8]>,
    }

    impl LoopbackWgNode {
        fn spawn(rng_seed: u64, initial_now_ns: u64) -> Self {
            let mut client_sys_backing = Box::new(RingBacking::new());
            let (client_sys_prod, _) = client_sys_backing.split();
            let client_sys = SystemRing::new(client_sys_prod);

            let mut peer_backing = Box::new(RingBacking::new());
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

            let clock_ns = Arc::new(AtomicU64::new(initial_now_ns));
            let srv_clock = Arc::clone(&clock_ns);

            let handle = thread::spawn(move || {
                let mut srv_sys_backing = RingBacking::new();
                let (srv_sys_prod, _) = srv_sys_backing.split();
                let mut srv_sys = SystemRing::new(srv_sys_prod);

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
                let mut engine = WgServiceEngine::new();
                let mut rng = DeterministicRng::new(rng_seed);

                loop {
                    let (batch, n) = server.poll_batch::<4>(
                        |op| op == wg_op::SHUTDOWN,
                        WgServiceEngine::prepare_sqe,
                    );
                    let mut stop = false;
                    for &(sqe, err) in &batch[..n] {
                        let now_ns = srv_clock.load(Ordering::Relaxed);
                        let action = engine.handle_sqe(
                            &mut server,
                            &sqe,
                            err,
                            true,
                            now_ns,
                            &mut |buf| rng.fill(buf),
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

            Self {
                client: WgServiceClient::new(peer_prod, client_slab, CapId::INVALID),
                client_sys,
                clock_ns,
                handle: Some(handle),
                _client_sys_backing: client_sys_backing,
                _peer_backing: peer_backing,
                _slab_mem: slab_mem,
            }
        }

        fn shutdown(mut self) {
            self.client
                .shutdown_service(&mut self.client_sys)
                .expect("wg-svc clean shutdown");
            if let Some(h) = self.handle.take() {
                h.join().expect("wg-svc server thread panicked");
            }
        }
    }

    #[test]
    fn base64_key_codec_roundtrip_and_strict_validation() {
        let key = [
            0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x57, 0x69, 0x72, 0x65, 0x47, 0x75, 0x61, 0x72,
            0x64, 0x21, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xdd, 0xee, 0xff,
        ];
        let encoded = wg_base64_encode_string(&key);
        assert_eq!(encoded.len(), WG_BASE64_KEY_LEN);
        assert!(encoded.ends_with('='));
        assert_eq!(wg_base64_decode_32(&encoded), Some(key));
        assert_eq!(
            wg_base64_decode_32(&alloc::format!("  {encoded}\r\n")),
            Some(key)
        );

        // Non-canonical trailing padding bits rejected (char index 42 with low bits set).
        let mut bad_pad = wg_base64_encode_32(&key);
        bad_pad[42] = b'B'; // value 1 -> low 2 bits != 0
        assert_eq!(
            wg_base64_decode_32(core::str::from_utf8(&bad_pad).unwrap()),
            None
        );
        // Wrong length or invalid char rejected.
        assert_eq!(wg_base64_decode_32("short="), None);
        let mut bad_char = wg_base64_encode_32(&key);
        bad_char[5] = b'!';
        assert_eq!(
            wg_base64_decode_32(core::str::from_utf8(&bad_char).unwrap()),
            None
        );

        // Clamping verifies RFC 7748 bit invariants.
        let mut sk = [0xFFu8; 32];
        clamp_x25519_private_key(&mut sk);
        assert_eq!(sk[0] & 7, 0);
        assert_eq!(sk[31] & 128, 0);
        assert_eq!(sk[31] & 64, 64);
    }

    #[test]
    fn two_engine_spsc_loopback_handshake_and_encrypted_tunnel() {
        let t0 = 1_000 * NS_PER_SEC;
        let mut alice = LoopbackWgNode::spawn(0xA11CE_0001, t0);
        let mut bob = LoopbackWgNode::spawn(0xB0B00_0002, t0);

        // 1. Alice generates her keypair INSIDE wg-svc (private key NEVER leaves wg-svc!).
        let alice_key = alice
            .client
            .gen_key(&mut alice.client_sys, false)
            .expect("alice gen_key internal");
        assert!(alice_key.privkey.is_none());
        let alice_pub = alice_key.pubkey;
        assert_ne!(alice_pub, [0u8; 32]);

        // Configure Alice's listen port and local tunnel IPs without touching her internal private key.
        alice
            .client
            .set_interface(
                &mut alice.client_sys,
                &WgInterfaceConfig {
                    private_key: None,
                    listen_port: 51820,
                    local_ipv4: Some(([10, 200, 0, 1], 24)),
                    local_ipv6: Some(([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 64)),
                },
            )
            .expect("alice set_interface");

        // 2. Bob tests explicit export keygen (`wg genkey` path), then installs via SET_INTERFACE.
        let bob_gen = bob
            .client
            .gen_key(&mut bob.client_sys, true)
            .expect("bob gen_key export");
        let bob_priv = bob_gen.privkey.expect("exported privkey present");
        let bob_pub = bob_gen.pubkey;
        assert_eq!(x25519_public_key(bob_priv), bob_pub);

        bob.client
            .set_interface(
                &mut bob.client_sys,
                &WgInterfaceConfig {
                    private_key: Some(bob_priv),
                    listen_port: 51821,
                    local_ipv4: Some(([10, 200, 0, 2], 24)),
                    local_ipv6: Some(([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 64)),
                },
            )
            .expect("bob set_interface");

        // 3. Mutual peer provisioning with a shared PSK and dual-stack IPv4/IPv6 AllowedIPs.
        let psk = [0x5Au8; 32];
        let alice_ep = WgEndpoint::new(IpAddr::V4([198, 51, 100, 1]), 51820);
        let bob_ep = WgEndpoint::new(IpAddr::V4([198, 51, 100, 2]), 51821);

        let mut peer_bob = PeerConfig::new(bob_pub);
        peer_bob.psk = psk;
        peer_bob.endpoint = Some(bob_ep);
        peer_bob.persistent_keepalive_secs = 25;
        peer_bob.allowed_ips = vec![
            (IpAddr::V4([10, 200, 0, 2]), 32),
            (
                IpAddr::V6(Ipv6Addr::new([0xfd00, 0, 0, 0, 0, 0, 0, 2]).octets()),
                128,
            ),
        ];
        alice
            .client
            .add_peer(&mut alice.client_sys, &peer_bob)
            .expect("alice add_peer bob");

        let mut peer_alice = PeerConfig::new(alice_pub);
        peer_alice.psk = psk;
        peer_alice.endpoint = Some(alice_ep);
        peer_alice.allowed_ips = vec![
            (IpAddr::V4([10, 200, 0, 1]), 32),
            (
                IpAddr::V6(Ipv6Addr::new([0xfd00, 0, 0, 0, 0, 0, 0, 1]).octets()),
                128,
            ),
        ];
        bob.client
            .add_peer(&mut bob.client_sys, &peer_alice)
            .expect("bob add_peer alice");

        // 4. Full Noise_IKpsk2 handshake over SPSC RPCs!
        let init = alice
            .client
            .initiate_handshake(&mut alice.client_sys, &bob_pub)
            .expect("alice initiate_handshake");
        assert_eq!(init.endpoint, Some(bob_ep));
        assert_eq!(init.datagram.len(), HANDSHAKE_INITIATION_LEN);

        let bob_rx = bob
            .client
            .receive_datagram(&mut bob.client_sys, Some(alice_ep), &init.datagram)
            .expect("bob receive initiation");
        let resp_dgram = match bob_rx {
            WgReceiveResult::HandshakeResponse {
                peer_pubkey,
                endpoint,
                response,
            } => {
                assert_eq!(peer_pubkey, alice_pub);
                assert_eq!(endpoint, Some(alice_ep));
                assert_eq!(response.len(), HANDSHAKE_RESPONSE_LEN);
                response
            }
            other => panic!("expected HandshakeResponse, got {other:?}"),
        };

        let alice_rx = alice
            .client
            .receive_datagram(&mut alice.client_sys, Some(bob_ep), &resp_dgram)
            .expect("alice receive response");
        assert_eq!(
            alice_rx,
            WgReceiveResult::HandshakeComplete {
                peer_pubkey: bob_pub
            }
        );

        // 5. Bidirectional encrypted IPv4 & IPv6 tunnel packets!
        let pkt_v4 = encode_ipv4(
            Ipv4Addr([10, 200, 0, 1]),
            Ipv4Addr([10, 200, 0, 2]),
            IP_PROTO_UDP,
            42,
            b"cairn-wg-svc-ipv4-tunnel!",
        );
        let enc_v4 = alice
            .client
            .encapsulate(&mut alice.client_sys, &pkt_v4)
            .expect("alice encapsulate v4");
        assert_eq!(enc_v4.peer_pubkey, bob_pub);
        assert_eq!(enc_v4.endpoint, Some(bob_ep));
        assert!(!enc_v4.needs_rekey);

        let dec_v4 = bob
            .client
            .receive_datagram(&mut bob.client_sys, Some(alice_ep), &enc_v4.datagram)
            .expect("bob decrypt v4");
        assert_eq!(
            dec_v4,
            WgReceiveResult::Packet {
                peer_pubkey: alice_pub,
                ip_packet: pkt_v4.clone(),
            }
        );

        // Replay of the exact same encrypted datagram MUST be rejected (ERR_PERM)!
        assert_eq!(
            bob.client
                .receive_datagram(&mut bob.client_sys, Some(alice_ep), &enc_v4.datagram),
            Err(errno::ERR_PERM)
        );

        // Bob -> Alice IPv6 packet.
        let pkt_v6 = encode_ipv6(
            Ipv6Addr::new([0xfd00, 0, 0, 0, 0, 0, 0, 2]),
            Ipv6Addr::new([0xfd00, 0, 0, 0, 0, 0, 0, 1]),
            IPV6_NEXT_UDP,
            64,
            b"cairn-wg-svc-ipv6-reply",
        );
        let enc_v6 = bob
            .client
            .encapsulate(&mut bob.client_sys, &pkt_v6)
            .expect("bob encapsulate v6");
        assert_eq!(enc_v6.peer_pubkey, alice_pub);
        let dec_v6 = alice
            .client
            .receive_datagram(&mut alice.client_sys, Some(bob_ep), &enc_v6.datagram)
            .expect("alice decrypt v6");
        assert_eq!(
            dec_v6,
            WgReceiveResult::Packet {
                peer_pubkey: bob_pub,
                ip_packet: pkt_v6.clone(),
            }
        );

        // 6. Advance clock by 25s -> POLL_TIMERS produces an encrypted Type 4 keepalive!
        let t_ka = t0 + 25 * NS_PER_SEC;
        alice.clock_ns.store(t_ka, Ordering::Relaxed);
        let ka_events = alice
            .client
            .poll_timers(&mut alice.client_sys, None)
            .expect("alice poll_timers keepalive");
        assert_eq!(ka_events.len(), 1);
        assert_eq!(ka_events[0].kind, WgTimerKind::SendKeepalive);
        assert_eq!(ka_events[0].peer_pubkey, bob_pub);
        assert_eq!(ka_events[0].datagram.len(), TRANSPORT_MIN_LEN);

        let bob_ka = bob
            .client
            .receive_datagram(&mut bob.client_sys, Some(alice_ep), &ka_events[0].datagram)
            .expect("bob receive keepalive");
        assert_eq!(bob_ka, WgReceiveResult::Keepalive { peer_pubkey: alice_pub });

        // 7. Advance clock to +120s (REKEY_AFTER_TIME_SECS) -> POLL_TIMERS emits InitiateRekey!
        let t_rekey = t0 + 120 * NS_PER_SEC;
        let rekey_events = alice
            .client
            .poll_timers(&mut alice.client_sys, Some(t_rekey))
            .expect("alice poll_timers rekey");
        assert_eq!(rekey_events.len(), 1);
        assert_eq!(rekey_events[0].kind, WgTimerKind::InitiateRekey);
        assert_eq!(rekey_events[0].datagram.len(), HANDSHAKE_INITIATION_LEN);

        // 8. GET_STATUS & SVC_OP_DESCRIBE reflect accurate traffic counters & handshake age.
        let st = alice
            .client
            .get_status(&mut alice.client_sys)
            .expect("alice get_status");
        assert!(st.configured);
        assert_eq!(st.pubkey, alice_pub);
        assert_eq!(st.listen_port, 51820);
        assert_eq!(st.local_ipv4, Some(([10, 200, 0, 1], 24)));
        assert_eq!(st.peers.len(), 1);
        assert!(st.peers[0].has_active_session);
        assert_eq!(st.peers[0].tx_bytes, pkt_v4.len() as u64);
        let padded_v6_len = (pkt_v6.len() + 15) & !15;
        assert_eq!(st.peers[0].rx_bytes, padded_v6_len as u64);
        assert_eq!(st.peers[0].last_handshake_age_secs, Some(25));

        let mut desc_buf = [0u8; 512];
        let dlen = alice
            .client
            .describe(&mut alice.client_sys, &mut desc_buf)
            .expect("alice describe");
        let desc = core::str::from_utf8(&desc_buf[..dlen]).unwrap();
        assert!(desc.contains("wg-svc"));
        assert!(desc.contains(WG_SVC_PROTOCOL));
        assert!(desc.contains(&wg_base64_encode_string(&alice_pub)));

        // 9. REMOVE_PEER removes Bob cleanly.
        assert!(
            alice
                .client
                .remove_peer(&mut alice.client_sys, &bob_pub)
                .expect("remove bob")
        );
        assert!(
            !alice
                .client
                .remove_peer(&mut alice.client_sys, &bob_pub)
                .expect("remove bob again")
        );
        assert!(
            alice
                .client
                .get_status(&mut alice.client_sys)
                .expect("status after remove")
                .peers
                .is_empty()
        );

        alice.shutdown();
        bob.shutdown();
    }

    #[test]
    fn non_admin_control_plane_ops_rejected() {
        let mut engine = WgServiceEngine::new();
        let mut rng = DeterministicRng::new(0x1234_5678);
        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr();
        let mut peer_backing = RingBacking::new();
        let (_prod, cons) = peer_backing.split();
        let srv_slab = unsafe {
            SlabView::new(
                slab_base,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };
        let mut server = RpcServer::new(cons, srv_slab, CapId::INVALID, 1);

        // Non-admin cannot install key via GEN_KEY (flags=0), SET_INTERFACE, ADD_PEER, REMOVE_PEER, or SHUTDOWN.
        for op in [
            wg_op::GEN_KEY,
            wg_op::SET_INTERFACE,
            wg_op::ADD_PEER,
            wg_op::REMOVE_PEER,
            wg_op::SHUTDOWN,
        ] {
            let sqe = Sqe {
                opcode: op,
                user_data: 99,
                slab_slot: SLAB_SLOT,
                slab_gen: SLAB_GEN,
                slot_idx: WG_RESP_SLOT_IDX,
                len: 128,
                ..Sqe::default()
            };
            let act = engine.handle_sqe(&mut server, &sqe, errno::OK, false, 1000, &mut |b| {
                rng.fill(b)
            });
            match act {
                ServerAction::Reply(cqe) => assert_eq!(cqe.result, errno::ERR_PERM, "op={op}"),
                ServerAction::Shutdown(_) => panic!("non-admin must not shutdown"),
            }
        }

        // Non-admin CAN call standalone GEN_KEY with EXPORT_SECRET (doesn't touch wg-svc state).
        let sqe = Sqe {
            opcode: wg_op::GEN_KEY,
            user_data: 100,
            slab_slot: SLAB_SLOT,
            slab_gen: SLAB_GEN,
            slot_idx: WG_RESP_SLOT_IDX,
            len: 128,
            args: [WG_GEN_KEY_FLAG_EXPORT_SECRET, 0, 0, 0],
            ..Sqe::default()
        };
        let act = engine.handle_sqe(&mut server, &sqe, errno::OK, false, 1000, &mut |b| {
            rng.fill(b)
        });
        match act {
            ServerAction::Reply(cqe) => {
                assert_eq!(cqe.result, 65);
            }
            ServerAction::Shutdown(_) => panic!("unexpected shutdown"),
        }
        assert!(!engine.is_configured());
    }
}
