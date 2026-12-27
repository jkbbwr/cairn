#![forbid(unsafe_code)]
//! Pure `#![no_std]` WireGuard protocol engine (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` +
//! transport framing + RFC 6479 2048-bit anti-replay window + multi-peer cryptokey routing).
//!
//! Sans-I/O state machine with zero external dependencies (`core` + `alloc` + `cairn-crypto`),
//! `#![forbid(unsafe_code)]`, and volatile zeroization of all static, ephemeral, PSK, cookie,
//! and transport session keys on `Drop` and rekey.
//!
//! Implements the exact WireGuard wire specification:
//! - Type 1 [`HandshakeInitiation`] (148 bytes)
//! - Type 2 [`HandshakeResponse`] (92 bytes)
//! - Type 3 [`CookieReply`] (64 bytes, XChaCha20-Poly1305 encrypted cookie)
//! - Type 4 [`TransportHeader`] + 16-byte padded ChaCha20-Poly1305 IPv4/IPv6 payload + 16-byte tag

use alloc::vec::Vec;
use core::cmp::Ordering;

use cairn_crypto::{
    AEAD_TAG_LEN, Blake2s256, blake2s_256, blake2s_mac, chacha20_poly1305_open,
    chacha20_poly1305_seal, ct_eq, kdf1, kdf2, kdf3, x25519, x25519_public_key, zeroize_bytes,
    zeroize_u32s,
};

use crate::proto::IpAddr;

// ============================================================================
// WireGuard Protocol Constants
// ============================================================================

/// Noise protocol construction string (`WireGuard §5.4`).
pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";

/// WireGuard protocol identifier string (`WireGuard §5.4`).
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

/// Label prefix for `mac1` key derivation (`WireGuard §5.4.4`).
pub const LABEL_MAC1: &[u8] = b"mac1----";

/// Label prefix for Type 3 cookie encryption key derivation (`WireGuard §5.4.7`).
pub const LABEL_COOKIE: &[u8] = b"cookie--";

/// WireGuard message type 1: Handshake Initiation.
pub const MSG_HANDSHAKE_INITIATION: u8 = 1;
/// WireGuard message type 2: Handshake Response.
pub const MSG_HANDSHAKE_RESPONSE: u8 = 2;
/// WireGuard message type 3: Cookie Reply.
pub const MSG_COOKIE_REPLY: u8 = 3;
/// WireGuard message type 4: Transport Data.
pub const MSG_TRANSPORT_DATA: u8 = 4;

/// Exact byte length of a Type 1 Handshake Initiation message.
pub const HANDSHAKE_INITIATION_LEN: usize = 148;
/// Exact byte length of a Type 2 Handshake Response message.
pub const HANDSHAKE_RESPONSE_LEN: usize = 92;
/// Exact byte length of a Type 3 Cookie Reply message.
pub const COOKIE_REPLY_LEN: usize = 64;
/// Fixed header length of a Type 4 Transport Data message (before ciphertext + tag).
pub const TRANSPORT_HEADER_LEN: usize = 16;
/// Minimum length of a Type 4 Transport Data message (keepalive: 16B header + 16B tag).
pub const TRANSPORT_MIN_LEN: usize = TRANSPORT_HEADER_LEN + AEAD_TAG_LEN;

/// Transport payload padding alignment in bytes (`WireGuard §5.4.6`).
pub const TRANSPORT_PADDING_ALIGN: usize = 16;

/// Initiate a rekey after sending this many transport messages (`2^60`).
pub const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
/// Hard limit on transport counter value (`2^64 - 2^13 - 1`).
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13);
/// Initiate a rekey after this many seconds as session initiator (`120s`).
pub const REKEY_AFTER_TIME_SECS: u64 = 120;
/// Hard expiry of a transport session in seconds (`180s`).
pub const REJECT_AFTER_TIME_SECS: u64 = 180;
/// Timeout between handshake initiation retries (`5s`).
pub const REKEY_TIMEOUT_SECS: u64 = 5;
/// Passive keepalive delay (`10s`).
pub const KEEPALIVE_TIMEOUT_SECS: u64 = 10;
/// Maximum lifetime of a received DoS cookie in seconds (`120s`).
pub const COOKIE_LIFETIME_SECS: u64 = 120;

/// Sliding anti-replay window width in bits (RFC 6479 / WireGuard 2048-bit window).
pub const ANTI_REPLAY_WINDOW_SIZE: u64 = 2048;
const ANTI_REPLAY_WORDS: usize = (ANTI_REPLAY_WINDOW_SIZE as usize) / 64;

/// TAI64 epoch offset at Unix timestamp 0 (`2^62 + 10` seconds).
const TAI64N_EPOCH_OFFSET: u64 = 0x4000_0000_0000_000A;

/// All-zero 12-byte AEAD nonce used for every handshake encryption (fresh derived key per op).
const HANDSHAKE_NONCE: [u8; 12] = [0u8; 12];

/// Maximum number of peers supported in a single [`WgInterface`].
pub const MAX_PEERS: usize = 256;

// ============================================================================
// Errors & Public Types
// ============================================================================

/// WireGuard protocol processing error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WgError {
    /// Datagram length does not match the expected message format.
    InvalidMessageLength,
    /// Unknown message type or non-zero reserved header bytes.
    InvalidMessageType,
    /// `mac1` authentication tag failed (dropped before DH).
    InvalidMac1,
    /// `mac2` cookie MAC failed while interface is under load.
    InvalidMac2,
    /// X25519 Diffie-Hellman yielded the all-zero low-order point.
    LowOrderPoint,
    /// ChaCha20-Poly1305 or XChaCha20-Poly1305 authentication failed.
    DecryptionFailed,
    /// Initiator static public key does not match any configured peer.
    UnknownPeer,
    /// `receiver_index` does not match any active or pending session.
    UnknownSession,
    /// Type 1 initiation TAI64N timestamp was not strictly greater than the last accepted one.
    ReplayedTimestamp,
    /// Type 4 transport counter was duplicated, stale (`>= 2048` behind), or above limit.
    ReplayedCounter,
    /// Transport session exceeded `REJECT_AFTER_TIME_SECS` or `REJECT_AFTER_MESSAGES`.
    SessionExpired,
    /// Peer exists and matched routing, but has no active transport session yet.
    NoActiveSession,
    /// Destination IP did not match any peer's `AllowedIPs` prefix.
    NoRoute,
    /// Decrypted inner packet's source IP is not allowed for the sending peer (reverse-path check).
    AllowedIpMismatch,
    /// Inner payload is not a valid IPv4 or IPv6 packet.
    MalformedIpPacket,
    /// Configured `AllowedIPs` prefix length exceeds address width (`> 32` for IPv4, `> 128` for IPv6).
    InvalidPrefixLen,
    /// Peer capacity limit reached.
    TooManyPeers,
}

/// UDP socket endpoint (dual-stack IP + UDP port).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WgEndpoint {
    pub ip: IpAddr,
    pub port: u16,
}

impl WgEndpoint {
    #[inline]
    pub const fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
}

/// 12-byte big-endian TAI64N timestamp (`8B seconds || 4B nanoseconds`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Tai64n(pub [u8; 12]);

impl Tai64n {
    /// Encodes a Unix timestamp (`secs`, `nanos`) into 12-byte TAI64N format.
    pub const fn from_unix(unix_secs: u64, nanos: u32) -> Self {
        let tai_secs = unix_secs.wrapping_add(TAI64N_EPOCH_OFFSET);
        let s = tai_secs.to_be_bytes();
        let n = nanos.to_be_bytes();
        Self([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], n[0], n[1], n[2], n[3],
        ])
    }

    #[inline]
    pub const fn from_bytes(bytes: [u8; 12]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub const fn to_bytes(self) -> [u8; 12] {
        self.0
    }
}

impl Ord for Tai64n {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for Tai64n {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Configuration for a WireGuard peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerConfig {
    /// Peer's 32-byte Curve25519 static public key.
    pub pubkey: [u8; 32],
    /// Optional 32-byte Pre-Shared Key (all-zero when unused).
    pub psk: [u8; 32],
    /// Optional remote UDP endpoint (updated automatically on authenticated roaming).
    pub endpoint: Option<WgEndpoint>,
    /// Allowed inner IP CIDR prefixes (`(IpAddr, prefix_len)`) for cryptokey routing.
    pub allowed_ips: Vec<(IpAddr, u8)>,
    /// Persistent keepalive interval in seconds (`0` disables keepalive).
    pub persistent_keepalive_secs: u16,
}

impl PeerConfig {
    /// Creates a peer configuration with zero PSK, no endpoint, empty `allowed_ips`,
    /// and persistent keepalive disabled.
    pub fn new(pubkey: [u8; 32]) -> Self {
        Self {
            pubkey,
            psk: [0u8; 32],
            endpoint: None,
            allowed_ips: Vec::new(),
            persistent_keepalive_secs: 0,
        }
    }
}

impl Drop for PeerConfig {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.psk);
    }
}

/// Observable status and counters for a configured peer (e.g. for `wg show`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerStats {
    pub pubkey: [u8; 32],
    pub endpoint: Option<WgEndpoint>,
    pub allowed_ips: Vec<(IpAddr, u8)>,
    pub persistent_keepalive_secs: u16,
    pub latest_handshake_secs: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub has_active_session: bool,
}

/// Outbound encrypted WireGuard transport datagram ready for UDP transmission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncapsulatedPacket {
    pub peer_pubkey: [u8; 32],
    pub endpoint: Option<WgEndpoint>,
    pub datagram: Vec<u8>,
    /// `true` if the active session has crossed `REKEY_AFTER_MESSAGES` or `REKEY_AFTER_TIME_SECS`.
    pub needs_rekey: bool,
}

/// Event produced when [`WgInterface::receive_datagram`] processes an inbound UDP datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WgEvent {
    /// Valid Type 1 Handshake Initiation processed; transmit `response` back to the peer.
    HandshakeResponse {
        peer_pubkey: [u8; 32],
        response: Vec<u8>,
    },
    /// Valid Type 2 Handshake Response processed; transport session is now active.
    HandshakeComplete {
        peer_pubkey: [u8; 32],
    },
    /// Valid Type 3 Cookie Reply processed; peer cookie stored for subsequent `mac2` fields.
    CookieUpdated {
        peer_pubkey: [u8; 32],
    },
    /// Authenticated Type 4 Transport Data packet decrypted and reverse-path verified.
    Packet {
        peer_pubkey: [u8; 32],
        ip_packet: Vec<u8>,
    },
    /// Authenticated empty Type 4 keepalive packet received.
    Keepalive {
        peer_pubkey: [u8; 32],
    },
}

/// Periodic maintenance action emitted by [`WgInterface::poll_timers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WgTimerAction {
    /// Send a keepalive packet to this peer.
    SendKeepalive { peer_pubkey: [u8; 32] },
    /// Initiate a new Noise_IKpsk2 handshake to rekey this peer.
    InitiateRekey { peer_pubkey: [u8; 32] },
}

// ============================================================================
// Wire Format Codecs (Types 1, 2, 3, 4)
// ============================================================================

/// WireGuard Type 1 Handshake Initiation wire frame (148 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeInitiation {
    pub sender_index: u32,
    pub unencrypted_ephemeral: [u8; 32],
    pub encrypted_static: [u8; 48],
    pub encrypted_timestamp: [u8; 28],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl HandshakeInitiation {
    /// Serializes into the exact 148-byte WireGuard Type 1 wire format.
    pub fn to_bytes(&self) -> [u8; HANDSHAKE_INITIATION_LEN] {
        let mut out = [0u8; HANDSHAKE_INITIATION_LEN];
        out[0] = MSG_HANDSHAKE_INITIATION;
        out[4..8].copy_from_slice(&self.sender_index.to_le_bytes());
        out[8..40].copy_from_slice(&self.unencrypted_ephemeral);
        out[40..88].copy_from_slice(&self.encrypted_static);
        out[88..116].copy_from_slice(&self.encrypted_timestamp);
        out[116..132].copy_from_slice(&self.mac1);
        out[132..148].copy_from_slice(&self.mac2);
        out
    }

    /// Parses a 148-byte WireGuard Type 1 wire frame.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, WgError> {
        if buf.len() != HANDSHAKE_INITIATION_LEN {
            return Err(WgError::InvalidMessageLength);
        }
        if buf[0] != MSG_HANDSHAKE_INITIATION || buf[1] != 0 || buf[2] != 0 || buf[3] != 0 {
            return Err(WgError::InvalidMessageType);
        }
        let sender_index = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let mut unencrypted_ephemeral = [0u8; 32];
        let mut encrypted_static = [0u8; 48];
        let mut encrypted_timestamp = [0u8; 28];
        let mut mac1 = [0u8; 16];
        let mut mac2 = [0u8; 16];
        unencrypted_ephemeral.copy_from_slice(&buf[8..40]);
        encrypted_static.copy_from_slice(&buf[40..88]);
        encrypted_timestamp.copy_from_slice(&buf[88..116]);
        mac1.copy_from_slice(&buf[116..132]);
        mac2.copy_from_slice(&buf[132..148]);
        Ok(Self {
            sender_index,
            unencrypted_ephemeral,
            encrypted_static,
            encrypted_timestamp,
            mac1,
            mac2,
        })
    }
}

/// WireGuard Type 2 Handshake Response wire frame (92 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeResponse {
    pub sender_index: u32,
    pub receiver_index: u32,
    pub unencrypted_ephemeral: [u8; 32],
    pub encrypted_nothing: [u8; 16],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

impl HandshakeResponse {
    /// Serializes into the exact 92-byte WireGuard Type 2 wire format.
    pub fn to_bytes(&self) -> [u8; HANDSHAKE_RESPONSE_LEN] {
        let mut out = [0u8; HANDSHAKE_RESPONSE_LEN];
        out[0] = MSG_HANDSHAKE_RESPONSE;
        out[4..8].copy_from_slice(&self.sender_index.to_le_bytes());
        out[8..12].copy_from_slice(&self.receiver_index.to_le_bytes());
        out[12..44].copy_from_slice(&self.unencrypted_ephemeral);
        out[44..60].copy_from_slice(&self.encrypted_nothing);
        out[60..76].copy_from_slice(&self.mac1);
        out[76..92].copy_from_slice(&self.mac2);
        out
    }

    /// Parses a 92-byte WireGuard Type 2 wire frame.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, WgError> {
        if buf.len() != HANDSHAKE_RESPONSE_LEN {
            return Err(WgError::InvalidMessageLength);
        }
        if buf[0] != MSG_HANDSHAKE_RESPONSE || buf[1] != 0 || buf[2] != 0 || buf[3] != 0 {
            return Err(WgError::InvalidMessageType);
        }
        let sender_index = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let receiver_index = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let mut unencrypted_ephemeral = [0u8; 32];
        let mut encrypted_nothing = [0u8; 16];
        let mut mac1 = [0u8; 16];
        let mut mac2 = [0u8; 16];
        unencrypted_ephemeral.copy_from_slice(&buf[12..44]);
        encrypted_nothing.copy_from_slice(&buf[44..60]);
        mac1.copy_from_slice(&buf[60..76]);
        mac2.copy_from_slice(&buf[76..92]);
        Ok(Self {
            sender_index,
            receiver_index,
            unencrypted_ephemeral,
            encrypted_nothing,
            mac1,
            mac2,
        })
    }
}

/// WireGuard Type 3 Cookie Reply wire frame (64 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CookieReply {
    pub receiver_index: u32,
    pub nonce: [u8; 24],
    pub encrypted_cookie: [u8; 32],
}

impl CookieReply {
    /// Serializes into the exact 64-byte WireGuard Type 3 wire format.
    pub fn to_bytes(&self) -> [u8; COOKIE_REPLY_LEN] {
        let mut out = [0u8; COOKIE_REPLY_LEN];
        out[0] = MSG_COOKIE_REPLY;
        out[4..8].copy_from_slice(&self.receiver_index.to_le_bytes());
        out[8..32].copy_from_slice(&self.nonce);
        out[32..64].copy_from_slice(&self.encrypted_cookie);
        out
    }

    /// Parses a 64-byte WireGuard Type 3 wire frame.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, WgError> {
        if buf.len() != COOKIE_REPLY_LEN {
            return Err(WgError::InvalidMessageLength);
        }
        if buf[0] != MSG_COOKIE_REPLY || buf[1] != 0 || buf[2] != 0 || buf[3] != 0 {
            return Err(WgError::InvalidMessageType);
        }
        let receiver_index = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let mut nonce = [0u8; 24];
        let mut encrypted_cookie = [0u8; 32];
        nonce.copy_from_slice(&buf[8..32]);
        encrypted_cookie.copy_from_slice(&buf[32..64]);
        Ok(Self {
            receiver_index,
            nonce,
            encrypted_cookie,
        })
    }
}

/// WireGuard Type 4 Transport Data 16-byte header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportHeader {
    pub receiver_index: u32,
    pub counter: u64,
}

impl TransportHeader {
    /// Serializes into the 16-byte WireGuard Type 4 header.
    pub fn to_bytes(&self) -> [u8; TRANSPORT_HEADER_LEN] {
        let mut out = [0u8; TRANSPORT_HEADER_LEN];
        out[0] = MSG_TRANSPORT_DATA;
        out[4..8].copy_from_slice(&self.receiver_index.to_le_bytes());
        out[8..16].copy_from_slice(&self.counter.to_le_bytes());
        out
    }

    /// Parses the 16-byte WireGuard Type 4 header from `buf`.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, WgError> {
        if buf.len() < TRANSPORT_MIN_LEN {
            return Err(WgError::InvalidMessageLength);
        }
        if buf[0] != MSG_TRANSPORT_DATA || buf[1] != 0 || buf[2] != 0 || buf[3] != 0 {
            return Err(WgError::InvalidMessageType);
        }
        let receiver_index = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let counter = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        Ok(Self {
            receiver_index,
            counter,
        })
    }
}

// ============================================================================
// RFC 6479 / WireGuard 2048-bit Sliding Anti-Replay Window
// ============================================================================

/// 2048-bit sliding anti-replay window for WireGuard 64-bit transport counters.
///
/// Tracks the highest authenticated counter `last_counter` and a 2048-bit bitmap of
/// received counters in `[last_counter.saturating_sub(2047) ..= last_counter]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntiReplayWindow {
    initialized: bool,
    last_counter: u64,
    bitmap: [u64; ANTI_REPLAY_WORDS],
}

impl Default for AntiReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl AntiReplayWindow {
    /// Creates an empty anti-replay window.
    pub const fn new() -> Self {
        Self {
            initialized: false,
            last_counter: 0,
            bitmap: [0u64; ANTI_REPLAY_WORDS],
        }
    }

    /// Non-mutating check: returns `true` iff `counter` would be accepted.
    ///
    /// Call before AEAD verification to reject obvious duplicates/stale packets without
    /// mutating state; call [`Self::accept`] ONLY after AEAD authentication succeeds.
    pub fn check(&self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if !self.initialized {
            return true;
        }
        if counter > self.last_counter {
            return true;
        }
        let diff = self.last_counter - counter;
        if diff >= ANTI_REPLAY_WINDOW_SIZE {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = 1u64 << (diff % 64);
        (self.bitmap[word] & bit) == 0
    }

    /// Records an authenticated `counter`, returning `true` if fresh or `false` if replayed/stale.
    pub fn accept(&mut self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.last_counter = counter;
            self.bitmap[0] = 1;
            return true;
        }
        if counter > self.last_counter {
            let shift = counter - self.last_counter;
            if shift >= ANTI_REPLAY_WINDOW_SIZE {
                self.bitmap = [0u64; ANTI_REPLAY_WORDS];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                for i in (0..ANTI_REPLAY_WORDS).rev() {
                    if i < word_shift {
                        self.bitmap[i] = 0;
                    } else if bit_shift == 0 {
                        self.bitmap[i] = self.bitmap[i - word_shift];
                    } else {
                        let hi = self.bitmap[i - word_shift] << bit_shift;
                        let lo = if i > word_shift {
                            self.bitmap[i - word_shift - 1] >> (64 - bit_shift)
                        } else {
                            0
                        };
                        self.bitmap[i] = hi | lo;
                    }
                }
            }
            self.last_counter = counter;
            self.bitmap[0] |= 1;
            return true;
        }

        let diff = self.last_counter - counter;
        if diff >= ANTI_REPLAY_WINDOW_SIZE {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = 1u64 << (diff % 64);
        if (self.bitmap[word] & bit) != 0 {
            return false;
        }
        self.bitmap[word] |= bit;
        true
    }

    /// Returns the highest counter accepted so far, if any.
    #[inline]
    pub const fn highest_counter(&self) -> Option<u64> {
        if self.initialized {
            Some(self.last_counter)
        } else {
            None
        }
    }
}

// ============================================================================
// Cryptographic Primitives & XChaCha20-Poly1305 (Cookie Reply)
// ============================================================================

/// Derives the 32-byte Curve25519 public key corresponding to `private_key`.
#[inline]
pub fn generate_public_key(private_key: [u8; 32]) -> [u8; 32] {
    x25519_public_key(private_key)
}

#[inline]
fn hash2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    h.finalize()
}

#[inline]
fn initial_chain_key() -> [u8; 32] {
    blake2s_256(CONSTRUCTION)
}

#[inline]
fn initial_hash(chain_key: &[u8; 32]) -> [u8; 32] {
    hash2(chain_key, IDENTIFIER)
}

#[inline]
fn mac1_key(pubkey: &[u8; 32]) -> [u8; 32] {
    hash2(LABEL_MAC1, pubkey)
}

#[inline]
fn cookie_key(pubkey: &[u8; 32]) -> [u8; 32] {
    hash2(LABEL_COOKIE, pubkey)
}

#[inline]
fn transport_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Performs X25519 DH and rejects the all-zero low-order output in constant time.
fn dh_checked(private_key: [u8; 32], public_key: [u8; 32]) -> Result<[u8; 32], WgError> {
    let shared = x25519(private_key, public_key);
    let zeros = [0u8; 32];
    if ct_eq(&shared, &zeros) {
        return Err(WgError::LowOrderPoint);
    }
    Ok(shared)
}

#[inline(always)]
fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// Computes `HChaCha20(key, nonce16)` per `draft-irtf-cfrg-xchacha §2.2`.
fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646E;
    state[2] = 0x7962_2D32;
    state[3] = 0x6B20_6574;
    for i in 0..8 {
        let o = i * 4;
        state[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    for i in 0..4 {
        let o = i * 4;
        state[12 + i] =
            u32::from_le_bytes([nonce16[o], nonce16[o + 1], nonce16[o + 2], nonce16[o + 3]]);
    }

    for _ in 0..10 {
        chacha_qr(&mut state, 0, 4, 8, 12);
        chacha_qr(&mut state, 1, 5, 9, 13);
        chacha_qr(&mut state, 2, 6, 10, 14);
        chacha_qr(&mut state, 3, 7, 11, 15);
        chacha_qr(&mut state, 0, 5, 10, 15);
        chacha_qr(&mut state, 1, 6, 11, 12);
        chacha_qr(&mut state, 2, 7, 8, 13);
        chacha_qr(&mut state, 3, 4, 9, 14);
    }

    let mut subkey = [0u8; 32];
    for i in 0..4 {
        subkey[i * 4..(i + 1) * 4].copy_from_slice(&state[i].to_le_bytes());
    }
    for i in 0..4 {
        subkey[16 + i * 4..16 + (i + 1) * 4].copy_from_slice(&state[12 + i].to_le_bytes());
    }
    zeroize_u32s(&mut state);
    subkey
}

/// Encrypts `plaintext` with `XChaCha20-Poly1305` (`draft-irtf-cfrg-xchacha §2.3`).
pub fn xchacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce[..16]);
    let mut subkey = hchacha20(key, &n16);
    let mut ietf_nonce = [0u8; 12];
    ietf_nonce[4..12].copy_from_slice(&nonce[16..24]);
    let res = chacha20_poly1305_seal(&subkey, &ietf_nonce, aad, plaintext);
    zeroize_bytes(&mut subkey);
    res
}

/// Authenticates and decrypts `ciphertext` + `tag` with `XChaCha20-Poly1305`.
pub fn xchacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, WgError> {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce[..16]);
    let mut subkey = hchacha20(key, &n16);
    let mut ietf_nonce = [0u8; 12];
    ietf_nonce[4..12].copy_from_slice(&nonce[16..24]);
    let res = chacha20_poly1305_open(&subkey, &ietf_nonce, aad, ciphertext, tag)
        .map_err(|_| WgError::DecryptionFailed);
    zeroize_bytes(&mut subkey);
    res
}

/// Computes a stateless 16-byte WireGuard DoS cookie for `endpoint` using a rotating
/// 32-byte server `secret` (`WireGuard §5.4.7`).
pub fn compute_cookie(secret: &[u8; 32], endpoint: WgEndpoint) -> [u8; 16] {
    let mut buf = [0u8; 18];
    let len = match endpoint.ip {
        IpAddr::V4(octets) => {
            buf[0..4].copy_from_slice(&octets);
            buf[4..6].copy_from_slice(&endpoint.port.to_be_bytes());
            6
        }
        IpAddr::V6(octets) => {
            buf[0..16].copy_from_slice(&octets);
            buf[16..18].copy_from_slice(&endpoint.port.to_be_bytes());
            18
        }
    };
    blake2s_mac(secret, &buf[..len])
}

// ============================================================================
// Cryptokey Routing Helpers (IPv4 & IPv6 Longest-Prefix Matching)
// ============================================================================

fn validate_allowed_ips(allowed_ips: &[(IpAddr, u8)]) -> Result<(), WgError> {
    for &(addr, prefix_len) in allowed_ips {
        match addr {
            IpAddr::V4(_) if prefix_len > 32 => return Err(WgError::InvalidPrefixLen),
            IpAddr::V6(_) if prefix_len > 128 => return Err(WgError::InvalidPrefixLen),
            _ => {}
        }
    }
    Ok(())
}

/// Returns `true` iff `ip` falls inside the CIDR prefix `(net, prefix_len)`.
pub fn ip_matches_prefix(ip: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip_b), IpAddr::V4(net_b)) => {
            if prefix_len == 0 {
                return true;
            }
            if prefix_len > 32 {
                return false;
            }
            let mask = !0u32 << (32 - prefix_len);
            (u32::from_be_bytes(ip_b) & mask) == (u32::from_be_bytes(net_b) & mask)
        }
        (IpAddr::V6(ip_b), IpAddr::V6(net_b)) => {
            if prefix_len == 0 {
                return true;
            }
            if prefix_len > 128 {
                return false;
            }
            let mask = !0u128 << (128 - prefix_len);
            (u128::from_be_bytes(ip_b) & mask) == (u128::from_be_bytes(net_b) & mask)
        }
        _ => false,
    }
}

/// Extracts `(src_ip, dst_ip, exact_packet_len)` from a raw IPv4 or IPv6 packet buffer.
fn parse_ip_endpoints_and_len(pkt: &[u8]) -> Result<(IpAddr, IpAddr, usize), WgError> {
    if pkt.is_empty() {
        return Err(WgError::MalformedIpPacket);
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return Err(WgError::MalformedIpPacket);
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if ihl < 20 || total_len < ihl || total_len > pkt.len() {
                return Err(WgError::MalformedIpPacket);
            }
            let src = IpAddr::V4([pkt[12], pkt[13], pkt[14], pkt[15]]);
            let dst = IpAddr::V4([pkt[16], pkt[17], pkt[18], pkt[19]]);
            Ok((src, dst, total_len))
        }
        6 => {
            if pkt.len() < 40 {
                return Err(WgError::MalformedIpPacket);
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let total_len = 40usize
                .checked_add(payload_len)
                .ok_or(WgError::MalformedIpPacket)?;
            if total_len > pkt.len() {
                return Err(WgError::MalformedIpPacket);
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            dst.copy_from_slice(&pkt[24..40]);
            Ok((IpAddr::V6(src), IpAddr::V6(dst), total_len))
        }
        _ => Err(WgError::MalformedIpPacket),
    }
}

// ============================================================================
// Internal Session & Peer State (Zeroized on Drop)
// ============================================================================

struct PendingHandshake {
    local_index: u32,
    ephemeral_priv: [u8; 32],
    chaining_key: [u8; 32],
    hash: [u8; 32],
    last_sent_mac1: [u8; 16],
    created_at_secs: u64,
}

impl Drop for PendingHandshake {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ephemeral_priv);
        zeroize_bytes(&mut self.chaining_key);
        zeroize_bytes(&mut self.hash);
        zeroize_bytes(&mut self.last_sent_mac1);
    }
}

struct TransportSession {
    local_index: u32,
    remote_index: u32,
    sending_key: [u8; 32],
    receiving_key: [u8; 32],
    send_counter: u64,
    replay_window: AntiReplayWindow,
    created_at_secs: u64,
    is_initiator: bool,
}

impl TransportSession {
    #[inline]
    fn is_expired(&self, now_secs: u64) -> bool {
        now_secs.saturating_sub(self.created_at_secs) >= REJECT_AFTER_TIME_SECS
    }

    #[inline]
    fn needs_rekey(&self, now_secs: u64) -> bool {
        self.send_counter >= REKEY_AFTER_MESSAGES
            || (self.is_initiator
                && now_secs.saturating_sub(self.created_at_secs) >= REKEY_AFTER_TIME_SECS)
    }
}

impl Drop for TransportSession {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.sending_key);
        zeroize_bytes(&mut self.receiving_key);
    }
}

struct StoredCookie {
    value: [u8; 16],
    received_at_secs: u64,
}

impl Drop for StoredCookie {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.value);
    }
}

struct PeerState {
    config: PeerConfig,
    current: Option<TransportSession>,
    previous: Option<TransportSession>,
    next: Option<TransportSession>,
    pending: Option<PendingHandshake>,
    last_initiation_tai64n: Option<Tai64n>,
    last_sent_mac1: Option<([u8; 16], u32)>,
    cookie: Option<StoredCookie>,
    latest_handshake_secs: Option<u64>,
    last_tx_secs: u64,
    last_rx_secs: u64,
    tx_bytes: u64,
    rx_bytes: u64,
}

impl PeerState {
    fn new(config: PeerConfig) -> Self {
        Self {
            config,
            current: None,
            previous: None,
            next: None,
            pending: None,
            last_initiation_tai64n: None,
            last_sent_mac1: None,
            cookie: None,
            latest_handshake_secs: None,
            last_tx_secs: 0,
            last_rx_secs: 0,
            tx_bytes: 0,
            rx_bytes: 0,
        }
    }

    fn valid_cookie(&self, now_secs: u64) -> Option<[u8; 16]> {
        self.cookie.as_ref().and_then(|c| {
            if now_secs.saturating_sub(c.received_at_secs) < COOKIE_LIFETIME_SECS {
                Some(c.value)
            } else {
                None
            }
        })
    }

    fn stats(&self) -> PeerStats {
        PeerStats {
            pubkey: self.config.pubkey,
            endpoint: self.config.endpoint,
            allowed_ips: self.config.allowed_ips.clone(),
            persistent_keepalive_secs: self.config.persistent_keepalive_secs,
            latest_handshake_secs: self.latest_handshake_secs,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            has_active_session: self.current.is_some(),
        }
    }
}

impl Drop for PeerState {
    fn drop(&mut self) {
        if let Some((ref mut mac1, _)) = self.last_sent_mac1 {
            zeroize_bytes(mac1);
        }
    }
}

// ============================================================================
// WireGuard Interface State Machine (`WgInterface`)
// ============================================================================

/// Multi-peer, sans-I/O WireGuard interface (`Noise_IKpsk2` + transport + cryptokey routing).
pub struct WgInterface {
    private_key: [u8; 32],
    public_key: [u8; 32],
    peers: Vec<PeerState>,
    next_local_index: u32,
    under_load_cookie_secret: Option<[u8; 32]>,
}

impl Drop for WgInterface {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.private_key);
        if let Some(ref mut secret) = self.under_load_cookie_secret {
            zeroize_bytes(secret);
        }
    }
}

impl WgInterface {
    /// Creates a new WireGuard interface from a 32-byte Curve25519 static private key.
    pub fn new(private_key: [u8; 32]) -> Self {
        let public_key = x25519_public_key(private_key);
        Self {
            private_key,
            public_key,
            peers: Vec::new(),
            next_local_index: 1,
            under_load_cookie_secret: None,
        }
    }

    /// Returns this interface's 32-byte Curve25519 static public key.
    #[inline]
    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Enables or disables DoS under-load mode (`mac2` cookie enforcement on inbound handshakes).
    pub fn set_under_load_cookie_secret(&mut self, secret: Option<[u8; 32]>) {
        if let Some(ref mut old) = self.under_load_cookie_secret {
            zeroize_bytes(old);
        }
        self.under_load_cookie_secret = secret;
    }

    /// Adds or replaces a peer configuration (validating all `AllowedIPs` prefix lengths).
    pub fn add_peer(&mut self, config: PeerConfig) -> Result<(), WgError> {
        validate_allowed_ips(&config.allowed_ips)?;
        if let Some(existing) = self.peers.iter_mut().find(|p| p.config.pubkey == config.pubkey) {
            existing.config = config;
            return Ok(());
        }
        if self.peers.len() >= MAX_PEERS {
            return Err(WgError::TooManyPeers);
        }
        self.peers.push(PeerState::new(config));
        Ok(())
    }

    /// Removes a peer by static public key, zeroizing all associated keys and sessions.
    pub fn remove_peer(&mut self, pubkey: &[u8; 32]) -> bool {
        if let Some(idx) = self.peers.iter().position(|p| &p.config.pubkey == pubkey) {
            self.peers.swap_remove(idx);
            true
        } else {
            false
        }
    }

    /// Returns status and counters for a single peer.
    pub fn peer_stats(&self, pubkey: &[u8; 32]) -> Option<PeerStats> {
        self.peers
            .iter()
            .find(|p| &p.config.pubkey == pubkey)
            .map(PeerState::stats)
    }

    /// Returns status and counters for all configured peers.
    pub fn peers(&self) -> Vec<PeerStats> {
        self.peers.iter().map(PeerState::stats).collect()
    }

    /// Longest-prefix `AllowedIPs` cryptokey route lookup for `ip`.
    pub fn route_lookup(&self, ip: IpAddr) -> Option<[u8; 32]> {
        self.route_lookup_index(ip)
            .map(|idx| self.peers[idx].config.pubkey)
    }

    fn route_lookup_index(&self, ip: IpAddr) -> Option<usize> {
        let mut best: Option<(usize, u8)> = None;
        for (idx, peer) in self.peers.iter().enumerate() {
            for &(net, prefix_len) in &peer.config.allowed_ips {
                if ip_matches_prefix(ip, net, prefix_len) {
                    match best {
                        None => best = Some((idx, prefix_len)),
                        Some((_, best_len)) if prefix_len > best_len => {
                            best = Some((idx, prefix_len));
                        }
                        _ => {}
                    }
                }
            }
        }
        best.map(|(idx, _)| idx)
    }

    fn alloc_local_index(&mut self) -> u32 {
        let idx = self.next_local_index;
        self.next_local_index = self.next_local_index.wrapping_add(1);
        if self.next_local_index == 0 {
            self.next_local_index = 1;
        }
        idx
    }

    /// Creates a Type 1 Handshake Initiation (148 bytes) for `peer_pubkey`.
    ///
    /// `ephemeral_priv` must be 32 bytes of fresh CSPRNG entropy; `tai64n` must be a
    /// strictly increasing timestamp relative to prior initiations sent to that peer.
    pub fn create_initiation(
        &mut self,
        peer_pubkey: &[u8; 32],
        mut ephemeral_priv: [u8; 32],
        tai64n: Tai64n,
        now_secs: u64,
    ) -> Result<Vec<u8>, WgError> {
        let peer_idx = self
            .peers
            .iter()
            .position(|p| &p.config.pubkey == peer_pubkey)
            .ok_or(WgError::UnknownPeer)?;

        let local_index = self.alloc_local_index();
        let peer_pub = self.peers[peer_idx].config.pubkey;
        let valid_cookie = self.peers[peer_idx].valid_cookie(now_secs);

        // Noise_IKpsk2 initiation (WireGuard §5.4.2):
        let mut ck = initial_chain_key();
        let mut h = hash2(&initial_hash(&ck), &peer_pub);

        let e_pub = x25519_public_key(ephemeral_priv);
        ck = kdf1(&ck, &e_pub);
        h = hash2(&h, &e_pub);

        let mut dh_es = match dh_checked(ephemeral_priv, peer_pub) {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut ephemeral_priv);
                zeroize_bytes(&mut ck);
                zeroize_bytes(&mut h);
                return Err(e);
            }
        };
        let (next_ck, mut k) = kdf2(&ck, &dh_es);
        ck = next_ck;
        zeroize_bytes(&mut dh_es);

        let (ct_static, tag_static) =
            chacha20_poly1305_seal(&k, &HANDSHAKE_NONCE, &h, &self.public_key);
        zeroize_bytes(&mut k);
        let mut encrypted_static = [0u8; 48];
        encrypted_static[..32].copy_from_slice(&ct_static);
        encrypted_static[32..48].copy_from_slice(&tag_static);
        h = hash2(&h, &encrypted_static);

        let mut dh_ss = match dh_checked(self.private_key, peer_pub) {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut ephemeral_priv);
                zeroize_bytes(&mut ck);
                zeroize_bytes(&mut h);
                return Err(e);
            }
        };
        let (next_ck2, mut k2) = kdf2(&ck, &dh_ss);
        ck = next_ck2;
        zeroize_bytes(&mut dh_ss);

        let ts_bytes = tai64n.to_bytes();
        let (ct_ts, tag_ts) = chacha20_poly1305_seal(&k2, &HANDSHAKE_NONCE, &h, &ts_bytes);
        zeroize_bytes(&mut k2);
        let mut encrypted_timestamp = [0u8; 28];
        encrypted_timestamp[..12].copy_from_slice(&ct_ts);
        encrypted_timestamp[12..28].copy_from_slice(&tag_ts);
        h = hash2(&h, &encrypted_timestamp);

        let msg = HandshakeInitiation {
            sender_index: local_index,
            unencrypted_ephemeral: e_pub,
            encrypted_static,
            encrypted_timestamp,
            mac1: [0u8; 16],
            mac2: [0u8; 16],
        };
        let mut raw = msg.to_bytes();

        let m1_key = mac1_key(&peer_pub);
        let mac1 = blake2s_mac(&m1_key, &raw[..116]);
        raw[116..132].copy_from_slice(&mac1);

        if let Some(mut cookie) = valid_cookie {
            let mac2 = blake2s_mac(&cookie, &raw[..132]);
            raw[132..148].copy_from_slice(&mac2);
            zeroize_bytes(&mut cookie);
        }

        let peer = &mut self.peers[peer_idx];
        peer.pending = Some(PendingHandshake {
            local_index,
            ephemeral_priv,
            chaining_key: ck,
            hash: h,
            last_sent_mac1: mac1,
            created_at_secs: now_secs,
        });
        peer.last_sent_mac1 = Some((mac1, local_index));

        Ok(raw.to_vec())
    }

    /// Creates a Type 3 Cookie Reply (64 bytes) encrypted under `HASH(LABEL_COOKIE || self.public_key)`
    /// using `mac1` from the triggering initiation/response as AAD (`WireGuard §5.4.7`).
    pub fn create_cookie_reply(
        &self,
        receiver_index: u32,
        trigger_mac1: &[u8; 16],
        cookie: [u8; 16],
        nonce: [u8; 24],
    ) -> [u8; COOKIE_REPLY_LEN] {
        let mut key = cookie_key(&self.public_key);
        let (ct, tag) = xchacha20_poly1305_seal(&key, &nonce, trigger_mac1, &cookie);
        zeroize_bytes(&mut key);

        let mut encrypted_cookie = [0u8; 32];
        encrypted_cookie[..16].copy_from_slice(&ct);
        encrypted_cookie[16..32].copy_from_slice(&tag);
        CookieReply {
            receiver_index,
            nonce,
            encrypted_cookie,
        }
        .to_bytes()
    }

    /// Processes any inbound WireGuard UDP datagram (Types 1, 2, 3, or 4).
    ///
    /// `ephemeral_priv` is used only when generating a Type 2 response to a valid Type 1
    /// Handshake Initiation and is scrubbed before returning.
    pub fn receive_datagram(
        &mut self,
        src: Option<WgEndpoint>,
        datagram: &[u8],
        now_secs: u64,
        mut ephemeral_priv: [u8; 32],
    ) -> Result<WgEvent, WgError> {
        if datagram.len() < 4 {
            zeroize_bytes(&mut ephemeral_priv);
            return Err(WgError::InvalidMessageLength);
        }
        let res = match datagram[0] {
            MSG_HANDSHAKE_INITIATION => {
                self.handle_initiation(src, datagram, now_secs, ephemeral_priv)
            }
            MSG_HANDSHAKE_RESPONSE => self.handle_response(src, datagram, now_secs),
            MSG_COOKIE_REPLY => self.handle_cookie_reply(datagram, now_secs),
            MSG_TRANSPORT_DATA => self.handle_transport(src, datagram, now_secs),
            _ => Err(WgError::InvalidMessageType),
        };
        zeroize_bytes(&mut ephemeral_priv);
        res
    }

    fn verify_under_load_mac2(
        &self,
        src: Option<WgEndpoint>,
        msg_without_mac2: &[u8],
        mac2: &[u8; 16],
    ) -> Result<(), WgError> {
        let Some(secret) = self.under_load_cookie_secret else {
            return Ok(());
        };
        let Some(ep) = src else {
            return Err(WgError::InvalidMac2);
        };
        let mut expected_cookie = compute_cookie(&secret, ep);
        let expected_mac2 = blake2s_mac(&expected_cookie, msg_without_mac2);
        zeroize_bytes(&mut expected_cookie);
        if !ct_eq(mac2, &expected_mac2) {
            return Err(WgError::InvalidMac2);
        }
        Ok(())
    }

    fn handle_initiation(
        &mut self,
        src: Option<WgEndpoint>,
        datagram: &[u8],
        now_secs: u64,
        mut ephemeral_priv: [u8; 32],
    ) -> Result<WgEvent, WgError> {
        let msg = HandshakeInitiation::from_bytes(datagram)?;

        // DoS protection: verify mac1 in constant time BEFORE any X25519 DH!
        let m1_key = mac1_key(&self.public_key);
        let expected_mac1 = blake2s_mac(&m1_key, &datagram[..116]);
        if !ct_eq(&msg.mac1, &expected_mac1) {
            zeroize_bytes(&mut ephemeral_priv);
            return Err(WgError::InvalidMac1);
        }
        if let Err(e) = self.verify_under_load_mac2(src, &datagram[..132], &msg.mac2) {
            zeroize_bytes(&mut ephemeral_priv);
            return Err(e);
        }

        // Consume Type 1 initiation (WireGuard §5.4.2):
        let mut ck = initial_chain_key();
        let mut h = hash2(&initial_hash(&ck), &self.public_key);
        ck = kdf1(&ck, &msg.unencrypted_ephemeral);
        h = hash2(&h, &msg.unencrypted_ephemeral);

        let mut dh_es = dh_checked(self.private_key, msg.unencrypted_ephemeral)?;
        let (next_ck, mut k) = kdf2(&ck, &dh_es);
        ck = next_ck;
        zeroize_bytes(&mut dh_es);

        let mut tag_static = [0u8; 16];
        tag_static.copy_from_slice(&msg.encrypted_static[32..48]);
        let static_plain = chacha20_poly1305_open(
            &k,
            &HANDSHAKE_NONCE,
            &h,
            &msg.encrypted_static[..32],
            &tag_static,
        )
        .map_err(|_| WgError::DecryptionFailed)?;
        zeroize_bytes(&mut k);
        h = hash2(&h, &msg.encrypted_static);

        let mut peer_pub = [0u8; 32];
        peer_pub.copy_from_slice(&static_plain);

        let peer_idx = self
            .peers
            .iter()
            .position(|p| ct_eq(&p.config.pubkey, &peer_pub))
            .ok_or(WgError::UnknownPeer)?;

        let mut dh_ss = dh_checked(self.private_key, peer_pub)?;
        let (next_ck2, mut k2) = kdf2(&ck, &dh_ss);
        ck = next_ck2;
        zeroize_bytes(&mut dh_ss);

        let mut tag_ts = [0u8; 16];
        tag_ts.copy_from_slice(&msg.encrypted_timestamp[12..28]);
        let ts_plain = chacha20_poly1305_open(
            &k2,
            &HANDSHAKE_NONCE,
            &h,
            &msg.encrypted_timestamp[..12],
            &tag_ts,
        )
        .map_err(|_| WgError::DecryptionFailed)?;
        zeroize_bytes(&mut k2);
        h = hash2(&h, &msg.encrypted_timestamp);

        let mut ts_arr = [0u8; 12];
        ts_arr.copy_from_slice(&ts_plain);
        let ts = Tai64n::from_bytes(ts_arr);

        // Strictly monotonic TAI64N timestamp replay protection.
        if let Some(last_ts) = self.peers[peer_idx].last_initiation_tai64n
            && ts <= last_ts
        {
            zeroize_bytes(&mut ephemeral_priv);
            zeroize_bytes(&mut ck);
            zeroize_bytes(&mut h);
            return Err(WgError::ReplayedTimestamp);
        }

        // Construct Type 2 Handshake Response (WireGuard §5.4.3):
        let local_index = self.alloc_local_index();
        let e_r_pub = x25519_public_key(ephemeral_priv);
        ck = kdf1(&ck, &e_r_pub);
        h = hash2(&h, &e_r_pub);

        let mut dh_ee = dh_checked(ephemeral_priv, msg.unencrypted_ephemeral)?;
        ck = kdf1(&ck, &dh_ee);
        zeroize_bytes(&mut dh_ee);

        let mut dh_se = dh_checked(ephemeral_priv, peer_pub)?;
        ck = kdf1(&ck, &dh_se);
        zeroize_bytes(&mut dh_se);
        zeroize_bytes(&mut ephemeral_priv);

        let (next_ck3, mut tau, mut k3) = kdf3(&ck, &self.peers[peer_idx].config.psk);
        ck = next_ck3;
        h = hash2(&h, &tau);
        zeroize_bytes(&mut tau);

        let (_, encrypted_nothing) = chacha20_poly1305_seal(&k3, &HANDSHAKE_NONCE, &h, &[]);
        zeroize_bytes(&mut k3);
        h = hash2(&h, &encrypted_nothing);
        zeroize_bytes(&mut h);

        let resp = HandshakeResponse {
            sender_index: local_index,
            receiver_index: msg.sender_index,
            unencrypted_ephemeral: e_r_pub,
            encrypted_nothing,
            mac1: [0u8; 16],
            mac2: [0u8; 16],
        };
        let mut raw = resp.to_bytes();

        let peer_m1_key = mac1_key(&peer_pub);
        let resp_mac1 = blake2s_mac(&peer_m1_key, &raw[..60]);
        raw[60..76].copy_from_slice(&resp_mac1);

        if let Some(mut cookie) = self.peers[peer_idx].valid_cookie(now_secs) {
            let resp_mac2 = blake2s_mac(&cookie, &raw[..76]);
            raw[76..92].copy_from_slice(&resp_mac2);
            zeroize_bytes(&mut cookie);
        }

        // Derive responder transport keys: (T_recv, T_send) = KDF2(ck, "") (§5.4.5).
        let (receiving_key, sending_key) = kdf2(&ck, &[]);
        zeroize_bytes(&mut ck);

        let session = TransportSession {
            local_index,
            remote_index: msg.sender_index,
            sending_key,
            receiving_key,
            send_counter: 0,
            replay_window: AntiReplayWindow::new(),
            created_at_secs: now_secs,
            is_initiator: false,
        };

        let peer = &mut self.peers[peer_idx];
        peer.last_initiation_tai64n = Some(ts);
        peer.latest_handshake_secs = Some(now_secs);
        peer.last_sent_mac1 = Some((resp_mac1, local_index));
        if let Some(ep) = src {
            peer.config.endpoint = Some(ep);
        }
        // If no current session exists yet, install immediately so responder can transmit;
        // on rekey, stage in `next` until initiator confirms with its first Type 4 packet.
        if peer.current.is_none() {
            peer.current = Some(session);
        } else {
            peer.next = Some(session);
        }

        Ok(WgEvent::HandshakeResponse {
            peer_pubkey: peer_pub,
            response: raw.to_vec(),
        })
    }

    fn handle_response(
        &mut self,
        src: Option<WgEndpoint>,
        datagram: &[u8],
        now_secs: u64,
    ) -> Result<WgEvent, WgError> {
        let msg = HandshakeResponse::from_bytes(datagram)?;

        // DoS protection: verify mac1 BEFORE any X25519 DH!
        let m1_key = mac1_key(&self.public_key);
        let expected_mac1 = blake2s_mac(&m1_key, &datagram[..60]);
        if !ct_eq(&msg.mac1, &expected_mac1) {
            return Err(WgError::InvalidMac1);
        }
        self.verify_under_load_mac2(src, &datagram[..76], &msg.mac2)?;

        let peer_idx = self
            .peers
            .iter()
            .position(|p| {
                p.pending
                    .as_ref()
                    .is_some_and(|pend| pend.local_index == msg.receiver_index)
            })
            .ok_or(WgError::UnknownSession)?;

        // Borrow pending state without removing until AEAD succeeds (prevents DoS wipe).
        let (mut ck, mut h, mut e_i_priv, local_index) = {
            let pend = self.peers[peer_idx]
                .pending
                .as_ref()
                .ok_or(WgError::UnknownSession)?;
            (
                pend.chaining_key,
                pend.hash,
                pend.ephemeral_priv,
                pend.local_index,
            )
        };

        ck = kdf1(&ck, &msg.unencrypted_ephemeral);
        h = hash2(&h, &msg.unencrypted_ephemeral);

        let mut dh_ee = match dh_checked(e_i_priv, msg.unencrypted_ephemeral) {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut e_i_priv);
                zeroize_bytes(&mut ck);
                zeroize_bytes(&mut h);
                return Err(e);
            }
        };
        zeroize_bytes(&mut e_i_priv);
        ck = kdf1(&ck, &dh_ee);
        zeroize_bytes(&mut dh_ee);

        let mut dh_se = match dh_checked(self.private_key, msg.unencrypted_ephemeral) {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut ck);
                zeroize_bytes(&mut h);
                return Err(e);
            }
        };
        ck = kdf1(&ck, &dh_se);
        zeroize_bytes(&mut dh_se);

        let (next_ck, mut tau, mut k) = kdf3(&ck, &self.peers[peer_idx].config.psk);
        ck = next_ck;
        h = hash2(&h, &tau);
        zeroize_bytes(&mut tau);

        let empty_plain =
            chacha20_poly1305_open(&k, &HANDSHAKE_NONCE, &h, &[], &msg.encrypted_nothing)
                .map_err(|_| WgError::DecryptionFailed);
        zeroize_bytes(&mut k);
        if let Err(e) = empty_plain {
            zeroize_bytes(&mut ck);
            zeroize_bytes(&mut h);
            return Err(e);
        }
        h = hash2(&h, &msg.encrypted_nothing);
        zeroize_bytes(&mut h);

        // Derive initiator transport keys: (T_send, T_recv) = KDF2(ck, "") (§5.4.5).
        let (sending_key, receiving_key) = kdf2(&ck, &[]);
        zeroize_bytes(&mut ck);

        let session = TransportSession {
            local_index,
            remote_index: msg.sender_index,
            sending_key,
            receiving_key,
            send_counter: 0,
            replay_window: AntiReplayWindow::new(),
            created_at_secs: now_secs,
            is_initiator: true,
        };

        let peer = &mut self.peers[peer_idx];
        let peer_pubkey = peer.config.pubkey;
        // Drop and zeroize pending handshake & evicted previous session.
        peer.pending = None;
        peer.previous = peer.current.take();
        peer.current = Some(session);
        peer.latest_handshake_secs = Some(now_secs);
        if let Some(ep) = src {
            peer.config.endpoint = Some(ep);
        }

        Ok(WgEvent::HandshakeComplete { peer_pubkey })
    }

    fn handle_cookie_reply(&mut self, datagram: &[u8], now_secs: u64) -> Result<WgEvent, WgError> {
        let msg = CookieReply::from_bytes(datagram)?;

        let peer_idx = self
            .peers
            .iter()
            .position(|p| {
                p.last_sent_mac1
                    .is_some_and(|(_, idx)| idx == msg.receiver_index)
            })
            .ok_or(WgError::UnknownSession)?;

        let (aad_mac1, _) = self.peers[peer_idx]
            .last_sent_mac1
            .ok_or(WgError::UnknownSession)?;
        let peer_pubkey = self.peers[peer_idx].config.pubkey;

        let mut key = cookie_key(&peer_pubkey);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&msg.encrypted_cookie[16..32]);
        let decrypted = xchacha20_poly1305_open(
            &key,
            &msg.nonce,
            &aad_mac1,
            &msg.encrypted_cookie[..16],
            &tag,
        );
        zeroize_bytes(&mut key);

        let cookie_vec = decrypted?;
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(&cookie_vec);
        self.peers[peer_idx].cookie = Some(StoredCookie {
            value: cookie,
            received_at_secs: now_secs,
        });

        Ok(WgEvent::CookieUpdated { peer_pubkey })
    }

    fn handle_transport(
        &mut self,
        src: Option<WgEndpoint>,
        datagram: &[u8],
        now_secs: u64,
    ) -> Result<WgEvent, WgError> {
        let hdr = TransportHeader::from_bytes(datagram)?;
        let body = &datagram[TRANSPORT_HEADER_LEN..];
        let ct_len = body.len() - AEAD_TAG_LEN;
        let ciphertext = &body[..ct_len];
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&body[ct_len..]);

        // Locate peer and matching session slot (`current`, `next`, or `previous`).
        #[derive(Clone, Copy)]
        enum Slot {
            Current,
            Next,
            Previous,
        }

        let mut found: Option<(usize, Slot)> = None;
        for (idx, peer) in self.peers.iter().enumerate() {
            if peer
                .current
                .as_ref()
                .is_some_and(|s| s.local_index == hdr.receiver_index)
            {
                found = Some((idx, Slot::Current));
                break;
            }
            if peer
                .next
                .as_ref()
                .is_some_and(|s| s.local_index == hdr.receiver_index)
            {
                found = Some((idx, Slot::Next));
                break;
            }
            if peer
                .previous
                .as_ref()
                .is_some_and(|s| s.local_index == hdr.receiver_index)
            {
                found = Some((idx, Slot::Previous));
                break;
            }
        }
        let (peer_idx, slot) = found.ok_or(WgError::UnknownSession)?;

        // Check session expiry and pre-check replay window BEFORE AEAD decryption.
        let recv_key = {
            let peer = &self.peers[peer_idx];
            let session = match slot {
                Slot::Current => peer.current.as_ref(),
                Slot::Next => peer.next.as_ref(),
                Slot::Previous => peer.previous.as_ref(),
            }
            .ok_or(WgError::UnknownSession)?;

            if session.is_expired(now_secs) {
                return Err(WgError::SessionExpired);
            }
            if !session.replay_window.check(hdr.counter) {
                return Err(WgError::ReplayedCounter);
            }
            session.receiving_key
        };

        let nonce = transport_nonce(hdr.counter);
        let mut plaintext = chacha20_poly1305_open(&recv_key, &nonce, &[], ciphertext, &tag)
            .map_err(|_| WgError::DecryptionFailed)?;

        // Commit replay window & promote `next` session ONLY after AEAD authentication succeeds.
        let peer_pubkey = {
            let peer = &mut self.peers[peer_idx];
            let accepted = match slot {
                Slot::Current => peer
                    .current
                    .as_mut()
                    .is_some_and(|s| s.replay_window.accept(hdr.counter)),
                Slot::Next => peer
                    .next
                    .as_mut()
                    .is_some_and(|s| s.replay_window.accept(hdr.counter)),
                Slot::Previous => peer
                    .previous
                    .as_mut()
                    .is_some_and(|s| s.replay_window.accept(hdr.counter)),
            };
            if !accepted {
                return Err(WgError::ReplayedCounter);
            }
            if matches!(slot, Slot::Next) {
                let promoted = peer.next.take();
                peer.previous = peer.current.take();
                peer.current = promoted;
            }
            peer.last_rx_secs = now_secs;
            peer.rx_bytes = peer.rx_bytes.saturating_add(plaintext.len() as u64);
            if let Some(ep) = src {
                peer.config.endpoint = Some(ep);
            }
            peer.config.pubkey
        };

        // Empty plaintext is a WireGuard keepalive packet.
        if plaintext.is_empty() {
            return Ok(WgEvent::Keepalive { peer_pubkey });
        }

        // Parse inner IPv4/IPv6 header, strip 16-byte padding, and enforce strict reverse-path
        // AllowedIPs cryptokey verification.
        let (src_ip, _dst_ip, exact_len) = parse_ip_endpoints_and_len(&plaintext)?;
        plaintext.truncate(exact_len);

        if self.route_lookup_index(src_ip) != Some(peer_idx) {
            return Err(WgError::AllowedIpMismatch);
        }

        Ok(WgEvent::Packet {
            peer_pubkey,
            ip_packet: plaintext,
        })
    }

    /// Routes an outbound IPv4/IPv6 packet via longest-prefix `AllowedIPs` lookup, pads to
    /// 16-byte alignment, and encrypts it into a Type 4 Transport Data datagram.
    pub fn encapsulate(
        &mut self,
        ip_packet: &[u8],
        now_secs: u64,
    ) -> Result<EncapsulatedPacket, WgError> {
        let (_src_ip, dst_ip, exact_len) = parse_ip_endpoints_and_len(ip_packet)?;
        let peer_idx = self.route_lookup_index(dst_ip).ok_or(WgError::NoRoute)?;
        self.encapsulate_for_peer_index(peer_idx, &ip_packet[..exact_len], now_secs)
    }

    /// Builds an encrypted 0-length Type 4 keepalive datagram for `peer_pubkey`.
    pub fn encapsulate_keepalive(
        &mut self,
        peer_pubkey: &[u8; 32],
        now_secs: u64,
    ) -> Result<EncapsulatedPacket, WgError> {
        let peer_idx = self
            .peers
            .iter()
            .position(|p| &p.config.pubkey == peer_pubkey)
            .ok_or(WgError::UnknownPeer)?;
        self.encapsulate_for_peer_index(peer_idx, &[], now_secs)
    }

    fn encapsulate_for_peer_index(
        &mut self,
        peer_idx: usize,
        payload: &[u8],
        now_secs: u64,
    ) -> Result<EncapsulatedPacket, WgError> {
        let peer = &mut self.peers[peer_idx];
        let session = peer.current.as_mut().ok_or(WgError::NoActiveSession)?;

        if session.is_expired(now_secs) || session.send_counter >= REJECT_AFTER_MESSAGES {
            // Scrub expired session keys immediately.
            peer.current = None;
            return Err(WgError::SessionExpired);
        }

        let counter = session.send_counter;
        let remote_index = session.remote_index;
        let sending_key = session.sending_key;
        let needs_rekey = session.needs_rekey(now_secs);

        session.send_counter = counter + 1;

        // WireGuard §5.4.6: pad non-empty packets with zeros to a multiple of 16 bytes.
        let padded_len = if payload.is_empty() {
            0
        } else {
            (payload.len() + (TRANSPORT_PADDING_ALIGN - 1)) & !(TRANSPORT_PADDING_ALIGN - 1)
        };
        let mut padded = Vec::with_capacity(padded_len);
        padded.extend_from_slice(payload);
        padded.resize(padded_len, 0);

        let nonce = transport_nonce(counter);
        let (ciphertext, tag) = chacha20_poly1305_seal(&sending_key, &nonce, &[], &padded);

        let hdr = TransportHeader {
            receiver_index: remote_index,
            counter,
        };
        let mut datagram = Vec::with_capacity(TRANSPORT_HEADER_LEN + ciphertext.len() + AEAD_TAG_LEN);
        datagram.extend_from_slice(&hdr.to_bytes());
        datagram.extend_from_slice(&ciphertext);
        datagram.extend_from_slice(&tag);

        peer.last_tx_secs = now_secs;
        peer.tx_bytes = peer.tx_bytes.saturating_add(payload.len() as u64);

        Ok(EncapsulatedPacket {
            peer_pubkey: peer.config.pubkey,
            endpoint: peer.config.endpoint,
            datagram,
            needs_rekey,
        })
    }

    /// Evaluates per-peer expiry, rekey thresholds, and persistent keepalive timers.
    ///
    /// Expired sessions (`>= REJECT_AFTER_TIME_SECS`) are dropped and volatile-zeroized.
    pub fn poll_timers(&mut self, now_secs: u64) -> Vec<WgTimerAction> {
        let mut actions = Vec::new();
        for peer in &mut self.peers {
            if peer
                .current
                .as_ref()
                .is_some_and(|s| s.is_expired(now_secs))
            {
                peer.current = None;
            }
            if peer
                .previous
                .as_ref()
                .is_some_and(|s| s.is_expired(now_secs))
            {
                peer.previous = None;
            }
            if peer.next.as_ref().is_some_and(|s| s.is_expired(now_secs)) {
                peer.next = None;
            }
            if peer
                .cookie
                .as_ref()
                .is_some_and(|c| now_secs.saturating_sub(c.received_at_secs) >= COOKIE_LIFETIME_SECS)
            {
                peer.cookie = None;
            }
            if peer
                .pending
                .as_ref()
                .is_some_and(|p| now_secs.saturating_sub(p.created_at_secs) >= REKEY_TIMEOUT_SECS)
            {
                peer.pending = None;
            }

            if let Some(ref cur) = peer.current {
                if cur.needs_rekey(now_secs) && peer.pending.is_none() {
                    actions.push(WgTimerAction::InitiateRekey {
                        peer_pubkey: peer.config.pubkey,
                    });
                } else if peer.config.persistent_keepalive_secs > 0
                    && now_secs.saturating_sub(peer.last_tx_secs)
                        >= peer.config.persistent_keepalive_secs as u64
                {
                    actions.push(WgTimerAction::SendKeepalive {
                        peer_pubkey: peer.config.pubkey,
                    });
                }
            }
        }
        actions
    }
}

// ============================================================================
// Comprehensive Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::ipv6::{IPV6_NEXT_UDP, Ipv6Addr, encode_ipv6};
    use crate::proto::{IP_PROTO_UDP, Ipv4Addr, encode_ipv4};

    fn make_ipv4_pkt(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        encode_ipv4(Ipv4Addr(src), Ipv4Addr(dst), IP_PROTO_UDP, 1, payload)
    }

    fn make_ipv6_pkt(src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> Vec<u8> {
        encode_ipv6(Ipv6Addr(src), Ipv6Addr(dst), IPV6_NEXT_UDP, 64, payload)
    }

    fn setup_pair(psk: [u8; 32]) -> (WgInterface, WgInterface, [u8; 32], [u8; 32]) {
        let init_priv = [0x11u8; 32];
        let resp_priv = [0x22u8; 32];
        let init_pub = generate_public_key(init_priv);
        let resp_pub = generate_public_key(resp_priv);

        let mut initiator = WgInterface::new(init_priv);
        let mut responder = WgInterface::new(resp_priv);

        let mut resp_cfg = PeerConfig::new(resp_pub);
        resp_cfg.psk = psk;
        resp_cfg.endpoint = Some(WgEndpoint::new(IpAddr::V4([198, 51, 100, 2]), 51820));
        resp_cfg.allowed_ips = vec![
            (IpAddr::V4([10, 200, 0, 2]), 32),
            (IpAddr::V6(Ipv6Addr::new([0xfd00, 0, 0, 0, 0, 0, 0, 2]).octets()), 128),
        ];
        resp_cfg.persistent_keepalive_secs = 25;
        initiator.add_peer(resp_cfg).expect("add responder peer");

        let mut init_cfg = PeerConfig::new(init_pub);
        init_cfg.psk = psk;
        init_cfg.endpoint = Some(WgEndpoint::new(IpAddr::V4([198, 51, 100, 1]), 51820));
        init_cfg.allowed_ips = vec![
            (IpAddr::V4([10, 200, 0, 1]), 32),
            (IpAddr::V6(Ipv6Addr::new([0xfd00, 0, 0, 0, 0, 0, 0, 1]).octets()), 128),
        ];
        responder.add_peer(init_cfg).expect("add initiator peer");

        (initiator, responder, init_pub, resp_pub)
    }

    fn do_handshake(
        initiator: &mut WgInterface,
        responder: &mut WgInterface,
        init_pub: [u8; 32],
        resp_pub: [u8; 32],
        eph_i: [u8; 32],
        eph_r: [u8; 32],
        ts: Tai64n,
        now: u64,
    ) {
        let init_msg = initiator
            .create_initiation(&resp_pub, eph_i, ts, now)
            .expect("create initiation");
        assert_eq!(init_msg.len(), HANDSHAKE_INITIATION_LEN);
        assert_eq!(init_msg[0], MSG_HANDSHAKE_INITIATION);

        let resp_ev = responder
            .receive_datagram(
                Some(WgEndpoint::new(IpAddr::V4([198, 51, 100, 1]), 51820)),
                &init_msg,
                now,
                eph_r,
            )
            .expect("responder handle initiation");

        let resp_msg = match resp_ev {
            WgEvent::HandshakeResponse {
                peer_pubkey,
                response,
            } => {
                assert_eq!(peer_pubkey, init_pub);
                assert_eq!(response.len(), HANDSHAKE_RESPONSE_LEN);
                assert_eq!(response[0], MSG_HANDSHAKE_RESPONSE);
                response
            }
            other => panic!("expected HandshakeResponse, got {other:?}"),
        };

        let comp_ev = initiator
            .receive_datagram(
                Some(WgEndpoint::new(IpAddr::V4([198, 51, 100, 2]), 51820)),
                &resp_msg,
                now,
                [0u8; 32],
            )
            .expect("initiator handle response");
        assert_eq!(comp_ev, WgEvent::HandshakeComplete { peer_pubkey: resp_pub });
    }

    #[test]
    fn handshake_and_bidirectional_ipv4_ipv6_transport_without_psk() {
        let (mut init, mut resp, init_pub, resp_pub) = setup_pair([0u8; 32]);
        do_handshake(
            &mut init,
            &mut resp,
            init_pub,
            resp_pub,
            [0xA1; 32],
            [0xB2; 32],
            Tai64n::from_unix(1_700_000_000, 100),
            1000,
        );

        // 1. Initiator -> Responder IPv4 packet (non-16B-aligned length to test padding trim!).
        let pkt_v4 = make_ipv4_pkt([10, 200, 0, 1], [10, 200, 0, 2], b"hello wireguard v4!");
        let enc_v4 = init.encapsulate(&pkt_v4, 1001).expect("encapsulate v4");
        assert_eq!(enc_v4.peer_pubkey, resp_pub);
        assert!(!enc_v4.needs_rekey);
        // Verify 16-byte padding alignment on the wire.
        assert_eq!((enc_v4.datagram.len() - TRANSPORT_HEADER_LEN - AEAD_TAG_LEN) % 16, 0);

        let dec_v4 = resp
            .receive_datagram(None, &enc_v4.datagram, 1001, [0; 32])
            .expect("decapsulate v4");
        assert_eq!(
            dec_v4,
            WgEvent::Packet {
                peer_pubkey: init_pub,
                ip_packet: pkt_v4,
            }
        );

        // 2. Responder -> Initiator IPv6 packet.
        let src_v6 = Ipv6Addr::new([0xfd00, 0, 0, 0, 0, 0, 0, 2]).octets();
        let dst_v6 = Ipv6Addr::new([0xfd00, 0, 0, 0, 0, 0, 0, 1]).octets();
        let pkt_v6 = make_ipv6_pkt(src_v6, dst_v6, b"ipv6-over-wireguard");
        let enc_v6 = resp.encapsulate(&pkt_v6, 1002).expect("encapsulate v6");
        assert_eq!(enc_v6.peer_pubkey, init_pub);

        let dec_v6 = init
            .receive_datagram(None, &enc_v6.datagram, 1002, [0; 32])
            .expect("decapsulate v6");
        assert_eq!(
            dec_v6,
            WgEvent::Packet {
                peer_pubkey: resp_pub,
                ip_packet: pkt_v6,
            }
        );

        // 3. Keepalive packet (exact 32 bytes: 16B header + 0B payload + 16B tag).
        let ka = init
            .encapsulate_keepalive(&resp_pub, 1003)
            .expect("encapsulate keepalive");
        assert_eq!(ka.datagram.len(), TRANSPORT_MIN_LEN);
        let ka_ev = resp
            .receive_datagram(None, &ka.datagram, 1003, [0; 32])
            .expect("receive keepalive");
        assert_eq!(ka_ev, WgEvent::Keepalive { peer_pubkey: init_pub });
    }

    #[test]
    fn handshake_with_psk_succeeds_and_mismatched_psk_fails() {
        let psk = [0x5Au8; 32];
        let (mut init, mut resp, init_pub, resp_pub) = setup_pair(psk);
        do_handshake(
            &mut init,
            &mut resp,
            init_pub,
            resp_pub,
            [0xC3; 32],
            [0xD4; 32],
            Tai64n::from_unix(1_700_000_001, 0),
            2000,
        );

        let pkt = make_ipv4_pkt([10, 200, 0, 1], [10, 200, 0, 2], b"psk-protected");
        let enc = init.encapsulate(&pkt, 2001).expect("encapsulate psk");
        let ev = resp
            .receive_datagram(None, &enc.datagram, 2001, [0; 32])
            .expect("decapsulate psk");
        assert_eq!(
            ev,
            WgEvent::Packet {
                peer_pubkey: init_pub,
                ip_packet: pkt,
            }
        );

        // Mismatched PSK must fail authentication on Type 2 Response!
        let (mut init2, mut resp2, _, resp_pub2) = setup_pair([0x5Au8; 32]);
        let mut wrong_cfg = PeerConfig::new(resp_pub2);
        wrong_cfg.psk = [0x99u8; 32];
        wrong_cfg.allowed_ips = vec![(IpAddr::V4([10, 200, 0, 2]), 32)];
        init2.add_peer(wrong_cfg).expect("update wrong psk");

        let init_msg = init2
            .create_initiation(&resp_pub2, [0xE5; 32], Tai64n::from_unix(1_700_000_002, 0), 2000)
            .expect("create initiation");
        let resp_msg = match resp2
            .receive_datagram(None, &init_msg, 2000, [0xF6; 32])
            .expect("responder creates response")
        {
            WgEvent::HandshakeResponse { response, .. } => response,
            _ => unreachable!(),
        };
        assert_eq!(
            init2.receive_datagram(None, &resp_msg, 2000, [0; 32]),
            Err(WgError::DecryptionFailed)
        );
    }

    #[test]
    fn anti_replay_window_duplicates_out_of_order_and_stale() {
        // Direct unit test of the 2048-bit sliding window boundaries.
        let mut win = AntiReplayWindow::new();
        assert!(win.accept(0));
        assert!(!win.accept(0)); // duplicate
        assert!(win.accept(10));
        assert!(win.accept(5)); // out-of-order within window
        assert!(!win.accept(5)); // duplicate out-of-order
        assert!(win.accept(1));
        assert!(!win.accept(0)); // already seen

        // Jump ahead by 2047: counter 10 was seen; counter 11..=2056 unseen.
        assert!(win.accept(2057));
        assert!(!win.accept(10)); // 2057 - 10 = 2047 (in window, already seen)
        assert!(!win.accept(9)); // 2057 - 9 = 2048 (stale!)
        assert!(!win.accept(1)); // stale (> 2048 behind)
        assert!(win.accept(11)); // 2057 - 11 = 2046 (in window, unseen!)
        assert!(!win.accept(11)); // now duplicate

        // End-to-end transport test: duplicate, out-of-order, and stale > 2048 behind.
        let (mut init, mut resp, init_pub, resp_pub) = setup_pair([0u8; 32]);
        do_handshake(
            &mut init,
            &mut resp,
            init_pub,
            resp_pub,
            [0x31; 32],
            [0x42; 32],
            Tai64n::from_unix(1_700_000_010, 0),
            3000,
        );

        let pkt0 = make_ipv4_pkt([10, 200, 0, 1], [10, 200, 0, 2], b"pkt-0");
        let pkt1 = make_ipv4_pkt([10, 200, 0, 1], [10, 200, 0, 2], b"pkt-1");
        let pkt2 = make_ipv4_pkt([10, 200, 0, 1], [10, 200, 0, 2], b"pkt-2");
        let enc0 = init.encapsulate(&pkt0, 3001).expect("enc 0");
        let enc1 = init.encapsulate(&pkt1, 3001).expect("enc 1");
        let enc2 = init.encapsulate(&pkt2, 3001).expect("enc 2");

        // Deliver out-of-order: 2, then 0, then 1.
        assert!(resp.receive_datagram(None, &enc2.datagram, 3001, [0; 32]).is_ok());
        assert!(resp.receive_datagram(None, &enc0.datagram, 3001, [0; 32]).is_ok());
        assert!(resp.receive_datagram(None, &enc1.datagram, 3001, [0; 32]).is_ok());

        // Replaying any of them is rejected.
        assert_eq!(
            resp.receive_datagram(None, &enc1.datagram, 3001, [0; 32]),
            Err(WgError::ReplayedCounter)
        );

        // Generate a packet at counter 3 (held back), then advance sender past counter 2100.
        let enc_held = init.encapsulate(&pkt0, 3002).expect("enc 3");
        init.peers[0].current.as_mut().unwrap().send_counter = 2100;
        let enc_far = init.encapsulate(&pkt2, 3002).expect("enc 2100");
        assert!(resp.receive_datagram(None, &enc_far.datagram, 3002, [0; 32]).is_ok());

        // Counter 3 is now 2097 behind (> 2048) -> rejected as stale!
        assert_eq!(
            resp.receive_datagram(None, &enc_held.datagram, 3002, [0; 32]),
            Err(WgError::ReplayedCounter)
        );
    }

    #[test]
    fn tampered_mac1_tampered_tag_replayed_tai64n_and_spoofed_ip_rejected() {
        let (mut init, mut resp, init_pub, resp_pub) = setup_pair([0u8; 32]);
        let ts1 = Tai64n::from_unix(1_700_000_100, 500);
        let init_msg = init
            .create_initiation(&resp_pub, [0x51; 32], ts1, 4000)
            .expect("create init");

        // 1. Tampered mac1 rejected before DH.
        let mut bad_mac1 = init_msg.clone();
        bad_mac1[120] ^= 0x01;
        assert_eq!(
            resp.receive_datagram(None, &bad_mac1, 4000, [0x62; 32]),
            Err(WgError::InvalidMac1)
        );

        // Complete legitimate handshake at ts1.
        let resp_msg = match resp
            .receive_datagram(None, &init_msg, 4000, [0x62; 32])
            .expect("accept legit init")
        {
            WgEvent::HandshakeResponse { response, .. } => response,
            _ => unreachable!(),
        };

        // 2. Replayed TAI64N timestamp (equal AND older) rejected!
        assert_eq!(
            resp.receive_datagram(None, &init_msg, 4001, [0x63; 32]),
            Err(WgError::ReplayedTimestamp)
        );
        let older_init = init
            .create_initiation(
                &resp_pub,
                [0x52; 32],
                Tai64n::from_unix(1_700_000_100, 499),
                4001,
            )
            .expect("older init");
        assert_eq!(
            resp.receive_datagram(None, &older_init, 4001, [0x64; 32]),
            Err(WgError::ReplayedTimestamp)
        );

        // Restore pending for the first initiation by running a fresh ts2 handshake.
        let ts2 = Tai64n::from_unix(1_700_000_101, 0);
        do_handshake(
            &mut init,
            &mut resp,
            init_pub,
            resp_pub,
            [0x53; 32],
            [0x65; 32],
            ts2,
            4002,
        );
        let _ = resp_msg;

        // 3. Tampered ciphertext authentication tag rejected (and must NOT advance replay window).
        let pkt = make_ipv4_pkt([10, 200, 0, 1], [10, 200, 0, 2], b"integrity-check");
        let enc = init.encapsulate(&pkt, 4003).expect("enc");
        let mut tampered = enc.datagram.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert_eq!(
            resp.receive_datagram(None, &tampered, 4003, [0; 32]),
            Err(WgError::DecryptionFailed)
        );
        // Untampered copy with the same counter STILL succeeds (forged packet didn't poison window!).
        assert!(resp.receive_datagram(None, &enc.datagram, 4003, [0; 32]).is_ok());

        // 4. Spoofed source IP outside AllowedIPs rejected!
        let spoofed = make_ipv4_pkt([10, 200, 0, 99], [10, 200, 0, 2], b"spoofed-src");
        let enc_spoof = init.encapsulate(&spoofed, 4004).expect("enc spoof");
        assert_eq!(
            resp.receive_datagram(None, &enc_spoof.datagram, 4004, [0; 32]),
            Err(WgError::AllowedIpMismatch)
        );
    }

    #[test]
    fn cryptokey_routing_longest_prefix_multi_peer_and_rekey_expiry() {
        let mut gw = WgInterface::new([0x01; 32]);
        let peer_default = generate_public_key([0x10; 32]);
        let peer_subnet = generate_public_key([0x20; 32]);
        let peer_host = generate_public_key([0x30; 32]);

        let mut c_def = PeerConfig::new(peer_default);
        c_def.allowed_ips = vec![
            (IpAddr::V4([0, 0, 0, 0]), 0),
            (IpAddr::V6([0; 16]), 0),
        ];
        let mut c_sub = PeerConfig::new(peer_subnet);
        c_sub.allowed_ips = vec![
            (IpAddr::V4([10, 10, 0, 0]), 16),
            (IpAddr::V6(Ipv6Addr::new([0xfd00, 0x1234, 0, 0, 0, 0, 0, 0]).octets()), 32),
        ];
        let mut c_host = PeerConfig::new(peer_host);
        c_host.allowed_ips = vec![
            (IpAddr::V4([10, 10, 1, 5]), 32),
            (IpAddr::V6(Ipv6Addr::new([0xfd00, 0x1234, 0, 0, 0, 0, 0, 5]).octets()), 128),
        ];

        gw.add_peer(c_def).expect("add default peer");
        gw.add_peer(c_sub).expect("add subnet peer");
        gw.add_peer(c_host).expect("add host peer");

        // IPv4 longest-prefix matching.
        assert_eq!(gw.route_lookup(IpAddr::V4([10, 10, 1, 5])), Some(peer_host));
        assert_eq!(gw.route_lookup(IpAddr::V4([10, 10, 99, 1])), Some(peer_subnet));
        assert_eq!(gw.route_lookup(IpAddr::V4([8, 8, 8, 8])), Some(peer_default));

        // IPv6 longest-prefix matching.
        assert_eq!(
            gw.route_lookup(IpAddr::V6(
                Ipv6Addr::new([0xfd00, 0x1234, 0, 0, 0, 0, 0, 5]).octets()
            )),
            Some(peer_host)
        );
        assert_eq!(
            gw.route_lookup(IpAddr::V6(
                Ipv6Addr::new([0xfd00, 0x1234, 0xABCD, 0, 0, 0, 0, 1]).octets()
            )),
            Some(peer_subnet)
        );
        assert_eq!(
            gw.route_lookup(IpAddr::V6(
                Ipv6Addr::new([0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888]).octets()
            )),
            Some(peer_default)
        );

        // Invalid prefix length rejected.
        let mut bad = PeerConfig::new(generate_public_key([0x40; 32]));
        bad.allowed_ips = vec![(IpAddr::V4([10, 0, 0, 0]), 33)];
        assert_eq!(gw.add_peer(bad), Err(WgError::InvalidPrefixLen));

        // Rekey & expiry timers.
        let (mut init, mut resp, init_pub, resp_pub) = setup_pair([0u8; 32]);
        do_handshake(
            &mut init,
            &mut resp,
            init_pub,
            resp_pub,
            [0x71; 32],
            [0x82; 32],
            Tai64n::from_unix(1_700_000_200, 0),
            5000,
        );

        // At t = 5025 (25s elapsed), persistent keepalive fires.
        let acts_ka = init.poll_timers(5025);
        assert_eq!(acts_ka, vec![WgTimerAction::SendKeepalive { peer_pubkey: resp_pub }]);

        // At t = 5120 (120s = REKEY_AFTER_TIME_SECS), initiator flags rekey.
        let pkt = make_ipv4_pkt([10, 200, 0, 1], [10, 200, 0, 2], b"rekey-soon");
        let enc = init.encapsulate(&pkt, 5120).expect("still valid at 120s");
        assert!(enc.needs_rekey);
        let acts_rekey = init.poll_timers(5120);
        assert_eq!(
            acts_rekey,
            vec![WgTimerAction::InitiateRekey { peer_pubkey: resp_pub }]
        );

        // At t = 5180 (180s = REJECT_AFTER_TIME_SECS), session expires and is rejected.
        assert_eq!(init.encapsulate(&pkt, 5180), Err(WgError::SessionExpired));
    }

    #[test]
    fn type3_cookie_reply_and_under_load_mac2_flow() {
        let (mut init, mut resp, init_pub, resp_pub) = setup_pair([0u8; 32]);
        let cookie_secret = [0xEEu8; 32];
        resp.set_under_load_cookie_secret(Some(cookie_secret));

        let init_ep = WgEndpoint::new(IpAddr::V4([198, 51, 100, 1]), 51820);
        let init_msg1 = init
            .create_initiation(&resp_pub, [0x91; 32], Tai64n::from_unix(1_700_000_300, 0), 6000)
            .expect("init1");

        // Under load, initiation without valid mac2 is rejected with InvalidMac2.
        assert_eq!(
            resp.receive_datagram(Some(init_ep), &init_msg1, 6000, [0x92; 32]),
            Err(WgError::InvalidMac2)
        );

        // Responder issues Type 3 CookieReply (64 bytes) encrypted with XChaCha20-Poly1305.
        let parsed1 = HandshakeInitiation::from_bytes(&init_msg1).expect("parse init1");
        let cookie = compute_cookie(&cookie_secret, init_ep);
        let cookie_reply = resp.create_cookie_reply(
            parsed1.sender_index,
            &parsed1.mac1,
            cookie,
            [0x44u8; 24],
        );
        assert_eq!(cookie_reply.len(), COOKIE_REPLY_LEN);
        assert_eq!(cookie_reply[0], MSG_COOKIE_REPLY);

        // Initiator decrypts CookieReply and stores the cookie.
        let ev = init
            .receive_datagram(None, &cookie_reply, 6001, [0; 32])
            .expect("process cookie reply");
        assert_eq!(ev, WgEvent::CookieUpdated { peer_pubkey: resp_pub });

        // Next initiation automatically populates valid mac2 and succeeds under load!
        let init_msg2 = init
            .create_initiation(&resp_pub, [0x93; 32], Tai64n::from_unix(1_700_000_301, 0), 6002)
            .expect("init2 with mac2");
        let parsed2 = HandshakeInitiation::from_bytes(&init_msg2).expect("parse init2");
        assert_ne!(parsed2.mac2, [0u8; 16]);

        let resp_ev = resp
            .receive_datagram(Some(init_ep), &init_msg2, 6002, [0x94; 32])
            .expect("responder accepts initiation with valid mac2");
        match resp_ev {
            WgEvent::HandshakeResponse { peer_pubkey, .. } => assert_eq!(peer_pubkey, init_pub),
            other => panic!("expected HandshakeResponse, got {other:?}"),
        }
    }

    #[test]
    fn hchacha20_draft_irtf_vector_and_rekey_promotion_and_roaming() {
        // draft-irtf-cfrg-xchacha §2.2.1 HChaCha20 official test vector.
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce16: [u8; 16] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41,
            0x59, 0x27,
        ];
        let expected_subkey: [u8; 32] = [
            0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87,
            0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13,
            0x26, 0xd3, 0xec, 0xdc,
        ];
        assert_eq!(hchacha20(&key, &nonce16), expected_subkey);

        // Low-order Curve25519 point rejected by DH.
        assert_eq!(dh_checked([0x42; 32], [0u8; 32]), Err(WgError::LowOrderPoint));

        // Seamless rekey: responder stages new session in `next`, promotes on first Type 4 packet,
        // still decrypts in-flight packet from `previous`, and updates roaming endpoint!
        let (mut init, mut resp, init_pub, resp_pub) = setup_pair([0u8; 32]);
        do_handshake(
            &mut init,
            &mut resp,
            init_pub,
            resp_pub,
            [0x12; 32],
            [0x23; 32],
            Tai64n::from_unix(1_700_000_400, 0),
            7000,
        );

        let inflight_old = init
            .encapsulate(
                &make_ipv4_pkt([10, 200, 0, 1], [10, 200, 0, 2], b"old-session-inflight"),
                7010,
            )
            .expect("encapsulate old");

        // Rekey at t = 7120.
        do_handshake(
            &mut init,
            &mut resp,
            init_pub,
            resp_pub,
            [0x34; 32],
            [0x45; 32],
            Tai64n::from_unix(1_700_000_520, 0),
            7120,
        );

        // Send packet on new session from a roamed IP/port -> promotes responder's `next` to `current`.
        let roamed_ep = WgEndpoint::new(IpAddr::V4([203, 0, 113, 77]), 49999);
        let pkt_new = make_ipv4_pkt([10, 200, 0, 1], [10, 200, 0, 2], b"new-session");
        let enc_new = init.encapsulate(&pkt_new, 7121).expect("encapsulate new");
        assert_eq!(
            resp.receive_datagram(Some(roamed_ep), &enc_new.datagram, 7121, [0; 32]),
            Ok(WgEvent::Packet {
                peer_pubkey: init_pub,
                ip_packet: pkt_new,
            })
        );
        assert_eq!(
            resp.peer_stats(&init_pub).unwrap().endpoint,
            Some(roamed_ep)
        );

        // In-flight packet encrypted under the previous session STILL decrypts cleanly!
        assert!(
            resp.receive_datagram(None, &inflight_old.datagram, 7121, [0; 32])
                .is_ok()
        );

        // Responder replies using the promoted new session -> initiator decrypts cleanly!
        let reply = make_ipv4_pkt([10, 200, 0, 2], [10, 200, 0, 1], b"reply-on-new-session");
        let enc_reply = resp.encapsulate(&reply, 7122).expect("responder reply");
        assert_eq!(enc_reply.endpoint, Some(roamed_ep));
        assert_eq!(
            init.receive_datagram(None, &enc_reply.datagram, 7122, [0; 32]),
            Ok(WgEvent::Packet {
                peer_pubkey: resp_pub,
                ip_packet: reply,
            })
        );
    }
}
