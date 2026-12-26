//! Zero-dependency `#![no_std]` + `alloc` TLS 1.3 (RFC 8446) client implementing
//! `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), `TLS_AES_128_GCM_SHA256` (`0x1301`),
//! and `TLS_AES_256_GCM_SHA384` (`0x1302`) with X25519 key exchange and X.509v3 +
//! Ed25519 / ECDSA P-256 / ECDSA P-384 authentication.
//!
//! Cryptographic primitives and X.509v3/ASN.1 DER parsing are provided by [`cairn_crypto`]
//! and re-exported here for backwards compatibility.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_abi::errno;
use cairn_crypto::x509::{self, SubjectPublicKey};

use crate::proto::Ipv4Addr;

pub use cairn_crypto::{
    AEAD_TAG_LEN, Sha256, Sha384, Sha512, X25519_BASEPOINT, aes128_encrypt_block, aes128_gcm_open,
    aes128_gcm_seal, aes256_encrypt_block, aes256_gcm_open, aes256_gcm_seal, chacha20_block,
    chacha20_poly1305_open, chacha20_poly1305_seal, chacha20_xor, ct_eq, ecdsa_p256_verify,
    ecdsa_p256_verify_digest, ecdsa_p384_verify, ecdsa_p384_verify_message,
    ecdsa_p384_verify_slices, ed25519_public_key, ed25519_sign, ed25519_verify, hkdf_expand,
    hkdf_expand_sha384, hkdf_extract, hkdf_extract_sha384, hmac_sha256, hmac_sha384, poly1305_mac,
    sha256, sha384, sha512, x25519, x25519_public_key,
};

// ============================================================================
// Constants (RFC 8446)
// ============================================================================

/// TLS 1.3 cipher suite `TLS_AES_128_GCM_SHA256`.
pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
/// TLS 1.3 cipher suite `TLS_AES_256_GCM_SHA384`.
pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
/// TLS 1.3 cipher suite `TLS_CHACHA20_POLY1305_SHA256`.
pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// TLS 1.3 signature scheme `ecdsa_secp256r1_sha256`.
pub const SIG_SCHEME_ECDSA_SECP256R1_SHA256: u16 = 0x0403;
/// TLS 1.3 signature scheme `ecdsa_secp384r1_sha384`.
pub const SIG_SCHEME_ECDSA_SECP384R1_SHA384: u16 = 0x0503;
/// TLS 1.3 signature scheme `ed25519`.
pub const SIG_SCHEME_ED25519: u16 = 0x0807;

/// TLS record content types.
pub const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CONTENT_ALERT: u8 = 21;
pub const CONTENT_HANDSHAKE: u8 = 22;
pub const CONTENT_APPLICATION_DATA: u8 = 23;

/// TLS handshake message types.
pub const HS_CLIENT_HELLO: u8 = 1;
pub const HS_SERVER_HELLO: u8 = 2;
pub const HS_NEW_SESSION_TICKET: u8 = 4;
pub const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub const HS_CERTIFICATE: u8 = 11;
pub const HS_CERTIFICATE_VERIFY: u8 = 15;
pub const HS_FINISHED: u8 = 20;
pub const HS_KEY_UPDATE: u8 = 24;

/// TLS named group `x25519`.
pub const NAMED_GROUP_X25519: u16 = 0x001D;

/// TLS extension identifiers.
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000A;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000D;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXT_KEY_SHARE: u16 = 0x0033;

/// TLS 1.3 version wire value (`0x0304`).
const TLS_VERSION_1_3: u16 = 0x0304;
/// TLS 1.2 legacy version wire value (`0x0303`).
const TLS_VERSION_1_2: u16 = 0x0303;
/// TLS 1.0 legacy record version used for initial `ClientHello` (`0x0301`).
const TLS_VERSION_1_0: u16 = 0x0301;

/// Maximum TLS 1.3 plaintext record fragment length (RFC 8446 §5.1).
const MAX_PLAINTEXT_FRAG: usize = 16384;
/// Maximum TLS 1.3 ciphertext record payload length (`16384 + 256`).
const MAX_CIPHERTEXT_RECORD: usize = 16384 + 256;

// ============================================================================
// TLS 1.3 Key Schedule Helpers (RFC 8446 §7.1)
// ============================================================================

fn build_hkdf_label(out_len: usize, label: &[u8], context: &[u8]) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);
    hkdf_label
}

/// Computes TLS 1.3 `HKDF-Expand-Label(secret, label, context, out.len())` with SHA-256 (RFC 8446 §7.1).
pub fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let hkdf_label = build_hkdf_label(out.len(), label, context);
    hkdf_expand(secret, &hkdf_label, out);
}

/// Computes TLS 1.3 `Derive-Secret(secret, label, transcript_hash)` with SHA-256 (RFC 8446 §7.1).
pub fn derive_secret(secret: &[u8; 32], label: &[u8], transcript_hash: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf_expand_label(secret, label, transcript_hash, &mut out);
    out
}

/// Computes TLS 1.3 `HKDF-Expand-Label(secret, label, context, out.len())` with SHA-384 (RFC 8446 §7.1).
pub fn hkdf_expand_label_sha384(secret: &[u8; 48], label: &[u8], context: &[u8], out: &mut [u8]) {
    let hkdf_label = build_hkdf_label(out.len(), label, context);
    hkdf_expand_sha384(secret, &hkdf_label, out);
}

/// Computes TLS 1.3 `Derive-Secret(secret, label, transcript_hash)` with SHA-384 (RFC 8446 §7.1).
pub fn derive_secret_sha384(
    secret: &[u8; 48],
    label: &[u8],
    transcript_hash: &[u8; 48],
) -> [u8; 48] {
    let mut out = [0u8; 48];
    hkdf_expand_label_sha384(secret, label, transcript_hash, &mut out);
    out
}

#[derive(Clone, Copy)]
enum TlsSecret {
    Sha256([u8; 32]),
    Sha384([u8; 48]),
}

impl TlsSecret {
    fn zeros(use_sha384: bool) -> Self {
        if use_sha384 {
            Self::Sha384([0u8; 48])
        } else {
            Self::Sha256([0u8; 32])
        }
    }

    fn empty_hash(use_sha384: bool) -> Self {
        if use_sha384 {
            Self::Sha384(sha384(&[]))
        } else {
            Self::Sha256(sha256(&[]))
        }
    }

    fn is_sha384(&self) -> bool {
        matches!(self, Self::Sha384(_))
    }

    fn len(&self) -> usize {
        match self {
            Self::Sha256(_) => 32,
            Self::Sha384(_) => 48,
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Sha256(b) => b,
            Self::Sha384(b) => b,
        }
    }

    fn extract(use_sha384: bool, salt: &[u8], ikm: &[u8]) -> Self {
        if use_sha384 {
            Self::Sha384(hkdf_extract_sha384(salt, ikm))
        } else {
            Self::Sha256(hkdf_extract(salt, ikm))
        }
    }

    fn expand_label(&self, label: &[u8], context: &[u8], out: &mut [u8]) {
        match self {
            Self::Sha256(s) => hkdf_expand_label(s, label, context, out),
            Self::Sha384(s) => hkdf_expand_label_sha384(s, label, context, out),
        }
    }

    fn derive_secret(&self, label: &[u8], transcript_hash: &Self) -> Self {
        match (self, transcript_hash) {
            (Self::Sha256(s), Self::Sha256(h)) => Self::Sha256(derive_secret(s, label, h)),
            (Self::Sha384(s), Self::Sha384(h)) => Self::Sha384(derive_secret_sha384(s, label, h)),
            _ => unreachable!("mismatched TLS transcript hash algorithm"),
        }
    }

    fn hmac(&self, data: &[u8]) -> Self {
        match self {
            Self::Sha256(k) => Self::Sha256(hmac_sha256(k, data)),
            Self::Sha384(k) => Self::Sha384(hmac_sha384(k, data)),
        }
    }
}

/// Dual-hash transcript that hashes with both SHA-256 and SHA-384 during
/// `ClientHello`/`ServerHello` until the negotiated cipher suite selects one.
#[derive(Clone)]
enum Transcript {
    Dual(Sha256, Sha384),
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    fn new_dual() -> Self {
        Self::Dual(Sha256::new(), Sha384::new())
    }

    #[cfg(test)]
    fn new_for_cipher(cipher_suite: u16) -> Self {
        if cipher_suite == TLS_AES_256_GCM_SHA384 {
            Self::Sha384(Sha384::new())
        } else {
            Self::Sha256(Sha256::new())
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Dual(h256, h384) => {
                h256.update(data);
                h384.update(data);
            }
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    fn select_cipher(&mut self, cipher_suite: u16) {
        if let Self::Dual(h256, h384) = self {
            *self = if cipher_suite == TLS_AES_256_GCM_SHA384 {
                Self::Sha384(h384.clone())
            } else {
                Self::Sha256(h256.clone())
            };
        }
    }

    fn current_hash(&self) -> TlsSecret {
        match self {
            Self::Sha256(h) => TlsSecret::Sha256(h.clone().finalize()),
            Self::Sha384(h) => TlsSecret::Sha384(h.clone().finalize()),
            Self::Dual(h256, _) => TlsSecret::Sha256(h256.clone().finalize()),
        }
    }
}

// ============================================================================
// TLS 1.3 Traffic Keys & Record Layer
// ============================================================================

#[derive(Clone)]
struct TrafficKeys {
    cipher_suite: u16,
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    fn from_traffic_secret(cipher_suite: u16, secret: &TlsSecret) -> Self {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        let key_len = if cipher_suite == TLS_AES_128_GCM_SHA256 {
            16
        } else {
            32
        };
        secret.expand_label(b"key", &[], &mut key[..key_len]);
        secret.expand_label(b"iv", &[], &mut iv);
        Self {
            cipher_suite,
            key,
            iv,
            seq: 0,
        }
    }

    fn next_nonce(&mut self) -> Result<[u8; 12], i64> {
        if self.seq == u64::MAX {
            return Err(errno::ERR_OVERFLOW);
        }
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq += 1;
        Ok(nonce)
    }

    fn encrypt_record(&mut self, inner_type: u8, payload: &[u8]) -> Result<Vec<u8>, i64> {
        let mut inner = Vec::with_capacity(payload.len() + 1);
        inner.extend_from_slice(payload);
        inner.push(inner_type);

        let ct_len = inner.len() + AEAD_TAG_LEN;
        if ct_len > MAX_CIPHERTEXT_RECORD {
            return Err(errno::ERR_INVAL);
        }
        let header = [
            CONTENT_APPLICATION_DATA,
            (TLS_VERSION_1_2 >> 8) as u8,
            (TLS_VERSION_1_2 & 0xFF) as u8,
            (ct_len >> 8) as u8,
            (ct_len & 0xFF) as u8,
        ];
        let nonce = self.next_nonce()?;
        let (ct, tag) = match self.cipher_suite {
            TLS_CHACHA20_POLY1305_SHA256 => {
                chacha20_poly1305_seal(&self.key, &nonce, &header, &inner)
            }
            TLS_AES_128_GCM_SHA256 => {
                let mut k16 = [0u8; 16];
                k16.copy_from_slice(&self.key[..16]);
                aes128_gcm_seal(&k16, &nonce, &header, &inner)
            }
            TLS_AES_256_GCM_SHA384 => aes256_gcm_seal(&self.key, &nonce, &header, &inner),
            _ => return Err(errno::ERR_INVAL),
        };

        let mut rec = Vec::with_capacity(5 + ct_len);
        rec.extend_from_slice(&header);
        rec.extend_from_slice(&ct);
        rec.extend_from_slice(&tag);
        Ok(rec)
    }

    fn decrypt_record(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>), i64> {
        if record.len() < 5 + 1 + AEAD_TAG_LEN {
            return Err(errno::ERR_INVAL);
        }
        if record[0] != CONTENT_APPLICATION_DATA {
            return Err(errno::ERR_INVAL);
        }
        let body_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        if record.len() != 5 + body_len || body_len < 1 + AEAD_TAG_LEN {
            return Err(errno::ERR_INVAL);
        }

        let aad = &record[0..5];
        let ct = &record[5..record.len() - AEAD_TAG_LEN];
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&record[record.len() - AEAD_TAG_LEN..]);

        let nonce = self.next_nonce()?;
        let mut inner = match self.cipher_suite {
            TLS_CHACHA20_POLY1305_SHA256 => {
                chacha20_poly1305_open(&self.key, &nonce, aad, ct, &tag)?
            }
            TLS_AES_128_GCM_SHA256 => {
                let mut k16 = [0u8; 16];
                k16.copy_from_slice(&self.key[..16]);
                aes128_gcm_open(&k16, &nonce, aad, ct, &tag)?
            }
            TLS_AES_256_GCM_SHA384 => aes256_gcm_open(&self.key, &nonce, aad, ct, &tag)?,
            _ => return Err(errno::ERR_INVAL),
        };

        // RFC 8446 §5.4: strip zero padding bytes to find trailing content type.
        while inner.last() == Some(&0) {
            inner.pop();
        }
        let content_type = inner.pop().ok_or(errno::ERR_INVAL)?;
        Ok((content_type, inner))
    }
}

/// Certificate and identity verification policy for [`Tls13Client`].
#[derive(Clone, Copy, Debug)]
pub enum TlsVerifyMode<'a> {
    /// Strict RFC 8446 / RFC 5280 authentication: verifies the certificate chain
    /// against `root_cas_der`, checks validity window against `now_unix_secs`,
    /// matches leaf SAN/CN against the SNI hostname, and verifies `CertificateVerify`
    /// with the leaf certificate's public key.
    Strict {
        root_cas_der: &'a [&'a [u8]],
        now_unix_secs: u64,
    },
    /// Explicit opt-in that skips certificate chain and `CertificateVerify` checks.
    /// Intended only for local/self-signed development testing.
    InsecureNoVerify,
}

struct OwnedVerifyConfig {
    root_cas_der: Vec<Vec<u8>>,
    now_unix_secs: u64,
}

/// Builds the 130-byte RFC 8446 §4.4.3 server `CertificateVerify` signing payload
/// for SHA-256 cipher suites.
pub fn tls13_server_cert_verify_input(transcript_hash: &[u8; 32]) -> [u8; 130] {
    const CONTEXT: &[u8; 34] = b"TLS 1.3, server CertificateVerify\0";
    let mut out = [0u8; 130];
    for b in &mut out[..64] {
        *b = 0x20;
    }
    out[64..98].copy_from_slice(CONTEXT);
    out[98..130].copy_from_slice(transcript_hash);
    out
}

/// Builds the 146-byte RFC 8446 §4.4.3 server `CertificateVerify` signing payload
/// for SHA-384 cipher suites (`TLS_AES_256_GCM_SHA384`).
pub fn tls13_server_cert_verify_input_sha384(transcript_hash: &[u8; 48]) -> [u8; 146] {
    const CONTEXT: &[u8; 34] = b"TLS 1.3, server CertificateVerify\0";
    let mut out = [0u8; 146];
    for b in &mut out[..64] {
        *b = 0x20;
    }
    out[64..98].copy_from_slice(CONTEXT);
    out[98..146].copy_from_slice(transcript_hash);
    out
}

fn tls13_server_cert_verify_bytes(transcript_hash: &[u8]) -> Vec<u8> {
    const CONTEXT: &[u8; 34] = b"TLS 1.3, server CertificateVerify\0";
    let mut out = Vec::with_capacity(64 + 34 + transcript_hash.len());
    out.resize(64, 0x20);
    out.extend_from_slice(CONTEXT);
    out.extend_from_slice(transcript_hash);
    out
}

/// TLS 1.3 handshake lifecycle state for [`Tls13Client`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsState {
    Initial,
    AwaitingServerHello,
    AwaitingServerFinished,
    Established,
    Closed,
}

fn wrap_handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(body);
    out
}

fn wrap_plaintext_record(content_type: u8, legacy_version: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&legacy_version.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Pure `#![no_std]` TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`,
/// & `TLS_AES_256_GCM_SHA384` + `x25519`) client with X.509v3 and Ed25519 / ECDSA P-256 /
/// ECDSA P-384 certificate verification.
pub struct Tls13Client {
    hostname: String,
    client_random: [u8; 32],
    ephemeral_secret: [u8; 32],
    state: TlsState,
    cipher_suite: Option<u16>,
    transcript: Transcript,
    rx_wire_buf: Vec<u8>,
    rx_hs_buf: Vec<u8>,
    handshake_secret: TlsSecret,
    client_hs_traffic: TlsSecret,
    server_hs_traffic: TlsSecret,
    tx_keys: Option<TrafficKeys>,
    rx_keys: Option<TrafficKeys>,
    verify_cfg: Option<OwnedVerifyConfig>,
    verified_leaf_spki: Option<SubjectPublicKey>,
    saw_encrypted_extensions: bool,
    saw_certificate_verify: bool,
    server_cert_count: usize,
}

impl Tls13Client {
    /// Creates a strictly verified [`Tls13Client`] (recommended default) that
    /// authenticates the server's X.509v3 certificate chain and `CertificateVerify` signature
    /// against `root_cas_der`, `now_unix_secs`, and `hostname`.
    pub fn new_verified(
        hostname: &str,
        client_random: [u8; 32],
        ephemeral_secret: [u8; 32],
        root_cas_der: &[&[u8]],
        now_unix_secs: u64,
    ) -> Self {
        Self::new_with_mode(
            hostname,
            client_random,
            ephemeral_secret,
            TlsVerifyMode::Strict {
                root_cas_der,
                now_unix_secs,
            },
        )
    }

    /// Creates a [`Tls13Client`] with an explicit [`TlsVerifyMode`].
    pub fn new_with_mode(
        hostname: &str,
        client_random: [u8; 32],
        ephemeral_secret: [u8; 32],
        mode: TlsVerifyMode<'_>,
    ) -> Self {
        let verify_cfg = match mode {
            TlsVerifyMode::Strict {
                root_cas_der,
                now_unix_secs,
            } => Some(OwnedVerifyConfig {
                root_cas_der: root_cas_der.iter().map(|c| c.to_vec()).collect(),
                now_unix_secs,
            }),
            TlsVerifyMode::InsecureNoVerify => None,
        };
        Self {
            hostname: String::from(hostname),
            client_random,
            ephemeral_secret,
            state: TlsState::Initial,
            cipher_suite: None,
            transcript: Transcript::new_dual(),
            rx_wire_buf: Vec::new(),
            rx_hs_buf: Vec::new(),
            handshake_secret: TlsSecret::zeros(false),
            client_hs_traffic: TlsSecret::zeros(false),
            server_hs_traffic: TlsSecret::zeros(false),
            tx_keys: None,
            rx_keys: None,
            verify_cfg,
            verified_leaf_spki: None,
            saw_encrypted_extensions: false,
            saw_certificate_verify: false,
            server_cert_count: 0,
        }
    }

    /// Backwards-compatible constructor using `TlsVerifyMode::InsecureNoVerify`.
    /// Prefer [`Self::new_verified`] or [`Self::new_with_mode`] for authenticated connections.
    pub fn new(hostname: &str, client_random: [u8; 32], ephemeral_secret: [u8; 32]) -> Self {
        Self::new_with_mode(
            hostname,
            client_random,
            ephemeral_secret,
            TlsVerifyMode::InsecureNoVerify,
        )
    }

    /// Returns the current [`TlsState`].
    #[inline]
    pub fn state(&self) -> TlsState {
        self.state
    }

    /// Returns the negotiated TLS 1.3 cipher suite (`0x1303`, `0x1301`, or `0x1302`) once
    /// `ServerHello` has been processed.
    #[inline]
    pub fn cipher_suite(&self) -> Option<u16> {
        self.cipher_suite
    }

    /// Returns `true` once the TLS 1.3 handshake has completed and application data can flow.
    #[inline]
    pub fn is_established(&self) -> bool {
        self.state == TlsState::Established
    }

    /// Returns the number of certificate entries received during the handshake.
    #[inline]
    pub fn server_cert_count(&self) -> usize {
        self.server_cert_count
    }

    /// Builds the TLS 1.3 `ClientHello` record (with SNI, `supported_versions=0x0304`,
    /// `supported_groups=x25519`, `signature_algorithms`, and `key_share=x25519`),
    /// advertising `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`),
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`), and `TLS_AES_256_GCM_SHA384` (`0x1302`),
    /// updates the dual SHA-256/SHA-384 handshake transcript, and advances to
    /// `AwaitingServerHello`.
    pub fn build_client_hello(&mut self) -> Vec<u8> {
        let client_pub = x25519_public_key(self.ephemeral_secret);

        let mut body = Vec::with_capacity(256);
        body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        body.extend_from_slice(&self.client_random);
        body.push(0);
        // cipher_suites: ChaCha20-Poly1305-SHA256 (0x1303), AES-128-GCM-SHA256 (0x1301),
        // and AES-256-GCM-SHA384 (0x1302).
        body.extend_from_slice(&6u16.to_be_bytes());
        body.extend_from_slice(&TLS_CHACHA20_POLY1305_SHA256.to_be_bytes());
        body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
        body.extend_from_slice(&TLS_AES_256_GCM_SHA384.to_be_bytes());
        body.push(1);
        body.push(0);

        let mut exts = Vec::with_capacity(160);

        // 1. SNI (0x0000) — omitted for bare IPv4 literals per RFC 6066 §3.
        if !self.hostname.is_empty() && Ipv4Addr::parse(&self.hostname).is_none() {
            let name_bytes = self.hostname.as_bytes();
            let list_len = (1 + 2 + name_bytes.len()) as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0); // host_name
            exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            exts.extend_from_slice(name_bytes);
        }

        // 2. supported_groups (0x000a): x25519 (0x001d).
        exts.extend_from_slice(&EXT_SUPPORTED_GROUPS.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());

        // 3. signature_algorithms (0x000d): Ed25519, ECDSA P-256, & ECDSA P-384 (all verified in strict mode).
        let sig_algs: &[u16] = if self.verify_cfg.is_some() {
            &[
                SIG_SCHEME_ED25519,
                SIG_SCHEME_ECDSA_SECP256R1_SHA256,
                SIG_SCHEME_ECDSA_SECP384R1_SHA384,
            ]
        } else {
            &[
                SIG_SCHEME_ED25519,
                SIG_SCHEME_ECDSA_SECP256R1_SHA256,
                SIG_SCHEME_ECDSA_SECP384R1_SHA384,
                0x0804, // rsa_pss_rsae_sha256
                0x0805, // rsa_pss_rsae_sha384
                0x0401, // rsa_pkcs1_sha256
            ]
        };
        let sig_list_len = (sig_algs.len() * 2) as u16;
        exts.extend_from_slice(&EXT_SIGNATURE_ALGORITHMS.to_be_bytes());
        exts.extend_from_slice(&(sig_list_len + 2).to_be_bytes());
        exts.extend_from_slice(&sig_list_len.to_be_bytes());
        for &alg in sig_algs {
            exts.extend_from_slice(&alg.to_be_bytes());
        }

        // 4. supported_versions (0x002b): TLS 1.3 (0x0304).
        exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());

        // 5. key_share (0x0033): x25519 public key (32 bytes).
        let entry_len: u16 = 2 + 2 + 32;
        exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        exts.extend_from_slice(&(entry_len + 2).to_be_bytes());
        exts.extend_from_slice(&entry_len.to_be_bytes());
        exts.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
        exts.extend_from_slice(&32u16.to_be_bytes());
        exts.extend_from_slice(&client_pub);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_msg = wrap_handshake_msg(HS_CLIENT_HELLO, &body);
        self.transcript = Transcript::new_dual();
        self.transcript.update(&hs_msg);
        self.state = TlsState::AwaitingServerHello;

        wrap_plaintext_record(CONTENT_HANDSHAKE, TLS_VERSION_1_0, &hs_msg)
    }

    fn process_server_hello(&mut self, hs_msg: &[u8]) -> Result<(), i64> {
        if hs_msg.len() < 4 || hs_msg[0] != HS_SERVER_HELLO {
            return Err(errno::ERR_INVAL);
        }
        let body = &hs_msg[4..];
        if body.len() < 2 + 32 + 1 {
            return Err(errno::ERR_INVAL);
        }
        let legacy_ver = u16::from_be_bytes([body[0], body[1]]);
        if legacy_ver != TLS_VERSION_1_2 {
            return Err(errno::ERR_INVAL);
        }

        let mut pos = 2 + 32;
        let sid_len = body[pos] as usize;
        pos += 1;
        if pos + sid_len + 2 + 1 + 2 > body.len() {
            return Err(errno::ERR_INVAL);
        }
        pos += sid_len;

        let cipher = u16::from_be_bytes([body[pos], body[pos + 1]]);
        if cipher != TLS_CHACHA20_POLY1305_SHA256
            && cipher != TLS_AES_128_GCM_SHA256
            && cipher != TLS_AES_256_GCM_SHA384
        {
            return Err(errno::ERR_INVAL);
        }
        pos += 2;

        let comp = body[pos];
        if comp != 0 {
            return Err(errno::ERR_INVAL);
        }
        pos += 1;

        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if pos + exts_len > body.len() {
            return Err(errno::ERR_INVAL);
        }

        let exts_end = pos + exts_len;
        let mut got_tls13 = false;
        let mut server_pub: Option<[u8; 32]> = None;

        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > exts_end {
                return Err(errno::ERR_INVAL);
            }
            let ext_data = &body[pos..pos + ext_len];
            pos += ext_len;

            if ext_type == EXT_SUPPORTED_VERSIONS && ext_len == 2 {
                let ver = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                if ver == TLS_VERSION_1_3 {
                    got_tls13 = true;
                }
            } else if ext_type == EXT_KEY_SHARE && ext_len >= 4 {
                let group = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                let key_len = u16::from_be_bytes([ext_data[2], ext_data[3]]) as usize;
                if group == NAMED_GROUP_X25519 && key_len == 32 && ext_len == 4 + 32 {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&ext_data[4..36]);
                    server_pub = Some(pk);
                }
            }
        }

        if !got_tls13 {
            return Err(errno::ERR_INVAL);
        }
        let server_pk = server_pub.ok_or(errno::ERR_INVAL)?;

        // Compute X25519 shared secret and reject the all-zero low-order point (RFC 8446 §7.4.2).
        let shared_secret = x25519(self.ephemeral_secret, server_pk);
        if shared_secret.iter().all(|&b| b == 0) {
            return Err(errno::ERR_INVAL);
        }

        // Update transcript with ServerHello, lock to negotiated hash (SHA-256 or SHA-384),
        // and derive handshake traffic keys (RFC 8446 §7.1).
        self.transcript.update(hs_msg);
        self.transcript.select_cipher(cipher);
        let use_sha384 = cipher == TLS_AES_256_GCM_SHA384;
        let ch_sh_hash = self.transcript.current_hash();
        let empty_hash = TlsSecret::empty_hash(use_sha384);
        let zeros = TlsSecret::zeros(use_sha384);

        let early_secret = TlsSecret::extract(use_sha384, zeros.as_slice(), zeros.as_slice());
        let derived_early = early_secret.derive_secret(b"derived", &empty_hash);
        let handshake_secret =
            TlsSecret::extract(use_sha384, derived_early.as_slice(), &shared_secret);

        let c_hs = handshake_secret.derive_secret(b"c hs traffic", &ch_sh_hash);
        let s_hs = handshake_secret.derive_secret(b"s hs traffic", &ch_sh_hash);

        self.cipher_suite = Some(cipher);
        self.handshake_secret = handshake_secret;
        self.client_hs_traffic = c_hs;
        self.server_hs_traffic = s_hs;
        self.tx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &c_hs));
        self.rx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &s_hs));
        self.state = TlsState::AwaitingServerFinished;
        Ok(())
    }

    fn parse_certificates(body: &[u8]) -> Result<Vec<&[u8]>, i64> {
        if body.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let ctx_len = body[0] as usize;
        let mut pos = 1 + ctx_len;
        if pos + 3 > body.len() {
            return Err(errno::ERR_INVAL);
        }
        let list_len = ((body[pos] as usize) << 16)
            | ((body[pos + 1] as usize) << 8)
            | (body[pos + 2] as usize);
        pos += 3;
        if pos + list_len > body.len() {
            return Err(errno::ERR_INVAL);
        }
        let list_end = pos + list_len;
        let mut certs = Vec::new();
        while pos < list_end {
            if pos + 3 > list_end {
                return Err(errno::ERR_INVAL);
            }
            let cert_len = ((body[pos] as usize) << 16)
                | ((body[pos + 1] as usize) << 8)
                | (body[pos + 2] as usize);
            pos += 3;
            if pos + cert_len > list_end {
                return Err(errno::ERR_INVAL);
            }
            let cert_der = &body[pos..pos + cert_len];
            pos += cert_len;
            if pos + 2 > list_end {
                return Err(errno::ERR_INVAL);
            }
            let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2 + ext_len;
            if pos > list_end {
                return Err(errno::ERR_INVAL);
            }
            certs.push(cert_der);
        }
        Ok(certs)
    }

    fn verify_certificate_verify(&self, body: &[u8]) -> Result<(), i64> {
        if body.len() < 4 {
            return Err(errno::ERR_INVAL);
        }
        let scheme = u16::from_be_bytes([body[0], body[1]]);
        let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
        if 4 + sig_len != body.len() {
            return Err(errno::ERR_INVAL);
        }
        let sig = &body[4..];

        if self.verify_cfg.is_none() {
            return Ok(());
        }

        let spki = self.verified_leaf_spki.as_ref().ok_or(errno::ERR_PERM)?;
        let transcript_hash = self.transcript.current_hash();
        let signing_input = tls13_server_cert_verify_bytes(transcript_hash.as_slice());

        match (scheme, spki) {
            (SIG_SCHEME_ED25519, SubjectPublicKey::Ed25519(pk)) => {
                if sig.len() != 64 {
                    return Err(errno::ERR_PERM);
                }
                let mut sig64 = [0u8; 64];
                sig64.copy_from_slice(sig);
                if ed25519_verify(pk, &signing_input, &sig64) {
                    Ok(())
                } else {
                    Err(errno::ERR_PERM)
                }
            }
            (SIG_SCHEME_ECDSA_SECP256R1_SHA256, SubjectPublicKey::EcdsaP256(pk)) => {
                let (r, s) = x509::parse_ecdsa_sig_der(sig).map_err(|_| errno::ERR_PERM)?;
                if ecdsa_p256_verify(pk, &signing_input, &r, &s) {
                    Ok(())
                } else {
                    Err(errno::ERR_PERM)
                }
            }
            (SIG_SCHEME_ECDSA_SECP384R1_SHA384, SubjectPublicKey::EcP384(pk)) => {
                let (r, s) = x509::parse_ecdsa_sig_der_48(sig).map_err(|_| errno::ERR_PERM)?;
                let digest = sha384(&signing_input);
                if ecdsa_p384_verify(pk, &digest, &r, &s) {
                    Ok(())
                } else {
                    Err(errno::ERR_PERM)
                }
            }
            _ => Err(errno::ERR_PERM),
        }
    }

    fn finish_handshake(&mut self, server_finished_msg: &[u8]) -> Result<Vec<u8>, i64> {
        let use_sha384 = self.handshake_secret.is_sha384();
        let hash_len = self.handshake_secret.len();
        if server_finished_msg.len() != 4 + hash_len {
            return Err(errno::ERR_INVAL);
        }
        if self.verify_cfg.is_some()
            && (self.verified_leaf_spki.is_none() || !self.saw_certificate_verify)
        {
            return Err(errno::ERR_PERM);
        }
        let received_verify = &server_finished_msg[4..4 + hash_len];

        // Verify server Finished MAC over transcript up to (not including) Server Finished.
        let before_sf_hash = self.transcript.current_hash();
        let server_fin_key = if use_sha384 {
            let mut k = [0u8; 48];
            self.server_hs_traffic.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha384(k)
        } else {
            let mut k = [0u8; 32];
            self.server_hs_traffic.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha256(k)
        };
        let expected_verify = server_fin_key.hmac(before_sf_hash.as_slice());
        if !ct_eq(expected_verify.as_slice(), received_verify) {
            return Err(errno::ERR_INVAL);
        }

        // Append Server Finished to transcript.
        self.transcript.update(server_finished_msg);
        let sf_hash = self.transcript.current_hash();

        // Derive Master Secret and Application Traffic Keys (RFC 8446 §7.1).
        let empty_hash = TlsSecret::empty_hash(use_sha384);
        let zeros = TlsSecret::zeros(use_sha384);
        let derived_hs = self.handshake_secret.derive_secret(b"derived", &empty_hash);
        let master_secret =
            TlsSecret::extract(use_sha384, derived_hs.as_slice(), zeros.as_slice());

        let c_ap = master_secret.derive_secret(b"c ap traffic", &sf_hash);
        let s_ap = master_secret.derive_secret(b"s ap traffic", &sf_hash);

        // Compute & encrypt Client Finished using client_hs_traffic keys!
        let client_fin_key = if use_sha384 {
            let mut k = [0u8; 48];
            self.client_hs_traffic.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha384(k)
        } else {
            let mut k = [0u8; 32];
            self.client_hs_traffic.expand_label(b"finished", &[], &mut k);
            TlsSecret::Sha256(k)
        };
        let client_verify = client_fin_key.hmac(sf_hash.as_slice());
        let client_fin_msg = wrap_handshake_msg(HS_FINISHED, client_verify.as_slice());

        let tx_hs = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        let client_fin_record = tx_hs.encrypt_record(CONTENT_HANDSHAKE, &client_fin_msg)?;

        let cipher = self.cipher_suite.ok_or(errno::ERR_INVAL)?;
        // Switch both directions to application traffic keys.
        self.tx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &c_ap));
        self.rx_keys = Some(TrafficKeys::from_traffic_secret(cipher, &s_ap));
        self.state = TlsState::Established;

        Ok(client_fin_record)
    }

    fn drain_handshake_messages(&mut self) -> Result<Option<Vec<u8>>, i64> {
        while self.rx_hs_buf.len() >= 4 {
            let msg_type = self.rx_hs_buf[0];
            let msg_len = ((self.rx_hs_buf[1] as usize) << 16)
                | ((self.rx_hs_buf[2] as usize) << 8)
                | (self.rx_hs_buf[3] as usize);
            let total = 4 + msg_len;
            if self.rx_hs_buf.len() < total {
                break;
            }
            let msg: Vec<u8> = self.rx_hs_buf.drain(..total).collect();

            match self.state {
                TlsState::AwaitingServerHello => {
                    if msg_type != HS_SERVER_HELLO {
                        return Err(errno::ERR_INVAL);
                    }
                    self.process_server_hello(&msg)?;
                }
                TlsState::AwaitingServerFinished => match msg_type {
                    HS_ENCRYPTED_EXTENSIONS => {
                        self.saw_encrypted_extensions = true;
                        self.transcript.update(&msg);
                    }
                    HS_CERTIFICATE => {
                        let certs = Self::parse_certificates(&msg[4..])?;
                        self.server_cert_count = certs.len();
                        if let Some(cfg) = &self.verify_cfg {
                            let root_slices: Vec<&[u8]> =
                                cfg.root_cas_der.iter().map(|v| v.as_slice()).collect();
                            let leaf = x509::verify_cert_chain(
                                &certs,
                                &root_slices,
                                &self.hostname,
                                cfg.now_unix_secs,
                            )?;
                            self.verified_leaf_spki = Some(leaf.spki);
                        }
                        self.transcript.update(&msg);
                    }
                    HS_CERTIFICATE_VERIFY => {
                        self.verify_certificate_verify(&msg[4..])?;
                        self.saw_certificate_verify = true;
                        self.transcript.update(&msg);
                    }
                    HS_FINISHED => {
                        if !self.saw_encrypted_extensions {
                            return Err(errno::ERR_INVAL);
                        }
                        let client_fin = self.finish_handshake(&msg)?;
                        return Ok(Some(client_fin));
                    }
                    _ => {
                        return Err(errno::ERR_INVAL);
                    }
                },
                TlsState::Established => {
                    // Ignore post-handshake NewSessionTicket / KeyUpdate messages.
                    if msg_type != HS_NEW_SESSION_TICKET && msg_type != HS_KEY_UPDATE {
                        return Err(errno::ERR_INVAL);
                    }
                }
                _ => return Err(errno::ERR_INVAL),
            }
        }
        Ok(None)
    }

    /// Feeds raw TCP bytes received during the TLS 1.3 handshake.
    ///
    /// Returns:
    /// - `Ok(Some(client_finished_record))` once server `Finished` is verified and the
    ///   client enters [`TlsState::Established`],
    /// - `Ok(None)` when more server bytes are needed,
    /// - `Err(_)` on protocol, MAC, or alert error.
    pub fn process_server_bytes(&mut self, data: &[u8]) -> Result<Option<Vec<u8>>, i64> {
        self.rx_wire_buf.extend_from_slice(data);

        while self.rx_wire_buf.len() >= 5 {
            let rec_type = self.rx_wire_buf[0];
            let rec_len = u16::from_be_bytes([self.rx_wire_buf[3], self.rx_wire_buf[4]]) as usize;
            if rec_len > MAX_CIPHERTEXT_RECORD {
                return Err(errno::ERR_INVAL);
            }
            if self.rx_wire_buf.len() < 5 + rec_len {
                break;
            }
            let record: Vec<u8> = self.rx_wire_buf.drain(..5 + rec_len).collect();

            match rec_type {
                CONTENT_CHANGE_CIPHER_SPEC => {
                    // Middlebox compatibility dummy CCS (RFC 8446 §5); ignore cleanly.
                }
                CONTENT_ALERT => {
                    return Err(errno::ERR_INVAL);
                }
                CONTENT_HANDSHAKE => {
                    if self.state != TlsState::AwaitingServerHello {
                        return Err(errno::ERR_INVAL);
                    }
                    self.rx_hs_buf.extend_from_slice(&record[5..]);
                    if let Some(fin) = self.drain_handshake_messages()? {
                        return Ok(Some(fin));
                    }
                }
                CONTENT_APPLICATION_DATA => {
                    let rx = self.rx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
                    let (inner_type, plaintext) = rx.decrypt_record(&record)?;
                    match inner_type {
                        CONTENT_HANDSHAKE => {
                            self.rx_hs_buf.extend_from_slice(&plaintext);
                            if let Some(fin) = self.drain_handshake_messages()? {
                                return Ok(Some(fin));
                            }
                        }
                        CONTENT_ALERT => {
                            return Err(errno::ERR_INVAL);
                        }
                        _ => return Err(errno::ERR_INVAL),
                    }
                }
                _ => return Err(errno::ERR_INVAL),
            }
        }

        Ok(None)
    }

    /// Encrypts application `plaintext` into one or more TLS 1.3 `TLSCiphertext` records
    /// using the active client application traffic keys.
    pub fn encrypt_app_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, i64> {
        if self.state != TlsState::Established {
            return Err(errno::ERR_INVAL);
        }
        let tx = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        if plaintext.is_empty() {
            return tx.encrypt_record(CONTENT_APPLICATION_DATA, &[]);
        }
        let mut out = Vec::with_capacity(plaintext.len() + 32);
        for chunk in plaintext.chunks(MAX_PLAINTEXT_FRAG) {
            let rec = tx.encrypt_record(CONTENT_APPLICATION_DATA, chunk)?;
            out.extend_from_slice(&rec);
        }
        Ok(out)
    }

    /// Decrypts a single complete TLS 1.3 ciphertext record using the active receive keys,
    /// returning `(inner_content_type, plaintext)`.
    pub fn decrypt_record(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>), i64> {
        let rx = self.rx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        rx.decrypt_record(record)
    }

    /// Feeds encrypted bytes received after handshake establishment, decrypts complete
    /// TLS 1.3 records, ignores post-handshake tickets/CCS, and returns
    /// `(decrypted_app_data, received_close_notify)`.
    pub fn process_app_bytes(&mut self, data: &[u8]) -> Result<(Vec<u8>, bool), i64> {
        if self.state != TlsState::Established {
            return Err(errno::ERR_INVAL);
        }
        self.rx_wire_buf.extend_from_slice(data);

        let mut app_out = Vec::new();
        let mut closed = false;

        while self.rx_wire_buf.len() >= 5 {
            let rec_type = self.rx_wire_buf[0];
            let rec_len = u16::from_be_bytes([self.rx_wire_buf[3], self.rx_wire_buf[4]]) as usize;
            if rec_len > MAX_CIPHERTEXT_RECORD {
                return Err(errno::ERR_INVAL);
            }
            if self.rx_wire_buf.len() < 5 + rec_len {
                break;
            }
            let record: Vec<u8> = self.rx_wire_buf.drain(..5 + rec_len).collect();

            match rec_type {
                CONTENT_CHANGE_CIPHER_SPEC => {}
                CONTENT_APPLICATION_DATA => {
                    let (inner_type, plaintext) = self.decrypt_record(&record)?;
                    match inner_type {
                        CONTENT_APPLICATION_DATA => app_out.extend_from_slice(&plaintext),
                        CONTENT_HANDSHAKE => {
                            // Post-handshake NewSessionTicket / KeyUpdate — ignore cleanly.
                        }
                        CONTENT_ALERT => {
                            if plaintext.len() >= 2 && plaintext[1] == 0 {
                                // close_notify (desc = 0).
                                self.state = TlsState::Closed;
                                closed = true;
                                break;
                            }
                            return Err(errno::ERR_INVAL);
                        }
                        _ => return Err(errno::ERR_INVAL),
                    }
                }
                CONTENT_ALERT => {
                    if record.len() >= 7 && record[6] == 0 {
                        self.state = TlsState::Closed;
                        closed = true;
                        break;
                    }
                    return Err(errno::ERR_INVAL);
                }
                _ => return Err(errno::ERR_INVAL),
            }
        }

        Ok((app_out, closed))
    }

    /// Builds an encrypted TLS 1.3 `close_notify` alert record.
    pub fn build_close_notify(&mut self) -> Result<Vec<u8>, i64> {
        let tx = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        self.state = TlsState::Closed;
        tx.encrypt_record(CONTENT_ALERT, &[1, 0])
    }

    /// Drives the complete TLS 1.3 handshake over caller-provided transport closures.
    ///
    /// - `send(bytes)` transmits raw TLS record bytes over the stream.
    /// - `recv()` returns the next chunk of stream bytes (`Ok(empty)` indicates EOF).
    pub fn handshake<S, R>(&mut self, send: &mut S, recv: &mut R) -> Result<(), i64>
    where
        S: FnMut(&[u8]) -> Result<(), i64>,
        R: FnMut() -> Result<Vec<u8>, i64>,
    {
        let ch = self.build_client_hello();
        send(&ch)?;

        while !self.is_established() {
            let chunk = recv()?;
            if chunk.is_empty() {
                return Err(errno::ERR_INVAL);
            }
            if let Some(client_fin) = self.process_server_bytes(&chunk)? {
                send(&client_fin)?;
            }
        }
        Ok(())
    }

    /// Executes a complete TLS 1.3 handshake + encrypted HTTP/1.1 `GET` request over
    /// transport closures `(send, recv)` using explicit [`TlsVerifyMode`].
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_over_verified<S, R>(
        hostname: &str,
        path: &str,
        client_random: [u8; 32],
        ephemeral_secret: [u8; 32],
        verify: TlsVerifyMode<'_>,
        send: &mut S,
        recv: &mut R,
    ) -> Result<Vec<u8>, i64>
    where
        S: FnMut(&[u8]) -> Result<(), i64>,
        R: FnMut() -> Result<Vec<u8>, i64>,
    {
        let mut client = Self::new_with_mode(hostname, client_random, ephemeral_secret, verify);
        client.handshake(send, recv)?;

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\nUser-Agent: CairnOS/0.1\r\n\r\n"
        );
        let enc_req = client.encrypt_app_data(req.as_bytes())?;
        send(&enc_req)?;

        let mut response = Vec::new();
        // Process any application data bytes that arrived coalesced with the handshake flight.
        if !client.rx_wire_buf.is_empty() {
            let (app, closed) = client.process_app_bytes(&[])?;
            response.extend_from_slice(&app);
            if closed {
                if let Ok(cn) = client.build_close_notify() {
                    let _ = send(&cn);
                }
                return Ok(response);
            }
        }

        loop {
            match recv() {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => {
                    let (app, closed) = client.process_app_bytes(&chunk)?;
                    response.extend_from_slice(&app);
                    if closed {
                        break;
                    }
                }
                Err(errno::ERR_TIMEOUT) if !response.is_empty() => break,
                Err(e) => return Err(e),
            }
        }

        if client.state == TlsState::Established {
            if let Ok(cn) = client.build_close_notify() {
                let _ = send(&cn);
            }
        }

        Ok(response)
    }

    /// Backwards-compatible convenience helper using `TlsVerifyMode::InsecureNoVerify`.
    /// Prefer [`Self::https_get_over_verified`] with `TlsVerifyMode::Strict`.
    pub fn https_get_over<S, R>(
        hostname: &str,
        path: &str,
        client_random: [u8; 32],
        ephemeral_secret: [u8; 32],
        send: &mut S,
        recv: &mut R,
    ) -> Result<Vec<u8>, i64>
    where
        S: FnMut(&[u8]) -> Result<(), i64>,
        R: FnMut() -> Result<Vec<u8>, i64>,
    {
        Self::https_get_over_verified(
            hostname,
            path,
            client_random,
            ephemeral_secret,
            TlsVerifyMode::InsecureNoVerify,
            send,
            recv,
        )
    }
}

#[cfg(test)]
pub(crate) mod test_server {
    //! RFC 8446 TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256` & `TLS_AES_128_GCM_SHA256` +
    //! `x25519`) loopback server with real Ed25519 X.509v3 certificate chains and
    //! RFC 8446 §4.4.3 `CertificateVerify` signatures for host unit and integration tests.

    use alloc::vec;
    use alloc::vec::Vec;

    use cairn_crypto::x509::{
        OID_COMMON_NAME, OID_EC_PUBLIC_KEY, OID_ED25519, OID_EXT_BASIC_CONSTRAINTS,
        OID_EXT_SUBJECT_ALT_NAME, OID_PRIME256V1, OID_SECP384R1, TAG_BIT_STRING, TAG_BOOLEAN,
        TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, TAG_SET,
        TAG_UTC_TIME, TAG_UTF8_STRING,
    };

    use super::*;
    use crate::sntp::DateTime;

    /// Default valid test timestamp: 2026-12-26 00:00:00 UTC.
    pub const TEST_NOW_UNIX: u64 = 1_798_243_200;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 4 + value.len());
        out.push(tag);
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(TAG_SEQUENCE, &body)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + bytes.len());
        v.push(0);
        v.extend_from_slice(bytes);
        der_tlv(TAG_BIT_STRING, &v)
    }

    fn der_name_cn(cn: &str) -> Vec<u8> {
        let oid = der_tlv(TAG_OID, OID_COMMON_NAME);
        let val = der_tlv(TAG_UTF8_STRING, cn.as_bytes());
        let atv = der_seq(&[&oid, &val]);
        let rdn = der_tlv(TAG_SET, &atv);
        der_seq(&[&rdn])
    }

    fn der_time_from_unix(unix_secs: u64) -> Vec<u8> {
        let dt = DateTime::from_unix_secs(unix_secs);
        if (1950..=2049).contains(&dt.year) {
            let yy = (dt.year % 100) as u8;
            let s = alloc::format!(
                "{:02}{:02}{:02}{:02}{:02}{:02}Z",
                yy,
                dt.month,
                dt.day,
                dt.hour,
                dt.minute,
                dt.second
            );
            der_tlv(TAG_UTC_TIME, s.as_bytes())
        } else {
            let s = alloc::format!(
                "{:04}{:02}{:02}{:02}{:02}{:02}Z",
                dt.year,
                dt.month,
                dt.day,
                dt.hour,
                dt.minute,
                dt.second
            );
            der_tlv(TAG_GENERALIZED_TIME, s.as_bytes())
        }
    }

    /// Builds a DER-encoded X.509v3 certificate signed with Ed25519 for loopback TLS tests.
    #[allow(clippy::too_many_arguments)]
    pub fn build_ed25519_cert(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        san_dns: &[&str],
        san_ips: &[[u8; 4]],
        not_before_unix: u64,
        not_after_unix: u64,
        is_ca: bool,
        subject_spki: &SubjectPublicKey,
        issuer_ed25519_seed: &[u8; 32],
    ) -> Vec<u8> {
        let version = der_tlv(0xA0, &der_tlv(TAG_INTEGER, &[2]));
        let serial_der = der_tlv(TAG_INTEGER, &[serial]);
        let sig_alg = der_seq(&[&der_tlv(TAG_OID, OID_ED25519)]);
        let issuer = der_name_cn(issuer_cn);
        let nb = der_time_from_unix(not_before_unix);
        let na = der_time_from_unix(not_after_unix);
        let validity = der_seq(&[&nb, &na]);
        let subject = der_name_cn(subject_cn);

        let spki = match subject_spki {
            SubjectPublicKey::Ed25519(pk) => {
                let alg = der_seq(&[&der_tlv(TAG_OID, OID_ED25519)]);
                let bits = der_bit_string(pk);
                der_seq(&[&alg, &bits])
            }
            SubjectPublicKey::EcdsaP256(pk) => {
                let alg = der_seq(&[
                    &der_tlv(TAG_OID, OID_EC_PUBLIC_KEY),
                    &der_tlv(TAG_OID, OID_PRIME256V1),
                ]);
                let bits = der_bit_string(pk);
                der_seq(&[&alg, &bits])
            }
            SubjectPublicKey::EcP384(pk) => {
                let alg = der_seq(&[
                    &der_tlv(TAG_OID, OID_EC_PUBLIC_KEY),
                    &der_tlv(TAG_OID, OID_SECP384R1),
                ]);
                let bits = der_bit_string(pk);
                der_seq(&[&alg, &bits])
            }
            SubjectPublicKey::Unsupported => panic!("unsupported test SPKI"),
        };

        let mut ext_body = Vec::new();
        let bc_val = if is_ca {
            der_seq(&[&der_tlv(TAG_BOOLEAN, &[0xFF])])
        } else {
            der_seq(&[])
        };
        ext_body.extend_from_slice(&der_seq(&[
            &der_tlv(TAG_OID, OID_EXT_BASIC_CONSTRAINTS),
            &der_tlv(TAG_BOOLEAN, &[0xFF]),
            &der_tlv(TAG_OCTET_STRING, &bc_val),
        ]));
        if !san_dns.is_empty() || !san_ips.is_empty() {
            let mut gns = Vec::new();
            for &dns in san_dns {
                gns.extend_from_slice(&der_tlv(0x82, dns.as_bytes()));
            }
            for &ip in san_ips {
                gns.extend_from_slice(&der_tlv(0x87, &ip));
            }
            let san_seq = der_tlv(TAG_SEQUENCE, &gns);
            ext_body.extend_from_slice(&der_seq(&[
                &der_tlv(TAG_OID, OID_EXT_SUBJECT_ALT_NAME),
                &der_tlv(TAG_OCTET_STRING, &san_seq),
            ]));
        }
        let exts = der_tlv(0xA3, &der_tlv(TAG_SEQUENCE, &ext_body));

        let tbs = der_seq(&[
            &version,
            &serial_der,
            &sig_alg,
            &issuer,
            &validity,
            &subject,
            &spki,
            &exts,
        ]);

        let sig = ed25519_sign(issuer_ed25519_seed, &tbs);
        let sig_bits = der_bit_string(&sig);
        der_seq(&[&tbs, &sig_alg, &sig_bits])
    }

    pub struct LoopbackTls13Server {
        server_random: [u8; 32],
        server_secret: [u8; 32],
        cipher_suite: u16,
        root_ca_der: Vec<u8>,
        cert_chain_der: Vec<Vec<u8>>,
        leaf_ed25519_seed: [u8; 32],
        transcript: Transcript,
        client_hs_traffic: TlsSecret,
        tx_keys: Option<TrafficKeys>,
        rx_keys: Option<TrafficKeys>,
        app_tx_keys: Option<TrafficKeys>,
        app_rx_keys: Option<TrafficKeys>,
        wire_buf: Vec<u8>,
        pub tamper_cert_verify_sig: bool,
        pub handshake_done: bool,
        pub received_sni: Option<String>,
    }

    impl LoopbackTls13Server {
        /// Creates a loopback server using `TLS_CHACHA20_POLY1305_SHA256` and a real
        /// self-issued Ed25519 CA + leaf certificate valid for `*.cairn.os` and `cairn.os`.
        pub fn new(server_random: [u8; 32], server_secret: [u8; 32]) -> Self {
            Self::new_configured(
                server_random,
                server_secret,
                TLS_CHACHA20_POLY1305_SHA256,
                &["*.cairn.os", "cairn.os"],
                TEST_NOW_UNIX - 86_400,
                TEST_NOW_UNIX + 86_400 * 30,
            )
        }

        /// Creates a loopback server with custom cipher suite, SAN DNS names, and validity window.
        pub fn new_configured(
            server_random: [u8; 32],
            server_secret: [u8; 32],
            cipher_suite: u16,
            san_dns: &[&str],
            not_before_unix: u64,
            not_after_unix: u64,
        ) -> Self {
            let ca_seed = [0xCAu8; 32];
            let ca_pk = ed25519_public_key(&ca_seed);
            let leaf_seed = [0xEEu8; 32];
            let leaf_pk = ed25519_public_key(&leaf_seed);

            let root_ca_der = build_ed25519_cert(
                1,
                "Cairn Loopback Root CA",
                "Cairn Loopback Root CA",
                &[],
                &[],
                TEST_NOW_UNIX - 86_400 * 365,
                TEST_NOW_UNIX + 86_400 * 365,
                true,
                &SubjectPublicKey::Ed25519(ca_pk),
                &ca_seed,
            );
            let cn = san_dns.first().copied().unwrap_or("cairn.os");
            let leaf_der = build_ed25519_cert(
                2,
                "Cairn Loopback Root CA",
                cn,
                san_dns,
                &[],
                not_before_unix,
                not_after_unix,
                false,
                &SubjectPublicKey::Ed25519(leaf_pk),
                &ca_seed,
            );

            Self {
                server_random,
                server_secret,
                cipher_suite,
                root_ca_der,
                cert_chain_der: vec![leaf_der],
                leaf_ed25519_seed: leaf_seed,
                transcript: Transcript::new_for_cipher(cipher_suite),
                client_hs_traffic: TlsSecret::zeros(cipher_suite == TLS_AES_256_GCM_SHA384),
                tx_keys: None,
                rx_keys: None,
                app_tx_keys: None,
                app_rx_keys: None,
                wire_buf: Vec::new(),
                tamper_cert_verify_sig: false,
                handshake_done: false,
                received_sni: None,
            }
        }

        /// Returns the DER-encoded Root CA certificate that signed this server's leaf cert.
        pub fn root_ca_der(&self) -> &[u8] {
            &self.root_ca_der
        }

        /// Processes a ClientHello TLS record and returns the complete ServerHello +
        /// ChangeCipherSpec + encrypted `{EncryptedExtensions, Certificate, CertificateVerify, Finished}` flight.
        pub fn handle_client_hello(&mut self, wire_bytes: &[u8]) -> Result<Vec<u8>, i64> {
            self.wire_buf.extend_from_slice(wire_bytes);
            if self.wire_buf.len() < 5 {
                return Ok(Vec::new());
            }
            let rec_len = u16::from_be_bytes([self.wire_buf[3], self.wire_buf[4]]) as usize;
            if self.wire_buf.len() < 5 + rec_len {
                return Ok(Vec::new());
            }
            let rec: Vec<u8> = self.wire_buf.drain(..5 + rec_len).collect();
            if rec[0] != CONTENT_HANDSHAKE {
                return Err(errno::ERR_INVAL);
            }
            let ch_msg = &rec[5..];
            if ch_msg.len() < 4 || ch_msg[0] != HS_CLIENT_HELLO {
                return Err(errno::ERR_INVAL);
            }
            let body = &ch_msg[4..];
            let mut pos = 2 + 32;
            let sid_len = body[pos] as usize;
            pos += 1 + sid_len;
            let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            let cs_bytes = &body[pos..pos + cs_len];
            let client_offers_suite = cs_bytes
                .chunks_exact(2)
                .any(|c| u16::from_be_bytes([c[0], c[1]]) == self.cipher_suite);
            if !client_offers_suite {
                return Err(errno::ERR_INVAL);
            }
            pos += cs_len;
            let comp_len = body[pos] as usize;
            pos += 1 + comp_len;
            let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            let exts_end = pos + exts_len;

            let mut client_pk: Option<[u8; 32]> = None;
            while pos + 4 <= exts_end {
                let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
                let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                pos += 4;
                let ed = &body[pos..pos + ext_len];
                pos += ext_len;
                if ext_type == EXT_SERVER_NAME && ed.len() >= 5 {
                    let nlen = u16::from_be_bytes([ed[3], ed[4]]) as usize;
                    if 5 + nlen <= ed.len() {
                        if let Ok(s) = core::str::from_utf8(&ed[5..5 + nlen]) {
                            self.received_sni = Some(String::from(s));
                        }
                    }
                } else if ext_type == EXT_KEY_SHARE && ed.len() >= 6 {
                    let group = u16::from_be_bytes([ed[2], ed[3]]);
                    let klen = u16::from_be_bytes([ed[4], ed[5]]) as usize;
                    if group == NAMED_GROUP_X25519 && klen == 32 && ed.len() >= 38 {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&ed[6..38]);
                        client_pk = Some(pk);
                    }
                }
            }
            let client_pk = client_pk.ok_or(errno::ERR_INVAL)?;
            let server_pk = x25519_public_key(self.server_secret);
            let shared = x25519(self.server_secret, client_pk);

            // Build ServerHello with configured cipher suite.
            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
            sh_body.extend_from_slice(&self.server_random);
            sh_body.push(0); // session id len = 0
            sh_body.extend_from_slice(&self.cipher_suite.to_be_bytes());
            sh_body.push(0); // compression null

            let mut sh_exts = Vec::new();
            sh_exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
            sh_exts.extend_from_slice(&2u16.to_be_bytes());
            sh_exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());
            sh_exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
            sh_exts.extend_from_slice(&36u16.to_be_bytes());
            sh_exts.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
            sh_exts.extend_from_slice(&32u16.to_be_bytes());
            sh_exts.extend_from_slice(&server_pk);

            sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&sh_exts);

            let sh_msg = wrap_handshake_msg(HS_SERVER_HELLO, &sh_body);
            let use_sha384 = self.cipher_suite == TLS_AES_256_GCM_SHA384;
            self.transcript = Transcript::new_for_cipher(self.cipher_suite);
            self.transcript.update(ch_msg);
            self.transcript.update(&sh_msg);
            let ch_sh_hash = self.transcript.current_hash();

            let empty_hash = TlsSecret::empty_hash(use_sha384);
            let zeros = TlsSecret::zeros(use_sha384);
            let early = TlsSecret::extract(use_sha384, zeros.as_slice(), zeros.as_slice());
            let derived_early = early.derive_secret(b"derived", &empty_hash);
            let hs_secret = TlsSecret::extract(use_sha384, derived_early.as_slice(), &shared);

            let c_hs = hs_secret.derive_secret(b"c hs traffic", &ch_sh_hash);
            let s_hs = hs_secret.derive_secret(b"s hs traffic", &ch_sh_hash);
            self.client_hs_traffic = c_hs;

            let mut tx_hs = TrafficKeys::from_traffic_secret(self.cipher_suite, &s_hs);
            let rx_hs = TrafficKeys::from_traffic_secret(self.cipher_suite, &c_hs);

            // EncryptedExtensions (empty extensions list).
            let ee_msg = wrap_handshake_msg(HS_ENCRYPTED_EXTENSIONS, &[0, 0]);
            self.transcript.update(&ee_msg);

            // Certificate message carrying real DER X.509v3 certificate chain.
            let mut entries = Vec::new();
            for cert in &self.cert_chain_der {
                let len = cert.len();
                entries.push(((len >> 16) & 0xFF) as u8);
                entries.push(((len >> 8) & 0xFF) as u8);
                entries.push((len & 0xFF) as u8);
                entries.extend_from_slice(cert);
                entries.extend_from_slice(&0u16.to_be_bytes());
            }
            let mut cert_body = Vec::new();
            cert_body.push(0); // context len
            let list_len = entries.len();
            cert_body.push(((list_len >> 16) & 0xFF) as u8);
            cert_body.push(((list_len >> 8) & 0xFF) as u8);
            cert_body.push((list_len & 0xFF) as u8);
            cert_body.extend_from_slice(&entries);
            let cert_msg = wrap_handshake_msg(HS_CERTIFICATE, &cert_body);
            self.transcript.update(&cert_msg);

            // Real RFC 8446 §4.4.3 Ed25519 CertificateVerify over transcript hash.
            let before_cv_hash = self.transcript.current_hash();
            let cv_input = tls13_server_cert_verify_bytes(before_cv_hash.as_slice());
            let mut cv_sig = ed25519_sign(&self.leaf_ed25519_seed, &cv_input);
            if self.tamper_cert_verify_sig {
                cv_sig[0] ^= 0x80;
            }
            let mut cv_body = Vec::with_capacity(4 + 64);
            cv_body.extend_from_slice(&SIG_SCHEME_ED25519.to_be_bytes());
            cv_body.extend_from_slice(&(cv_sig.len() as u16).to_be_bytes());
            cv_body.extend_from_slice(&cv_sig);
            let cv_msg = wrap_handshake_msg(HS_CERTIFICATE_VERIFY, &cv_body);
            self.transcript.update(&cv_msg);

            // Server Finished.
            let before_sf = self.transcript.current_hash();
            let s_fin_key = if use_sha384 {
                let mut k = [0u8; 48];
                s_hs.expand_label(b"finished", &[], &mut k);
                TlsSecret::Sha384(k)
            } else {
                let mut k = [0u8; 32];
                s_hs.expand_label(b"finished", &[], &mut k);
                TlsSecret::Sha256(k)
            };
            let s_verify = s_fin_key.hmac(before_sf.as_slice());
            let sf_msg = wrap_handshake_msg(HS_FINISHED, s_verify.as_slice());
            self.transcript.update(&sf_msg);

            // Derive application traffic keys.
            let sf_hash = self.transcript.current_hash();
            let derived_hs = hs_secret.derive_secret(b"derived", &empty_hash);
            let master = TlsSecret::extract(use_sha384, derived_hs.as_slice(), zeros.as_slice());
            let c_ap = master.derive_secret(b"c ap traffic", &sf_hash);
            let s_ap = master.derive_secret(b"s ap traffic", &sf_hash);

            self.app_tx_keys = Some(TrafficKeys::from_traffic_secret(self.cipher_suite, &s_ap));
            self.app_rx_keys = Some(TrafficKeys::from_traffic_secret(self.cipher_suite, &c_ap));
            self.rx_keys = Some(rx_hs);

            // Build flight: ServerHello + dummy CCS + encrypted {EE, Cert, CV, Finished}.
            let mut flight = Vec::new();
            flight.extend_from_slice(&wrap_plaintext_record(
                CONTENT_HANDSHAKE,
                TLS_VERSION_1_2,
                &sh_msg,
            ));
            flight.extend_from_slice(&wrap_plaintext_record(
                CONTENT_CHANGE_CIPHER_SPEC,
                TLS_VERSION_1_2,
                &[1],
            ));

            // Split encrypted handshake flight across two records to exercise reassembly.
            let mut part1 = Vec::new();
            part1.extend_from_slice(&ee_msg);
            part1.extend_from_slice(&cert_msg);
            flight.extend_from_slice(&tx_hs.encrypt_record(CONTENT_HANDSHAKE, &part1)?);

            let mut part2 = Vec::new();
            part2.extend_from_slice(&cv_msg);
            part2.extend_from_slice(&sf_msg);
            flight.extend_from_slice(&tx_hs.encrypt_record(CONTENT_HANDSHAKE, &part2)?);

            self.tx_keys = Some(tx_hs);
            Ok(flight)
        }

        /// Processes Client Finished and any subsequent encrypted application data records.
        pub fn handle_client_bytes(&mut self, data: &[u8]) -> Result<Vec<u8>, i64> {
            self.wire_buf.extend_from_slice(data);
            let mut app_data = Vec::new();

            while self.wire_buf.len() >= 5 {
                let rec_len = u16::from_be_bytes([self.wire_buf[3], self.wire_buf[4]]) as usize;
                if self.wire_buf.len() < 5 + rec_len {
                    break;
                }
                let rec: Vec<u8> = self.wire_buf.drain(..5 + rec_len).collect();

                if !self.handshake_done {
                    let rx = self.rx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
                    let (ct, pt) = rx.decrypt_record(&rec)?;
                    let hash_len = self.client_hs_traffic.len();
                    if ct != CONTENT_HANDSHAKE || pt.len() != 4 + hash_len || pt[0] != HS_FINISHED {
                        return Err(errno::ERR_INVAL);
                    }
                    let sf_hash = self.transcript.current_hash();
                    let c_fin_key = if self.client_hs_traffic.is_sha384() {
                        let mut k = [0u8; 48];
                        self.client_hs_traffic.expand_label(b"finished", &[], &mut k);
                        TlsSecret::Sha384(k)
                    } else {
                        let mut k = [0u8; 32];
                        self.client_hs_traffic.expand_label(b"finished", &[], &mut k);
                        TlsSecret::Sha256(k)
                    };
                    let expected = c_fin_key.hmac(sf_hash.as_slice());
                    if !ct_eq(expected.as_slice(), &pt[4..4 + hash_len]) {
                        return Err(errno::ERR_INVAL);
                    }
                    self.handshake_done = true;
                    self.tx_keys = self.app_tx_keys.take();
                    self.rx_keys = self.app_rx_keys.take();
                } else {
                    let rx = self.rx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
                    let (ct, pt) = rx.decrypt_record(&rec)?;
                    if ct == CONTENT_APPLICATION_DATA {
                        app_data.extend_from_slice(&pt);
                    }
                }
            }
            Ok(app_data)
        }

        pub fn encrypt_response_and_close(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, i64> {
            let tx = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
            let mut out = tx.encrypt_record(CONTENT_APPLICATION_DATA, plaintext)?;
            let cn = tx.encrypt_record(CONTENT_ALERT, &[1, 0])?;
            out.extend_from_slice(&cn);
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::VecDeque;
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn tls13_full_handshake_and_https_get_loopback() {
        use core::cell::RefCell;

        let mut srv = test_server::LoopbackTls13Server::new([0x22; 32], [0x5A; 32]);
        let s2c: RefCell<VecDeque<u8>> = RefCell::new(VecDeque::new());
        let mut ch_handled = false;

        let mut send = |bytes: &[u8]| -> Result<(), i64> {
            if !ch_handled {
                let flight = srv.handle_client_hello(bytes)?;
                s2c.borrow_mut().extend(flight);
                ch_handled = true;
            } else {
                let req = srv.handle_client_bytes(bytes)?;
                if !req.is_empty() {
                    assert!(req.starts_with(b"GET /hello HTTP/1.1\r\n"));
                    assert!(
                        req.windows(b"Host: cairn.os".len())
                            .any(|w| w == b"Host: cairn.os")
                    );
                    let resp = srv.encrypt_response_and_close(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nHello TLS 1.3!",
                    )?;
                    s2c.borrow_mut().extend(resp);
                }
            }
            Ok(())
        };

        let mut recv = || -> Result<Vec<u8>, i64> {
            // Deliver in small 29-byte fragments to stress TLS record reassembly!
            let mut q = s2c.borrow_mut();
            let take = q.len().min(29);
            Ok(q.drain(..take).collect())
        };

        let resp = Tls13Client::https_get_over(
            "cairn.os",
            "/hello",
            [0x11; 32],
            [0xA5; 32],
            &mut send,
            &mut recv,
        )
        .expect("https_get_over");

        assert!(srv.handshake_done);
        assert_eq!(srv.received_sni.as_deref(), Some("cairn.os"));
        assert_eq!(
            resp,
            b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nHello TLS 1.3!"
        );
    }

    fn run_loopback_tls(
        mut srv: test_server::LoopbackTls13Server,
        hostname: &str,
        verify: TlsVerifyMode<'_>,
    ) -> Result<(Vec<u8>, Option<u16>), i64> {
        use core::cell::RefCell;

        let s2c: RefCell<VecDeque<u8>> = RefCell::new(VecDeque::new());
        let mut ch_handled = false;

        let mut send = |bytes: &[u8]| -> Result<(), i64> {
            if !ch_handled {
                let flight = srv.handle_client_hello(bytes)?;
                s2c.borrow_mut().extend(flight);
                ch_handled = true;
            } else {
                let req = srv.handle_client_bytes(bytes)?;
                if !req.is_empty() {
                    let resp = srv.encrypt_response_and_close(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                    )?;
                    s2c.borrow_mut().extend(resp);
                }
            }
            Ok(())
        };

        let mut recv = || -> Result<Vec<u8>, i64> {
            let mut q = s2c.borrow_mut();
            let take = q.len().min(37);
            Ok(q.drain(..take).collect())
        };

        let mut client = Tls13Client::new_with_mode(hostname, [0x11; 32], [0xA5; 32], verify);
        client.handshake(&mut send, &mut recv)?;
        let negotiated = client.cipher_suite();

        let req = format!("GET / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n");
        let enc_req = client.encrypt_app_data(req.as_bytes())?;
        send(&enc_req)?;

        let mut response = Vec::new();
        loop {
            let chunk = recv()?;
            if chunk.is_empty() {
                break;
            }
            let (app, closed) = client.process_app_bytes(&chunk)?;
            response.extend_from_slice(&app);
            if closed {
                break;
            }
        }
        assert!(srv.handshake_done);
        Ok((response, negotiated))
    }

    #[test]
    fn tls13_strict_verified_both_ciphersuites_and_rejection_cases() {
        use test_server::{LoopbackTls13Server, TEST_NOW_UNIX};

        // 1. Strict verification PASS with TLS_CHACHA20_POLY1305_SHA256 (0x1303).
        let srv_chacha = LoopbackTls13Server::new_configured(
            [0x22; 32],
            [0x5A; 32],
            TLS_CHACHA20_POLY1305_SHA256,
            &["*.cairn.os", "cairn.os"],
            TEST_NOW_UNIX - 3600,
            TEST_NOW_UNIX + 3600,
        );
        let root_ca = srv_chacha.root_ca_der().to_vec();
        let roots: [&[u8]; 1] = [root_ca.as_slice()];
        let (resp1, cs1) = run_loopback_tls(
            srv_chacha,
            "api.cairn.os",
            TlsVerifyMode::Strict {
                root_cas_der: &roots,
                now_unix_secs: TEST_NOW_UNIX,
            },
        )
        .expect("strict ChaCha20-Poly1305 handshake");
        assert_eq!(cs1, Some(TLS_CHACHA20_POLY1305_SHA256));
        assert_eq!(resp1, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");

        // 2. Strict verification PASS with TLS_AES_128_GCM_SHA256 (0x1301).
        let srv_aes = LoopbackTls13Server::new_configured(
            [0x33; 32],
            [0x6B; 32],
            TLS_AES_128_GCM_SHA256,
            &["*.cairn.os"],
            TEST_NOW_UNIX - 3600,
            TEST_NOW_UNIX + 3600,
        );
        let root_aes = srv_aes.root_ca_der().to_vec();
        let roots_aes: [&[u8]; 1] = [root_aes.as_slice()];
        let (resp2, cs2) = run_loopback_tls(
            srv_aes,
            "secure.cairn.os",
            TlsVerifyMode::Strict {
                root_cas_der: &roots_aes,
                now_unix_secs: TEST_NOW_UNIX,
            },
        )
        .expect("strict AES-128-GCM handshake");
        assert_eq!(cs2, Some(TLS_AES_128_GCM_SHA256));
        assert_eq!(resp2, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");

        // 3. Tampered CertificateVerify signature -> REJECTED with ERR_PERM.
        let mut srv_tampered = LoopbackTls13Server::new([0x44; 32], [0x7C; 32]);
        srv_tampered.tamper_cert_verify_sig = true;
        let root_t = srv_tampered.root_ca_der().to_vec();
        let roots_t: [&[u8]; 1] = [root_t.as_slice()];
        assert_eq!(
            run_loopback_tls(
                srv_tampered,
                "api.cairn.os",
                TlsVerifyMode::Strict {
                    root_cas_der: &roots_t,
                    now_unix_secs: TEST_NOW_UNIX,
                },
            ),
            Err(errno::ERR_PERM)
        );

        // 4. Wrong hostname -> REJECTED with ERR_PERM.
        let srv_wrong_host = LoopbackTls13Server::new([0x45; 32], [0x7D; 32]);
        let root_wh = srv_wrong_host.root_ca_der().to_vec();
        let roots_wh: [&[u8]; 1] = [root_wh.as_slice()];
        assert_eq!(
            run_loopback_tls(
                srv_wrong_host,
                "evil.example.com",
                TlsVerifyMode::Strict {
                    root_cas_der: &roots_wh,
                    now_unix_secs: TEST_NOW_UNIX,
                },
            ),
            Err(errno::ERR_PERM)
        );

        // 5. Expired certificate -> REJECTED with ERR_PERM.
        let srv_expired = LoopbackTls13Server::new_configured(
            [0x46; 32],
            [0x7E; 32],
            TLS_AES_128_GCM_SHA256,
            &["api.cairn.os"],
            TEST_NOW_UNIX - 7200,
            TEST_NOW_UNIX - 1,
        );
        let root_exp = srv_expired.root_ca_der().to_vec();
        let roots_exp: [&[u8]; 1] = [root_exp.as_slice()];
        assert_eq!(
            run_loopback_tls(
                srv_expired,
                "api.cairn.os",
                TlsVerifyMode::Strict {
                    root_cas_der: &roots_exp,
                    now_unix_secs: TEST_NOW_UNIX,
                },
            ),
            Err(errno::ERR_PERM)
        );

        // 6. Untrusted CA -> REJECTED with ERR_PERM.
        let srv_untrusted = LoopbackTls13Server::new([0x47; 32], [0x7F; 32]);
        let other_ca_seed = [0x99u8; 32];
        let other_ca_pk = ed25519_public_key(&other_ca_seed);
        let other_ca_der = test_server::build_ed25519_cert(
            77,
            "Unrelated Root CA",
            "Unrelated Root CA",
            &[],
            &[],
            TEST_NOW_UNIX - 86_400,
            TEST_NOW_UNIX + 86_400,
            true,
            &SubjectPublicKey::Ed25519(other_ca_pk),
            &other_ca_seed,
        );
        let untrusted_roots: [&[u8]; 1] = [other_ca_der.as_slice()];
        assert_eq!(
            run_loopback_tls(
                srv_untrusted,
                "api.cairn.os",
                TlsVerifyMode::Strict {
                    root_cas_der: &untrusted_roots,
                    now_unix_secs: TEST_NOW_UNIX,
                },
            ),
            Err(errno::ERR_PERM)
        );
    }

    #[test]
    fn tls13_strict_verified_aes256_gcm_sha384_handshake_and_app_data() {
        use test_server::{LoopbackTls13Server, TEST_NOW_UNIX};

        // 1. Full TLS 1.3 handshake + encrypted app data roundtrip with TLS_AES_256_GCM_SHA384 (0x1302).
        let srv_aes256 = LoopbackTls13Server::new_configured(
            [0x61; 32],
            [0x92; 32],
            TLS_AES_256_GCM_SHA384,
            &["*.cairn.os", "cairn.os"],
            TEST_NOW_UNIX - 3600,
            TEST_NOW_UNIX + 3600,
        );
        let root_ca = srv_aes256.root_ca_der().to_vec();
        let roots: [&[u8]; 1] = [root_ca.as_slice()];

        let (resp, negotiated) = run_loopback_tls(
            srv_aes256,
            "sha384.cairn.os",
            TlsVerifyMode::Strict {
                root_cas_der: &roots,
                now_unix_secs: TEST_NOW_UNIX,
            },
        )
        .expect("strict TLS_AES_256_GCM_SHA384 handshake");
        assert_eq!(negotiated, Some(TLS_AES_256_GCM_SHA384));
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");

        // 2. Tampered CertificateVerify under TLS_AES_256_GCM_SHA384 -> REJECTED with ERR_PERM.
        let mut srv_bad = LoopbackTls13Server::new_configured(
            [0x62; 32],
            [0x93; 32],
            TLS_AES_256_GCM_SHA384,
            &["*.cairn.os"],
            TEST_NOW_UNIX - 3600,
            TEST_NOW_UNIX + 3600,
        );
        srv_bad.tamper_cert_verify_sig = true;
        let root_bad = srv_bad.root_ca_der().to_vec();
        let roots_bad: [&[u8]; 1] = [root_bad.as_slice()];
        assert_eq!(
            run_loopback_tls(
                srv_bad,
                "sha384.cairn.os",
                TlsVerifyMode::Strict {
                    root_cas_der: &roots_bad,
                    now_unix_secs: TEST_NOW_UNIX,
                },
            ),
            Err(errno::ERR_PERM)
        );
    }

    #[test]
    fn tls13_certificate_verify_ecdsa_secp384r1_sha384() {
        fn decode_hex(s: &str) -> Vec<u8> {
            let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
            let mut out = Vec::with_capacity(clean.len() / 2);
            for pair in clean.chunks_exact(2) {
                let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
                let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
                out.push((hi << 4) | lo);
            }
            out
        }

        let pub_vec = decode_hex(
            "0472ccde33753762245e015da92e48fa028495522dc42356c7e3df51dcf56a5e\
             19de742acd3a19f79af372dc9705f560d857b90511a0406ac137be61b69599ce\
             4c86c1c5310aedcc4ff0b04abc93ae5c63d15e4a0157cf6ae7ba5fac85e7de6662",
        );
        let mut pub97 = [0u8; 97];
        pub97.copy_from_slice(&pub_vec);

        let sig_sha384 = decode_hex(
            "30640230586124211ae08effc2b7c38594de845e99cbd4b40763bc3f5326a30c\
             58ba725261e5d605007b968b8b1e16e133ab9ed502305274a9ab8aba49ccd1ff\
             89b5dbaa6247b6fd7f118815582f319f60404b39d9cc92af63133d1a373f3100\
             7478ac311a05",
        );
        let sig_sha256 = decode_hex(
            "3065023038bcb3028cb1210b18a4324eb6f1a626ac13812d60332b284e57ba9e\
             6fe8347cd0a6b896975654a79e0b04472331c72e023100a83eb65992ba35cc5a\
             aba081f7b132d832028bc34803cc0f45464c708268c329862059de3577656c15\
             70dc1cefa80041",
        );

        let build_cv = |scheme: u16, sig: &[u8]| -> Vec<u8> {
            let mut body = Vec::with_capacity(4 + sig.len());
            body.extend_from_slice(&scheme.to_be_bytes());
            body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
            body.extend_from_slice(sig);
            body
        };

        // 1. P-384 CertificateVerify over SHA-384 transcript (TLS_AES_256_GCM_SHA384).
        let mut client_384 = Tls13Client::new_verified(
            "p384.cairn.os",
            [0x11; 32],
            [0x22; 32],
            &[],
            test_server::TEST_NOW_UNIX,
        );
        client_384.transcript = Transcript::new_for_cipher(TLS_AES_256_GCM_SHA384);
        client_384.transcript.update(b"tls13-p384-test-transcript");
        client_384.verified_leaf_spki = Some(SubjectPublicKey::EcP384(pub97));

        let cv384 = build_cv(SIG_SCHEME_ECDSA_SECP384R1_SHA384, &sig_sha384);
        assert_eq!(client_384.verify_certificate_verify(&cv384), Ok(()));

        // Verify helper tls13_server_cert_verify_input_sha384 matches 146-byte layout.
        let h384 = sha384(b"tls13-p384-test-transcript");
        let input_arr = tls13_server_cert_verify_input_sha384(&h384);
        assert_eq!(input_arr.len(), 146);
        assert_eq!(
            input_arr.as_slice(),
            tls13_server_cert_verify_bytes(&h384).as_slice()
        );

        // Tampered signature must fail with ERR_PERM.
        let mut bad_cv384 = cv384.clone();
        let last = bad_cv384.len() - 1;
        bad_cv384[last] ^= 0x01;
        assert_eq!(
            client_384.verify_certificate_verify(&bad_cv384),
            Err(errno::ERR_PERM)
        );

        // Mismatched scheme (P-256 scheme with P-384 key) must fail with ERR_PERM.
        let wrong_scheme = build_cv(SIG_SCHEME_ECDSA_SECP256R1_SHA256, &sig_sha384);
        assert_eq!(
            client_384.verify_certificate_verify(&wrong_scheme),
            Err(errno::ERR_PERM)
        );

        // 2. P-384 CertificateVerify over SHA-256 transcript (TLS_AES_128_GCM_SHA256).
        let mut client_256 = Tls13Client::new_verified(
            "p384.cairn.os",
            [0x11; 32],
            [0x22; 32],
            &[],
            test_server::TEST_NOW_UNIX,
        );
        client_256.transcript = Transcript::new_for_cipher(TLS_AES_128_GCM_SHA256);
        client_256.transcript.update(b"tls13-p384-test-transcript");
        client_256.verified_leaf_spki = Some(SubjectPublicKey::EcP384(pub97));

        let cv256 = build_cv(SIG_SCHEME_ECDSA_SECP384R1_SHA384, &sig_sha256);
        assert_eq!(client_256.verify_certificate_verify(&cv256), Ok(()));
    }
}
