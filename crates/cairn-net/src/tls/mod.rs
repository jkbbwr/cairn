//! Zero-dependency `#![no_std]` + `alloc` TLS 1.3 (RFC 8446) client implementing
//! `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), `TLS_AES_128_GCM_SHA256` (`0x1301`),
//! and `TLS_AES_256_GCM_SHA384` (`0x1302`) with X25519 key exchange and X.509v3 +
//! Ed25519 / ECDSA P-256 / ECDSA P-384 authentication.
//!
//! Cryptographic primitives and X.509v3/ASN.1 DER parsing are provided by [`cairn_crypto`]
//! and re-exported here for backwards compatibility.

pub mod cert_gen;
mod handshake;
mod key_schedule;
mod record;
pub mod server;
#[cfg(test)]
pub(crate) mod test_server;
#[cfg(test)]
mod tests;

use alloc::string::String;
use alloc::vec::Vec;

use cairn_crypto::x509::SubjectPublicKey;

pub use cairn_crypto::{
    AEAD_TAG_LEN, Sha256, Sha384, Sha512, X25519_BASEPOINT, aes128_encrypt_block, aes128_gcm_open,
    aes128_gcm_seal, aes256_encrypt_block, aes256_gcm_open, aes256_gcm_seal, chacha20_block,
    chacha20_poly1305_open, chacha20_poly1305_seal, chacha20_xor, ct_eq, ecdsa_p256_verify,
    ecdsa_p256_verify_digest, ecdsa_p384_verify, ecdsa_p384_verify_message,
    ecdsa_p384_verify_slices, ed25519_public_key, ed25519_sign, ed25519_verify, hkdf_expand,
    hkdf_expand_sha384, hkdf_extract, hkdf_extract_sha384, hmac_sha256, hmac_sha384, poly1305_mac,
    sha256, sha384, sha512, x25519, x25519_public_key,
};

pub use cert_gen::{
    SelfSignedCertParams, generate_default_self_signed_ed25519_cert,
    generate_self_signed_ed25519_cert,
};
pub use handshake::{tls13_server_cert_verify_input, tls13_server_cert_verify_input_sha384};
pub use key_schedule::{
    derive_secret, derive_secret_sha384, hkdf_expand_label, hkdf_expand_label_sha384,
};
pub use server::{Ed25519Signer, ServerStepOutput, Tls13Server, TlsServerState, TlsSigner};

use key_schedule::{TlsSecret, Transcript};
use record::TrafficKeys;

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

/// RFC 8446 §4.1.3 special `ServerHello.random` sentinel (`SHA-256("HelloRetryRequest")`).
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Structured TLS 1.3 handshake and record-layer error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsError {
    /// Malformed TLS record or handshake message framing.
    InvalidRecord,
    /// Unexpected handshake message or illegal protocol parameter.
    UnexpectedMessage,
    /// Server responded with a TLS 1.3 `HelloRetryRequest`, which is not supported.
    HelloRetryUnsupported,
    /// X.509 certificate chain or `CertificateVerify` signature verification failed.
    CertificateVerifyFailed,
    /// AEAD decryption/authentication or Finished MAC verification failed.
    DecryptFailed,
    /// Peer sent a fatal or unexpected TLS alert.
    AlertReceived,
    /// TLS record sequence number overflowed `u64::MAX`.
    SequenceOverflow,
}

impl TlsError {
    /// Converts this TLS error into Cairn's `i64` errno convention.
    #[inline]
    pub const fn to_errno(self) -> i64 {
        match self {
            Self::HelloRetryUnsupported => cairn_abi::errno::ERR_NOSYS,
            Self::CertificateVerifyFailed => cairn_abi::errno::ERR_PERM,
            Self::SequenceOverflow => cairn_abi::errno::ERR_OVERFLOW,
            Self::InvalidRecord
            | Self::UnexpectedMessage
            | Self::DecryptFailed
            | Self::AlertReceived => cairn_abi::errno::ERR_INVAL,
        }
    }
}

impl From<TlsError> for i64 {
    #[inline]
    fn from(err: TlsError) -> Self {
        err.to_errno()
    }
}

impl core::fmt::Display for TlsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidRecord => f.write_str("invalid TLS 1.3 record"),
            Self::UnexpectedMessage => f.write_str("unexpected TLS 1.3 handshake message"),
            Self::HelloRetryUnsupported => f.write_str("TLS 1.3 HelloRetryRequest unsupported"),
            Self::CertificateVerifyFailed => {
                f.write_str("TLS 1.3 certificate or CertificateVerify failed")
            }
            Self::DecryptFailed => f.write_str("TLS 1.3 record decryption or MAC failed"),
            Self::AlertReceived => f.write_str("TLS 1.3 alert received"),
            Self::SequenceOverflow => f.write_str("TLS 1.3 sequence number overflow"),
        }
    }
}

/// Zeroizes a byte slice using volatile writes and a `SeqCst` compiler fence so
/// the optimizer cannot elide scrubbing of secret key material.
#[inline(never)]
pub(super) fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusively borrowed `&mut u8`.
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Maximum TLS 1.3 plaintext record fragment length (RFC 8446 §5.1).
const MAX_PLAINTEXT_FRAG: usize = 16384;
/// Maximum TLS 1.3 ciphertext record payload length (`16384 + 256`).
const MAX_CIPHERTEXT_RECORD: usize = 16384 + 256;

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
    /// Pins a single trusted DER-encoded X.509v3 leaf (or self-signed) certificate.
    /// Enforces exact DER match, validity window against `now_unix_secs`, hostname/SAN
    /// match against SNI, `KeyUsage`/`ExtendedKeyUsage`, self-signature (when self-issued),
    /// and `CertificateVerify` signature verification with the pinned public key.
    PinnedCert {
        cert_der: &'a [u8],
        now_unix_secs: u64,
    },
    /// Explicit opt-in that skips certificate chain and `CertificateVerify` checks.
    /// Intended only for local/self-signed development testing.
    InsecureNoVerify,
}

pub(super) enum OwnedVerifyConfig {
    Strict {
        root_cas_der: Vec<Vec<u8>>,
        now_unix_secs: u64,
    },
    PinnedCert {
        cert_der: Vec<u8>,
        now_unix_secs: u64,
    },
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
    pending_tx: Vec<u8>,
    handshake_secret: TlsSecret,
    master_secret: TlsSecret,
    client_hs_traffic: TlsSecret,
    server_hs_traffic: TlsSecret,
    client_app_traffic: TlsSecret,
    server_app_traffic: TlsSecret,
    tx_keys: Option<TrafficKeys>,
    rx_keys: Option<TrafficKeys>,
    verify_cfg: Option<OwnedVerifyConfig>,
    verified_leaf_spki: Option<SubjectPublicKey>,
    saw_encrypted_extensions: bool,
    saw_certificate_verify: bool,
    server_cert_count: usize,
    last_error: Option<TlsError>,
}

impl Drop for Tls13Client {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ephemeral_secret);
        zeroize_bytes(&mut self.client_random);
        self.handshake_secret.zeroize();
        self.master_secret.zeroize();
        self.client_hs_traffic.zeroize();
        self.server_hs_traffic.zeroize();
        self.client_app_traffic.zeroize();
        self.server_app_traffic.zeroize();
        self.tx_keys = None;
        self.rx_keys = None;
    }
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

    /// Creates a [`Tls13Client`] pinned to a single trusted DER-encoded X.509v3 certificate
    /// (for example, a self-signed Ed25519 server certificate).
    pub fn new_pinned(
        hostname: &str,
        client_random: [u8; 32],
        ephemeral_secret: [u8; 32],
        cert_der: &[u8],
        now_unix_secs: u64,
    ) -> Self {
        Self::new_with_mode(
            hostname,
            client_random,
            ephemeral_secret,
            TlsVerifyMode::PinnedCert {
                cert_der,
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
            } => Some(OwnedVerifyConfig::Strict {
                root_cas_der: root_cas_der.iter().map(|c| c.to_vec()).collect(),
                now_unix_secs,
            }),
            TlsVerifyMode::PinnedCert {
                cert_der,
                now_unix_secs,
            } => Some(OwnedVerifyConfig::PinnedCert {
                cert_der: cert_der.to_vec(),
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
            pending_tx: Vec::new(),
            handshake_secret: TlsSecret::zeros(false),
            master_secret: TlsSecret::zeros(false),
            client_hs_traffic: TlsSecret::zeros(false),
            server_hs_traffic: TlsSecret::zeros(false),
            client_app_traffic: TlsSecret::zeros(false),
            server_app_traffic: TlsSecret::zeros(false),
            tx_keys: None,
            rx_keys: None,
            verify_cfg,
            verified_leaf_spki: None,
            saw_encrypted_extensions: false,
            saw_certificate_verify: false,
            server_cert_count: 0,
            last_error: None,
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

    /// Returns the most recent structured [`TlsError`] encountered by this client, if any.
    #[inline]
    pub fn last_error(&self) -> Option<TlsError> {
        self.last_error
    }

    /// Drains any pending encrypted TLS control records queued by post-handshake
    /// processing (for example, a `KeyUpdate(update_not_requested)` reply).
    pub fn take_pending_tx(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.pending_tx)
    }
}
