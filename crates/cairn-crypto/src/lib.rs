#![no_std]
//! Pure `#![no_std]` cryptographic primitives and X.509/ASN.1 DER parser for Cairn OS.
//!
//! Zero external dependencies; requires only `core` + `alloc`:
//! - [`sha`]: SHA-256, SHA-384, SHA-512 (FIPS 180-4), HMAC-SHA256/384 (RFC 2104), HKDF-SHA256/384 (RFC 5869).
//! - [`aead`]: ChaCha20-Poly1305 (RFC 8439), AES-128-GCM, and AES-256-GCM (FIPS 197 + NIST SP 800-38D).
//! - [`x25519`]: X25519 key agreement over `Curve25519` (RFC 7748).
//! - [`ed25519`]: Ed25519 signatures (RFC 8032).
//! - [`p256`]: ECDSA P-256 (`secp256r1` + SHA-256) verification.
//! - [`p384`]: ECDSA P-384 (`secp384r1` + SHA-384) verification.
//! - [`x509`]: Strict ASN.1 DER / X.509v3 certificate parser and chain verifier.
//! - [`roots`]: Curated bundle of widely-trusted ECDSA P-256 & P-384 WebPKI root CA certificates.

extern crate alloc;

#[cfg(test)]
extern crate std;

use core::sync::atomic::{AtomicU64, Ordering};

pub mod aead;
pub mod argon2;
pub mod blake2s;
pub mod ed25519;
pub mod p256;
pub mod p384;
pub mod roots;
pub mod rsa;
pub mod sha;
pub mod x25519;
pub mod x509;

/// Runtime CPU hardware capability bitmask (`cairn_abi::hwcap::*`) used to dispatch
/// constant-time hardware-accelerated AES, GHASH, and SHA-256 implementations.
///
/// Defaults to `0` (pure software fallback) until initialized by the runtime from
/// `ClockVdsoPage::hwcap` via [`set_hwcap`].
static HWCAP: AtomicU64 = AtomicU64::new(0);

/// Sets the active CPU hardware capability bitmask (`cairn_abi::hwcap::*`).
#[inline]
pub fn set_hwcap(mask: u64) {
    HWCAP.store(mask, Ordering::Release);
}

/// Returns the active CPU hardware capability bitmask (`cairn_abi::hwcap::*`).
#[inline]
pub fn hwcap() -> u64 {
    HWCAP.load(Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) static HWCAP_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Detects host CPU crypto extensions for unit testing both HW and SW code paths.
#[cfg(test)]
pub(crate) fn detect_host_hwcap() -> u64 {
    #[allow(unused_mut)]
    let mut mask = 0u64;
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            mask |= cairn_abi::hwcap::AARCH64_NEON;
        }
        if std::arch::is_aarch64_feature_detected!("aes") {
            mask |= cairn_abi::hwcap::AARCH64_AES;
        }
        if std::arch::is_aarch64_feature_detected!("pmull") {
            mask |= cairn_abi::hwcap::AARCH64_PMULL;
        }
        if std::arch::is_aarch64_feature_detected!("sha2") {
            mask |= cairn_abi::hwcap::AARCH64_SHA2;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            mask |= cairn_abi::hwcap::X86_SSE42;
        }
        if std::arch::is_x86_feature_detected!("aes") {
            mask |= cairn_abi::hwcap::X86_AES;
        }
        if std::arch::is_x86_feature_detected!("pclmulqdq") {
            mask |= cairn_abi::hwcap::X86_PCLMUL;
        }
        if std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("sse4.1")
        {
            mask |= cairn_abi::hwcap::X86_SHA;
        }
    }
    mask
}

/// Error code returned for malformed inputs or failed AEAD authentication (`cairn_abi::errno::ERR_INVAL`).
pub(crate) const ERR_INVAL: i64 = cairn_abi::errno::ERR_INVAL;
/// Error code returned for failed cryptographic/trust verification (`cairn_abi::errno::ERR_PERM`).
pub(crate) const ERR_PERM: i64 = cairn_abi::errno::ERR_PERM;

/// Constant-time byte slice equality comparison.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Volatile-zeroizes every byte in `buf` and emits a compiler fence so the optimizer
/// cannot elide scrubbing of secret key material on drop or lock.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, mutable reference to an initialized `u8`.
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Volatile-zeroizes every `u32` word in `buf` and emits a compiler fence.
#[inline]
pub fn zeroize_u32s(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, mutable reference to an initialized `u32`.
        unsafe {
            core::ptr::write_volatile(w, 0);
        }
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Volatile-zeroizes every `u64` word in `buf` and emits a compiler fence.
#[inline]
pub fn zeroize_u64s(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, mutable reference to an initialized `u64`.
        unsafe {
            core::ptr::write_volatile(w, 0);
        }
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Shared 256-bit unsigned integer helpers used by `ed25519` and `p256`.
pub(crate) mod u256 {
    use core::cmp::Ordering;

    #[inline]
    pub(crate) const fn u256_cmp(a: &[u64; 4], b: &[u64; 4]) -> Ordering {
        let mut i = 4;
        while i > 0 {
            i -= 1;
            if a[i] < b[i] {
                return Ordering::Less;
            }
            if a[i] > b[i] {
                return Ordering::Greater;
            }
        }
        Ordering::Equal
    }

    #[inline]
    pub(crate) const fn u256_is_zero(a: &[u64; 4]) -> bool {
        (a[0] | a[1] | a[2] | a[3]) == 0
    }

    #[inline]
    pub(crate) const fn u256_add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        let mut i = 0;
        while i < 4 {
            let sum = (a[i] as u128) + (b[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
            i += 1;
        }
        (out, carry as u64)
    }

    #[inline]
    pub(crate) const fn u256_sub_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        let mut i = 0;
        while i < 4 {
            let (d1, b1) = a[i].overflowing_sub(b[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = (b1 as u64) + (b2 as u64);
            i += 1;
        }
        (out, borrow)
    }

    #[inline]
    pub(crate) const fn u256_from_be_bytes(b: &[u8; 32]) -> [u64; 4] {
        [
            u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
            u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        ]
    }

    #[inline]
    pub(crate) const fn u256_from_le_bytes(b: &[u8; 32]) -> [u64; 4] {
        [
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        ]
    }

    #[inline]
    pub(crate) fn u256_to_le_bytes(a: &[u64; 4]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&a[0].to_le_bytes());
        out[8..16].copy_from_slice(&a[1].to_le_bytes());
        out[16..24].copy_from_slice(&a[2].to_le_bytes());
        out[24..32].copy_from_slice(&a[3].to_le_bytes());
        out
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn u256_to_be_bytes(a: &[u64; 4]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&a[3].to_be_bytes());
        out[8..16].copy_from_slice(&a[2].to_be_bytes());
        out[16..24].copy_from_slice(&a[1].to_be_bytes());
        out[24..32].copy_from_slice(&a[0].to_be_bytes());
        out
    }
}

#[cfg(test)]
pub(crate) mod test_hex {
    use alloc::vec::Vec;

    pub(crate) fn hex(s: &str) -> Vec<u8> {
        let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        let mut out = Vec::with_capacity(clean.len() / 2);
        for pair in clean.chunks_exact(2) {
            let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
            let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    pub(crate) fn hex32(s: &str) -> [u8; 32] {
        let v = hex(s);
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    pub(crate) fn hex48(s: &str) -> [u8; 48] {
        let v = hex(s);
        let mut out = [0u8; 48];
        out.copy_from_slice(&v);
        out
    }
}

pub use aead::{
    AEAD_TAG_LEN, aes128_encrypt_block, aes128_gcm_open, aes128_gcm_seal, aes256_encrypt_block,
    aes256_gcm_open, aes256_gcm_seal, chacha20_block, chacha20_poly1305_open,
    chacha20_poly1305_seal, chacha20_xor, poly1305_mac,
};
pub use argon2::{
    ARGON2_MAX_LANES, ARGON2_MAX_M_COST_KIB, ARGON2_VERSION, ARGON2ID_TYPE, Argon2Params,
    BLAKE2B_BLOCK_LEN, BLAKE2B_MAX_OUT_LEN, Blake2b, argon2id_hash, argon2id_hash_full, blake2b,
    blake2b_512, blake2b_keyed,
};
pub use blake2s::{
    BLAKE2S_128_LEN, BLAKE2S_256_LEN, BLAKE2S_BLOCK_LEN, BLAKE2S_MAX_KEY_LEN, BLAKE2S_MAX_OUT_LEN,
    Blake2s, Blake2s128, Blake2s256, blake2s, blake2s_256, blake2s_keyed, blake2s_mac,
    hmac_blake2s, kdf1, kdf2, kdf3,
};
pub use ed25519::{ed25519_public_key, ed25519_sign, ed25519_verify};
pub use p256::{ecdsa_p256_verify, ecdsa_p256_verify_digest};
pub use p384::{ecdsa_p384_verify, ecdsa_p384_verify_message, ecdsa_p384_verify_slices};
pub use roots::{DEFAULT_ROOT_CAS, EmbeddedRootCa, default_root_ca_ders};
pub use rsa::{
    BigUint, RsaPublicKey, rsa_parse_spki_pubkey, rsa_verify_pkcs1v15_sha256,
    rsa_verify_pkcs1v15_sha384, rsa_verify_pss_sha256, rsa_verify_pss_sha384,
};
pub use sha::{
    Sha256, Sha384, Sha512, hkdf_expand, hkdf_expand_sha384, hkdf_extract, hkdf_extract_sha384,
    hmac_sha256, hmac_sha384, sha256, sha384, sha512,
};
pub use x25519::{X25519_BASEPOINT, x25519, x25519_public_key};
pub use x509::{
    DerElem, DerReader, KEY_USAGE_CONTENT_COMMITMENT, KEY_USAGE_CRL_SIGN,
    KEY_USAGE_DATA_ENCIPHERMENT, KEY_USAGE_DECIPHER_ONLY, KEY_USAGE_DIGITAL_SIGNATURE,
    KEY_USAGE_ENCIPHER_ONLY, KEY_USAGE_KEY_AGREEMENT, KEY_USAGE_KEY_CERT_SIGN,
    KEY_USAGE_KEY_ENCIPHERMENT, OID_COMMON_NAME, OID_EC_PUBLIC_KEY, OID_ECDSA_WITH_SHA256,
    OID_ECDSA_WITH_SHA384, OID_ED25519, OID_EKU_ANY, OID_EKU_SERVER_AUTH,
    OID_EXT_AUTHORITY_INFO_ACCESS, OID_EXT_AUTHORITY_KEY_IDENTIFIER, OID_EXT_BASIC_CONSTRAINTS,
    OID_EXT_CERTIFICATE_POLICIES, OID_EXT_CRL_DISTRIBUTION_POINTS, OID_EXT_EXTENDED_KEY_USAGE,
    OID_EXT_KEY_USAGE, OID_EXT_SUBJECT_ALT_NAME, OID_EXT_SUBJECT_KEY_IDENTIFIER, OID_MGF1,
    OID_PRIME256V1, OID_RSA_ENCRYPTION, OID_RSASSA_PSS, OID_SECP384R1, OID_SHA256,
    OID_SHA256_WITH_RSA, OID_SHA384, OID_SHA384_WITH_RSA, SignatureAlgorithm, SubjectPublicKey,
    TAG_BIT_STRING, TAG_BOOLEAN,
    TAG_GENERALIZED_TIME, TAG_IA5_STRING, TAG_INTEGER, TAG_NULL, TAG_OCTET_STRING, TAG_OID,
    TAG_PRINTABLE_STRING, TAG_SEQUENCE, TAG_SET, TAG_TELETEX_STRING, TAG_UTC_TIME, TAG_UTF8_STRING,
    X509Certificate, X509Error, dns_hostname_matches, parse_ecdsa_sig_der, parse_ecdsa_sig_der_48,
    parse_x509_time, verify_cert_chain, verify_cert_chain_detailed,
};
