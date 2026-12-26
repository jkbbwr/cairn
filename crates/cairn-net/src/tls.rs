//! Zero-dependency `#![no_std]` + `alloc` TLS 1.3 (RFC 8446) client implementing
//! `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) and `TLS_AES_128_GCM_SHA256` (`0x1301`)
//! with X25519 key exchange and X.509v3 + Ed25519 / ECDSA P-256 authentication.
//!
//! Includes self-contained implementations of:
//! - SHA-256 & SHA-512 (FIPS 180-4), HMAC-SHA256 (RFC 2104), HKDF-Extract/Expand (RFC 5869),
//!   and TLS 1.3 `HKDF-Expand-Label` / `Derive-Secret` (RFC 8446 §7.1).
//! - X25519 Montgomery ladder over `Curve25519` (RFC 7748).
//! - ChaCha20 + Poly1305 AEAD (RFC 8439) and AES-128-GCM AEAD (FIPS 197 + NIST SP 800-38D).
//! - Ed25519 (RFC 8032) and ECDSA P-256 (`secp256r1` + SHA-256) signature verification.
//! - TLS 1.3 record framing, transcript hashing, key schedule, certificate & `CertificateVerify`
//!   verification, handshake state machine, and `https_get_over` / `https_get_over_verified` helpers.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

use cairn_abi::errno;

use crate::proto::Ipv4Addr;
use crate::x509::{self, SubjectPublicKey};

// ============================================================================
// Constants (RFC 8446)
// ============================================================================

/// TLS 1.3 cipher suite `TLS_AES_128_GCM_SHA256`.
pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
/// TLS 1.3 cipher suite `TLS_CHACHA20_POLY1305_SHA256`.
pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// TLS 1.3 signature scheme `ecdsa_secp256r1_sha256`.
pub const SIG_SCHEME_ECDSA_SECP256R1_SHA256: u16 = 0x0403;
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
/// Poly1305 authentication tag length in bytes.
pub const AEAD_TAG_LEN: usize = 16;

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

// ============================================================================
// SHA-256 (FIPS 180-4)
// ============================================================================

const SHA256_IV: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Incremental FIPS 180-4 SHA-256 hasher (cloneable for TLS transcript snapshots).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a fresh SHA-256 hasher initialized to the standard IV.
    pub const fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    /// Feeds `data` into the SHA-256 hash state.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Finalizes the hash and returns the 32-byte digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }

        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Computes the one-shot SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

// ============================================================================
// HMAC-SHA256 & HKDF-SHA256 (RFC 2104, RFC 5869, RFC 8446 §7.1)
// ============================================================================

/// Computes `HMAC-SHA256(key, data)`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Computes `HKDF-Extract(salt, ikm)` with SHA-256 (RFC 5869 §2.2).
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    if salt.is_empty() {
        hmac_sha256(&[0u8; 32], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// Computes `HKDF-Expand(prk, info, out.len())` with SHA-256 (RFC 5869 §2.3).
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    let mut t_prev: [u8; 32] = [0u8; 32];
    let mut t_len = 0usize;
    let mut written = 0usize;
    let mut counter = 1u8;

    while written < out.len() {
        let mut msg = Vec::with_capacity(t_len + info.len() + 1);
        msg.extend_from_slice(&t_prev[..t_len]);
        msg.extend_from_slice(info);
        msg.push(counter);

        t_prev = hmac_sha256(prk, &msg);
        t_len = 32;

        let take = (out.len() - written).min(32);
        out[written..written + take].copy_from_slice(&t_prev[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
}

/// Computes TLS 1.3 `HKDF-Expand-Label(secret, label, context, out.len())` (RFC 8446 §7.1).
pub fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let full_label_len = 6 + label.len();
    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&(out.len() as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);
    hkdf_expand(secret, &hkdf_label, out);
}

/// Computes TLS 1.3 `Derive-Secret(secret, label, transcript_hash)` (RFC 8446 §7.1).
pub fn derive_secret(secret: &[u8; 32], label: &[u8], transcript_hash: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf_expand_label(secret, label, transcript_hash, &mut out);
    out
}

// ============================================================================
// X25519 Montgomery Ladder (RFC 7748)
// ============================================================================

/// RFC 7748 `Curve25519` basepoint (`u = 9`).
pub const X25519_BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

const MASK51: u64 = (1u64 << 51) - 1;

/// Field element modulo `p = 2^255 - 19` in 5-limb radix-2^51 representation.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    #[inline]
    fn load_u64_le(bytes: &[u8; 32], offset: usize) -> u64 {
        u64::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ])
    }

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let l0 = Self::load_u64_le(bytes, 0) & MASK51;
        let l1 = (Self::load_u64_le(bytes, 6) >> 3) & MASK51;
        let l2 = (Self::load_u64_le(bytes, 12) >> 6) & MASK51;
        let l3 = (Self::load_u64_le(bytes, 19) >> 1) & MASK51;
        // RFC 7748 §5: mask off the most significant bit (bit 255).
        let l4 = (Self::load_u64_le(bytes, 24) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    #[inline]
    fn reduce(mut l: [u64; 5]) -> Self {
        let c0 = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c0;
        let c1 = l[1] >> 51;
        l[1] &= MASK51;
        l[2] += c1;
        let c2 = l[2] >> 51;
        l[2] &= MASK51;
        l[3] += c2;
        let c3 = l[3] >> 51;
        l[3] &= MASK51;
        l[4] += c3;
        let c4 = l[4] >> 51;
        l[4] &= MASK51;
        l[0] += c4 * 19;
        let c0b = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c0b;
        Self(l)
    }

    fn to_bytes(self) -> [u8; 32] {
        // Carry propagate twice to ensure canonical limbs < 2^51.
        let mut h = Self::reduce(Self::reduce(self.0).0).0;

        // Constant-time conditional subtraction of p = 2^255 - 19:
        // q = 1 iff h + 19 >= 2^255 (i.e., h >= p).
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        h[4] &= MASK51;

        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self::reduce([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        // Add 2*p = 2*(2^255 - 19) so every limb stays strictly positive before reduction.
        const TWO_P0: u64 = 0x000F_FFFF_FFFF_FFDA;
        const TWO_PN: u64 = 0x000F_FFFF_FFFF_FFFE;
        Self::reduce([
            self.0[0] + TWO_P0 - rhs.0[0],
            self.0[1] + TWO_PN - rhs.0[1],
            self.0[2] + TWO_PN - rhs.0[2],
            self.0[3] + TWO_PN - rhs.0[3],
            self.0[4] + TWO_PN - rhs.0[4],
        ])
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let a0 = a[0] as u128;
        let a1 = a[1] as u128;
        let a2 = a[2] as u128;
        let a3 = a[3] as u128;
        let a4 = a[4] as u128;

        let b0 = b[0] as u128;
        let b1 = b[1] as u128;
        let b2 = b[2] as u128;
        let b3 = b[3] as u128;
        let b4 = b[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let m = MASK51 as u128;
        t1 += t0 >> 51;
        t0 &= m;
        t2 += t1 >> 51;
        t1 &= m;
        t3 += t2 >> 51;
        t2 &= m;
        t4 += t3 >> 51;
        t3 &= m;
        t0 += (t4 >> 51) * 19;
        t4 &= m;
        t1 += t0 >> 51;
        t0 &= m;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    fn sq_n(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.sq();
        }
        self
    }

    #[inline]
    fn mul_a24(self) -> Self {
        const A24: u128 = 121_665; // (486662 - 2) / 4
        let m = MASK51 as u128;
        let mut t0 = (self.0[0] as u128) * A24;
        let mut t1 = (self.0[1] as u128) * A24 + (t0 >> 51);
        t0 &= m;
        let mut t2 = (self.0[2] as u128) * A24 + (t1 >> 51);
        t1 &= m;
        let mut t3 = (self.0[3] as u128) * A24 + (t2 >> 51);
        t2 &= m;
        let mut t4 = (self.0[4] as u128) * A24 + (t3 >> 51);
        t3 &= m;
        t0 += (t4 >> 51) * 19;
        t4 &= m;
        t1 += t0 >> 51;
        t0 &= m;
        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    /// Computes multiplicative inverse `self^(p - 2) mod p` (`p - 2 = 2^255 - 21`).
    fn invert(self) -> Self {
        let z2 = self.sq();
        let z9 = z2.sq_n(2).mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.sq().mul(z9);
        let z_10_0 = z_5_0.sq_n(5).mul(z_5_0);
        let z_20_0 = z_10_0.sq_n(10).mul(z_10_0);
        let z_40_0 = z_20_0.sq_n(20).mul(z_20_0);
        let z_50_0 = z_40_0.sq_n(10).mul(z_10_0);
        let z_100_0 = z_50_0.sq_n(50).mul(z_50_0);
        let z_200_0 = z_100_0.sq_n(100).mul(z_100_0);
        let z_250_0 = z_200_0.sq_n(50).mul(z_50_0);
        z_250_0.sq_n(5).mul(z11)
    }

    /// Computes `self^((p - 5) / 8) mod p` (`(p - 5) / 8 = 2^252 - 3`).
    fn pow_p_minus_5_div_8(self) -> Self {
        let z2 = self.sq();
        let z9 = z2.sq_n(2).mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.sq().mul(z9);
        let z_10_0 = z_5_0.sq_n(5).mul(z_5_0);
        let z_20_0 = z_10_0.sq_n(10).mul(z_10_0);
        let z_40_0 = z_20_0.sq_n(20).mul(z_20_0);
        let z_50_0 = z_40_0.sq_n(10).mul(z_10_0);
        let z_100_0 = z_50_0.sq_n(50).mul(z_50_0);
        let z_200_0 = z_100_0.sq_n(100).mul(z_100_0);
        let z_250_0 = z_200_0.sq_n(50).mul(z_50_0);
        z_250_0.sq_n(2).mul(self)
    }

    #[inline]
    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    fn is_zero(self) -> bool {
        self.to_bytes().iter().all(|&b| b == 0)
    }

    #[inline]
    fn eq_ct(self, rhs: Self) -> bool {
        ct_eq(&self.to_bytes(), &rhs.to_bytes())
    }

    /// Parses a canonical field element `< p = 2^255 - 19` (bit 255 must be 0).
    fn from_bytes_canonical(bytes: &[u8; 32]) -> Option<Self> {
        if (bytes[31] & 0x80) != 0 {
            return None;
        }
        if bytes[31] == 0x7F && bytes[1..31].iter().all(|&b| b == 0xFF) && bytes[0] >= 0xED {
            return None;
        }
        Some(Self::from_bytes(bytes))
    }

    #[inline]
    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = 0u64.wrapping_sub(swap & 1);
        for i in 0..5 {
            let x = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= x;
            b.0[i] ^= x;
        }
    }
}

/// Computes the RFC 7748 X25519 scalar multiplication `scalar * u_coord`.
pub fn x25519(mut scalar: [u8; 32], u_coord: [u8; 32]) -> [u8; 32] {
    // Clamp scalar per RFC 7748 §5.
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;

    let x_1 = Fe::from_bytes(&u_coord);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let k_t = ((scalar[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= k_t;
        Fe::cswap(swap, &mut x_2, &mut x_3);
        Fe::cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);

        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_a24()));
    }

    Fe::cswap(swap, &mut x_2, &mut x_3);
    Fe::cswap(swap, &mut z_2, &mut z_3);

    x_2.mul(z_2.invert()).to_bytes()
}

/// Derives the 32-byte X25519 public key for `secret`.
#[inline]
pub fn x25519_public_key(secret: [u8; 32]) -> [u8; 32] {
    x25519(secret, X25519_BASEPOINT)
}

// ============================================================================
// ChaCha20 + Poly1305 AEAD (RFC 8439)
// ============================================================================

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

/// Computes a single 64-byte ChaCha20 keystream block (RFC 8439 §2.3).
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[0] = 0x6170_7865; // "expa"
    initial[1] = 0x3320_646e; // "nd 3"
    initial[2] = 0x7962_2d32; // "2-by"
    initial[3] = 0x6b20_6574; // "te k"
    for i in 0..8 {
        initial[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    initial[12] = counter;
    for i in 0..3 {
        initial[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }

    let mut working = initial;
    for _ in 0..10 {
        // Column rounds.
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds.
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// XORs `data` in-place with the ChaCha20 keystream starting at `counter`.
pub fn chacha20_xor(key: &[u8; 32], mut counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    for chunk in data.chunks_mut(64) {
        let ks = chacha20_block(key, counter, nonce);
        for (dst, &k) in chunk.iter_mut().zip(ks.iter()) {
            *dst ^= k;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Computes the RFC 8439 §2.5 Poly1305 16-byte authentication tag over `msg` using `otk`.
pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let rv = u128::from_le_bytes(r_bytes);
    let r0 = (rv & 0x03FF_FFFF) as u128;
    let r1 = ((rv >> 26) & 0x03FF_FFFF) as u128;
    let r2 = ((rv >> 52) & 0x03FF_FFFF) as u128;
    let r3 = ((rv >> 78) & 0x03FF_FFFF) as u128;
    let r4 = ((rv >> 104) & 0x03FF_FFFF) as u128;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0: u128 = 0;
    let mut h1: u128 = 0;
    let mut h2: u128 = 0;
    let mut h3: u128 = 0;
    let mut h4: u128 = 0;

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1; // RFC 8439 §2.5.1 hibit right above chunk bytes.

        let lo = u128::from_le_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
            block[8], block[9], block[10], block[11], block[12], block[13], block[14], block[15],
        ]);
        let hi = block[16] as u128;

        h0 += lo & 0x03FF_FFFF;
        h1 += (lo >> 26) & 0x03FF_FFFF;
        h2 += (lo >> 52) & 0x03FF_FFFF;
        h3 += (lo >> 78) & 0x03FF_FFFF;
        h4 += (lo >> 104) | (hi << 24);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & 0x03FF_FFFF;
        d1 += c;
        c = d1 >> 26;
        h1 = d1 & 0x03FF_FFFF;
        d2 += c;
        c = d2 >> 26;
        h2 = d2 & 0x03FF_FFFF;
        d3 += c;
        c = d3 >> 26;
        h3 = d3 & 0x03FF_FFFF;
        d4 += c;
        c = d4 >> 26;
        h4 = d4 & 0x03FF_FFFF;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03FF_FFFF;
        h1 += c;
    }

    // Final carry propagation.
    let mut c = h1 >> 26;
    h1 &= 0x03FF_FFFF;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03FF_FFFF;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03FF_FFFF;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03FF_FFFF;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03FF_FFFF;
    h1 += c;

    // Constant-time conditional subtraction of p = 2^130 - 5.
    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x03FF_FFFF;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x03FF_FFFF;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x03FF_FFFF;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x03FF_FFFF;
    let g4 = h4 + c;

    let use_g = g4 >> 26; // 1 if h >= 2^130 - 5, else 0.
    let mask_g = 0u128.wrapping_sub(use_g);
    let mask_h = !mask_g;

    h0 = (h0 & mask_h) | (g0 & mask_g);
    h1 = (h1 & mask_h) | (g1 & mask_g);
    h2 = (h2 & mask_h) | (g2 & mask_g);
    h3 = (h3 & mask_h) | (g3 & mask_g);
    h4 = (h4 & mask_h) | ((g4 & 0x03FF_FFFF) & mask_g);

    let acc = h0 | (h1 << 26) | (h2 << 52) | (h3 << 78) | (h4 << 104);
    let mut s_bytes = [0u8; 16];
    s_bytes.copy_from_slice(&otk[16..32]);
    let s = u128::from_le_bytes(s_bytes);
    acc.wrapping_add(s).to_le_bytes()
}

fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data =
        Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + aad_pad, 0);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(mac_data.len() + ct_pad, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly1305_mac(otk, &mac_data)
}

/// Encrypts `plaintext` with `AEAD_CHACHA20_POLY1305` (RFC 8439 §2.8), returning
/// `(ciphertext, 16-byte tag)`.
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);

    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, 1, nonce, &mut ciphertext);
    let tag = poly1305_aead_tag(&otk, aad, &ciphertext);
    (ciphertext, tag)
}

/// Authenticates and decrypts `ciphertext` + `tag` with `AEAD_CHACHA20_POLY1305` (RFC 8439 §2.8).
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, i64> {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);

    let expected = poly1305_aead_tag(&otk, aad, ciphertext);
    if !ct_eq(&expected, tag) {
        return Err(errno::ERR_INVAL);
    }

    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, 1, nonce, &mut plaintext);
    Ok(plaintext)
}

// ============================================================================
// AES-128 & AES-128-GCM AEAD (FIPS 197, NIST SP 800-38D)
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
const fn aes_xtime(a: u8) -> u8 {
    let shifted = a << 1;
    if (a & 0x80) != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for round in 1..=10 {
        let prev = rk[round - 1];
        let mut cur = [0u8; 16];
        cur[0] = prev[0] ^ AES_SBOX[prev[13] as usize] ^ AES_RCON[round - 1];
        cur[1] = prev[1] ^ AES_SBOX[prev[14] as usize];
        cur[2] = prev[2] ^ AES_SBOX[prev[15] as usize];
        cur[3] = prev[3] ^ AES_SBOX[prev[12] as usize];
        for i in 4..16 {
            cur[i] = prev[i] ^ cur[i - 4];
        }
        rk[round] = cur;
    }
    rk
}

fn aes128_encrypt_block_rk(rk: &[[u8; 16]; 11], input: &[u8; 16]) -> [u8; 16] {
    let mut s = *input;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }

    for round in 1..=10 {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        let t1 = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t1;

        let t2 = s[2];
        let t6 = s[6];
        s[2] = s[10];
        s[6] = s[14];
        s[10] = t2;
        s[14] = t6;

        let t15 = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t15;

        if round < 10 {
            for c in 0..4 {
                let i = c * 4;
                let a0 = s[i];
                let a1 = s[i + 1];
                let a2 = s[i + 2];
                let a3 = s[i + 3];
                let t = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= t ^ aes_xtime(a0 ^ a1);
                s[i + 1] ^= t ^ aes_xtime(a1 ^ a2);
                s[i + 2] ^= t ^ aes_xtime(a2 ^ a3);
                s[i + 3] ^= t ^ aes_xtime(a3 ^ a0);
            }
        }

        for i in 0..16 {
            s[i] ^= rk[round][i];
        }
    }

    s
}

/// Encrypts a single 16-byte block with AES-128 (FIPS 197).
pub fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let rk = aes128_expand_key(key);
    aes128_encrypt_block_rk(&rk, block)
}

/// Multiplies two 128-bit elements in `GF(2^128)` per NIST SP 800-38D §6.3.
#[inline]
fn gf128_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        z ^= v & 0u128.wrapping_sub(bit);
        let lsb = v & 1;
        v >>= 1;
        v ^= R & 0u128.wrapping_sub(lsb);
    }
    z
}

fn ghash_update(h: u128, y: &mut u128, data: &[u8]) {
    for chunk in data.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        *y = gf128_mul(*y ^ u128::from_be_bytes(blk), h);
    }
}

fn aes128_gcm_tag(rk: &[[u8; 16]; 11], j0: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let h = u128::from_be_bytes(aes128_encrypt_block_rk(rk, &[0u8; 16]));
    let mut y = 0u128;
    ghash_update(h, &mut y, aad);
    ghash_update(h, &mut y, ciphertext);
    let len_blk = (((aad.len() as u64).wrapping_mul(8) as u128) << 64)
        | ((ciphertext.len() as u64).wrapping_mul(8) as u128);
    y = gf128_mul(y ^ len_blk, h);
    let e_j0 = u128::from_be_bytes(aes128_encrypt_block_rk(rk, j0));
    (y ^ e_j0).to_be_bytes()
}

fn aes128_gctr(rk: &[[u8; 16]; 11], nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = 2u32;
    let mut cb = [0u8; 16];
    cb[..12].copy_from_slice(nonce);
    for chunk in data.chunks_mut(16) {
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes128_encrypt_block_rk(rk, &cb);
        for (dst, &k) in chunk.iter_mut().zip(ks.iter()) {
            *dst ^= k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

/// Encrypts `plaintext` with `AEAD_AES_128_GCM` (NIST SP 800-38D), returning
/// `(ciphertext, 16-byte tag)`.
pub fn aes128_gcm_seal(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let rk = aes128_expand_key(key);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ciphertext = plaintext.to_vec();
    aes128_gctr(&rk, nonce, &mut ciphertext);
    let tag = aes128_gcm_tag(&rk, &j0, aad, &ciphertext);
    (ciphertext, tag)
}

/// Authenticates and decrypts `ciphertext` + `tag` with `AEAD_AES_128_GCM` (NIST SP 800-38D).
pub fn aes128_gcm_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, i64> {
    let rk = aes128_expand_key(key);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let expected = aes128_gcm_tag(&rk, &j0, aad, ciphertext);
    if !ct_eq(&expected, tag) {
        return Err(errno::ERR_INVAL);
    }

    let mut plaintext = ciphertext.to_vec();
    aes128_gctr(&rk, nonce, &mut plaintext);
    Ok(plaintext)
}

// ============================================================================
// SHA-512 (FIPS 180-4)
// ============================================================================

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

/// Incremental FIPS 180-4 SHA-512 hasher.
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    pub const fn new() -> Self {
        Self {
            state: SHA512_IV,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 128 {
            let mut block = [0u8; 128];
            block.copy_from_slice(&data[..128]);
            Self::compress(&mut self.state, &block);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let total_bits = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 112 {
            for b in &mut self.buf[self.buf_len..128] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }

        for b in &mut self.buf[self.buf_len..112] {
            *b = 0;
        }
        self.buf[112..128].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 64];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Computes the one-shot SHA-512 digest of `data`.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

// ============================================================================
// Shared 256-bit Integer Helpers (used by Ed25519 scalar & P-256)
// ============================================================================

#[inline]
const fn u256_cmp(a: &[u64; 4], b: &[u64; 4]) -> Ordering {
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
const fn u256_is_zero(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

#[inline]
const fn u256_add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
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
const fn u256_sub_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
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
const fn u256_from_be_bytes(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
    ]
}

#[inline]
const fn u256_from_le_bytes(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
    ]
}

#[inline]
fn u256_to_le_bytes(a: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a[0].to_le_bytes());
    out[8..16].copy_from_slice(&a[1].to_le_bytes());
    out[16..24].copy_from_slice(&a[2].to_le_bytes());
    out[24..32].copy_from_slice(&a[3].to_le_bytes());
    out
}

#[cfg(test)]
#[inline]
fn u256_to_be_bytes(a: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a[3].to_be_bytes());
    out[8..16].copy_from_slice(&a[2].to_be_bytes());
    out[16..24].copy_from_slice(&a[1].to_be_bytes());
    out[24..32].copy_from_slice(&a[0].to_be_bytes());
    out
}

// ============================================================================
// Ed25519 Signature Verification & Signing (RFC 8032)
// ============================================================================

/// Ed25519 group order `L = 2^252 + 27742317777372353535851937790883648493`.
const ED25519_L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// `sqrt(-1) = 2^((p - 1) / 4) mod p` in little-endian bytes (RFC 8032 §5.1).
const ED25519_SQRT_M1_BYTES: [u8; 32] = [
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
];

/// Compressed RFC 8032 basepoint `B` (`y = 4/5 mod p`, even `x`).
const ED25519_B_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

fn ed25519_d() -> Fe {
    Fe::ZERO
        .sub(Fe([121_665, 0, 0, 0, 0]))
        .mul(Fe([121_666, 0, 0, 0, 0]).invert())
}

/// Extended twisted Edwards point `(X : Y : Z : T)` on `edwards25519`.
#[derive(Clone, Copy)]
struct EdPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl EdPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn basepoint() -> Self {
        Self::decompress(&ED25519_B_BYTES).expect("valid RFC 8032 basepoint")
    }

    fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let sign = (bytes[31] >> 7) & 1;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7F;
        let y = Fe::from_bytes_canonical(&y_bytes)?;

        let d = ed25519_d();
        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = d.mul(y2).add(Fe::ONE);

        // Candidate x = u * v^3 * (u * v^7)^((p-5)/8) mod p.
        let v2 = v.sq();
        let v3 = v2.mul(v);
        let v7 = v3.sq().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow_p_minus_5_div_8());

        let vx2 = v.mul(x.sq());
        if !vx2.eq_ct(u) {
            if vx2.eq_ct(u.neg()) {
                let sqrt_m1 = Fe::from_bytes(&ED25519_SQRT_M1_BYTES);
                x = x.mul(sqrt_m1);
            } else {
                return None;
            }
        }

        // RFC 8032 §5.1.3: x == 0 with sign == 1 is an invalid encoding.
        if x.is_zero() && sign == 1 {
            return None;
        }
        if (x.to_bytes()[0] & 1) != sign {
            x = x.neg();
        }

        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }

    fn compress(self) -> [u8; 32] {
        let zinv = self.z.invert();
        let x = self.x.mul(zinv);
        let y = self.y.mul(zinv);
        let mut out = y.to_bytes();
        out[31] |= (x.to_bytes()[0] & 1) << 7;
        out
    }

    /// Complete unified addition on `edwards25519` (RFC 8032 §5.1.4).
    fn add(self, rhs: Self, d2: Fe) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(d2).mul(rhs.t);
        let d = self.z.add(self.z).mul(rhs.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    /// Point doubling on `edwards25519` (RFC 8032 §5.1.4).
    fn double(self) -> Self {
        let a = self.x.sq();
        let b = self.y.sq();
        let c = self.z.sq();
        let c = c.add(c);
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).sq());
        let g = a.sub(b);
        let f = c.add(g);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn scalar_mul(self, scalar_le: &[u8; 32]) -> Self {
        let d = ed25519_d();
        let d2 = d.add(d);
        let mut acc = Self::IDENTITY;
        for bit_idx in (0..256).rev() {
            acc = acc.double();
            let bit = (scalar_le[bit_idx / 8] >> (bit_idx % 8)) & 1;
            if bit == 1 {
                acc = acc.add(self, d2);
            }
        }
        acc
    }

    fn eq_point(self, rhs: Self) -> bool {
        self.x.mul(rhs.z).eq_ct(rhs.x.mul(self.z)) && self.y.mul(rhs.z).eq_ct(rhs.y.mul(self.z))
    }
}

fn ed25519_reduce_scalar_64(input: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u64; 4];
    for bit_idx in (0..512).rev() {
        let bit = ((input[bit_idx / 8] >> (bit_idx % 8)) & 1) as u64;
        let carry = rem[3] >> 63;
        rem[3] = (rem[3] << 1) | (rem[2] >> 63);
        rem[2] = (rem[2] << 1) | (rem[1] >> 63);
        rem[1] = (rem[1] << 1) | (rem[0] >> 63);
        rem[0] = (rem[0] << 1) | bit;
        if carry != 0 || u256_cmp(&rem, &ED25519_L) != Ordering::Less {
            rem = u256_sub_raw(&rem, &ED25519_L).0;
        }
    }
    u256_to_le_bytes(&rem)
}

/// Verifies an RFC 8032 Ed25519 `signature` over `message` against `public_key`.
pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Some(a_pt) = EdPoint::decompress(public_key) else {
        return false;
    };
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    let Some(r_pt) = EdPoint::decompress(&r_bytes) else {
        return false;
    };
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature[32..64]);

    // RFC 8032 §5.1.7: reject non-canonical S >= L.
    let s_u256 = u256_from_le_bytes(&s_bytes);
    if u256_cmp(&s_u256, &ED25519_L) != Ordering::Less {
        return false;
    }

    let mut h = Sha512::new();
    h.update(&r_bytes);
    h.update(public_key);
    h.update(message);
    let k = ed25519_reduce_scalar_64(&h.finalize());

    let d = ed25519_d();
    let d2 = d.add(d);
    let lhs = EdPoint::basepoint().scalar_mul(&s_bytes);
    let rhs = r_pt.add(a_pt.scalar_mul(&k), d2);
    lhs.eq_point(rhs)
}

/// Derives the 32-byte RFC 8032 Ed25519 public key from a 32-byte private `seed`.
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let digest = sha512(seed);
    let mut s = [0u8; 32];
    s.copy_from_slice(&digest[..32]);
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    EdPoint::basepoint().scalar_mul(&s).compress()
}

/// Computes an RFC 8032 deterministic Ed25519 signature over `message` using `seed`.
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let digest = sha512(seed);
    let mut a_bytes = [0u8; 32];
    a_bytes.copy_from_slice(&digest[..32]);
    a_bytes[0] &= 248;
    a_bytes[31] &= 127;
    a_bytes[31] |= 64;
    let prefix = &digest[32..64];

    let pk = EdPoint::basepoint().scalar_mul(&a_bytes).compress();

    // r = SHA512(prefix || message) mod L
    let mut rh = Sha512::new();
    rh.update(prefix);
    rh.update(message);
    let r_scalar = ed25519_reduce_scalar_64(&rh.finalize());
    let r_bytes = EdPoint::basepoint().scalar_mul(&r_scalar).compress();

    // k = SHA512(R || pk || message) mod L
    let mut kh = Sha512::new();
    kh.update(&r_bytes);
    kh.update(&pk);
    kh.update(message);
    let k_scalar = ed25519_reduce_scalar_64(&kh.finalize());

    // S = (r + k * a) mod L
    let r_u = u256_from_le_bytes(&r_scalar);
    let k_u = u256_from_le_bytes(&k_scalar);
    let a_u = u256_from_le_bytes(&a_bytes);
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let p = (prod[i + j] as u128) + (k_u[i] as u128) * (a_u[j] as u128) + carry;
            prod[i + j] = p as u64;
            carry = p >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (prod[i] as u128) + (r_u[i] as u128) + carry;
        prod[i] = sum as u64;
        carry = sum >> 64;
    }
    for word in &mut prod[4..8] {
        let sum = (*word as u128) + carry;
        *word = sum as u64;
        carry = sum >> 64;
    }
    let mut prod_bytes = [0u8; 64];
    for i in 0..8 {
        prod_bytes[i * 8..(i + 1) * 8].copy_from_slice(&prod[i].to_le_bytes());
    }
    let s_bytes = ed25519_reduce_scalar_64(&prod_bytes);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);
    sig
}

// ============================================================================
// ECDSA P-256 (secp256r1 + SHA-256) Verification
// ============================================================================

/// NIST P-256 field prime `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
const P256_P: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

/// NIST P-256 subgroup order `n`.
const P256_N: [u64; 4] = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// NIST P-256 curve parameter `b` (`y^2 = x^3 - 3x + b mod p`).
const P256_B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

/// NIST P-256 generator `G.x`.
const P256_GX: [u64; 4] = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];

/// NIST P-256 generator `G.y`.
const P256_GY: [u64; 4] = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];

struct MontCtx {
    m: [u64; 4],
    m0_inv: u64,
    r2: [u64; 4],
}

const fn mont_m0_inv(m0: u64) -> u64 {
    let mut inv = 1u64;
    let mut i = 0;
    while i < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}

const fn mont_add_mod(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = u256_add_raw(a, b);
    if carry != 0 || !matches!(u256_cmp(&sum, m), Ordering::Less) {
        u256_sub_raw(&sum, m).0
    } else {
        sum
    }
}

const fn mont_sub_mod(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (diff, borrow) = u256_sub_raw(a, b);
    if borrow != 0 {
        u256_add_raw(&diff, m).0
    } else {
        diff
    }
}

const fn mont_r2(m: [u64; 4]) -> [u64; 4] {
    let mut acc = [1u64, 0, 0, 0];
    let mut i = 0;
    while i < 512 {
        acc = mont_add_mod(&acc, &acc, &m);
        i += 1;
    }
    acc
}

const P256_FP: MontCtx = MontCtx {
    m: P256_P,
    m0_inv: mont_m0_inv(P256_P[0]),
    r2: mont_r2(P256_P),
};

const P256_FN: MontCtx = MontCtx {
    m: P256_N,
    m0_inv: mont_m0_inv(P256_N[0]),
    r2: mont_r2(P256_N),
};

impl MontCtx {
    #[inline]
    fn mul(&self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        let mut t = [0u64; 5];
        for i in 0..4 {
            let ai = a[i] as u128;
            let mut carry = 0u128;
            for j in 0..4 {
                let prod = (t[j] as u128) + ai * (b[j] as u128) + carry;
                t[j] = prod as u64;
                carry = prod >> 64;
            }
            let sum = (t[4] as u128) + carry;
            t[4] = sum as u64;
            let overflow = (sum >> 64) as u64;

            let u = t[0].wrapping_mul(self.m0_inv) as u128;
            let mut carry = ((t[0] as u128) + u * (self.m[0] as u128)) >> 64;
            for j in 1..4 {
                let prod = (t[j] as u128) + u * (self.m[j] as u128) + carry;
                t[j - 1] = prod as u64;
                carry = prod >> 64;
            }
            let sum = (t[4] as u128) + carry;
            t[3] = sum as u64;
            t[4] = overflow + (sum >> 64) as u64;
        }
        let res = [t[0], t[1], t[2], t[3]];
        if t[4] != 0 || u256_cmp(&res, &self.m) != Ordering::Less {
            u256_sub_raw(&res, &self.m).0
        } else {
            res
        }
    }

    #[inline]
    fn to_mont(&self, a: &[u64; 4]) -> [u64; 4] {
        self.mul(a, &self.r2)
    }

    #[inline]
    fn from_mont(&self, a: &[u64; 4]) -> [u64; 4] {
        self.mul(a, &[1, 0, 0, 0])
    }

    #[inline]
    fn add(&self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        mont_add_mod(a, b, &self.m)
    }

    #[inline]
    fn sub(&self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        mont_sub_mod(a, b, &self.m)
    }

    #[inline]
    fn sq(&self, a: &[u64; 4]) -> [u64; 4] {
        self.mul(a, a)
    }

    fn pow_mont(&self, base_mont: &[u64; 4], exp: &[u64; 4]) -> [u64; 4] {
        let mut res = self.to_mont(&[1, 0, 0, 0]);
        for bit_idx in (0..256).rev() {
            res = self.sq(&res);
            if ((exp[bit_idx / 64] >> (bit_idx % 64)) & 1) == 1 {
                res = self.mul(&res, base_mont);
            }
        }
        res
    }

    /// Computes `a^(m - 2) mod m` for prime `m` (Montgomery input & output).
    fn inv_mont(&self, a_mont: &[u64; 4]) -> [u64; 4] {
        let (m_minus_2, _) = u256_sub_raw(&self.m, &[2, 0, 0, 0]);
        self.pow_mont(a_mont, &m_minus_2)
    }
}

/// Jacobian projective point `(X, Y, Z)` on NIST P-256 (coordinates in Montgomery form).
#[derive(Clone, Copy)]
struct P256Point {
    x: [u64; 4],
    y: [u64; 4],
    z: [u64; 4],
}

impl P256Point {
    const INFINITY: Self = Self {
        x: [0; 4],
        y: [0; 4],
        z: [0; 4],
    };

    #[inline]
    fn is_inf(&self) -> bool {
        u256_is_zero(&self.z)
    }

    fn from_affine_raw(x: [u64; 4], y: [u64; 4]) -> Self {
        Self {
            x: P256_FP.to_mont(&x),
            y: P256_FP.to_mont(&y),
            z: P256_FP.to_mont(&[1, 0, 0, 0]),
        }
    }

    fn generator() -> Self {
        Self::from_affine_raw(P256_GX, P256_GY)
    }

    fn double(self) -> Self {
        if self.is_inf() || u256_is_zero(&self.y) {
            return Self::INFINITY;
        }
        let fp = &P256_FP;
        let delta = fp.sq(&self.z);
        let gamma = fp.sq(&self.y);
        let beta = fp.mul(&self.x, &gamma);

        // alpha = 3 * (X - delta) * (X + delta)  (exact for a = -3)
        let x_minus_d = fp.sub(&self.x, &delta);
        let x_plus_d = fp.add(&self.x, &delta);
        let prod = fp.mul(&x_minus_d, &x_plus_d);
        let alpha = fp.add(&fp.add(&prod, &prod), &prod);

        let beta2 = fp.add(&beta, &beta);
        let beta4 = fp.add(&beta2, &beta2);
        let beta8 = fp.add(&beta4, &beta4);
        let x3 = fp.sub(&fp.sq(&alpha), &beta8);

        let y_plus_z = fp.add(&self.y, &self.z);
        let z3 = fp.sub(&fp.sub(&fp.sq(&y_plus_z), &gamma), &delta);

        let gamma2 = fp.sq(&gamma);
        let g2 = fp.add(&gamma2, &gamma2);
        let g4 = fp.add(&g2, &g2);
        let g8 = fp.add(&g4, &g4);
        let y3 = fp.sub(&fp.mul(&alpha, &fp.sub(&beta4, &x3)), &g8);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(self, rhs: Self) -> Self {
        if self.is_inf() {
            return rhs;
        }
        if rhs.is_inf() {
            return self;
        }
        let fp = &P256_FP;
        let z1z1 = fp.sq(&self.z);
        let z2z2 = fp.sq(&rhs.z);
        let u1 = fp.mul(&self.x, &z2z2);
        let u2 = fp.mul(&rhs.x, &z1z1);
        let s1 = fp.mul(&self.y, &fp.mul(&rhs.z, &z2z2));
        let s2 = fp.mul(&rhs.y, &fp.mul(&self.z, &z1z1));

        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            } else {
                return Self::INFINITY;
            }
        }

        let h = fp.sub(&u2, &u1);
        let r = fp.sub(&s2, &s1);
        let hh = fp.sq(&h);
        let hhh = fp.mul(&h, &hh);
        let v = fp.mul(&u1, &hh);
        let v2 = fp.add(&v, &v);

        let x3 = fp.sub(&fp.sub(&fp.sq(&r), &hhh), &v2);
        let y3 = fp.sub(&fp.mul(&r, &fp.sub(&v, &x3)), &fp.mul(&s1, &hhh));
        let z3 = fp.mul(&h, &fp.mul(&self.z, &rhs.z));

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn scalar_mul(self, scalar: &[u64; 4]) -> Self {
        let mut acc = Self::INFINITY;
        for bit_idx in (0..256).rev() {
            acc = acc.double();
            if ((scalar[bit_idx / 64] >> (bit_idx % 64)) & 1) == 1 {
                acc = acc.add(self);
            }
        }
        acc
    }

    fn to_affine_x_raw(self) -> Option<[u64; 4]> {
        if self.is_inf() {
            return None;
        }
        let fp = &P256_FP;
        let zinv = fp.inv_mont(&self.z);
        let zinv2 = fp.sq(&zinv);
        let x_mont = fp.mul(&self.x, &zinv2);
        Some(fp.from_mont(&x_mont))
    }

    #[cfg(test)]
    fn to_uncompressed_bytes(self) -> Option<[u8; 65]> {
        if self.is_inf() {
            return None;
        }
        let fp = &P256_FP;
        let zinv = fp.inv_mont(&self.z);
        let zinv2 = fp.sq(&zinv);
        let zinv3 = fp.mul(&zinv2, &zinv);
        let x = fp.from_mont(&fp.mul(&self.x, &zinv2));
        let y = fp.from_mont(&fp.mul(&self.y, &zinv3));
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&u256_to_be_bytes(&x));
        out[33..65].copy_from_slice(&u256_to_be_bytes(&y));
        Some(out)
    }
}

fn p256_parse_uncompressed(pk: &[u8; 65]) -> Option<P256Point> {
    if pk[0] != 0x04 {
        return None;
    }
    let mut xb = [0u8; 32];
    let mut yb = [0u8; 32];
    xb.copy_from_slice(&pk[1..33]);
    yb.copy_from_slice(&pk[33..65]);
    let x = u256_from_be_bytes(&xb);
    let y = u256_from_be_bytes(&yb);

    if u256_cmp(&x, &P256_P) != Ordering::Less || u256_cmp(&y, &P256_P) != Ordering::Less {
        return None;
    }

    let fp = &P256_FP;
    let xm = fp.to_mont(&x);
    let ym = fp.to_mont(&y);
    let bm = fp.to_mont(&P256_B);
    let lhs = fp.sq(&ym);
    let x3 = fp.mul(&fp.sq(&xm), &xm);
    let x3_m3x = fp.sub(&x3, &fp.add(&fp.add(&xm, &xm), &xm));
    let rhs = fp.add(&x3_m3x, &bm);
    if lhs != rhs {
        return None;
    }

    Some(P256Point::from_affine_raw(x, y))
}

/// Verifies an ECDSA P-256 (`secp256r1` + SHA-256) signature `(r, s)` over `message`
/// using the SEC1 uncompressed public key `public_key` (`0x04 || X || Y`).
pub fn ecdsa_p256_verify(
    public_key: &[u8; 65],
    message: &[u8],
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> bool {
    let Some(q_pt) = p256_parse_uncompressed(public_key) else {
        return false;
    };

    let r = u256_from_be_bytes(r_bytes);
    let s = u256_from_be_bytes(s_bytes);
    if u256_is_zero(&r)
        || u256_is_zero(&s)
        || u256_cmp(&r, &P256_N) != Ordering::Less
        || u256_cmp(&s, &P256_N) != Ordering::Less
    {
        return false;
    }

    let digest = sha256(message);
    let mut z = u256_from_be_bytes(&digest);
    if u256_cmp(&z, &P256_N) != Ordering::Less {
        z = u256_sub_raw(&z, &P256_N).0;
    }

    let fn_ctx = &P256_FN;
    let w_mont = fn_ctx.inv_mont(&fn_ctx.to_mont(&s));
    let u1 = fn_ctx.from_mont(&fn_ctx.mul(&fn_ctx.to_mont(&z), &w_mont));
    let u2 = fn_ctx.from_mont(&fn_ctx.mul(&fn_ctx.to_mont(&r), &w_mont));

    let r_pt = P256Point::generator().scalar_mul(&u1).add(q_pt.scalar_mul(&u2));
    let Some(mut rx) = r_pt.to_affine_x_raw() else {
        return false;
    };
    if u256_cmp(&rx, &P256_N) != Ordering::Less {
        rx = u256_sub_raw(&rx, &P256_N).0;
    }
    rx == r
}

#[cfg(test)]
pub(crate) fn ecdsa_p256_public_key(priv_bytes: &[u8; 32]) -> [u8; 65] {
    let d = u256_from_be_bytes(priv_bytes);
    P256Point::generator()
        .scalar_mul(&d)
        .to_uncompressed_bytes()
        .expect("valid P-256 private scalar")
}

#[cfg(test)]
pub(crate) fn ecdsa_p256_sign_with_k(
    priv_bytes: &[u8; 32],
    k_bytes: &[u8; 32],
    message: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let d = u256_from_be_bytes(priv_bytes);
    let k = u256_from_be_bytes(k_bytes);
    let mut r = P256Point::generator()
        .scalar_mul(&k)
        .to_affine_x_raw()
        .expect("valid k");
    if u256_cmp(&r, &P256_N) != Ordering::Less {
        r = u256_sub_raw(&r, &P256_N).0;
    }
    let digest = sha256(message);
    let mut z = u256_from_be_bytes(&digest);
    if u256_cmp(&z, &P256_N) != Ordering::Less {
        z = u256_sub_raw(&z, &P256_N).0;
    }
    let fn_ctx = &P256_FN;
    let k_inv = fn_ctx.inv_mont(&fn_ctx.to_mont(&k));
    let rd = fn_ctx.mul(&fn_ctx.to_mont(&r), &fn_ctx.to_mont(&d));
    let z_plus_rd = fn_ctx.add(&fn_ctx.to_mont(&z), &rd);
    let s = fn_ctx.from_mont(&fn_ctx.mul(&k_inv, &z_plus_rd));
    (u256_to_be_bytes(&r), u256_to_be_bytes(&s))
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
    fn from_traffic_secret(cipher_suite: u16, secret: &[u8; 32]) -> Self {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        let key_len = if cipher_suite == TLS_AES_128_GCM_SHA256 {
            16
        } else {
            32
        };
        hkdf_expand_label(secret, b"key", &[], &mut key[..key_len]);
        hkdf_expand_label(secret, b"iv", &[], &mut iv);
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

/// Builds the 130-byte RFC 8446 §4.4.3 server `CertificateVerify` signing payload.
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

/// Pure `#![no_std]` TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256` & `TLS_AES_128_GCM_SHA256` +
/// `x25519`) client with X.509v3 and Ed25519 / ECDSA P-256 certificate verification.
pub struct Tls13Client {
    hostname: String,
    client_random: [u8; 32],
    ephemeral_secret: [u8; 32],
    state: TlsState,
    cipher_suite: Option<u16>,
    transcript: Sha256,
    rx_wire_buf: Vec<u8>,
    rx_hs_buf: Vec<u8>,
    handshake_secret: [u8; 32],
    client_hs_traffic: [u8; 32],
    server_hs_traffic: [u8; 32],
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
            transcript: Sha256::new(),
            rx_wire_buf: Vec::new(),
            rx_hs_buf: Vec::new(),
            handshake_secret: [0u8; 32],
            client_hs_traffic: [0u8; 32],
            server_hs_traffic: [0u8; 32],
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

    /// Returns the negotiated TLS 1.3 cipher suite (`0x1303` or `0x1301`) once `ServerHello`
    /// has been processed.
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
    /// advertising both `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) and
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`), updates the handshake transcript, and
    /// advances to `AwaitingServerHello`.
    pub fn build_client_hello(&mut self) -> Vec<u8> {
        let client_pub = x25519_public_key(self.ephemeral_secret);

        let mut body = Vec::with_capacity(256);
        body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        body.extend_from_slice(&self.client_random);
        body.push(0);
        // cipher_suites: TLS_CHACHA20_POLY1305_SHA256 (0x1303) & TLS_AES_128_GCM_SHA256 (0x1301)
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&TLS_CHACHA20_POLY1305_SHA256.to_be_bytes());
        body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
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

        // 3. signature_algorithms (0x000d): Ed25519 & ECDSA P-256 (verified in strict mode).
        let sig_algs: &[u16] = if self.verify_cfg.is_some() {
            &[SIG_SCHEME_ED25519, SIG_SCHEME_ECDSA_SECP256R1_SHA256]
        } else {
            &[
                SIG_SCHEME_ED25519,
                SIG_SCHEME_ECDSA_SECP256R1_SHA256,
                0x0804, // rsa_pss_rsae_sha256
                0x0503, // ecdsa_secp384r1_sha384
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
        self.transcript = Sha256::new();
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
        if cipher != TLS_CHACHA20_POLY1305_SHA256 && cipher != TLS_AES_128_GCM_SHA256 {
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

        // Update transcript with ServerHello and derive handshake traffic keys (RFC 8446 §7.1).
        self.transcript.update(hs_msg);
        let ch_sh_hash = self.transcript.clone().finalize();
        let empty_hash = sha256(&[]);
        let zeros = [0u8; 32];

        let early_secret = hkdf_extract(&zeros, &zeros);
        let derived_early = derive_secret(&early_secret, b"derived", &empty_hash);
        let handshake_secret = hkdf_extract(&derived_early, &shared_secret);

        let c_hs = derive_secret(&handshake_secret, b"c hs traffic", &ch_sh_hash);
        let s_hs = derive_secret(&handshake_secret, b"s hs traffic", &ch_sh_hash);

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
        let list_len =
            ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | (body[pos + 2] as usize);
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
        let transcript_hash = self.transcript.clone().finalize();
        let signing_input = tls13_server_cert_verify_input(&transcript_hash);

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
            _ => Err(errno::ERR_PERM),
        }
    }

    fn finish_handshake(&mut self, server_finished_msg: &[u8]) -> Result<Vec<u8>, i64> {
        if server_finished_msg.len() != 4 + 32 {
            return Err(errno::ERR_INVAL);
        }
        if self.verify_cfg.is_some()
            && (self.verified_leaf_spki.is_none() || !self.saw_certificate_verify)
        {
            return Err(errno::ERR_PERM);
        }
        let received_verify = &server_finished_msg[4..36];

        // Verify server Finished MAC over transcript up to (not including) Server Finished.
        let before_sf_hash = self.transcript.clone().finalize();
        let mut server_fin_key = [0u8; 32];
        hkdf_expand_label(&self.server_hs_traffic, b"finished", &[], &mut server_fin_key);
        let expected_verify = hmac_sha256(&server_fin_key, &before_sf_hash);
        if !ct_eq(&expected_verify, received_verify) {
            return Err(errno::ERR_INVAL);
        }

        // Append Server Finished to transcript.
        self.transcript.update(server_finished_msg);
        let sf_hash = self.transcript.clone().finalize();

        // Derive Master Secret and Application Traffic Keys (RFC 8446 §7.1).
        let empty_hash = sha256(&[]);
        let zeros = [0u8; 32];
        let derived_hs = derive_secret(&self.handshake_secret, b"derived", &empty_hash);
        let master_secret = hkdf_extract(&derived_hs, &zeros);

        let c_ap = derive_secret(&master_secret, b"c ap traffic", &sf_hash);
        let s_ap = derive_secret(&master_secret, b"s ap traffic", &sf_hash);

        // Compute & encrypt Client Finished using client_hs_traffic keys!
        let mut client_fin_key = [0u8; 32];
        hkdf_expand_label(&self.client_hs_traffic, b"finished", &[], &mut client_fin_key);
        let client_verify = hmac_sha256(&client_fin_key, &sf_hash);
        let client_fin_msg = wrap_handshake_msg(HS_FINISHED, &client_verify);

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

    use super::*;
    use crate::x509::test_certs::build_ed25519_cert;

    /// Default valid test timestamp: 2026-12-26 00:00:00 UTC.
    pub const TEST_NOW_UNIX: u64 = 1_798_243_200;

    pub struct LoopbackTls13Server {
        server_random: [u8; 32],
        server_secret: [u8; 32],
        cipher_suite: u16,
        root_ca_der: Vec<u8>,
        cert_chain_der: Vec<Vec<u8>>,
        leaf_ed25519_seed: [u8; 32],
        transcript: Sha256,
        client_hs_traffic: [u8; 32],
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
                transcript: Sha256::new(),
                client_hs_traffic: [0u8; 32],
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
            self.transcript = Sha256::new();
            self.transcript.update(ch_msg);
            self.transcript.update(&sh_msg);
            let ch_sh_hash = self.transcript.clone().finalize();

            let empty_hash = sha256(&[]);
            let zeros = [0u8; 32];
            let early = hkdf_extract(&zeros, &zeros);
            let derived_early = derive_secret(&early, b"derived", &empty_hash);
            let hs_secret = hkdf_extract(&derived_early, &shared);

            let c_hs = derive_secret(&hs_secret, b"c hs traffic", &ch_sh_hash);
            let s_hs = derive_secret(&hs_secret, b"s hs traffic", &ch_sh_hash);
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
            let before_cv_hash = self.transcript.clone().finalize();
            let cv_input = tls13_server_cert_verify_input(&before_cv_hash);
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
            let before_sf = self.transcript.clone().finalize();
            let mut s_fin_key = [0u8; 32];
            hkdf_expand_label(&s_hs, b"finished", &[], &mut s_fin_key);
            let s_verify = hmac_sha256(&s_fin_key, &before_sf);
            let sf_msg = wrap_handshake_msg(HS_FINISHED, &s_verify);
            self.transcript.update(&sf_msg);

            // Derive application traffic keys.
            let sf_hash = self.transcript.clone().finalize();
            let derived_hs = derive_secret(&hs_secret, b"derived", &empty_hash);
            let master = hkdf_extract(&derived_hs, &zeros);
            let c_ap = derive_secret(&master, b"c ap traffic", &sf_hash);
            let s_ap = derive_secret(&master, b"s ap traffic", &sf_hash);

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
                    if ct != CONTENT_HANDSHAKE || pt.len() != 36 || pt[0] != HS_FINISHED {
                        return Err(errno::ERR_INVAL);
                    }
                    let sf_hash = self.transcript.clone().finalize();
                    let mut c_fin_key = [0u8; 32];
                    hkdf_expand_label(&self.client_hs_traffic, b"finished", &[], &mut c_fin_key);
                    let expected = hmac_sha256(&c_fin_key, &sf_hash);
                    if !ct_eq(&expected, &pt[4..36]) {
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

    fn hex(s: &str) -> Vec<u8> {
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

    fn hex32(s: &str) -> [u8; 32] {
        let v = hex(s);
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    #[test]
    fn sha256_nist_vectors() {
        assert_eq!(
            sha256(b""),
            hex32("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            sha256(b"abc"),
            hex32("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            hex32("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
    }

    #[test]
    fn hmac_and_hkdf_rfc_vectors() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            hex32("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );

        // RFC 5869 Test Case 1 (SHA-256).
        let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            prk,
            hex32("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let mut okm = [0u8; 42];
        hkdf_expand(&prk, &info, &mut okm);
        assert_eq!(
            okm.as_slice(),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
                .as_slice()
        );
    }

    #[test]
    fn x25519_rfc7748_vectors() {
        // RFC 7748 §5.2 test vector 1.
        let scalar1 = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u1 = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let out1 = x25519(scalar1, u1);
        assert_eq!(
            out1,
            hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        );

        // RFC 7748 §5.2 test vector 2.
        let scalar2 = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u2 = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let out2 = x25519(scalar2, u2);
        assert_eq!(
            out2,
            hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
        );

        // RFC 7748 §6.1 Alice & Bob Diffie-Hellman test vector.
        let alice_sk = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_sk = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_pk = x25519_public_key(alice_sk);
        let bob_pk = x25519_public_key(bob_sk);
        assert_eq!(
            alice_pk,
            hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            bob_pk,
            hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );

        let shared_a = x25519(alice_sk, bob_pk);
        let shared_b = x25519(bob_sk, alice_pk);
        let expected_shared =
            hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(shared_a, expected_shared);
        assert_eq!(shared_b, expected_shared);
    }

    #[test]
    fn chacha20_poly1305_rfc8439_vector() {
        // RFC 8439 §2.8.2 AEAD test vector.
        let key = hex32("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce_v = hex("070000004041424344454647");
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_v);
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let expected_ct = hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        );
        let expected_tag_v = hex("1ae10b594f09e26a7e902ecbd0600691");
        let mut expected_tag = [0u8; 16];
        expected_tag.copy_from_slice(&expected_tag_v);

        let (ct, tag) = chacha20_poly1305_seal(&key, &nonce, &aad, plaintext);
        assert_eq!(ct, expected_ct);
        assert_eq!(tag, expected_tag);

        let opened = chacha20_poly1305_open(&key, &nonce, &aad, &ct, &tag).expect("aead open");
        assert_eq!(opened.as_slice(), plaintext.as_slice());

        // Flip 1 bit in ciphertext -> MAC verification must fail.
        let mut bad_ct = ct.clone();
        bad_ct[5] ^= 0x01;
        assert_eq!(
            chacha20_poly1305_open(&key, &nonce, &aad, &bad_ct, &tag),
            Err(errno::ERR_INVAL)
        );
    }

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
                    assert!(req.windows(b"Host: cairn.os".len()).any(|w| w == b"Host: cairn.os"));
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

    #[test]
    fn aes128_and_gcm_nist_sp800_38d_vectors() {
        // FIPS 197 Appendix B AES-128 block test vector.
        let mut fips_key = [0u8; 16];
        fips_key.copy_from_slice(&hex("2b7e151628aed2a6abf7158809cf4f3c"));
        let mut fips_pt = [0u8; 16];
        fips_pt.copy_from_slice(&hex("3243f6a8885a308d313198a2e0370734"));
        let fips_ct = aes128_encrypt_block(&fips_key, &fips_pt);
        assert_eq!(
            fips_ct.as_slice(),
            hex("3925841d02dc09fbdc118597196a0b32").as_slice()
        );

        // NIST SP 800-38D / GCM Test Case 1: zero key, zero IV, empty PT & AAD.
        let (ct1, tag1) = aes128_gcm_seal(&[0u8; 16], &[0u8; 12], &[], &[]);
        assert!(ct1.is_empty());
        assert_eq!(
            tag1.as_slice(),
            hex("58e2fccefa7e3061367f1d57a4e7455a").as_slice()
        );

        // NIST SP 800-38D / GCM Test Case 2: zero key, zero IV, 16-byte zero PT, empty AAD.
        let (ct2, tag2) = aes128_gcm_seal(&[0u8; 16], &[0u8; 12], &[], &[0u8; 16]);
        assert_eq!(
            ct2.as_slice(),
            hex("0388dace60b6a392f328c2b971b2fe78").as_slice()
        );
        assert_eq!(
            tag2.as_slice(),
            hex("ab6e47d42cec13bdf53a67b21257bddf").as_slice()
        );

        // NIST SP 800-38D / GCM Test Case 3: 64-byte plaintext, empty AAD.
        let mut key3 = [0u8; 16];
        key3.copy_from_slice(&hex("feffe9928665731c6d6a8f9467308308"));
        let mut iv3 = [0u8; 12];
        iv3.copy_from_slice(&hex("cafebabefacedbaddecaf888"));
        let pt3 = hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let expected_ct3 = hex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        );
        let expected_tag3 = hex("4d5c2af327cd64a62cf35abd2ba6fab4");
        let (ct3, tag3) = aes128_gcm_seal(&key3, &iv3, &[], &pt3);
        assert_eq!(ct3, expected_ct3);
        assert_eq!(tag3.as_slice(), expected_tag3.as_slice());

        // NIST SP 800-38D / GCM Test Case 4: 60-byte plaintext + 20-byte AAD.
        let pt4 = hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad4 = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let expected_ct4 = hex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        );
        let expected_tag4 = hex("5bc94fbc3221a5db94fae95ae7121a47");
        let (ct4, tag4) = aes128_gcm_seal(&key3, &iv3, &aad4, &pt4);
        assert_eq!(ct4, expected_ct4);
        assert_eq!(tag4.as_slice(), expected_tag4.as_slice());

        let opened4 = aes128_gcm_open(&key3, &iv3, &aad4, &ct4, &tag4).expect("gcm open");
        assert_eq!(opened4, pt4);

        // Flip 1 bit in tag / ciphertext / AAD -> rejected.
        let mut bad_tag = tag4;
        bad_tag[0] ^= 0x01;
        assert_eq!(
            aes128_gcm_open(&key3, &iv3, &aad4, &ct4, &bad_tag),
            Err(errno::ERR_INVAL)
        );
        let mut bad_ct = ct4.clone();
        bad_ct[10] ^= 0x80;
        assert_eq!(
            aes128_gcm_open(&key3, &iv3, &aad4, &bad_ct, &tag4),
            Err(errno::ERR_INVAL)
        );
    }

    #[test]
    fn sha512_fips180_4_vectors() {
        assert_eq!(
            sha512(b"").as_slice(),
            hex(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
                 47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            )
            .as_slice()
        );
        assert_eq!(
            sha512(b"abc").as_slice(),
            hex(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
            .as_slice()
        );
        assert_eq!(
            sha512(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu").as_slice(),
            hex(
                "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
                 501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
            )
            .as_slice()
        );
    }

    #[test]
    fn ed25519_rfc8032_vectors() {
        // RFC 8032 §7.1 TEST 1 (empty message)
        let sk1 = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pk1 = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig1_v = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        let mut sig1 = [0u8; 64];
        sig1.copy_from_slice(&sig1_v);
        assert_eq!(ed25519_public_key(&sk1), pk1);
        assert_eq!(ed25519_sign(&sk1, b""), sig1);
        assert!(ed25519_verify(&pk1, b"", &sig1));
        assert!(!ed25519_verify(&pk1, b"x", &sig1));

        // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
        let sk2 = hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pk2 = hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let sig2_v = hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        let mut sig2 = [0u8; 64];
        sig2.copy_from_slice(&sig2_v);
        assert_eq!(ed25519_public_key(&sk2), pk2);
        assert_eq!(ed25519_sign(&sk2, &[0x72]), sig2);
        assert!(ed25519_verify(&pk2, &[0x72], &sig2));

        // RFC 8032 §7.1 TEST 3 (2-byte message 0xaf82)
        let sk3 = hex32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let pk3 = hex32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        let sig3_v = hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );
        let mut sig3 = [0u8; 64];
        sig3.copy_from_slice(&sig3_v);
        assert_eq!(ed25519_public_key(&sk3), pk3);
        assert_eq!(ed25519_sign(&sk3, &[0xaf, 0x82]), sig3);
        assert!(ed25519_verify(&pk3, &[0xaf, 0x82], &sig3));

        // Reject tampered signature bit and non-canonical S >= L.
        let mut bad_sig = sig3;
        bad_sig[40] ^= 0x01;
        assert!(!ed25519_verify(&pk3, &[0xaf, 0x82], &bad_sig));
        let mut non_canon = sig3;
        non_canon[63] |= 0x10;
        assert!(!ed25519_verify(&pk3, &[0xaf, 0x82], &non_canon));
    }

    #[test]
    fn ecdsa_p256_rfc6979_vector() {
        // RFC 6979 Appendix A.2.5 ECDSA P-256 SHA-256 test vector ("sample").
        let priv_d = hex32("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let k = hex32("a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60");
        let expected_qx = hex32("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
        let expected_qy = hex32("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
        let expected_r = hex32("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
        let expected_s = hex32("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");

        let pub_key = ecdsa_p256_public_key(&priv_d);
        assert_eq!(pub_key[0], 0x04);
        assert_eq!(&pub_key[1..33], &expected_qx);
        assert_eq!(&pub_key[33..65], &expected_qy);

        let (r, s) = ecdsa_p256_sign_with_k(&priv_d, &k, b"sample");
        assert_eq!(r, expected_r);
        assert_eq!(s, expected_s);
        assert!(ecdsa_p256_verify(&pub_key, b"sample", &r, &s));

        // Reject wrong message, tampered r/s, and off-curve public key.
        assert!(!ecdsa_p256_verify(&pub_key, b"tampered", &r, &s));
        let mut bad_s = s;
        bad_s[31] ^= 0x01;
        assert!(!ecdsa_p256_verify(&pub_key, b"sample", &r, &bad_s));
        let mut off_curve = pub_key;
        off_curve[64] ^= 0x01;
        assert!(!ecdsa_p256_verify(&off_curve, b"sample", &r, &s));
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
        let other_ca_der = x509::test_certs::build_ed25519_cert(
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
}
