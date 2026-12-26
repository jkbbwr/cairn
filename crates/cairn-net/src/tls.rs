//! Zero-dependency `#![no_std]` + `alloc` TLS 1.3 (RFC 8446) client implementing
//! `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) with X25519 key exchange.
//!
//! Includes self-contained implementations of:
//! - SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104), HKDF-Extract/Expand (RFC 5869),
//!   and TLS 1.3 `HKDF-Expand-Label` / `Derive-Secret` (RFC 8446 §7.1).
//! - X25519 Montgomery ladder over `Curve25519` (RFC 7748).
//! - ChaCha20 + Poly1305 AEAD (RFC 8439).
//! - TLS 1.3 record framing, transcript hashing, key schedule, handshake state machine,
//!   and `https_get_over` convenience helper.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_abi::errno;

use crate::proto::Ipv4Addr;

// ============================================================================
// Constants (RFC 8446)
// ============================================================================

/// TLS 1.3 cipher suite `TLS_CHACHA20_POLY1305_SHA256`.
pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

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
// TLS 1.3 Traffic Keys & Record Layer
// ============================================================================

#[derive(Clone)]
struct TrafficKeys {
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    fn from_traffic_secret(secret: &[u8; 32]) -> Self {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        hkdf_expand_label(secret, b"key", &[], &mut key);
        hkdf_expand_label(secret, b"iv", &[], &mut iv);
        Self { key, iv, seq: 0 }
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
        let (ct, tag) = chacha20_poly1305_seal(&self.key, &nonce, &header, &inner);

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
        let mut inner = chacha20_poly1305_open(&self.key, &nonce, aad, ct, &tag)?;

        // RFC 8446 §5.4: strip zero padding bytes to find trailing content type.
        while inner.last() == Some(&0) {
            inner.pop();
        }
        let content_type = inner.pop().ok_or(errno::ERR_INVAL)?;
        Ok((content_type, inner))
    }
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

/// Pure `#![no_std]` TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256` + `x25519`) client.
pub struct Tls13Client {
    hostname: String,
    client_random: [u8; 32],
    ephemeral_secret: [u8; 32],
    state: TlsState,
    transcript: Sha256,
    rx_wire_buf: Vec<u8>,
    rx_hs_buf: Vec<u8>,
    handshake_secret: [u8; 32],
    client_hs_traffic: [u8; 32],
    server_hs_traffic: [u8; 32],
    tx_keys: Option<TrafficKeys>,
    rx_keys: Option<TrafficKeys>,
    saw_encrypted_extensions: bool,
    server_cert_count: usize,
}

impl Tls13Client {
    /// Creates a new [`Tls13Client`] targeting `hostname` with caller-supplied random bytes
    /// and an ephemeral X25519 private scalar.
    pub fn new(hostname: &str, client_random: [u8; 32], ephemeral_secret: [u8; 32]) -> Self {
        Self {
            hostname: String::from(hostname),
            client_random,
            ephemeral_secret,
            state: TlsState::Initial,
            transcript: Sha256::new(),
            rx_wire_buf: Vec::new(),
            rx_hs_buf: Vec::new(),
            handshake_secret: [0u8; 32],
            client_hs_traffic: [0u8; 32],
            server_hs_traffic: [0u8; 32],
            tx_keys: None,
            rx_keys: None,
            saw_encrypted_extensions: false,
            server_cert_count: 0,
        }
    }

    /// Returns the current [`TlsState`].
    #[inline]
    pub fn state(&self) -> TlsState {
        self.state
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
    /// updates the handshake transcript, and advances to `AwaitingServerHello`.
    pub fn build_client_hello(&mut self) -> Vec<u8> {
        let client_pub = x25519_public_key(self.ephemeral_secret);

        let mut body = Vec::with_capacity(256);
        // legacy_version = 0x0303 (TLS 1.2)
        body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        // random (32 bytes)
        body.extend_from_slice(&self.client_random);
        // legacy_session_id (0 bytes)
        body.push(0);
        // cipher_suites: 2-byte length + TLS_CHACHA20_POLY1305_SHA256 (0x1303)
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&TLS_CHACHA20_POLY1305_SHA256.to_be_bytes());
        // legacy_compression_methods: 1-byte length + null (0)
        body.push(1);
        body.push(0);

        // Extensions buffer.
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

        // 3. signature_algorithms (0x000d): standard TLS 1.3 schemes.
        const SIG_ALGS: [u16; 6] = [
            0x0403, // ecdsa_secp256r1_sha256
            0x0804, // rsa_pss_rsae_sha256
            0x0807, // ed25519
            0x0503, // ecdsa_secp384r1_sha384
            0x0805, // rsa_pss_rsae_sha384
            0x0401, // rsa_pkcs1_sha256
        ];
        let sig_list_len = (SIG_ALGS.len() * 2) as u16;
        exts.extend_from_slice(&EXT_SIGNATURE_ALGORITHMS.to_be_bytes());
        exts.extend_from_slice(&(sig_list_len + 2).to_be_bytes());
        exts.extend_from_slice(&sig_list_len.to_be_bytes());
        for alg in SIG_ALGS {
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
        if cipher != TLS_CHACHA20_POLY1305_SHA256 {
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

        self.handshake_secret = handshake_secret;
        self.client_hs_traffic = c_hs;
        self.server_hs_traffic = s_hs;
        self.tx_keys = Some(TrafficKeys::from_traffic_secret(&c_hs));
        self.rx_keys = Some(TrafficKeys::from_traffic_secret(&s_hs));
        self.state = TlsState::AwaitingServerFinished;
        Ok(())
    }

    fn parse_certificate_count(body: &[u8]) -> Result<usize, i64> {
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
        let mut count = 0usize;
        while pos < list_end {
            if pos + 3 > list_end {
                return Err(errno::ERR_INVAL);
            }
            let cert_len = ((body[pos] as usize) << 16)
                | ((body[pos + 1] as usize) << 8)
                | (body[pos + 2] as usize);
            pos += 3 + cert_len;
            if pos + 2 > list_end {
                return Err(errno::ERR_INVAL);
            }
            let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2 + ext_len;
            if pos > list_end {
                return Err(errno::ERR_INVAL);
            }
            count += 1;
        }
        Ok(count)
    }

    fn finish_handshake(&mut self, server_finished_msg: &[u8]) -> Result<Vec<u8>, i64> {
        if server_finished_msg.len() != 4 + 32 {
            return Err(errno::ERR_INVAL);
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

        // Switch both directions to application traffic keys.
        self.tx_keys = Some(TrafficKeys::from_traffic_secret(&c_ap));
        self.rx_keys = Some(TrafficKeys::from_traffic_secret(&s_ap));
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
                        self.server_cert_count = Self::parse_certificate_count(&msg[4..])?;
                        self.transcript.update(&msg);
                    }
                    HS_CERTIFICATE_VERIFY => {
                        if msg.len() < 4 + 4 {
                            return Err(errno::ERR_INVAL);
                        }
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
    /// transport closures `(send, recv)` and returns the decrypted HTTP response bytes.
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
        let mut client = Self::new(hostname, client_random, ephemeral_secret);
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
}

#[cfg(test)]
pub(crate) mod test_server {
    //! Minimal RFC 8446 TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256` + `x25519`) loopback server
    //! used by host unit and integration tests to validate full end-to-end TLS 1.3 handshakes
    //! and encrypted HTTP/1.1 exchanges.

    use alloc::vec::Vec;

    use super::*;

    pub struct LoopbackTls13Server {
        server_random: [u8; 32],
        server_secret: [u8; 32],
        transcript: Sha256,
        client_hs_traffic: [u8; 32],
        tx_keys: Option<TrafficKeys>,
        rx_keys: Option<TrafficKeys>,
        app_tx_keys: Option<TrafficKeys>,
        app_rx_keys: Option<TrafficKeys>,
        wire_buf: Vec<u8>,
        pub handshake_done: bool,
        pub received_sni: Option<String>,
    }

    impl LoopbackTls13Server {
        pub fn new(server_random: [u8; 32], server_secret: [u8; 32]) -> Self {
            Self {
                server_random,
                server_secret,
                transcript: Sha256::new(),
                client_hs_traffic: [0u8; 32],
                tx_keys: None,
                rx_keys: None,
                app_tx_keys: None,
                app_rx_keys: None,
                wire_buf: Vec::new(),
                handshake_done: false,
                received_sni: None,
            }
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
            pos += 2 + cs_len;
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

            // Build ServerHello.
            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
            sh_body.extend_from_slice(&self.server_random);
            sh_body.push(0); // session id len = 0
            sh_body.extend_from_slice(&TLS_CHACHA20_POLY1305_SHA256.to_be_bytes());
            sh_body.push(0); // compression null

            let mut sh_exts = Vec::new();
            // supported_versions = 0x0304
            sh_exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
            sh_exts.extend_from_slice(&2u16.to_be_bytes());
            sh_exts.extend_from_slice(&TLS_VERSION_1_3.to_be_bytes());
            // key_share = x25519 + server_pk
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

            let mut tx_hs = TrafficKeys::from_traffic_secret(&s_hs);
            let rx_hs = TrafficKeys::from_traffic_secret(&c_hs);

            // EncryptedExtensions (empty extensions list).
            let ee_msg = wrap_handshake_msg(HS_ENCRYPTED_EXTENSIONS, &[0, 0]);
            self.transcript.update(&ee_msg);

            // Minimal synthetic Certificate (1 dummy DER entry).
            let dummy_cert = b"CAIRN-TEST-CERT";
            let entry_len = 3 + dummy_cert.len() + 2;
            let mut cert_body = Vec::new();
            cert_body.push(0); // context len
            cert_body.push(((entry_len >> 16) & 0xFF) as u8);
            cert_body.push(((entry_len >> 8) & 0xFF) as u8);
            cert_body.push((entry_len & 0xFF) as u8);
            cert_body.push(0);
            cert_body.push(0);
            cert_body.push(dummy_cert.len() as u8);
            cert_body.extend_from_slice(dummy_cert);
            cert_body.extend_from_slice(&0u16.to_be_bytes()); // cert extensions
            let cert_msg = wrap_handshake_msg(HS_CERTIFICATE, &cert_body);
            self.transcript.update(&cert_msg);

            // Minimal CertificateVerify.
            let mut cv_body = Vec::new();
            cv_body.extend_from_slice(&0x0807u16.to_be_bytes()); // ed25519
            cv_body.extend_from_slice(&4u16.to_be_bytes());
            cv_body.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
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

            self.app_tx_keys = Some(TrafficKeys::from_traffic_secret(&s_ap));
            self.app_rx_keys = Some(TrafficKeys::from_traffic_secret(&c_ap));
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
}
