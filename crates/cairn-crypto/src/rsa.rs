//! Pure `#![no_std]` + `alloc` RSA-PKCS#1 v1.5 and RSA-PSS (SHA-256 / SHA-384) signature
//! verification (RFC 8017) with a 4096-bit Montgomery `BigUint` arithmetic engine.
//!
//! Supports `1024..=4096`-bit odd moduli and odd public exponents `e >= 3`.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::x509::{
    DerReader, OID_RSA_ENCRYPTION, TAG_INTEGER, TAG_NULL, TAG_OID, TAG_SEQUENCE,
};
use crate::{ct_eq, sha};

/// Maximum supported RSA modulus size in 64-bit limbs (`64 * 64 = 4096` bits).
pub const MAX_LIMBS: usize = 64;
/// Minimum supported RSA modulus bit length.
pub const MIN_MODULUS_BITS: usize = 1024;
/// Maximum supported RSA modulus bit length.
pub const MAX_MODULUS_BITS: usize = MAX_LIMBS * 64;
/// Maximum supported RSA modulus byte length (`512` bytes).
pub const MAX_MODULUS_BYTES: usize = MAX_MODULUS_BITS / 8;

/// RFC 8017 §9.2 DER `DigestInfo` prefix for SHA-256 (followed by 32-byte digest).
const DIGEST_INFO_PREFIX_SHA256: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x05, 0x00, 0x04, 0x20,
];

/// RFC 8017 §9.2 DER `DigestInfo` prefix for SHA-384 (followed by 48-byte digest).
const DIGEST_INFO_PREFIX_SHA384: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
    0x05, 0x00, 0x04, 0x30,
];

// ============================================================================
// Fixed-Capacity 4096-Bit Unsigned Integer (`BigUint`) + Montgomery `modpow`
// ============================================================================

/// Fixed-capacity little-endian limb unsigned integer up to 4096 bits (`64 * u64`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BigUint {
    limbs: [u64; MAX_LIMBS],
}

impl BigUint {
    /// Zero constant (`0`).
    pub const ZERO: Self = Self {
        limbs: [0u64; MAX_LIMBS],
    };

    /// Multiplicative identity (`1`).
    pub const ONE: Self = {
        let mut limbs = [0u64; MAX_LIMBS];
        limbs[0] = 1;
        Self { limbs }
    };

    /// Parses a big-endian byte slice (up to 512 bytes) into a [`BigUint`].
    /// Returns `None` if `bytes` has non-zero bytes beyond 512 bytes.
    pub fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        let mut start = 0usize;
        while start < bytes.len() && bytes[start] == 0 {
            start += 1;
        }
        let trimmed = &bytes[start..];
        if trimmed.len() > MAX_MODULUS_BYTES {
            return None;
        }
        let mut limbs = [0u64; MAX_LIMBS];
        let mut limb_idx = 0usize;
        let mut pos = trimmed.len();
        while pos > 0 {
            let chunk_start = pos.saturating_sub(8);
            let mut val = 0u64;
            for &b in &trimmed[chunk_start..pos] {
                val = (val << 8) | (b as u64);
            }
            limbs[limb_idx] = val;
            limb_idx += 1;
            pos = chunk_start;
        }
        Some(Self { limbs })
    }

    /// Encodes the lowest `out.len()` bytes of `self` in big-endian byte order.
    pub fn to_be_bytes_padded(&self, out: &mut [u8]) {
        out.fill(0);
        let len = out.len();
        for (i, b) in out.iter_mut().enumerate() {
            let byte_pos_from_lsb = len - 1 - i;
            let limb_idx = byte_pos_from_lsb / 8;
            let shift = (byte_pos_from_lsb % 8) * 8;
            if limb_idx < MAX_LIMBS {
                *b = ((self.limbs[limb_idx] >> shift) & 0xFF) as u8;
            }
        }
    }

    /// Returns the number of active limbs (`0` if `self == 0`).
    #[inline]
    pub fn active_limbs(&self) -> usize {
        let mut k = MAX_LIMBS;
        while k > 0 && self.limbs[k - 1] == 0 {
            k -= 1;
        }
        k
    }

    /// Returns the bit length (`0` if `self == 0`).
    #[inline]
    pub fn bit_len(&self) -> usize {
        let k = self.active_limbs();
        if k == 0 {
            return 0;
        }
        (k - 1) * 64 + (64 - self.limbs[k - 1].leading_zeros() as usize)
    }

    /// Returns `true` if bit `bit_idx` (0-indexed from LSB) is `1`.
    #[inline]
    pub fn bit(&self, bit_idx: usize) -> bool {
        let limb = bit_idx / 64;
        if limb >= MAX_LIMBS {
            return false;
        }
        ((self.limbs[limb] >> (bit_idx % 64)) & 1) != 0
    }

    #[inline]
    pub fn is_odd(&self) -> bool {
        (self.limbs[0] & 1) != 0
    }

    #[inline]
    pub fn cmp_n(&self, other: &Self, k: usize) -> Ordering {
        let mut i = k;
        while i > 0 {
            i -= 1;
            if self.limbs[i] < other.limbs[i] {
                return Ordering::Less;
            }
            if self.limbs[i] > other.limbs[i] {
                return Ordering::Greater;
            }
        }
        Ordering::Equal
    }

    /// Computes `self -= other` over `k` limbs (caller ensures `self >= other`).
    #[inline]
    fn sub_assign_n(&mut self, other: &Self, k: usize) {
        let mut borrow = 0u64;
        for i in 0..k {
            let (d1, b1) = self.limbs[i].overflowing_sub(other.limbs[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            self.limbs[i] = d2;
            borrow = (b1 as u64) + (b2 as u64);
        }
    }

    /// Computes `base^exp mod modulus` for an odd `modulus` with `base < modulus` using
    /// CIOS Montgomery multiplication. Returns `None` if `modulus` is even, zero, or
    /// `base >= modulus`.
    pub fn modpow(base: &Self, exp: &Self, modulus: &Self) -> Option<Self> {
        let k = modulus.active_limbs();
        if k == 0 || !modulus.is_odd() {
            return None;
        }
        if base.cmp_n(modulus, MAX_LIMBS) != Ordering::Less {
            return None;
        }

        let n0_prime = mont_inv_neg(modulus.limbs[0]);
        let r2 = compute_r2_mod_n(modulus, k);

        let mont_base = mont_mul(base, &r2, modulus, k, n0_prime);
        let mut acc = mont_mul(&Self::ONE, &r2, modulus, k, n0_prime);

        let exp_bits = exp.bit_len();
        for bit_idx in (0..exp_bits).rev() {
            acc = mont_mul(&acc, &acc, modulus, k, n0_prime);
            if exp.bit(bit_idx) {
                acc = mont_mul(&acc, &mont_base, modulus, k, n0_prime);
            }
        }

        Some(mont_mul(&acc, &Self::ONE, modulus, k, n0_prime))
    }
}

/// Computes `-n0^{-1} mod 2^64` for odd `n0` using 6 Newton-Raphson iterations.
#[inline]
fn mont_inv_neg(n0: u64) -> u64 {
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

/// Computes `R^2 mod N = 2^(128 * k) mod N` by doubling `1` modulo `N`.
fn compute_r2_mod_n(n: &BigUint, k: usize) -> BigUint {
    let mut r = BigUint::ONE;
    let total_doublings = 128 * k;
    for _ in 0..total_doublings {
        // r = (r << 1) mod n
        let mut carry = 0u64;
        for i in 0..k {
            let next_carry = r.limbs[i] >> 63;
            r.limbs[i] = (r.limbs[i] << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 || r.cmp_n(n, k) != Ordering::Less {
            r.sub_assign_n(n, k);
        }
    }
    r
}

/// CIOS Montgomery multiplication: computes `a * b * R^{-1} mod n` over `k` active limbs
/// where `R = 2^(64 * k)`, `a < n`, `b < n`, and `n0_prime = -n[0]^{-1} mod 2^64`.
fn mont_mul(a: &BigUint, b: &BigUint, n: &BigUint, k: usize, n0_prime: u64) -> BigUint {
    let mut t = [0u64; MAX_LIMBS + 2];

    for i in 0..k {
        let bi = b.limbs[i] as u128;
        let mut carry = 0u128;
        for j in 0..k {
            let prod = (a.limbs[j] as u128) * bi + (t[j] as u128) + carry;
            t[j] = prod as u64;
            carry = prod >> 64;
        }
        let sum = (t[k] as u128) + carry;
        t[k] = sum as u64;
        t[k + 1] = (sum >> 64) as u64;

        let m = t[0].wrapping_mul(n0_prime) as u128;
        let mut carry = ((t[0] as u128) + m * (n.limbs[0] as u128)) >> 64;
        for j in 1..k {
            let prod = (t[j] as u128) + m * (n.limbs[j] as u128) + carry;
            t[j - 1] = prod as u64;
            carry = prod >> 64;
        }
        let sum = (t[k] as u128) + carry;
        t[k - 1] = sum as u64;
        t[k] = t[k + 1] + ((sum >> 64) as u64);
        t[k + 1] = 0;
    }

    let mut out = BigUint::ZERO;
    out.limbs[..k].copy_from_slice(&t[..k]);
    if t[k] != 0 || out.cmp_n(n, k) != Ordering::Less {
        out.sub_assign_n(n, k);
    }
    out
}

// ============================================================================
// RSA Public Key & DER Parser
// ============================================================================

/// Validated RSA public key (`1024..=4096`-bit odd modulus `n` and odd exponent `e >= 3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPublicKey {
    /// Big-endian modulus `n` with no leading zero bytes (`128..=512` bytes).
    pub n: Vec<u8>,
    /// Big-endian public exponent `e` with no leading zero bytes (odd, `>= 3`).
    pub e: Vec<u8>,
    /// Exact modulus bit length (`1024..=4096`).
    pub mod_bits: usize,
}

impl RsaPublicKey {
    /// Returns the modulus length in bytes (`ceil(mod_bits / 8)`).
    #[inline]
    pub fn modulus_bytes(&self) -> usize {
        self.n.len()
    }

    fn rsavp1(&self, sig: &[u8]) -> Option<Vec<u8>> {
        let k = self.modulus_bytes();
        if sig.len() != k {
            return None;
        }
        let s = BigUint::from_be_bytes(sig)?;
        let n = BigUint::from_be_bytes(&self.n)?;
        let e = BigUint::from_be_bytes(&self.e)?;
        let m = BigUint::modpow(&s, &e, &n)?;
        let mut em = vec![0u8; k];
        m.to_be_bytes_padded(&mut em);
        Some(em)
    }
}

/// Parses a strict canonical positive DER INTEGER value into big-endian bytes without
/// leading zeros. Rejects negative, zero, empty, or non-minimally encoded integers.
fn parse_der_positive_uint(raw: &[u8]) -> Option<&[u8]> {
    if raw.is_empty() || (raw[0] & 0x80) != 0 {
        return None;
    }
    let trimmed = if raw[0] == 0 {
        if raw.len() == 1 || (raw[1] & 0x80) == 0 {
            return None;
        }
        &raw[1..]
    } else {
        raw
    };
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed)
}

fn parse_rsa_pubkey_seq(seq_val: &[u8]) -> Option<RsaPublicKey> {
    let mut inner = DerReader::new(seq_val);
    let n_elem = inner.expect_tag(TAG_INTEGER).ok()?;
    let e_elem = inner.expect_tag(TAG_INTEGER).ok()?;
    inner.finish().ok()?;

    let n = parse_der_positive_uint(n_elem.value)?;
    let e = parse_der_positive_uint(e_elem.value)?;

    if n.len() > MAX_MODULUS_BYTES || e.len() > MAX_MODULUS_BYTES {
        return None;
    }

    let mod_bits = (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize);
    if !(MIN_MODULUS_BITS..=MAX_MODULUS_BITS).contains(&mod_bits) {
        return None;
    }
    // RSA modulus must be odd.
    if (n[n.len() - 1] & 1) == 0 {
        return None;
    }
    // Public exponent must be odd and >= 3 (reject e == 1 and even exponents).
    if (e[e.len() - 1] & 1) == 0 || (e.len() == 1 && e[0] < 3) {
        return None;
    }
    // Reject e >= n.
    let n_big = BigUint::from_be_bytes(n)?;
    let e_big = BigUint::from_be_bytes(e)?;
    if e_big.cmp_n(&n_big, MAX_LIMBS) != Ordering::Less {
        return None;
    }

    Some(RsaPublicKey {
        n: n.to_vec(),
        e: e.to_vec(),
        mod_bits,
    })
}

/// Parses an RSA public key from either:
/// - DER PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`
///   (the bytes inside an X.509 `SubjectPublicKeyInfo.subjectPublicKey` BIT STRING), OR
/// - Full DER X.509 `SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier(rsaEncryption), BIT STRING }`.
///
/// Validates `1024..=4096`-bit odd modulus `n` and odd exponent `e >= 3`.
pub fn rsa_parse_spki_pubkey(spki_bytes: &[u8]) -> Option<RsaPublicKey> {
    let mut outer = DerReader::new(spki_bytes);
    let seq = outer.expect_tag(TAG_SEQUENCE).ok()?;
    outer.finish().ok()?;

    let inner_peek = DerReader::new(seq.value).peek_tag()?;
    if inner_peek == TAG_INTEGER {
        // Direct PKCS#1 RSAPublicKey: SEQUENCE { n INTEGER, e INTEGER }.
        return parse_rsa_pubkey_seq(seq.value);
    }
    if inner_peek == TAG_SEQUENCE {
        // Full X.509 SubjectPublicKeyInfo wrapper.
        let mut r = DerReader::new(seq.value);
        let alg_seq = r.expect_tag(TAG_SEQUENCE).ok()?;
        let key_bits = r.read_bit_string().ok()?;
        r.finish().ok()?;

        let mut ar = DerReader::new(alg_seq.value);
        let alg_oid = ar.expect_tag(TAG_OID).ok()?;
        if alg_oid.value != OID_RSA_ENCRYPTION {
            return None;
        }
        if !ar.is_empty() {
            ar.expect_tag(TAG_NULL).ok()?;
            ar.finish().ok()?;
        }

        let mut kr = DerReader::new(key_bits);
        let pk_seq = kr.expect_tag(TAG_SEQUENCE).ok()?;
        kr.finish().ok()?;
        return parse_rsa_pubkey_seq(pk_seq.value);
    }

    None
}

// ============================================================================
// RSASSA-PKCS1-v1_5 Verification (RFC 8017 §8.2.2 & §9.2)
// ============================================================================

fn verify_pkcs1v15_digest(
    pk: &RsaPublicKey,
    digest_info_prefix: &[u8],
    digest: &[u8],
    sig: &[u8],
) -> bool {
    let k = pk.modulus_bytes();
    let t_len = digest_info_prefix.len() + digest.len();
    // RFC 8017 §9.2 requires PS length >= 8 bytes: k >= t_len + 11.
    if k < t_len + 11 {
        return false;
    }
    let Some(em) = pk.rsavp1(sig) else {
        return false;
    };

    let ps_len = k - t_len - 3;
    let mut expected = Vec::with_capacity(k);
    expected.push(0x00);
    expected.push(0x01);
    expected.resize(2 + ps_len, 0xFF);
    expected.push(0x00);
    expected.extend_from_slice(digest_info_prefix);
    expected.extend_from_slice(digest);

    ct_eq(&em, &expected)
}

/// Verifies an RSASSA-PKCS1-v1_5 signature over `msg` using SHA-256 (RFC 8017 §8.2.2).
pub fn rsa_verify_pkcs1v15_sha256(pk: &RsaPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    let digest = sha::sha256(msg);
    verify_pkcs1v15_digest(pk, &DIGEST_INFO_PREFIX_SHA256, &digest, sig)
}

/// Verifies an RSASSA-PKCS1-v1_5 signature over `msg` using SHA-384 (RFC 8017 §8.2.2).
pub fn rsa_verify_pkcs1v15_sha384(pk: &RsaPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    let digest = sha::sha384(msg);
    verify_pkcs1v15_digest(pk, &DIGEST_INFO_PREFIX_SHA384, &digest, sig)
}

// ============================================================================
// RSASSA-PSS Verification with MGF1 (RFC 8017 §8.1.2, §9.1.2, Appendix B.2.1)
// ============================================================================

#[derive(Clone, Copy)]
enum PssHash {
    Sha256,
    Sha384,
}

impl PssHash {
    #[inline]
    const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn hash_msg(self, msg: &[u8], out: &mut [u8]) {
        match self {
            Self::Sha256 => out[..32].copy_from_slice(&sha::sha256(msg)),
            Self::Sha384 => out[..48].copy_from_slice(&sha::sha384(msg)),
        }
    }

    fn hash_m_prime(self, m_hash: &[u8], salt: &[u8], out: &mut [u8]) {
        const ZERO8: [u8; 8] = [0u8; 8];
        match self {
            Self::Sha256 => {
                let mut h = sha::Sha256::new();
                h.update(&ZERO8);
                h.update(m_hash);
                h.update(salt);
                out[..32].copy_from_slice(&h.finalize());
            }
            Self::Sha384 => {
                let mut h = sha::Sha384::new();
                h.update(&ZERO8);
                h.update(m_hash);
                h.update(salt);
                out[..48].copy_from_slice(&h.finalize());
            }
        }
    }

    fn mgf1_xor(self, seed: &[u8], target: &mut [u8]) {
        let h_len = self.digest_len();
        let mut counter = 0u32;
        let mut off = 0usize;
        while off < target.len() {
            let c_bytes = counter.to_be_bytes();
            let mut block = [0u8; 48];
            match self {
                Self::Sha256 => {
                    let mut h = sha::Sha256::new();
                    h.update(seed);
                    h.update(&c_bytes);
                    block[..32].copy_from_slice(&h.finalize());
                }
                Self::Sha384 => {
                    let mut h = sha::Sha384::new();
                    h.update(seed);
                    h.update(&c_bytes);
                    block[..48].copy_from_slice(&h.finalize());
                }
            }
            let take = (target.len() - off).min(h_len);
            for i in 0..take {
                target[off + i] ^= block[i];
            }
            off += take;
            counter = counter.wrapping_add(1);
        }
    }
}

fn verify_pss_inner(
    pk: &RsaPublicKey,
    hash: PssHash,
    msg: &[u8],
    sig: &[u8],
    salt_len: usize,
) -> bool {
    let em_bits = pk.mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let h_len = hash.digest_len();
    let Some(min_len) = h_len.checked_add(salt_len).and_then(|v| v.checked_add(2)) else {
        return false;
    };
    if em_len < min_len {
        return false;
    }

    let Some(em_full) = pk.rsavp1(sig) else {
        return false;
    };
    let em = if em_len < em_full.len() {
        // Occurs when mod_bits % 8 == 1: the leading octet MUST be 0x00.
        if em_full[0] != 0x00 || em_full.len() - 1 != em_len {
            return false;
        }
        &em_full[1..]
    } else {
        &em_full[..]
    };

    if em[em_len - 1] != 0xBC {
        return false;
    }

    let db_len = em_len - h_len - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + h_len];

    // Check leftmost `8 * em_len - em_bits` bits of `masked_db[0]` are zero.
    let unused_bits = 8 * em_len - em_bits;
    let top_mask = if unused_bits == 0 {
        0u8
    } else {
        0xFFu8 << (8 - unused_bits)
    };
    if (masked_db[0] & top_mask) != 0 {
        return false;
    }

    let mut db = masked_db.to_vec();
    hash.mgf1_xor(h, &mut db);
    db[0] &= !top_mask;

    // RFC 8017 §9.1.2 step 10: DB must be `0x00*(em_len - h_len - salt_len - 2) || 0x01 || salt`.
    let ps_len = em_len - h_len - salt_len - 2;
    let mut bad = 0u8;
    for &b in &db[..ps_len] {
        bad |= b;
    }
    bad |= db[ps_len] ^ 0x01;
    if bad != 0 {
        return false;
    }

    let salt = &db[ps_len + 1..];
    let mut m_hash = [0u8; 48];
    hash.hash_msg(msg, &mut m_hash);
    let mut h_prime = [0u8; 48];
    hash.hash_m_prime(&m_hash[..h_len], salt, &mut h_prime);

    ct_eq(h, &h_prime[..h_len])
}

/// Verifies an RSASSA-PSS signature over `msg` using SHA-256 and MGF1-SHA256 (RFC 8017 §8.1.2).
pub fn rsa_verify_pss_sha256(
    pk: &RsaPublicKey,
    msg: &[u8],
    sig: &[u8],
    salt_len: usize,
) -> bool {
    verify_pss_inner(pk, PssHash::Sha256, msg, sig, salt_len)
}

/// Verifies an RSASSA-PSS signature over `msg` using SHA-384 and MGF1-SHA384 (RFC 8017 §8.1.2).
pub fn rsa_verify_pss_sha384(
    pk: &RsaPublicKey,
    msg: &[u8],
    sig: &[u8],
    salt_len: usize,
) -> bool {
    verify_pss_inner(pk, PssHash::Sha384, msg, sig, salt_len)
}

// ============================================================================
// Unit Tests (Real OpenSSL RSA-2048 & RSA-4096 Vectors + Tamper/Padding Checks)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hex::hex;

    const TEST_MSG: &[u8] =
        b"Cairn OS Wave 5 RSA-2048 PKCS#1 v1.5 and RSA-PSS verification test message!";

    // Real OpenSSL-generated RSA-2048 SubjectPublicKeyInfo DER (294 bytes).
    const RSA2048_SPKI_HEX: &str = "\
        30820122300d06092a864886f70d01010105000382010f003082010a02820101\
        00c8d4c0572204c43f5f1bcb01b935527e2aeef8484a6e5d2b1798b870f97f97\
        450c11ec56ce41b16d310811ae32b4bde113532587bb85a7bbf6b9c46ccb8aec\
        5910fe3c64f08fa3ebf4912257e77e773985c927d3bdd3f85268b401f996f87e\
        bb7445a77d5014d1ebbe08965238921f0c365593d91b025c8baf8ac1e0733c99\
        0679848e3a2ca692f419280b7eb1d1428732292b64f263ce3bd6a4a792865285\
        239caf6cf2f6bbc1dd86d66f9882c10c4a05e315fa7199c9afdcc281e9635ecf\
        a2100d919b0bbf2011a1dc98783db5419d39a52e754269fea93cb928d8bf8189\
        95f95d0aa0749cfad47e52cc05dbd284e3a01ad238f51a5f59ade9e7d457963c\
        4f0203010001";

    // Inner PKCS#1 RSAPublicKey DER: SEQUENCE { n INTEGER, e INTEGER } (270 bytes).
    const RSA2048_PKCS1_PUB_HEX: &str = "\
        3082010a0282010100c8d4c0572204c43f5f1bcb01b935527e2aeef8484a6e5d\
        2b1798b870f97f97450c11ec56ce41b16d310811ae32b4bde113532587bb85a7\
        bbf6b9c46ccb8aec5910fe3c64f08fa3ebf4912257e77e773985c927d3bdd3f8\
        5268b401f996f87ebb7445a77d5014d1ebbe08965238921f0c365593d91b025c\
        8baf8ac1e0733c990679848e3a2ca692f419280b7eb1d1428732292b64f263ce\
        3bd6a4a792865285239caf6cf2f6bbc1dd86d66f9882c10c4a05e315fa7199c9\
        afdcc281e9635ecfa2100d919b0bbf2011a1dc98783db5419d39a52e754269fe\
        a93cb928d8bf818995f95d0aa0749cfad47e52cc05dbd284e3a01ad238f51a5f\
        59ade9e7d457963c4f0203010001";

    const SIG_PKCS1_SHA256_HEX: &str = "\
        3471880576ab68c272e2128f178e2967e6b12d8f95fb34657702ac2ff9671492\
        0a99cca7cbdd684b376fd917f5a97d83bb06047e2b03bda2fe68d927a3d1cde0\
        7ae14366b1cde36550779c33e9883ed7896f516c82fef243e15dd5eccdd8bc13\
        82edbcf98f961eeb751492ac1b702d7ba73c1e1f25b95059453a2f1d7f2eeb50\
        66378c5578312d1dc39a5f1861cf5fac9cb0f5d03c15f688ef4080944fb2da69\
        714a381e27c194f4ace91779216fb634cd2fcbb141eecbc863c2d58dfcf1ce5e\
        e11398644c11f025a07817edec4af2cbded25de73cd622c6926596a9847365cb\
        45a3742b0e9bb85abff5875e50b2e4e496c678f1e65a792899e5348d1535487f";

    const SIG_PKCS1_SHA384_HEX: &str = "\
        3b9aa4be53c267b11a482c9033dadbaec37bf8ecaf40772f056e26be06168084\
        166ea1c3e9fa32714c722366f5f169d6b5bc60cc0912c855aa82fd53736aade9\
        ad816e308eaecdc4f71aa03e62b985d50c0df45a7e1342e803abaac953a948f9\
        34408d95f65f00a3ca0a0be11406da976bb6cb980ab88b1e2b338b3e33708f72\
        d63a5a1a911e45e75ce219ec37911c6c7b02915f7d5a3ea02fa78421ffdc6133\
        c3fd9612b73d104bd668087e7f8840e90f9c561b36c26854274f6437dd95a6da\
        1655aee942cd3c02940ca331ae2a88b01f5545d1342509ebed74210d01f706ca\
        52662aec5213953391088af4f2db0ec36a4d0d5455e309161460f89d2c8a9676";

    const SIG_PSS_SHA256_HEX: &str = "\
        4e3e48c1c1f4d6e01c5f9c67664b131c26eb961a21bc2e5dfb0b6b4b0d1225e4\
        3d53288fa114391fc6a31d6f5fe1e2d11d260db0cc4a9c1e2e71a8086c7e96d2\
        9555c546e564ef434094bbe87cabfc716fa6e2a10f48273abc2145ad841c914b\
        b0da48bf8a3669310d48c30434fa6f6cb45c955dd27ffceff79f53fe519bfaed\
        0e2c41b2b5981360d669f4c714bd685877b11068e63812a8b085b1c32c434341\
        7e3c4f90e753998c7058417a82e310fe2c5700b6615fc45c6d4b5ecd571a4384\
        2ab6bfff58a7620f3ecb55e03c4973a6c87dab6d1019d5fc0ffb5a2be9043b74\
        d80cee6ac912047d525444c24c5c7d5ee854839a7ebe631a46994376dd196080";

    const SIG_PSS_SHA384_HEX: &str = "\
        50ab7b2af11e778e2135850c75f8cbbf1f27542e68f98366a8fb5db76229ad89\
        e924253bdc6387a0185ebbd998aaffde475d4eaa5ad96ac9f6b36ba4e6f3cc1e\
        5e608b51fecf5ad67da344f961d6fc62d3b1baa1cf54f9b5da3674de93ceaa3e\
        c5cf080de2f01c93ec90a4a1b709ee67c4e069c9a36f56bc5e05b64897e84c83\
        ae4ae50cd485cb6884ff77316482f6a1637825e8c870e5673a6698c4c1dc793f\
        d277d0b10b7755730f6f5b65e9c1ac7aad8843fdf5a6e1c46583b51ba215fd98\
        47e0a7546c24004a9b2a6a9370a31cb43347fd4d45ccff271276f5f923b47b79\
        1c399e33ae407be93f105f3ad98c7cc2477a064dc02a6b2981f94914f50bd2b6";

    const RSA4096_PUB_HEX: &str = "\
        3082020a0282020100c8956fa5ace295f1f8c29bc2e3c26840f1c01fc092b13e\
        e3fc3ce4dc48618354f5e6a16b3eacae27dcf337e7d9b53a8e4aba8274df1fab\
        eeb81d118178b55e11f7f08e88db6557b0cd1140d6947c47a1ca70dfde5d0077\
        3a26937423f15177440cdf12a63e7b0e6519657dc4c5882642168a008d0bd0a3\
        2c441dfc976a87a7d43672e9c9324d62e8d705e86cc9988ea58e279ced0f3683\
        c654392daa5a78f73cdaa1ca54e244a5624bdc0f6584e1eba5382f2dea69660b\
        aa09f13119ccf10d561c7241a35597f3bc9c38977962ddc350703676551c5761\
        41954f0122d246fe67378d36d16bce3fd3594b88bcec60a60c6c6f2f92209318\
        e5c4a5be8cae5bd69974f06dbb4f001cba9da2366a8ce2e852846099e7e50503\
        7a89ef8415f8426198a3ffc2e3f6980a1ccaa45ae7ac4e1d07f5179a6d54775c\
        e0ed882a5cb7ece73f2cfd686e48fe0e7a5e25c7d7dff2cc1f6642785883f729\
        2f4a4181e1604d4a3fb985dd04f45ac43baab427b81727215f6ee94ddbe896ab\
        ab46c714bb22ea3ff25254ed961c9496d0670df46114b677c44f36c5cae47714\
        406a430611d7fe81753a8c18d05543bd7f469d3e2914fafab7fe5a946cc4373a\
        942808ccfd6a26f814a6914aa486fba7e196d9d53b241498cca8cecdff1009fb\
        656bd6bcc837b34fe9ff04c4ce2b40e3afcd173644b7515ce0e9eaffc235d864\
        68479a1be3bc5aa36b0203010001";

    const RSA4096_SIG_PSS_HEX: &str = "\
        8137af9c982126a128243d5a71ecd9a52bf12cfad5cc369b99f6d63e29efca55\
        922d5e9a69690e2f7b3ca9306e6e28bf5ed428595e7f42bce30f394c78211877\
        e0fd6b51fb5639637a43ab982fa82da0b7ba52956460412ea259174912ae817d\
        867c753582c647c5890c35d96b515bd497c3659f52ea25a23f268b30715296da\
        8f0966b61572bea2a5966980ffc2bb578d48a5f0208b496feeccbfeca34d2645\
        717d1b92d58a6d3d62e5801779c04ae7af80f5e877a8fa706c1f7e435fadf132\
        8dd7d429850a909a4e63f1b69d6ae672c1850db412d49573cc4ea5304b022909\
        5eaabfba76f4a5ef4976508066a5a5e6b9b50e32d2b47029bf5e3dbb7c3b7280\
        c00e25869b8f13c5f174154ec14f34b22cedc329d0f2f2da92e6093e859b65b6\
        e9c9ebcf943d3507b6e368f5194d73c78b6a957c185a0b40f3d825b73404e448\
        f689038c275b239fb0e46f88416bc84abdeb89d7448659ac2f03ff1ec0116265\
        4aef29c60239e183354d702fc8e14ff560e2f249dadb2f1e3848bd82657faa62\
        c01080de87bb6526be652e77f35ff86ca48ab90b130d2530adb8189fe5a34b6c\
        468caf7d51e21029d16a2adc0543ce5060196b8231c6468ef053d0a60545c144\
        fa8803d0d3209eb4eea6bb835b9dc981422e033fae72272a892f5a67595cb7de\
        965c86fc7d760ce4d1428a0b8db0ebf82d0cc5545d81a1ece3c2caa8d0cf7e79";

    #[test]
    fn biguint_modpow_small_and_large_invariants() {
        // 7^13 mod 77 = 35
        let base = BigUint::from_be_bytes(&[7]).unwrap();
        let exp = BigUint::from_be_bytes(&[13]).unwrap();
        let modulus = BigUint::from_be_bytes(&[77]).unwrap();
        let res = BigUint::modpow(&base, &exp, &modulus).unwrap();
        let mut out = [0u8; 1];
        res.to_be_bytes_padded(&mut out);
        assert_eq!(out[0], 35);

        // Even modulus rejected.
        let even = BigUint::from_be_bytes(&[78]).unwrap();
        assert!(BigUint::modpow(&base, &exp, &even).is_none());
        // base >= modulus rejected.
        assert!(BigUint::modpow(&modulus, &exp, &modulus).is_none());
    }

    #[test]
    fn rsa_parse_spki_and_pkcs1_key_validation() {
        let pk_from_spki = rsa_parse_spki_pubkey(&hex(RSA2048_SPKI_HEX)).expect("parse SPKI");
        let pk_from_pkcs1 =
            rsa_parse_spki_pubkey(&hex(RSA2048_PKCS1_PUB_HEX)).expect("parse PKCS#1");
        assert_eq!(pk_from_spki, pk_from_pkcs1);
        assert_eq!(pk_from_spki.mod_bits, 2048);
        assert_eq!(pk_from_spki.modulus_bytes(), 256);
        assert_eq!(pk_from_spki.e, vec![0x01, 0x00, 0x01]);

        // Reject < 1024-bit modulus (512-bit).
        let mut tiny_n = vec![0x81u8; 64];
        tiny_n[63] |= 1;
        let mut tiny_der = vec![0x30, 64 + 2 + 1 + 5];
        tiny_der.push(0x02);
        tiny_der.push(65);
        tiny_der.push(0x00);
        tiny_der.extend_from_slice(&tiny_n);
        tiny_der.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
        assert!(rsa_parse_spki_pubkey(&tiny_der).is_none());

        // Reject even exponent (e = 2) and e = 1.
        let mut bad_e = hex(RSA2048_PKCS1_PUB_HEX);
        let len = bad_e.len();
        bad_e[len - 1] = 0x02; // even exponent 65538
        assert!(rsa_parse_spki_pubkey(&bad_e).is_none());
        // Replace final INTEGER 010001 with 01 (e = 1).
        let mut e1 = hex(RSA2048_PKCS1_PUB_HEX);
        e1.truncate(len - 5);
        e1.extend_from_slice(&[0x02, 0x01, 0x01]);
        // Fix outer SEQUENCE length (-2 bytes).
        e1[3] -= 2;
        assert!(rsa_parse_spki_pubkey(&e1).is_none());
    }

    #[test]
    fn rsa2048_pkcs1v15_sha256_and_sha384_verify_and_reject_tamper() {
        let pk = rsa_parse_spki_pubkey(&hex(RSA2048_PKCS1_PUB_HEX)).unwrap();
        let sig256 = hex(SIG_PKCS1_SHA256_HEX);
        let sig384 = hex(SIG_PKCS1_SHA384_HEX);

        assert!(rsa_verify_pkcs1v15_sha256(&pk, TEST_MSG, &sig256));
        assert!(rsa_verify_pkcs1v15_sha384(&pk, TEST_MSG, &sig384));

        // Cross-hash rejection.
        assert!(!rsa_verify_pkcs1v15_sha384(&pk, TEST_MSG, &sig256));
        assert!(!rsa_verify_pkcs1v15_sha256(&pk, TEST_MSG, &sig384));

        // 1-bit signature flip rejected.
        let mut bad_sig = sig256.clone();
        bad_sig[128] ^= 0x01;
        assert!(!rsa_verify_pkcs1v15_sha256(&pk, TEST_MSG, &bad_sig));

        let mut bad_sig384 = sig384.clone();
        bad_sig384[0] ^= 0x80;
        assert!(!rsa_verify_pkcs1v15_sha384(&pk, TEST_MSG, &bad_sig384));

        // 1-bit message modification rejected.
        let mut bad_msg = TEST_MSG.to_vec();
        bad_msg[0] ^= 0x01;
        assert!(!rsa_verify_pkcs1v15_sha256(&pk, &bad_msg, &sig256));
        assert!(!rsa_verify_pkcs1v15_sha384(&pk, &bad_msg, &sig384));

        // Wrong signature length & signature >= n rejected.
        assert!(!rsa_verify_pkcs1v15_sha256(&pk, TEST_MSG, &sig256[..255]));
        assert!(!rsa_verify_pkcs1v15_sha256(&pk, TEST_MSG, &pk.n));

        // Malformed padding (e.g. signature = 0 or 1 produces invalid PKCS#1 block).
        let zero_sig = vec![0u8; 256];
        let mut one_sig = vec![0u8; 256];
        one_sig[255] = 1;
        assert!(!rsa_verify_pkcs1v15_sha256(&pk, TEST_MSG, &zero_sig));
        assert!(!rsa_verify_pkcs1v15_sha256(&pk, TEST_MSG, &one_sig));
    }

    #[test]
    fn rsa2048_and_rsa4096_pss_verify_and_reject_tamper_and_bad_padding() {
        let pk = rsa_parse_spki_pubkey(&hex(RSA2048_SPKI_HEX)).unwrap();
        let sig_pss256 = hex(SIG_PSS_SHA256_HEX);
        let sig_pss384 = hex(SIG_PSS_SHA384_HEX);

        assert!(rsa_verify_pss_sha256(&pk, TEST_MSG, &sig_pss256, 32));
        assert!(rsa_verify_pss_sha384(&pk, TEST_MSG, &sig_pss384, 48));

        // Wrong salt length rejected.
        assert!(!rsa_verify_pss_sha256(&pk, TEST_MSG, &sig_pss256, 20));
        assert!(!rsa_verify_pss_sha256(&pk, TEST_MSG, &sig_pss256, 31));
        assert!(!rsa_verify_pss_sha384(&pk, TEST_MSG, &sig_pss384, 32));

        // Cross-algorithm (PKCS#1 sig passed to PSS verifier, and vice versa) rejected.
        assert!(!rsa_verify_pss_sha256(
            &pk,
            TEST_MSG,
            &hex(SIG_PKCS1_SHA256_HEX),
            32
        ));
        assert!(!rsa_verify_pkcs1v15_sha256(&pk, TEST_MSG, &sig_pss256));

        // 1-bit tampered PSS signatures rejected.
        let mut bad256 = sig_pss256.clone();
        bad256[255] ^= 0x01;
        assert!(!rsa_verify_pss_sha256(&pk, TEST_MSG, &bad256, 32));

        let mut bad384 = sig_pss384.clone();
        bad384[42] ^= 0x10;
        assert!(!rsa_verify_pss_sha384(&pk, TEST_MSG, &bad384, 48));

        // Malformed padding (zero/all-0xFF) rejected.
        assert!(!rsa_verify_pss_sha256(&pk, TEST_MSG, &vec![0u8; 256], 32));
        assert!(!rsa_verify_pss_sha256(&pk, TEST_MSG, &vec![0xFFu8; 256], 32));

        // Real 4096-bit RSA-PSS SHA-256 signature exercises full 64-limb Montgomery capacity.
        let pk4096 = rsa_parse_spki_pubkey(&hex(RSA4096_PUB_HEX)).expect("parse RSA-4096");
        assert_eq!(pk4096.mod_bits, 4096);
        assert_eq!(pk4096.modulus_bytes(), 512);
        let sig4096 = hex(RSA4096_SIG_PSS_HEX);
        assert!(rsa_verify_pss_sha256(
            &pk4096,
            b"Cairn OS RSA-4096 boundary check",
            &sig4096,
            32
        ));
        let mut bad4096 = sig4096;
        bad4096[0] ^= 0x01;
        assert!(!rsa_verify_pss_sha256(
            &pk4096,
            b"Cairn OS RSA-4096 boundary check",
            &bad4096,
            32
        ));
    }
}
