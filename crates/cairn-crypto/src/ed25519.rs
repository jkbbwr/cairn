//! Pure `#![no_std]` Ed25519 signature generation and verification (RFC 8032).

use core::cmp::Ordering;

use crate::sha::{Sha512, sha512};
use crate::u256::{u256_cmp, u256_from_le_bytes, u256_sub_raw, u256_to_le_bytes};
use crate::x25519::Fe;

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

    #[inline]
    fn cmov(cond: u64, dst: &mut Self, src: Self) {
        Fe::cmov(cond, &mut dst.x, src.x);
        Fe::cmov(cond, &mut dst.y, src.y);
        Fe::cmov(cond, &mut dst.z, src.z);
        Fe::cmov(cond, &mut dst.t, src.t);
    }

    fn scalar_mul(self, scalar_le: &[u8; 32]) -> Self {
        let d = ed25519_d();
        let d2 = d.add(d);
        let mut acc = Self::IDENTITY;
        for bit_idx in (0..256).rev() {
            acc = acc.double();
            let sum = acc.add(self, d2);
            let bit = ((scalar_le[bit_idx / 8] >> (bit_idx % 8)) & 1) as u64;
            Self::cmov(bit, &mut acc, sum);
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
        let (diff, borrow) = u256_sub_raw(&rem, &ED25519_L);
        let do_sub = carry | (borrow ^ 1);
        let mask = 0u64.wrapping_sub(do_sub);
        for j in 0..4 {
            rem[j] ^= mask & (rem[j] ^ diff[j]);
        }
    }
    let out = u256_to_le_bytes(&rem);
    crate::zeroize_u64s(&mut rem);
    out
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
    let mut digest = sha512(seed);
    let mut s = [0u8; 32];
    s.copy_from_slice(&digest[..32]);
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    let pk = EdPoint::basepoint().scalar_mul(&s).compress();
    crate::zeroize_bytes(&mut digest);
    crate::zeroize_bytes(&mut s);
    pk
}

/// Computes an RFC 8032 deterministic Ed25519 signature over `message` using `seed`.
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let mut digest = sha512(seed);
    let mut a_bytes = [0u8; 32];
    a_bytes.copy_from_slice(&digest[..32]);
    a_bytes[0] &= 248;
    a_bytes[31] &= 127;
    a_bytes[31] |= 64;

    let pk = EdPoint::basepoint().scalar_mul(&a_bytes).compress();

    // r = SHA512(prefix || message) mod L
    let mut rh = Sha512::new();
    rh.update(&digest[32..64]);
    rh.update(message);
    let mut r_hash = rh.finalize();
    let mut r_scalar = ed25519_reduce_scalar_64(&r_hash);
    let r_bytes = EdPoint::basepoint().scalar_mul(&r_scalar).compress();

    // k = SHA512(R || pk || message) mod L
    let mut kh = Sha512::new();
    kh.update(&r_bytes);
    kh.update(&pk);
    kh.update(message);
    let k_scalar = ed25519_reduce_scalar_64(&kh.finalize());

    // S = (r + k * a) mod L
    let mut r_u = u256_from_le_bytes(&r_scalar);
    let k_u = u256_from_le_bytes(&k_scalar);
    let mut a_u = u256_from_le_bytes(&a_bytes);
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

    crate::zeroize_bytes(&mut digest);
    crate::zeroize_bytes(&mut a_bytes);
    crate::zeroize_bytes(&mut r_hash);
    crate::zeroize_bytes(&mut r_scalar);
    crate::zeroize_u64s(&mut r_u);
    crate::zeroize_u64s(&mut a_u);
    crate::zeroize_u64s(&mut prod);
    crate::zeroize_bytes(&mut prod_bytes);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);
    sig
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hex::{hex, hex32};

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
}
