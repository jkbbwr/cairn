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

/// Precomputed `d = -121665 / 121666 mod p` in 5×51-bit limbs.
const ED25519_D: Fe = Fe([
    0x34dca135978a3,
    0x1a8283b156ebd,
    0x5e7a26001c029,
    0x739c663a03cbb,
    0x52036cee2b6ff,
]);

/// Precomputed `2*d mod p` in 5×51-bit limbs.
const ED25519_2D: Fe = Fe([
    0x69b9426b2f159,
    0x35050762add7a,
    0x3cf44c0038052,
    0x6738cc7407977,
    0x2406d9dc56dff,
]);

/// Precomputed `sqrt(-1) = 2^((p - 1) / 4) mod p` in 5×51-bit limbs.
const ED25519_SQRT_M1: Fe = Fe([
    0x61b274a0ea0b0,
    0x0d5a5fc8f189d,
    0x7ef5e9cbd0c60,
    0x78595a6804c9e,
    0x2b8324804fc1d,
]);

/// Precomputed RFC 8032 extended basepoint `B = (X : Y : 1 : X*Y)`.
const ED25519_BASEPOINT: EdPoint = EdPoint {
    x: Fe([
        0x62d608f25d51a,
        0x412a4b4f6592a,
        0x75b7171a4b31d,
        0x1ff60527118fe,
        0x216936d3cd6e5,
    ]),
    y: Fe([
        0x6666666666658,
        0x4cccccccccccc,
        0x1999999999999,
        0x3333333333333,
        0x6666666666666,
    ]),
    z: Fe::ONE,
    t: Fe([
        0x68ab3a5b7dda3,
        0x00eea2a5eadbb,
        0x2af8df483c27e,
        0x332b375274732,
        0x67875f0fd78b7,
    ]),
};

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

    #[inline]
    const fn basepoint() -> Self {
        ED25519_BASEPOINT
    }

    #[inline]
    fn neg(self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let sign = (bytes[31] >> 7) & 1;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7F;
        let y = Fe::from_bytes_canonical(&y_bytes)?;

        let y2 = y.sq();
        let u = y2.sub(Fe::ONE);
        let v = ED25519_D.mul(y2).add(Fe::ONE);

        // Candidate x = u * v^3 * (u * v^7)^((p-5)/8) mod p.
        let v2 = v.sq();
        let v3 = v2.mul(v);
        let v7 = v3.sq().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow_p_minus_5_div_8());

        let vx2 = v.mul(x.sq());
        if !vx2.eq_ct(u) {
            if vx2.eq_ct(u.neg()) {
                x = x.mul(ED25519_SQRT_M1);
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
        let mut acc = Self::IDENTITY;
        for bit_idx in (0..256).rev() {
            acc = acc.double();
            let sum = acc.add(self, ED25519_2D);
            let bit = ((scalar_le[bit_idx / 8] >> (bit_idx % 8)) & 1) as u64;
            Self::cmov(bit, &mut acc, sum);
        }
        acc
    }

    /// Computes `[s]P + [k]Q` in variable time using width-5 wNAF (all inputs are public
    /// during Ed25519 signature verification — NEVER call with secret scalars).
    fn double_scalar_mul_vartime(
        s_le: &[u8; 32],
        p: Self,
        k_le: &[u8; 32],
        q: Self,
    ) -> Self {
        fn build_odd_table(base: EdPoint) -> [EdPoint; 8] {
            let p2 = base.double();
            let mut tbl = [EdPoint::IDENTITY; 8];
            tbl[0] = base; // 1*P
            for i in 1..8 {
                tbl[i] = tbl[i - 1].add(p2, ED25519_2D); // (2i+1)*P
            }
            tbl
        }

        fn to_wnaf5(scalar_le: &[u8; 32]) -> [i8; 257] {
            // Convert little-endian 256-bit scalar into signed 5-bit non-adjacent form
            // with digits in `{-15, -13, ..., -1, 0, 1, ..., 13, 15}`.
            let mut words = [0u64; 5];
            for i in 0..4 {
                words[i] = u64::from_le_bytes([
                    scalar_le[i * 8],
                    scalar_le[i * 8 + 1],
                    scalar_le[i * 8 + 2],
                    scalar_le[i * 8 + 3],
                    scalar_le[i * 8 + 4],
                    scalar_le[i * 8 + 5],
                    scalar_le[i * 8 + 6],
                    scalar_le[i * 8 + 7],
                ]);
            }
            let mut naf = [0i8; 257];
            let mut pos = 0usize;
            while pos < 257 {
                if (words[0] & 1) != 0 {
                    let mut digit = (words[0] & 31) as i8;
                    if digit >= 16 {
                        digit -= 32;
                    }
                    naf[pos] = digit;
                    if digit > 0 {
                        let d = digit as u64;
                        let (v0, mut borrow) = words[0].overflowing_sub(d);
                        words[0] = v0;
                        for w in &mut words[1..] {
                            if !borrow {
                                break;
                            }
                            let (vn, b) = w.overflowing_sub(1);
                            *w = vn;
                            borrow = b;
                        }
                    } else {
                        let d = (-digit) as u64;
                        let (v0, mut carry) = words[0].overflowing_add(d);
                        words[0] = v0;
                        for w in &mut words[1..] {
                            if !carry {
                                break;
                            }
                            let (vn, c) = w.overflowing_add(1);
                            *w = vn;
                            carry = c;
                        }
                    }
                }
                // Right shift 320-bit words by 1.
                for i in 0..4 {
                    words[i] = (words[i] >> 1) | (words[i + 1] << 63);
                }
                words[4] >>= 1;
                pos += 1;
            }
            naf
        }

        let p_tbl = build_odd_table(p);
        let q_tbl = build_odd_table(q);
        let s_naf = to_wnaf5(s_le);
        let k_naf = to_wnaf5(k_le);

        let mut top = 256usize;
        while top > 0 && s_naf[top] == 0 && k_naf[top] == 0 {
            top -= 1;
        }

        let mut acc = Self::IDENTITY;
        for i in (0..=top).rev() {
            acc = acc.double();
            let sd = s_naf[i];
            if sd > 0 {
                acc = acc.add(p_tbl[((sd - 1) >> 1) as usize], ED25519_2D);
            } else if sd < 0 {
                acc = acc.add(p_tbl[((-sd - 1) >> 1) as usize].neg(), ED25519_2D);
            }
            let kd = k_naf[i];
            if kd > 0 {
                acc = acc.add(q_tbl[((kd - 1) >> 1) as usize], ED25519_2D);
            } else if kd < 0 {
                acc = acc.add(q_tbl[((-kd - 1) >> 1) as usize].neg(), ED25519_2D);
            }
        }
        acc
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

    // Straus/wNAF verification: R' = [s]B - [k]A; canonical compressed R' must equal r_bytes
    // (simultaneously validates canonical R encoding and cofactorless [s]B == R + [k]A).
    let r_check = EdPoint::double_scalar_mul_vartime(&s_bytes, ED25519_BASEPOINT, &k, a_pt.neg());
    r_check.compress() == r_bytes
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
