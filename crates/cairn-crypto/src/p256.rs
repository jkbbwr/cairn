//! Pure `#![no_std]` NIST P-256 (`secp256r1`) ECDSA + SHA-256 signature verification.

use core::cmp::Ordering;

use crate::sha::sha256;
#[cfg(test)]
use crate::u256::u256_to_be_bytes;
use crate::u256::{u256_add_raw, u256_cmp, u256_from_be_bytes, u256_is_zero, u256_sub_raw};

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

/// Verifies an ECDSA P-256 (`secp256r1`) signature `(r, s)` over a pre-computed
/// 32-byte digest using the SEC1 uncompressed public key `public_key` (`0x04 || X || Y`).
pub fn ecdsa_p256_verify_digest(
    public_key: &[u8; 65],
    digest: &[u8; 32],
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

    let mut z = u256_from_be_bytes(digest);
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

/// Verifies an ECDSA P-256 (`secp256r1` + SHA-256) signature `(r, s)` over `message`
/// using the SEC1 uncompressed public key `public_key` (`0x04 || X || Y`).
pub fn ecdsa_p256_verify(
    public_key: &[u8; 65],
    message: &[u8],
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> bool {
    let digest = sha256(message);
    ecdsa_p256_verify_digest(public_key, &digest, r_bytes, s_bytes)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hex::hex32;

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
}
