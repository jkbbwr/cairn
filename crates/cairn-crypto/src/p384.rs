//! Pure `#![no_std]` NIST P-384 (`secp384r1`) ECDSA signature verification.

use core::cmp::Ordering;

use crate::sha::sha384;

/// NIST P-384 field prime `p = 2^384 - 2^128 - 2^96 + 2^32 - 1`.
const P384_P: [u64; 6] = [
    0x0000_0000_ffff_ffff,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// NIST P-384 subgroup order `n`.
const P384_N: [u64; 6] = [
    0xecec_196a_ccc5_2973,
    0x581a_0db2_48b0_a77a,
    0xc763_4d81_f437_2ddf,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// NIST P-384 curve parameter `b` (`y^2 = x^3 - 3x + b mod p`).
const P384_B: [u64; 6] = [
    0x2a85_c8ed_d3ec_2aef,
    0xc656_398d_8a2e_d19d,
    0x0314_088f_5013_875a,
    0x181d_9c6e_fe81_4112,
    0x988e_056b_e3f8_2d19,
    0xb331_2fa7_e23e_e7e4,
];

/// NIST P-384 generator `G.x`.
const P384_GX: [u64; 6] = [
    0x3a54_5e38_7276_0ab7,
    0x5502_f25d_bf55_296c,
    0x59f7_41e0_8254_2a38,
    0x6e1d_3b62_8ba7_9b98,
    0x8eb1_c71e_f320_ad74,
    0xaa87_ca22_be8b_0537,
];

/// NIST P-384 generator `G.y`.
const P384_GY: [u64; 6] = [
    0x7a43_1d7c_90ea_0e5f,
    0x0a60_b1ce_1d7e_819d,
    0xe9da_3113_b5f0_b8c0,
    0xf8f4_1dbd_289a_147c,
    0x5d9e_98bf_9292_dc29,
    0x3617_de4a_9626_2c6f,
];

// ============================================================================
// 384-bit Unsigned Integer Helpers (`[u64; 6]`, little-endian limbs)
// ============================================================================

#[inline]
const fn u384_cmp(a: &[u64; 6], b: &[u64; 6]) -> Ordering {
    let mut i = 6;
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
const fn u384_is_zero(a: &[u64; 6]) -> bool {
    (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) == 0
}

#[inline]
const fn u384_add_raw(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], u64) {
    let mut out = [0u64; 6];
    let mut carry = 0u128;
    let mut i = 0;
    while i < 6 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    (out, carry as u64)
}

#[inline]
const fn u384_sub_raw(a: &[u64; 6], b: &[u64; 6]) -> ([u64; 6], u64) {
    let mut out = [0u64; 6];
    let mut borrow = 0u64;
    let mut i = 0;
    while i < 6 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 as u64) + (b2 as u64);
        i += 1;
    }
    (out, borrow)
}

#[inline]
const fn u384_from_be_bytes(b: &[u8; 48]) -> [u64; 6] {
    [
        u64::from_be_bytes([b[40], b[41], b[42], b[43], b[44], b[45], b[46], b[47]]),
        u64::from_be_bytes([b[32], b[33], b[34], b[35], b[36], b[37], b[38], b[39]]),
        u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
    ]
}

#[cfg(test)]
#[inline]
fn u384_to_be_bytes(a: &[u64; 6]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[0..8].copy_from_slice(&a[5].to_be_bytes());
    out[8..16].copy_from_slice(&a[4].to_be_bytes());
    out[16..24].copy_from_slice(&a[3].to_be_bytes());
    out[24..32].copy_from_slice(&a[2].to_be_bytes());
    out[32..40].copy_from_slice(&a[1].to_be_bytes());
    out[40..48].copy_from_slice(&a[0].to_be_bytes());
    out
}

// ============================================================================
// 384-bit Montgomery Modular Arithmetic (CIOS)
// ============================================================================

struct MontCtx384 {
    m: [u64; 6],
    m0_inv: u64,
    r2: [u64; 6],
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

const fn mont_add_mod(a: &[u64; 6], b: &[u64; 6], m: &[u64; 6]) -> [u64; 6] {
    let (sum, carry) = u384_add_raw(a, b);
    if carry != 0 || !matches!(u384_cmp(&sum, m), Ordering::Less) {
        u384_sub_raw(&sum, m).0
    } else {
        sum
    }
}

const fn mont_sub_mod(a: &[u64; 6], b: &[u64; 6], m: &[u64; 6]) -> [u64; 6] {
    let (diff, borrow) = u384_sub_raw(a, b);
    if borrow != 0 {
        u384_add_raw(&diff, m).0
    } else {
        diff
    }
}

const fn mont_r2(m: [u64; 6]) -> [u64; 6] {
    let mut acc = [1u64, 0, 0, 0, 0, 0];
    let mut i = 0;
    while i < 768 {
        acc = mont_add_mod(&acc, &acc, &m);
        i += 1;
    }
    acc
}

const P384_FP: MontCtx384 = MontCtx384 {
    m: P384_P,
    m0_inv: mont_m0_inv(P384_P[0]),
    r2: mont_r2(P384_P),
};

const P384_FN: MontCtx384 = MontCtx384 {
    m: P384_N,
    m0_inv: mont_m0_inv(P384_N[0]),
    r2: mont_r2(P384_N),
};

impl MontCtx384 {
    #[inline]
    fn mul(&self, a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
        let mut t = [0u64; 7];
        for i in 0..6 {
            let ai = a[i] as u128;
            let mut carry = 0u128;
            for j in 0..6 {
                let prod = (t[j] as u128) + ai * (b[j] as u128) + carry;
                t[j] = prod as u64;
                carry = prod >> 64;
            }
            let sum = (t[6] as u128) + carry;
            t[6] = sum as u64;
            let overflow = (sum >> 64) as u64;

            let u = t[0].wrapping_mul(self.m0_inv) as u128;
            let mut carry = ((t[0] as u128) + u * (self.m[0] as u128)) >> 64;
            for j in 1..6 {
                let prod = (t[j] as u128) + u * (self.m[j] as u128) + carry;
                t[j - 1] = prod as u64;
                carry = prod >> 64;
            }
            let sum = (t[6] as u128) + carry;
            t[5] = sum as u64;
            t[6] = overflow + (sum >> 64) as u64;
        }
        let res = [t[0], t[1], t[2], t[3], t[4], t[5]];
        if t[6] != 0 || u384_cmp(&res, &self.m) != Ordering::Less {
            u384_sub_raw(&res, &self.m).0
        } else {
            res
        }
    }

    #[inline]
    fn to_mont(&self, a: &[u64; 6]) -> [u64; 6] {
        self.mul(a, &self.r2)
    }

    #[inline]
    fn from_mont(&self, a: &[u64; 6]) -> [u64; 6] {
        self.mul(a, &[1, 0, 0, 0, 0, 0])
    }

    #[inline]
    fn add(&self, a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
        mont_add_mod(a, b, &self.m)
    }

    #[inline]
    fn sub(&self, a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
        mont_sub_mod(a, b, &self.m)
    }

    #[inline]
    fn sq(&self, a: &[u64; 6]) -> [u64; 6] {
        self.mul(a, a)
    }

    fn pow_mont(&self, base_mont: &[u64; 6], exp: &[u64; 6]) -> [u64; 6] {
        let mut res = self.to_mont(&[1, 0, 0, 0, 0, 0]);
        for bit_idx in (0..384).rev() {
            res = self.sq(&res);
            if ((exp[bit_idx / 64] >> (bit_idx % 64)) & 1) == 1 {
                res = self.mul(&res, base_mont);
            }
        }
        res
    }

    /// Computes `a^(m - 2) mod m` for prime `m` (Montgomery input & output).
    fn inv_mont(&self, a_mont: &[u64; 6]) -> [u64; 6] {
        let (m_minus_2, _) = u384_sub_raw(&self.m, &[2, 0, 0, 0, 0, 0]);
        self.pow_mont(a_mont, &m_minus_2)
    }
}

// ============================================================================
// Jacobian Projective Point Arithmetic on NIST P-384 (a = -3)
// ============================================================================

/// Jacobian projective point `(X, Y, Z)` on NIST P-384 (coordinates in Montgomery form).
#[derive(Clone, Copy)]
struct P384Point {
    x: [u64; 6],
    y: [u64; 6],
    z: [u64; 6],
}

impl P384Point {
    const INFINITY: Self = Self {
        x: [0; 6],
        y: [0; 6],
        z: [0; 6],
    };

    #[inline]
    fn is_inf(&self) -> bool {
        u384_is_zero(&self.z)
    }

    fn from_affine_raw(x: [u64; 6], y: [u64; 6]) -> Self {
        Self {
            x: P384_FP.to_mont(&x),
            y: P384_FP.to_mont(&y),
            z: P384_FP.to_mont(&[1, 0, 0, 0, 0, 0]),
        }
    }

    fn generator() -> Self {
        Self::from_affine_raw(P384_GX, P384_GY)
    }

    fn double(self) -> Self {
        if self.is_inf() || u384_is_zero(&self.y) {
            return Self::INFINITY;
        }
        let fp = &P384_FP;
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
        let fp = &P384_FP;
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

    /// Simultaneous double scalar multiplication `u1 * P + u2 * Q` via Shamir's trick.
    fn lincomb(p: Self, u1: &[u64; 6], q: Self, u2: &[u64; 6]) -> Self {
        let pq = p.add(q);
        let mut acc = Self::INFINITY;
        for bit_idx in (0..384).rev() {
            acc = acc.double();
            let b1 = ((u1[bit_idx / 64] >> (bit_idx % 64)) & 1) as u8;
            let b2 = ((u2[bit_idx / 64] >> (bit_idx % 64)) & 1) as u8;
            match (b1, b2) {
                (1, 0) => acc = acc.add(p),
                (0, 1) => acc = acc.add(q),
                (1, 1) => acc = acc.add(pq),
                _ => {}
            }
        }
        acc
    }

    #[cfg(test)]
    fn scalar_mul(self, scalar: &[u64; 6]) -> Self {
        let mut acc = Self::INFINITY;
        for bit_idx in (0..384).rev() {
            acc = acc.double();
            if ((scalar[bit_idx / 64] >> (bit_idx % 64)) & 1) == 1 {
                acc = acc.add(self);
            }
        }
        acc
    }

    fn to_affine_x_raw(self) -> Option<[u64; 6]> {
        if self.is_inf() {
            return None;
        }
        let fp = &P384_FP;
        let zinv = fp.inv_mont(&self.z);
        let zinv2 = fp.sq(&zinv);
        let x_mont = fp.mul(&self.x, &zinv2);
        Some(fp.from_mont(&x_mont))
    }

    #[cfg(test)]
    fn to_uncompressed_bytes(self) -> Option<[u8; 97]> {
        if self.is_inf() {
            return None;
        }
        let fp = &P384_FP;
        let zinv = fp.inv_mont(&self.z);
        let zinv2 = fp.sq(&zinv);
        let zinv3 = fp.mul(&zinv2, &zinv);
        let x = fp.from_mont(&fp.mul(&self.x, &zinv2));
        let y = fp.from_mont(&fp.mul(&self.y, &zinv3));
        let mut out = [0u8; 97];
        out[0] = 0x04;
        out[1..49].copy_from_slice(&u384_to_be_bytes(&x));
        out[49..97].copy_from_slice(&u384_to_be_bytes(&y));
        Some(out)
    }
}

fn p384_parse_uncompressed(pk: &[u8; 97]) -> Option<P384Point> {
    if pk[0] != 0x04 {
        return None;
    }
    let mut xb = [0u8; 48];
    let mut yb = [0u8; 48];
    xb.copy_from_slice(&pk[1..49]);
    yb.copy_from_slice(&pk[49..97]);
    let x = u384_from_be_bytes(&xb);
    let y = u384_from_be_bytes(&yb);

    if u384_cmp(&x, &P384_P) != Ordering::Less || u384_cmp(&y, &P384_P) != Ordering::Less {
        return None;
    }

    let fp = &P384_FP;
    let xm = fp.to_mont(&x);
    let ym = fp.to_mont(&y);
    let bm = fp.to_mont(&P384_B);
    let lhs = fp.sq(&ym);
    let x3 = fp.mul(&fp.sq(&xm), &xm);
    let x3_m3x = fp.sub(&x3, &fp.add(&fp.add(&xm, &xm), &xm));
    let rhs = fp.add(&x3_m3x, &bm);
    if lhs != rhs {
        return None;
    }

    Some(P384Point::from_affine_raw(x, y))
}

fn be_slice_to_48(slice: &[u8]) -> Option<[u8; 48]> {
    if slice.is_empty() {
        return None;
    }
    let mut start = 0;
    while start < slice.len() && slice[start] == 0 {
        start += 1;
    }
    let trimmed = &slice[start..];
    if trimmed.is_empty() || trimmed.len() > 48 {
        return None;
    }
    let mut out = [0u8; 48];
    out[48 - trimmed.len()..].copy_from_slice(trimmed);
    Some(out)
}

/// Verifies an ECDSA P-384 (`secp384r1`) signature `(r, s)` over a pre-computed
/// 48-byte `digest` using the SEC1 uncompressed public key `pubkey_uncompressed`
/// (`0x04 || X(48) || Y(48)`).
pub fn ecdsa_p384_verify(
    pubkey_uncompressed: &[u8; 97],
    digest: &[u8; 48],
    r: &[u8; 48],
    s: &[u8; 48],
) -> bool {
    let Some(q_pt) = p384_parse_uncompressed(pubkey_uncompressed) else {
        return false;
    };

    let r_val = u384_from_be_bytes(r);
    let s_val = u384_from_be_bytes(s);
    if u384_is_zero(&r_val)
        || u384_is_zero(&s_val)
        || u384_cmp(&r_val, &P384_N) != Ordering::Less
        || u384_cmp(&s_val, &P384_N) != Ordering::Less
    {
        return false;
    }

    let mut z = u384_from_be_bytes(digest);
    if u384_cmp(&z, &P384_N) != Ordering::Less {
        z = u384_sub_raw(&z, &P384_N).0;
    }

    let fn_ctx = &P384_FN;
    let w_mont = fn_ctx.inv_mont(&fn_ctx.to_mont(&s_val));
    let u1 = fn_ctx.from_mont(&fn_ctx.mul(&fn_ctx.to_mont(&z), &w_mont));
    let u2 = fn_ctx.from_mont(&fn_ctx.mul(&fn_ctx.to_mont(&r_val), &w_mont));

    let r_pt = P384Point::lincomb(P384Point::generator(), &u1, q_pt, &u2);
    let Some(mut rx) = r_pt.to_affine_x_raw() else {
        return false;
    };
    if u384_cmp(&rx, &P384_N) != Ordering::Less {
        rx = u384_sub_raw(&rx, &P384_N).0;
    }
    rx == r_val
}

/// Convenience wrapper for [`ecdsa_p384_verify`] accepting arbitrary-length big-endian
/// `r` and `s` integer byte slices (for example decoded directly from ASN.1 DER).
pub fn ecdsa_p384_verify_slices(
    pubkey_uncompressed: &[u8; 97],
    digest: &[u8; 48],
    r: &[u8],
    s: &[u8],
) -> bool {
    let Some(r48) = be_slice_to_48(r) else {
        return false;
    };
    let Some(s48) = be_slice_to_48(s) else {
        return false;
    };
    ecdsa_p384_verify(pubkey_uncompressed, digest, &r48, &s48)
}

/// Convenience helper that hashes `message` with SHA-384 and verifies `(r, s)` with P-384.
pub fn ecdsa_p384_verify_message(
    pubkey_uncompressed: &[u8; 97],
    message: &[u8],
    r: &[u8; 48],
    s: &[u8; 48],
) -> bool {
    let digest = sha384(message);
    ecdsa_p384_verify(pubkey_uncompressed, &digest, r, s)
}

#[cfg(test)]
pub(crate) fn ecdsa_p384_public_key(priv_bytes: &[u8; 48]) -> [u8; 97] {
    let d = u384_from_be_bytes(priv_bytes);
    P384Point::generator()
        .scalar_mul(&d)
        .to_uncompressed_bytes()
        .expect("valid P-384 private scalar")
}

#[cfg(test)]
pub(crate) fn ecdsa_p384_sign_with_k(
    priv_bytes: &[u8; 48],
    k_bytes: &[u8; 48],
    digest: &[u8; 48],
) -> ([u8; 48], [u8; 48]) {
    let d = u384_from_be_bytes(priv_bytes);
    let k = u384_from_be_bytes(k_bytes);
    let mut r = P384Point::generator()
        .scalar_mul(&k)
        .to_affine_x_raw()
        .expect("valid k");
    if u384_cmp(&r, &P384_N) != Ordering::Less {
        r = u384_sub_raw(&r, &P384_N).0;
    }
    let mut z = u384_from_be_bytes(digest);
    if u384_cmp(&z, &P384_N) != Ordering::Less {
        z = u384_sub_raw(&z, &P384_N).0;
    }
    let fn_ctx = &P384_FN;
    let k_inv = fn_ctx.inv_mont(&fn_ctx.to_mont(&k));
    let rd = fn_ctx.mul(&fn_ctx.to_mont(&r), &fn_ctx.to_mont(&d));
    let z_plus_rd = fn_ctx.add(&fn_ctx.to_mont(&z), &rd);
    let s = fn_ctx.from_mont(&fn_ctx.mul(&k_inv, &z_plus_rd));
    (u384_to_be_bytes(&r), u384_to_be_bytes(&s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hex::hex48;

    #[test]
    fn ecdsa_p384_rfc6979_vector() {
        // RFC 6979 Appendix A.2.6 ECDSA P-384 SHA-384 test vector ("sample").
        let priv_d = hex48(
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba\
             9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
        );
        let k = hex48(
            "94ed910d1a099dad3254e9242ae85abde4ba15168eaf0ca8\
             7a555fd56d10fbca2907e3e83ba95368623b8c4686915cf9",
        );
        let expected_qx = hex48(
            "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e\
             06aae5286b300c64def8f0ea9055866064a254515480bc13",
        );
        let expected_qy = hex48(
            "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9\
             f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
        );
        let expected_r = hex48(
            "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa7\
             3d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46",
        );
        let expected_s = hex48(
            "99ef4aeb15f178cea1fe40db2603138f130e740a19624526\
             203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8",
        );

        let pub_key = ecdsa_p384_public_key(&priv_d);
        assert_eq!(pub_key[0], 0x04);
        assert_eq!(&pub_key[1..49], &expected_qx);
        assert_eq!(&pub_key[49..97], &expected_qy);

        let digest = sha384(b"sample");
        let (r, s) = ecdsa_p384_sign_with_k(&priv_d, &k, &digest);
        assert_eq!(r, expected_r);
        assert_eq!(s, expected_s);

        assert!(ecdsa_p384_verify(&pub_key, &digest, &r, &s));
        assert!(ecdsa_p384_verify_message(&pub_key, b"sample", &r, &s));

        // Slice wrapper with leading 0x00 DER padding byte.
        let mut r_padded = [0u8; 49];
        r_padded[1..].copy_from_slice(&r);
        assert!(ecdsa_p384_verify_slices(&pub_key, &digest, &r_padded, &s));

        // Reject wrong message, tampered r/s, zero r/s, r/s >= n, and off-curve pubkey.
        let bad_digest = sha384(b"tampered");
        assert!(!ecdsa_p384_verify(&pub_key, &bad_digest, &r, &s));

        let mut bad_s = s;
        bad_s[47] ^= 0x01;
        assert!(!ecdsa_p384_verify(&pub_key, &digest, &r, &bad_s));

        assert!(!ecdsa_p384_verify(&pub_key, &digest, &[0u8; 48], &s));
        assert!(!ecdsa_p384_verify(&pub_key, &digest, &r, &[0u8; 48]));
        assert!(!ecdsa_p384_verify(&pub_key, &digest, &u384_to_be_bytes(&P384_N), &s));

        let mut off_curve = pub_key;
        off_curve[96] ^= 0x01;
        assert!(!ecdsa_p384_verify(&off_curve, &digest, &r, &s));
    }
}
