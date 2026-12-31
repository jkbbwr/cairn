//! Pure `#![no_std]` X25519 Montgomery ladder over `Curve25519` (RFC 7748)
//! and radix-2^51 field arithmetic modulo `p = 2^255 - 19`.

use crate::ct_eq;

/// RFC 7748 `Curve25519` basepoint (`u = 9`).
pub const X25519_BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

const MASK51: u64 = (1u64 << 51) - 1;

/// Field element modulo `p = 2^255 - 19` in 5-limb radix-2^51 representation.
#[derive(Clone, Copy)]
pub(crate) struct Fe(pub(crate) [u64; 5]);

impl Fe {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0, 0]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0]);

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

    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Self {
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

    pub(crate) fn to_bytes(self) -> [u8; 32] {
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
    pub(crate) fn add(self, rhs: Self) -> Self {
        Self::reduce([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    pub(crate) fn sub(self, rhs: Self) -> Self {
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

    pub(crate) fn mul(self, rhs: Self) -> Self {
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

    /// Dedicated 15-product constant-time field squaring in `GF(2^255 - 19)`.
    #[inline]
    pub(crate) fn sq(self) -> Self {
        let a = self.0;
        let a0 = a[0] as u128;
        let a1 = a[1] as u128;
        let a2 = a[2] as u128;
        let a3 = a[3] as u128;
        let a4 = a[4] as u128;

        let a0_2 = a0 * 2;
        let a1_2 = a1 * 2;
        let a1_38 = a1 * 38;
        let a2_38 = a2 * 38;
        let a3_19 = a3 * 19;
        let a3_38 = a3 * 38;
        let a4_19 = a4 * 19;

        let mut t0 = a0 * a0 + a1_38 * a4 + a2_38 * a3;
        let mut t1 = a0_2 * a1 + a2_38 * a4 + a3_19 * a3;
        let mut t2 = a0_2 * a2 + a1 * a1 + a3_38 * a4;
        let mut t3 = a0_2 * a3 + a1_2 * a2 + a4_19 * a4;
        let mut t4 = a0_2 * a4 + a1_2 * a3 + a2 * a2;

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
    pub(crate) fn invert(self) -> Self {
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
    pub(crate) fn pow_p_minus_5_div_8(self) -> Self {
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
    pub(crate) fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    pub(crate) fn is_zero(self) -> bool {
        self.to_bytes().iter().all(|&b| b == 0)
    }

    #[inline]
    pub(crate) fn eq_ct(self, rhs: Self) -> bool {
        ct_eq(&self.to_bytes(), &rhs.to_bytes())
    }

    /// Parses a canonical field element `< p = 2^255 - 19` (bit 255 must be 0).
    pub(crate) fn from_bytes_canonical(bytes: &[u8; 32]) -> Option<Self> {
        if (bytes[31] & 0x80) != 0 {
            return None;
        }
        if bytes[31] == 0x7F && bytes[1..31].iter().all(|&b| b == 0xFF) && bytes[0] >= 0xED {
            return None;
        }
        Some(Self::from_bytes(bytes))
    }

    #[inline]
    pub(crate) fn cmov(cond: u64, dst: &mut Self, src: Self) {
        let mask = 0u64.wrapping_sub(cond & 1);
        for i in 0..5 {
            dst.0[i] ^= mask & (dst.0[i] ^ src.0[i]);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hex::hex32;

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
}
