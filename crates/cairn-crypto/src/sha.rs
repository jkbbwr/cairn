//! Pure `#![no_std]` SHA-256, SHA-384, SHA-512 (FIPS 180-4), HMAC-SHA256/384 (RFC 2104),
//! and HKDF-SHA256/384 (RFC 5869).

use alloc::vec::Vec;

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

    fn compress_sw(state: &mut [u32; 8], block: &[u8; 64]) {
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

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "sha2")]
    unsafe fn compress_blocks_hw(state: &mut [u32; 8], data: &[u8]) {
        use core::arch::aarch64::{
            vaddq_u32, vld1q_u8, vld1q_u32, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
            vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
        };

        macro_rules! load_msg {
            ($ptr:expr) => {{
                let raw = unsafe { vld1q_u8($ptr) };
                #[cfg(target_endian = "little")]
                {
                    vreinterpretq_u32_u8(vrev32q_u8(raw))
                }
                #[cfg(target_endian = "big")]
                {
                    vreinterpretq_u32_u8(raw)
                }
            }};
        }

        let k_ptr = SHA256_K.as_ptr();
        let mut abcd = unsafe { vld1q_u32(state.as_ptr()) };
        let mut efgh = unsafe { vld1q_u32(state.as_ptr().add(4)) };

        for chunk in data.chunks_exact(64) {
            let abcd_save = abcd;
            let efgh_save = efgh;

            let p = chunk.as_ptr();
            let mut s0 = load_msg!(p);
            let mut s1 = load_msg!(p.add(16));
            let mut s2 = load_msg!(p.add(32));
            let mut s3 = load_msg!(p.add(48));

            macro_rules! rounds4 {
                ($msg:expr, $k_idx:expr) => {{
                    let wk = vaddq_u32($msg, unsafe { vld1q_u32(k_ptr.add($k_idx)) });
                    let tmp = abcd;
                    abcd = vsha256hq_u32(abcd, efgh, wk);
                    efgh = vsha256h2q_u32(efgh, tmp, wk);
                }};
            }

            // Rounds 0..15
            rounds4!(s0, 0);
            s0 = vsha256su0q_u32(s0, s1);
            rounds4!(s1, 4);
            s0 = vsha256su1q_u32(s0, s2, s3);
            s1 = vsha256su0q_u32(s1, s2);
            rounds4!(s2, 8);
            s1 = vsha256su1q_u32(s1, s3, s0);
            s2 = vsha256su0q_u32(s2, s3);
            rounds4!(s3, 12);
            s2 = vsha256su1q_u32(s2, s0, s1);
            s3 = vsha256su0q_u32(s3, s0);

            // Rounds 16..31
            rounds4!(s0, 16);
            s3 = vsha256su1q_u32(s3, s1, s2);
            s0 = vsha256su0q_u32(s0, s1);
            rounds4!(s1, 20);
            s0 = vsha256su1q_u32(s0, s2, s3);
            s1 = vsha256su0q_u32(s1, s2);
            rounds4!(s2, 24);
            s1 = vsha256su1q_u32(s1, s3, s0);
            s2 = vsha256su0q_u32(s2, s3);
            rounds4!(s3, 28);
            s2 = vsha256su1q_u32(s2, s0, s1);
            s3 = vsha256su0q_u32(s3, s0);

            // Rounds 32..47
            rounds4!(s0, 32);
            s3 = vsha256su1q_u32(s3, s1, s2);
            s0 = vsha256su0q_u32(s0, s1);
            rounds4!(s1, 36);
            s0 = vsha256su1q_u32(s0, s2, s3);
            s1 = vsha256su0q_u32(s1, s2);
            rounds4!(s2, 40);
            s1 = vsha256su1q_u32(s1, s3, s0);
            s2 = vsha256su0q_u32(s2, s3);
            rounds4!(s3, 44);
            s2 = vsha256su1q_u32(s2, s0, s1);
            s3 = vsha256su0q_u32(s3, s0);

            // Rounds 48..63
            rounds4!(s0, 48);
            s3 = vsha256su1q_u32(s3, s1, s2);
            rounds4!(s1, 52);
            rounds4!(s2, 56);
            rounds4!(s3, 60);

            abcd = vaddq_u32(abcd, abcd_save);
            efgh = vaddq_u32(efgh, efgh_save);
        }

        unsafe {
            vst1q_u32(state.as_mut_ptr(), abcd);
            vst1q_u32(state.as_mut_ptr().add(4), efgh);
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "sha,sse4.1")]
    unsafe fn compress_blocks_hw(state: &mut [u32; 8], data: &[u8]) {
        use core::arch::x86_64::{
            __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_extract_epi32, _mm_loadu_si128,
            _mm_set_epi32, _mm_set_epi64x, _mm_sha256msg1_epu32, _mm_sha256msg2_epu32,
            _mm_sha256rnds2_epu32, _mm_shuffle_epi8, _mm_shuffle_epi32,
        };

        let shuf_mask = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
        let k_ptr = SHA256_K.as_ptr();

        // state0 = [A, B, E, F] (MSB -> LSB), state1 = [C, D, G, H] (MSB -> LSB)
        let mut state0 = _mm_set_epi32(
            state[0] as i32,
            state[1] as i32,
            state[4] as i32,
            state[5] as i32,
        );
        let mut state1 = _mm_set_epi32(
            state[2] as i32,
            state[3] as i32,
            state[6] as i32,
            state[7] as i32,
        );

        for chunk in data.chunks_exact(64) {
            let abef_save = state0;
            let cdgh_save = state1;

            let p = chunk.as_ptr();
            let mut m0 = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(p as *const __m128i) }, shuf_mask);
            let mut m1 = _mm_shuffle_epi8(
                unsafe { _mm_loadu_si128(p.add(16) as *const __m128i) },
                shuf_mask,
            );
            let mut m2 = _mm_shuffle_epi8(
                unsafe { _mm_loadu_si128(p.add(32) as *const __m128i) },
                shuf_mask,
            );
            let mut m3 = _mm_shuffle_epi8(
                unsafe { _mm_loadu_si128(p.add(48) as *const __m128i) },
                shuf_mask,
            );

            macro_rules! rounds4 {
                ($msg:expr, $k_idx:expr) => {{
                    let wk = _mm_add_epi32($msg, unsafe {
                        _mm_loadu_si128(k_ptr.add($k_idx) as *const __m128i)
                    });
                    state1 = _mm_sha256rnds2_epu32(state1, state0, wk);
                    let wk_hi = _mm_shuffle_epi32::<0x0E>(wk);
                    state0 = _mm_sha256rnds2_epu32(state0, state1, wk_hi);
                }};
            }

            macro_rules! msg_update {
                ($a:ident, $b:ident, $c:ident, $d:ident) => {{
                    $a = _mm_sha256msg1_epu32($a, $b);
                    $a = _mm_add_epi32($a, _mm_alignr_epi8::<4>($d, $c));
                    $a = _mm_sha256msg2_epu32($a, $d);
                }};
            }

            // Rounds 0..15
            rounds4!(m0, 0);
            rounds4!(m1, 4);
            msg_update!(m0, m1, m2, m3);
            rounds4!(m2, 8);
            msg_update!(m1, m2, m3, m0);
            rounds4!(m3, 12);
            msg_update!(m2, m3, m0, m1);

            // Rounds 16..31
            rounds4!(m0, 16);
            msg_update!(m3, m0, m1, m2);
            rounds4!(m1, 20);
            msg_update!(m0, m1, m2, m3);
            rounds4!(m2, 24);
            msg_update!(m1, m2, m3, m0);
            rounds4!(m3, 28);
            msg_update!(m2, m3, m0, m1);

            // Rounds 32..47
            rounds4!(m0, 32);
            msg_update!(m3, m0, m1, m2);
            rounds4!(m1, 36);
            msg_update!(m0, m1, m2, m3);
            rounds4!(m2, 40);
            msg_update!(m1, m2, m3, m0);
            rounds4!(m3, 44);
            msg_update!(m2, m3, m0, m1);

            // Rounds 48..63
            rounds4!(m0, 48);
            msg_update!(m3, m0, m1, m2);
            rounds4!(m1, 52);
            rounds4!(m2, 56);
            rounds4!(m3, 60);

            state0 = _mm_add_epi32(state0, abef_save);
            state1 = _mm_add_epi32(state1, cdgh_save);
        }

        state[0] = _mm_extract_epi32::<3>(state0) as u32;
        state[1] = _mm_extract_epi32::<2>(state0) as u32;
        state[2] = _mm_extract_epi32::<3>(state1) as u32;
        state[3] = _mm_extract_epi32::<2>(state1) as u32;
        state[4] = _mm_extract_epi32::<1>(state0) as u32;
        state[5] = _mm_extract_epi32::<0>(state0) as u32;
        state[6] = _mm_extract_epi32::<1>(state1) as u32;
        state[7] = _mm_extract_epi32::<0>(state1) as u32;
    }

    #[inline]
    fn compress_blocks(state: &mut [u32; 8], data: &[u8]) {
        #[cfg(target_arch = "aarch64")]
        if (crate::hwcap() & cairn_abi::hwcap::AARCH64_SHA2) != 0 {
            unsafe {
                Self::compress_blocks_hw(state, data);
            }
            return;
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if (crate::hwcap() & cairn_abi::hwcap::X86_SHA) != 0 {
            unsafe {
                Self::compress_blocks_hw(state, data);
            }
            return;
        }
        for chunk in data.chunks_exact(64) {
            let block: &[u8; 64] = chunk.try_into().unwrap();
            Self::compress_sw(state, block);
        }
    }

    #[inline]
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        Self::compress_blocks(state, block);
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

        let full_len = data.len() & !63;
        if full_len > 0 {
            Self::compress_blocks(&mut self.state, &data[..full_len]);
            data = &data[full_len..];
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
// HMAC-SHA256 & HKDF-SHA256 (RFC 2104, RFC 5869)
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
    const fn new_with_iv(state: [u64; 8]) -> Self {
        Self {
            state,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub const fn new() -> Self {
        Self::new_with_iv(SHA512_IV)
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
// SHA-384, HMAC-SHA384 & HKDF-SHA384 (FIPS 180-4, RFC 2104, RFC 5869)
// ============================================================================

const SHA384_IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

/// Incremental FIPS 180-4 SHA-384 hasher (cloneable for TLS 1.3 transcript snapshots).
///
/// Reuses SHA-512's 128-byte block compression function with FIPS 180-4 §5.3.4 IVs
/// and truncates the finalized state to 48 bytes.
#[derive(Clone)]
pub struct Sha384 {
    inner: Sha512,
}

impl Default for Sha384 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha384 {
    /// Creates a fresh SHA-384 hasher initialized to the FIPS 180-4 IV.
    pub const fn new() -> Self {
        Self {
            inner: Sha512::new_with_iv(SHA384_IV),
        }
    }

    /// Feeds `data` into the SHA-384 hash state.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalizes the hash and returns the 48-byte digest.
    pub fn finalize(self) -> [u8; 48] {
        let full = self.inner.finalize();
        let mut out = [0u8; 48];
        out.copy_from_slice(&full[..48]);
        out
    }
}

/// Computes the one-shot SHA-384 digest of `data`.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(data);
    h.finalize()
}

/// Computes `HMAC-SHA384(key, data)` (RFC 2104, 128-byte block size).
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let mut k_block = [0u8; 128];
    if key.len() > 128 {
        let hashed = sha384(key);
        k_block[..48].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5Cu8; 128];
    for i in 0..128 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha384::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha384::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Computes `HKDF-Extract(salt, ikm)` with SHA-384 (RFC 5869 §2.2).
pub fn hkdf_extract_sha384(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
    if salt.is_empty() {
        hmac_sha384(&[0u8; 48], ikm)
    } else {
        hmac_sha384(salt, ikm)
    }
}

/// Computes `HKDF-Expand(prk, info, out.len())` with SHA-384 (RFC 5869 §2.3).
pub fn hkdf_expand_sha384(prk: &[u8; 48], info: &[u8], out: &mut [u8]) {
    let mut t_prev: [u8; 48] = [0u8; 48];
    let mut t_len = 0usize;
    let mut written = 0usize;
    let mut counter = 1u8;

    while written < out.len() {
        let mut msg = Vec::with_capacity(t_len + info.len() + 1);
        msg.extend_from_slice(&t_prev[..t_len]);
        msg.extend_from_slice(info);
        msg.push(counter);

        t_prev = hmac_sha384(prk, &msg);
        t_len = 48;

        let take = (out.len() - written).min(48);
        out[written..written + take].copy_from_slice(&t_prev[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hex::{hex, hex32};

    #[test]
    fn sha256_nist_vectors() {
        let _guard = crate::HWCAP_TEST_LOCK.lock().unwrap();
        let prev = crate::hwcap();
        let host = crate::detect_host_hwcap();

        for mask in [0u64, host] {
            crate::set_hwcap(mask);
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
        crate::set_hwcap(prev);
    }

    #[test]
    fn sha256_hw_matches_sw_across_payload_sizes() {
        let _guard = crate::HWCAP_TEST_LOCK.lock().unwrap();
        let prev = crate::hwcap();
        let host = crate::detect_host_hwcap();

        #[cfg(target_arch = "aarch64")]
        assert_ne!(
            host & cairn_abi::hwcap::AARCH64_SHA2,
            0,
            "expected AArch64 SHA2 crypto extension on host"
        );

        let lengths = [0usize, 1, 3, 55, 56, 63, 64, 65, 127, 128, 129, 1000, 65536];
        for len in lengths {
            let mut data = Vec::with_capacity(len);
            for i in 0..len {
                data.push(((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8);
            }

            crate::set_hwcap(0);
            let sw_oneshot = sha256(&data);

            crate::set_hwcap(host);
            let hw_oneshot = sha256(&data);
            assert_eq!(hw_oneshot, sw_oneshot, "SHA-256 mismatch for len={len}");

            // Also test incremental streaming with odd chunk sizes.
            let mut h = Sha256::new();
            let mut pos = 0;
            let mut step = 13usize;
            while pos < data.len() {
                let end = (pos + step).min(data.len());
                h.update(&data[pos..end]);
                pos = end;
                step = (step * 7) % 199 + 1;
            }
            assert_eq!(
                h.finalize(),
                sw_oneshot,
                "SHA-256 streaming mismatch for len={len}"
            );
        }

        crate::set_hwcap(prev);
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
    fn sha384_fips180_4_vectors() {
        assert_eq!(
            sha384(b"").as_slice(),
            hex(
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be0743\
                 4c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
            )
            .as_slice()
        );
        assert_eq!(
            sha384(b"abc").as_slice(),
            hex(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163\
                 1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
            )
            .as_slice()
        );
        assert_eq!(
            sha384(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu").as_slice(),
            hex(
                "09330c33f71147e83d192fc782cd1b4753111b173b3b05d2\
                 2fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
            )
            .as_slice()
        );

        // Streaming update matches one-shot.
        let mut h = Sha384::new();
        h.update(b"ab");
        h.update(b"c");
        assert_eq!(h.finalize(), sha384(b"abc"));
    }

    #[test]
    fn hmac_and_hkdf_sha384_rfc_vectors() {
        // RFC 4231 Test Case 1
        assert_eq!(
            hmac_sha384(&[0x0bu8; 20], b"Hi There").as_slice(),
            hex(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec6\
                 82aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
            )
            .as_slice()
        );
        // RFC 4231 Test Case 2
        assert_eq!(
            hmac_sha384(b"Jefe", b"what do ya want for nothing?").as_slice(),
            hex(
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47\
                 e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
            )
            .as_slice()
        );
        // RFC 4231 Test Case 6: 131-byte key (> 128-byte SHA-384 block size)
        assert_eq!(
            hmac_sha384(
                &[0xaau8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .as_slice(),
            hex(
                "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f\
                 3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
            )
            .as_slice()
        );

        // HKDF-SHA-384 extract + multi-block expand.
        let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract_sha384(&salt, &ikm);
        assert_eq!(
            prk.as_slice(),
            hex(
                "704b39990779ce1dc548052c7dc39f303570dd13fb39f7ac\
                 c564680bef80e8dec70ee9a7e1f3e293ef68eceb072a5ade"
            )
            .as_slice()
        );
        let mut okm = [0u8; 64];
        hkdf_expand_sha384(&prk, &info, &mut okm);
        assert_eq!(
            okm.as_slice(),
            hex(
                "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7\
                 48b6457763e4f0204fc5d95d1da3e62587b22eb8943d0fab6bb631a2fe9df1a6"
            )
            .as_slice()
        );
    }
}
