//! Pure `#![no_std]` AEAD ciphers: ChaCha20-Poly1305 (RFC 8439),
//! AES-128-GCM, and AES-256-GCM (FIPS 197 + NIST SP 800-38D).

use alloc::vec::Vec;

use crate::{ERR_INVAL, ct_eq};

/// Authentication tag length in bytes for ChaCha20-Poly1305 and AES-GCM.
pub const AEAD_TAG_LEN: usize = 16;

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

struct Poly1305 {
    r0: u128,
    r1: u128,
    r2: u128,
    r3: u128,
    r4: u128,
    s1: u128,
    s2: u128,
    s3: u128,
    s4: u128,
    h0: u128,
    h1: u128,
    h2: u128,
    h3: u128,
    h4: u128,
    pad: u128,
}

impl Poly1305 {
    fn new(otk: &[u8; 32]) -> Self {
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
        let r0 = rv & 0x03FF_FFFF;
        let r1 = (rv >> 26) & 0x03FF_FFFF;
        let r2 = (rv >> 52) & 0x03FF_FFFF;
        let r3 = (rv >> 78) & 0x03FF_FFFF;
        let r4 = (rv >> 104) & 0x03FF_FFFF;

        let mut s_bytes = [0u8; 16];
        s_bytes.copy_from_slice(&otk[16..32]);
        Self {
            r0,
            r1,
            r2,
            r3,
            r4,
            s1: r1 * 5,
            s2: r2 * 5,
            s3: r3 * 5,
            s4: r4 * 5,
            h0: 0,
            h1: 0,
            h2: 0,
            h3: 0,
            h4: 0,
            pad: u128::from_le_bytes(s_bytes),
        }
    }

    #[inline]
    fn process_block(&mut self, lo: u128, hi: u128) {
        let h0 = self.h0 + (lo & 0x03FF_FFFF);
        let h1 = self.h1 + ((lo >> 26) & 0x03FF_FFFF);
        let h2 = self.h2 + ((lo >> 52) & 0x03FF_FFFF);
        let h3 = self.h3 + ((lo >> 78) & 0x03FF_FFFF);
        let h4 = self.h4 + ((lo >> 104) | (hi << 24));

        let d0 = h0 * self.r0 + h1 * self.s4 + h2 * self.s3 + h3 * self.s2 + h4 * self.s1;
        let mut d1 = h0 * self.r1 + h1 * self.r0 + h2 * self.s4 + h3 * self.s3 + h4 * self.s2;
        let mut d2 = h0 * self.r2 + h1 * self.r1 + h2 * self.r0 + h3 * self.s4 + h4 * self.s3;
        let mut d3 = h0 * self.r3 + h1 * self.r2 + h2 * self.r1 + h3 * self.r0 + h4 * self.s4;
        let mut d4 = h0 * self.r4 + h1 * self.r3 + h2 * self.r2 + h3 * self.r1 + h4 * self.r0;

        let mut c = d0 >> 26;
        self.h0 = d0 & 0x03FF_FFFF;
        d1 += c;
        c = d1 >> 26;
        self.h1 = d1 & 0x03FF_FFFF;
        d2 += c;
        c = d2 >> 26;
        self.h2 = d2 & 0x03FF_FFFF;
        d3 += c;
        c = d3 >> 26;
        self.h3 = d3 & 0x03FF_FFFF;
        d4 += c;
        c = d4 >> 26;
        self.h4 = d4 & 0x03FF_FFFF;
        self.h0 += c * 5;
        c = self.h0 >> 26;
        self.h0 &= 0x03FF_FFFF;
        self.h1 += c;
    }

    /// Feeds `data` zero-padded to a 16-byte boundary (RFC 8439 §2.8 AEAD framing),
    /// eliminating any temporary heap concatenation buffer.
    fn update_padded(&mut self, data: &[u8]) {
        let mut chunks = data.chunks_exact(16);
        for chunk in &mut chunks {
            let blk: [u8; 16] = chunk.try_into().unwrap();
            self.process_block(u128::from_le_bytes(blk), 1);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut blk = [0u8; 16];
            blk[..rem.len()].copy_from_slice(rem);
            self.process_block(u128::from_le_bytes(blk), 1);
        }
    }

    /// Feeds raw `msg` bytes (RFC 8439 §2.5.1, hibit immediately above partial final chunk).
    fn update_raw(&mut self, msg: &[u8]) {
        let mut chunks = msg.chunks_exact(16);
        for chunk in &mut chunks {
            let blk: [u8; 16] = chunk.try_into().unwrap();
            self.process_block(u128::from_le_bytes(blk), 1);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut block = [0u8; 17];
            block[..rem.len()].copy_from_slice(rem);
            block[rem.len()] = 1;
            let lo = u128::from_le_bytes(block[..16].try_into().unwrap());
            self.process_block(lo, block[16] as u128);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        let mut c = self.h1 >> 26;
        self.h1 &= 0x03FF_FFFF;
        self.h2 += c;
        c = self.h2 >> 26;
        self.h2 &= 0x03FF_FFFF;
        self.h3 += c;
        c = self.h3 >> 26;
        self.h3 &= 0x03FF_FFFF;
        self.h4 += c;
        c = self.h4 >> 26;
        self.h4 &= 0x03FF_FFFF;
        self.h0 += c * 5;
        c = self.h0 >> 26;
        self.h0 &= 0x03FF_FFFF;
        self.h1 += c;

        let mut g0 = self.h0 + 5;
        c = g0 >> 26;
        g0 &= 0x03FF_FFFF;
        let mut g1 = self.h1 + c;
        c = g1 >> 26;
        g1 &= 0x03FF_FFFF;
        let mut g2 = self.h2 + c;
        c = g2 >> 26;
        g2 &= 0x03FF_FFFF;
        let mut g3 = self.h3 + c;
        c = g3 >> 26;
        g3 &= 0x03FF_FFFF;
        let g4 = self.h4 + c;

        let use_g = g4 >> 26;
        let mask_g = 0u128.wrapping_sub(use_g);
        let mask_h = !mask_g;

        let h0 = (self.h0 & mask_h) | (g0 & mask_g);
        let h1 = (self.h1 & mask_h) | (g1 & mask_g);
        let h2 = (self.h2 & mask_h) | (g2 & mask_g);
        let h3 = (self.h3 & mask_h) | (g3 & mask_g);
        let h4 = (self.h4 & mask_h) | ((g4 & 0x03FF_FFFF) & mask_g);

        let acc = h0 | (h1 << 26) | (h2 << 52) | (h3 << 78) | (h4 << 104);
        acc.wrapping_add(self.pad).to_le_bytes()
    }
}

/// Computes the RFC 8439 §2.5 Poly1305 16-byte authentication tag over `msg` using `otk`.
pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    mac.update_raw(msg);
    mac.finalize()
}

fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    mac.update_padded(aad);
    mac.update_padded(ciphertext);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.process_block(u128::from_le_bytes(lens), 1);
    mac.finalize()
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
        return Err(ERR_INVAL);
    }

    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, 1, nonce, &mut plaintext);
    Ok(plaintext)
}

// ============================================================================
// AES-128 / AES-256 & AES-GCM AEAD (FIPS 197, NIST SP 800-38D)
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

fn aes256_expand_key(key: &[u8; 32]) -> [[u8; 16]; 15] {
    let mut w = [[0u8; 4]; 60];
    for i in 0..8 {
        w[i] = [key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]];
    }
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = [
                AES_SBOX[temp[1] as usize] ^ AES_RCON[i / 8 - 1],
                AES_SBOX[temp[2] as usize],
                AES_SBOX[temp[3] as usize],
                AES_SBOX[temp[0] as usize],
            ];
        } else if i % 8 == 4 {
            temp = [
                AES_SBOX[temp[0] as usize],
                AES_SBOX[temp[1] as usize],
                AES_SBOX[temp[2] as usize],
                AES_SBOX[temp[3] as usize],
            ];
        }
        let prev = w[i - 8];
        w[i] = [
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ];
    }
    let mut rk = [[0u8; 16]; 15];
    for r in 0..15 {
        for c in 0..4 {
            rk[r][c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c]);
        }
    }
    rk
}

fn aes_encrypt_block_rk_sw(rk: &[[u8; 16]], input: &[u8; 16]) -> [u8; 16] {
    let nr = rk.len() - 1;
    let mut s = *input;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }

    for round in 1..=nr {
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

        if round < nr {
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

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn aes128_encrypt_block_hw(rk: &[[u8; 16]; 11], input: &[u8; 16]) -> [u8; 16] {
    use core::arch::aarch64::{vaeseq_u8, vaesmcq_u8, veorq_u8, vld1q_u8, vst1q_u8};

    let mut s = unsafe { vld1q_u8(input.as_ptr()) };
    for r in 0..9 {
        s = vaesmcq_u8(vaeseq_u8(s, unsafe { vld1q_u8(rk[r].as_ptr()) }));
    }
    s = vaeseq_u8(s, unsafe { vld1q_u8(rk[9].as_ptr()) });
    s = veorq_u8(s, unsafe { vld1q_u8(rk[10].as_ptr()) });
    let mut out = [0u8; 16];
    unsafe { vst1q_u8(out.as_mut_ptr(), s) };
    out
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn aes256_encrypt_block_hw(rk: &[[u8; 16]; 15], input: &[u8; 16]) -> [u8; 16] {
    use core::arch::aarch64::{vaeseq_u8, vaesmcq_u8, veorq_u8, vld1q_u8, vst1q_u8};

    let mut s = unsafe { vld1q_u8(input.as_ptr()) };
    for r in 0..13 {
        s = vaesmcq_u8(vaeseq_u8(s, unsafe { vld1q_u8(rk[r].as_ptr()) }));
    }
    s = vaeseq_u8(s, unsafe { vld1q_u8(rk[13].as_ptr()) });
    s = veorq_u8(s, unsafe { vld1q_u8(rk[14].as_ptr()) });
    let mut out = [0u8; 16];
    unsafe { vst1q_u8(out.as_mut_ptr(), s) };
    out
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn aes_gctr_hw(rk: &[[u8; 16]], nonce: &[u8; 12], data: &mut [u8]) {
    use core::arch::aarch64::{uint8x16_t, vaeseq_u8, vaesmcq_u8, veorq_u8, vld1q_u8, vst1q_u8};

    let nr = rk.len() - 1;
    let mut keys = [unsafe { vld1q_u8(rk[0].as_ptr()) }; 15];
    for (i, k) in rk.iter().enumerate() {
        keys[i] = unsafe { vld1q_u8(k.as_ptr()) };
    }

    let mut ctr = 2u32;
    let mut cb0 = [0u8; 16];
    cb0[..12].copy_from_slice(nonce);

    // 4-block interleaved pipeline to saturate out-of-order AES execution units.
    let mut pos = 0usize;
    while pos + 64 <= data.len() {
        let mut cb1 = cb0;
        let mut cb2 = cb0;
        let mut cb3 = cb0;
        cb0[12..16].copy_from_slice(&ctr.to_be_bytes());
        cb1[12..16].copy_from_slice(&ctr.wrapping_add(1).to_be_bytes());
        cb2[12..16].copy_from_slice(&ctr.wrapping_add(2).to_be_bytes());
        cb3[12..16].copy_from_slice(&ctr.wrapping_add(3).to_be_bytes());
        ctr = ctr.wrapping_add(4);

        let mut s0: uint8x16_t = unsafe { vld1q_u8(cb0.as_ptr()) };
        let mut s1: uint8x16_t = unsafe { vld1q_u8(cb1.as_ptr()) };
        let mut s2: uint8x16_t = unsafe { vld1q_u8(cb2.as_ptr()) };
        let mut s3: uint8x16_t = unsafe { vld1q_u8(cb3.as_ptr()) };

        for &k in &keys[..nr - 1] {
            s0 = vaesmcq_u8(vaeseq_u8(s0, k));
            s1 = vaesmcq_u8(vaeseq_u8(s1, k));
            s2 = vaesmcq_u8(vaeseq_u8(s2, k));
            s3 = vaesmcq_u8(vaeseq_u8(s3, k));
        }
        let k_penult = keys[nr - 1];
        let k_last = keys[nr];
        s0 = veorq_u8(vaeseq_u8(s0, k_penult), k_last);
        s1 = veorq_u8(vaeseq_u8(s1, k_penult), k_last);
        s2 = veorq_u8(vaeseq_u8(s2, k_penult), k_last);
        s3 = veorq_u8(vaeseq_u8(s3, k_penult), k_last);

        unsafe {
            let p = data.as_mut_ptr().add(pos);
            vst1q_u8(p, veorq_u8(vld1q_u8(p), s0));
            vst1q_u8(p.add(16), veorq_u8(vld1q_u8(p.add(16)), s1));
            vst1q_u8(p.add(32), veorq_u8(vld1q_u8(p.add(32)), s2));
            vst1q_u8(p.add(48), veorq_u8(vld1q_u8(p.add(48)), s3));
        }
        pos += 64;
    }

    for chunk in data[pos..].chunks_mut(16) {
        cb0[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let mut s = unsafe { vld1q_u8(cb0.as_ptr()) };
        for &k in &keys[..nr - 1] {
            s = vaesmcq_u8(vaeseq_u8(s, k));
        }
        s = veorq_u8(vaeseq_u8(s, keys[nr - 1]), keys[nr]);
        if chunk.len() == 16 {
            unsafe {
                let p = chunk.as_mut_ptr();
                vst1q_u8(p, veorq_u8(vld1q_u8(p), s));
            }
        } else {
            let mut ks = [0u8; 16];
            unsafe { vst1q_u8(ks.as_mut_ptr(), s) };
            for (dst, &k) in chunk.iter_mut().zip(ks.iter()) {
                *dst ^= k;
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "aes")]
unsafe fn aes128_encrypt_block_hw(rk: &[[u8; 16]; 11], input: &[u8; 16]) -> [u8; 16] {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128, _mm_storeu_si128,
        _mm_xor_si128,
    };

    let mut s = unsafe { _mm_loadu_si128(input.as_ptr() as *const __m128i) };
    s = _mm_xor_si128(s, unsafe { _mm_loadu_si128(rk[0].as_ptr() as *const __m128i) });
    for r in 1..10 {
        s = _mm_aesenc_si128(s, unsafe {
            _mm_loadu_si128(rk[r].as_ptr() as *const __m128i)
        });
    }
    s = _mm_aesenclast_si128(s, unsafe {
        _mm_loadu_si128(rk[10].as_ptr() as *const __m128i)
    });
    let mut out = [0u8; 16];
    unsafe { _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, s) };
    out
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "aes")]
unsafe fn aes256_encrypt_block_hw(rk: &[[u8; 16]; 15], input: &[u8; 16]) -> [u8; 16] {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128, _mm_storeu_si128,
        _mm_xor_si128,
    };

    let mut s = unsafe { _mm_loadu_si128(input.as_ptr() as *const __m128i) };
    s = _mm_xor_si128(s, unsafe { _mm_loadu_si128(rk[0].as_ptr() as *const __m128i) });
    for r in 1..14 {
        s = _mm_aesenc_si128(s, unsafe {
            _mm_loadu_si128(rk[r].as_ptr() as *const __m128i)
        });
    }
    s = _mm_aesenclast_si128(s, unsafe {
        _mm_loadu_si128(rk[14].as_ptr() as *const __m128i)
    });
    let mut out = [0u8; 16];
    unsafe { _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, s) };
    out
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "aes")]
unsafe fn aes_gctr_hw(rk: &[[u8; 16]], nonce: &[u8; 12], data: &mut [u8]) {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128, _mm_storeu_si128,
        _mm_xor_si128,
    };

    let nr = rk.len() - 1;
    let mut keys = [unsafe { _mm_loadu_si128(rk[0].as_ptr() as *const __m128i) }; 15];
    for (i, k) in rk.iter().enumerate() {
        keys[i] = unsafe { _mm_loadu_si128(k.as_ptr() as *const __m128i) };
    }

    let mut ctr = 2u32;
    let mut cb0 = [0u8; 16];
    cb0[..12].copy_from_slice(nonce);

    let mut pos = 0usize;
    while pos + 64 <= data.len() {
        let mut cb1 = cb0;
        let mut cb2 = cb0;
        let mut cb3 = cb0;
        cb0[12..16].copy_from_slice(&ctr.to_be_bytes());
        cb1[12..16].copy_from_slice(&ctr.wrapping_add(1).to_be_bytes());
        cb2[12..16].copy_from_slice(&ctr.wrapping_add(2).to_be_bytes());
        cb3[12..16].copy_from_slice(&ctr.wrapping_add(3).to_be_bytes());
        ctr = ctr.wrapping_add(4);

        let k0 = keys[0];
        let mut s0 = _mm_xor_si128(unsafe { _mm_loadu_si128(cb0.as_ptr() as *const __m128i) }, k0);
        let mut s1 = _mm_xor_si128(unsafe { _mm_loadu_si128(cb1.as_ptr() as *const __m128i) }, k0);
        let mut s2 = _mm_xor_si128(unsafe { _mm_loadu_si128(cb2.as_ptr() as *const __m128i) }, k0);
        let mut s3 = _mm_xor_si128(unsafe { _mm_loadu_si128(cb3.as_ptr() as *const __m128i) }, k0);

        for &k in &keys[1..nr] {
            s0 = _mm_aesenc_si128(s0, k);
            s1 = _mm_aesenc_si128(s1, k);
            s2 = _mm_aesenc_si128(s2, k);
            s3 = _mm_aesenc_si128(s3, k);
        }
        let k_last = keys[nr];
        s0 = _mm_aesenclast_si128(s0, k_last);
        s1 = _mm_aesenclast_si128(s1, k_last);
        s2 = _mm_aesenclast_si128(s2, k_last);
        s3 = _mm_aesenclast_si128(s3, k_last);

        unsafe {
            let p = data.as_mut_ptr().add(pos);
            _mm_storeu_si128(
                p as *mut __m128i,
                _mm_xor_si128(_mm_loadu_si128(p as *const __m128i), s0),
            );
            _mm_storeu_si128(
                p.add(16) as *mut __m128i,
                _mm_xor_si128(_mm_loadu_si128(p.add(16) as *const __m128i), s1),
            );
            _mm_storeu_si128(
                p.add(32) as *mut __m128i,
                _mm_xor_si128(_mm_loadu_si128(p.add(32) as *const __m128i), s2),
            );
            _mm_storeu_si128(
                p.add(48) as *mut __m128i,
                _mm_xor_si128(_mm_loadu_si128(p.add(48) as *const __m128i), s3),
            );
        }
        pos += 64;
    }

    for chunk in data[pos..].chunks_mut(16) {
        cb0[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let mut s = _mm_xor_si128(
            unsafe { _mm_loadu_si128(cb0.as_ptr() as *const __m128i) },
            keys[0],
        );
        for &k in &keys[1..nr] {
            s = _mm_aesenc_si128(s, k);
        }
        s = _mm_aesenclast_si128(s, keys[nr]);
        if chunk.len() == 16 {
            unsafe {
                let p = chunk.as_mut_ptr();
                _mm_storeu_si128(
                    p as *mut __m128i,
                    _mm_xor_si128(_mm_loadu_si128(p as *const __m128i), s),
                );
            }
        } else {
            let mut ks = [0u8; 16];
            unsafe { _mm_storeu_si128(ks.as_mut_ptr() as *mut __m128i, s) };
            for (dst, &k) in chunk.iter_mut().zip(ks.iter()) {
                *dst ^= k;
            }
        }
    }
}

#[inline]
fn aes_encrypt_block_rk(rk: &[[u8; 16]], input: &[u8; 16]) -> [u8; 16] {
    #[cfg(target_arch = "aarch64")]
    if (crate::hwcap() & cairn_abi::hwcap::AARCH64_AES) != 0 {
        if let Ok(rk11) = <&[[u8; 16]; 11]>::try_from(rk) {
            return unsafe { aes128_encrypt_block_hw(rk11, input) };
        }
        if let Ok(rk15) = <&[[u8; 16]; 15]>::try_from(rk) {
            return unsafe { aes256_encrypt_block_hw(rk15, input) };
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if (crate::hwcap() & cairn_abi::hwcap::X86_AES) != 0 {
        if let Ok(rk11) = <&[[u8; 16]; 11]>::try_from(rk) {
            return unsafe { aes128_encrypt_block_hw(rk11, input) };
        }
        if let Ok(rk15) = <&[[u8; 16]; 15]>::try_from(rk) {
            return unsafe { aes256_encrypt_block_hw(rk15, input) };
        }
    }
    aes_encrypt_block_rk_sw(rk, input)
}

/// Encrypts a single 16-byte block with AES-128 (FIPS 197).
pub fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let rk = aes128_expand_key(key);
    aes_encrypt_block_rk(&rk, block)
}

/// Encrypts a single 16-byte block with AES-256 (FIPS 197).
pub fn aes256_encrypt_block(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16] {
    let rk = aes256_expand_key(key);
    aes_encrypt_block_rk(&rk, block)
}

/// Pure software multiplication in `GF(2^128)` per NIST SP 800-38D §6.3.
#[inline]
fn gf128_mul_sw(x: u128, y: u128) -> u128 {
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

/// Reduces a 256-bit unreflected carry-less product `(z_hi, z_lo)` modulo
/// `P(t) = t^128 + t^7 + t^2 + t + 1` into NIST SP 800-38D big-endian bit order.
#[cfg(any(target_arch = "aarch64", all(target_arch = "x86_64", target_feature = "sse2")))]
#[inline(always)]
fn gf128_reduce_clmul(lo: u128, mid: u128, hi: u128) -> u128 {
    let z_lo = lo ^ (mid << 64);
    let z_hi = hi ^ (mid >> 64);
    // Shift left by 1 bit to align bit-reflected product exponents (t^254 -> t^255).
    let w_hi = (z_hi << 1) | (z_lo >> 127);
    let w_lo = z_lo << 1;
    // Absorb spill from bits 0..6 of w_lo into top bits 121..127 before final reduction.
    let lo2 = w_lo ^ (w_lo << 126) ^ (w_lo << 121);
    w_hi ^ lo2 ^ (lo2 >> 1) ^ (lo2 >> 2) ^ (lo2 >> 7)
}

/// Hardware-accelerated `GF(2^128)` multiplication using ARMv8 `PMULL` (`vmull_p64`).
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn ghash_mul_hw(x: u128, y: u128) -> u128 {
    use core::arch::aarch64::vmull_p64;

    let x_lo = x as u64;
    let x_hi = (x >> 64) as u64;
    let y_lo = y as u64;
    let y_hi = (y >> 64) as u64;

    // 3-multiply Karatsuba carry-less product in GF(2)[x].
    let lo = vmull_p64(x_lo, y_lo);
    let hi = vmull_p64(x_hi, y_hi);
    let mid = vmull_p64(x_lo ^ x_hi, y_lo ^ y_hi) ^ lo ^ hi;
    gf128_reduce_clmul(lo, mid, hi)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn ghash_update_hw(h: u128, y: &mut u128, data: &[u8]) {
    use core::arch::aarch64::vmull_p64;

    let mut acc = *y;
    let mut pos = 0usize;

    // 4-way pipelined GHASH with aggregated reduction: saturates Apple Silicon PMULL
    // pipelines with 4 independent Karatsuba products per `gf128_reduce_clmul`.
    if data.len() >= 64 {
        let h1 = h;
        let h2 = unsafe { ghash_mul_hw(h1, h1) };
        let h3 = unsafe { ghash_mul_hw(h2, h1) };
        let h4 = unsafe { ghash_mul_hw(h2, h2) };

        let (h1_lo, h1_hi, h1_xor) = (h1 as u64, (h1 >> 64) as u64, (h1 as u64) ^ ((h1 >> 64) as u64));
        let (h2_lo, h2_hi, h2_xor) = (h2 as u64, (h2 >> 64) as u64, (h2 as u64) ^ ((h2 >> 64) as u64));
        let (h3_lo, h3_hi, h3_xor) = (h3 as u64, (h3 >> 64) as u64, (h3 as u64) ^ ((h3 >> 64) as u64));
        let (h4_lo, h4_hi, h4_xor) = (h4 as u64, (h4 >> 64) as u64, (h4 as u64) ^ ((h4 >> 64) as u64));

        while pos + 64 <= data.len() {
            let x0 = acc ^ u128::from_be_bytes(data[pos..pos + 16].try_into().unwrap());
            let x1 = u128::from_be_bytes(data[pos + 16..pos + 32].try_into().unwrap());
            let x2 = u128::from_be_bytes(data[pos + 32..pos + 48].try_into().unwrap());
            let x3 = u128::from_be_bytes(data[pos + 48..pos + 64].try_into().unwrap());
            pos += 64;

            let (x0_lo, x0_hi) = (x0 as u64, (x0 >> 64) as u64);
            let (x1_lo, x1_hi) = (x1 as u64, (x1 >> 64) as u64);
            let (x2_lo, x2_hi) = (x2 as u64, (x2 >> 64) as u64);
            let (x3_lo, x3_hi) = (x3 as u64, (x3 >> 64) as u64);

            let lo = vmull_p64(x0_lo, h4_lo)
                ^ vmull_p64(x1_lo, h3_lo)
                ^ vmull_p64(x2_lo, h2_lo)
                ^ vmull_p64(x3_lo, h1_lo);
            let hi = vmull_p64(x0_hi, h4_hi)
                ^ vmull_p64(x1_hi, h3_hi)
                ^ vmull_p64(x2_hi, h2_hi)
                ^ vmull_p64(x3_hi, h1_hi);
            let mid_raw = vmull_p64(x0_lo ^ x0_hi, h4_xor)
                ^ vmull_p64(x1_lo ^ x1_hi, h3_xor)
                ^ vmull_p64(x2_lo ^ x2_hi, h2_xor)
                ^ vmull_p64(x3_lo ^ x3_hi, h1_xor);
            acc = gf128_reduce_clmul(lo, mid_raw ^ lo ^ hi, hi);
        }
    }

    let mut chunks = data[pos..].chunks_exact(16);
    for chunk in &mut chunks {
        let blk: [u8; 16] = chunk.try_into().unwrap();
        acc = unsafe { ghash_mul_hw(acc ^ u128::from_be_bytes(blk), h) };
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut blk = [0u8; 16];
        blk[..rem.len()].copy_from_slice(rem);
        acc = unsafe { ghash_mul_hw(acc ^ u128::from_be_bytes(blk), h) };
    }
    *y = acc;
}

/// Hardware-accelerated `GF(2^128)` multiplication using x86_64 `PCLMULQDQ`.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "pclmulqdq")]
unsafe fn ghash_mul_hw(x: u128, y: u128) -> u128 {
    use core::arch::x86_64::{__m128i, _mm_clmulepi64_si128, _mm_set_epi64x, _mm_xor_si128};

    let a = _mm_set_epi64x((x >> 64) as i64, x as i64);
    let b = _mm_set_epi64x((y >> 64) as i64, y as i64);
    let lo_v = _mm_clmulepi64_si128::<0x00>(a, b);
    let hi_v = _mm_clmulepi64_si128::<0x11>(a, b);
    let mid_v = _mm_xor_si128(
        _mm_clmulepi64_si128::<0x01>(a, b),
        _mm_clmulepi64_si128::<0x10>(a, b),
    );
    let (lo, mid, hi): (u128, u128, u128) = unsafe {
        (
            core::mem::transmute::<__m128i, u128>(lo_v),
            core::mem::transmute::<__m128i, u128>(mid_v),
            core::mem::transmute::<__m128i, u128>(hi_v),
        )
    };
    gf128_reduce_clmul(lo, mid, hi)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "pclmulqdq")]
unsafe fn ghash_update_hw(h: u128, y: &mut u128, data: &[u8]) {
    use core::arch::x86_64::{__m128i, _mm_clmulepi64_si128, _mm_set_epi64x, _mm_xor_si128};

    let mut acc = *y;
    let mut pos = 0usize;
    if data.len() >= 64 {
        let h1 = h;
        let h2 = unsafe { ghash_mul_hw(h1, h1) };
        let h3 = unsafe { ghash_mul_hw(h2, h1) };
        let h4 = unsafe { ghash_mul_hw(h2, h2) };

        let b1 = _mm_set_epi64x((h1 >> 64) as i64, h1 as i64);
        let b2 = _mm_set_epi64x((h2 >> 64) as i64, h2 as i64);
        let b3 = _mm_set_epi64x((h3 >> 64) as i64, h3 as i64);
        let b4 = _mm_set_epi64x((h4 >> 64) as i64, h4 as i64);

        while pos + 64 <= data.len() {
            let x0 = acc ^ u128::from_be_bytes(data[pos..pos + 16].try_into().unwrap());
            let x1 = u128::from_be_bytes(data[pos + 16..pos + 32].try_into().unwrap());
            let x2 = u128::from_be_bytes(data[pos + 32..pos + 48].try_into().unwrap());
            let x3 = u128::from_be_bytes(data[pos + 48..pos + 64].try_into().unwrap());
            pos += 64;

            let a0 = _mm_set_epi64x((x0 >> 64) as i64, x0 as i64);
            let a1 = _mm_set_epi64x((x1 >> 64) as i64, x1 as i64);
            let a2 = _mm_set_epi64x((x2 >> 64) as i64, x2 as i64);
            let a3 = _mm_set_epi64x((x3 >> 64) as i64, x3 as i64);

            let lo_v = _mm_xor_si128(
                _mm_xor_si128(
                    _mm_clmulepi64_si128::<0x00>(a0, b4),
                    _mm_clmulepi64_si128::<0x00>(a1, b3),
                ),
                _mm_xor_si128(
                    _mm_clmulepi64_si128::<0x00>(a2, b2),
                    _mm_clmulepi64_si128::<0x00>(a3, b1),
                ),
            );
            let hi_v = _mm_xor_si128(
                _mm_xor_si128(
                    _mm_clmulepi64_si128::<0x11>(a0, b4),
                    _mm_clmulepi64_si128::<0x11>(a1, b3),
                ),
                _mm_xor_si128(
                    _mm_clmulepi64_si128::<0x11>(a2, b2),
                    _mm_clmulepi64_si128::<0x11>(a3, b1),
                ),
            );
            let mid_v = _mm_xor_si128(
                _mm_xor_si128(
                    _mm_xor_si128(
                        _mm_clmulepi64_si128::<0x01>(a0, b4),
                        _mm_clmulepi64_si128::<0x10>(a0, b4),
                    ),
                    _mm_xor_si128(
                        _mm_clmulepi64_si128::<0x01>(a1, b3),
                        _mm_clmulepi64_si128::<0x10>(a1, b3),
                    ),
                ),
                _mm_xor_si128(
                    _mm_xor_si128(
                        _mm_clmulepi64_si128::<0x01>(a2, b2),
                        _mm_clmulepi64_si128::<0x10>(a2, b2),
                    ),
                    _mm_xor_si128(
                        _mm_clmulepi64_si128::<0x01>(a3, b1),
                        _mm_clmulepi64_si128::<0x10>(a3, b1),
                    ),
                ),
            );
            let (lo, mid, hi): (u128, u128, u128) = unsafe {
                (
                    core::mem::transmute::<__m128i, u128>(lo_v),
                    core::mem::transmute::<__m128i, u128>(mid_v),
                    core::mem::transmute::<__m128i, u128>(hi_v),
                )
            };
            acc = gf128_reduce_clmul(lo, mid, hi);
        }
    }

    let mut chunks = data[pos..].chunks_exact(16);
    for chunk in &mut chunks {
        let blk: [u8; 16] = chunk.try_into().unwrap();
        acc = unsafe { ghash_mul_hw(acc ^ u128::from_be_bytes(blk), h) };
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut blk = [0u8; 16];
        blk[..rem.len()].copy_from_slice(rem);
        acc = unsafe { ghash_mul_hw(acc ^ u128::from_be_bytes(blk), h) };
    }
    *y = acc;
}

/// Multiplies two 128-bit elements in `GF(2^128)` per NIST SP 800-38D §6.3.
#[inline]
fn gf128_mul(x: u128, y: u128) -> u128 {
    #[cfg(target_arch = "aarch64")]
    if (crate::hwcap() & cairn_abi::hwcap::AARCH64_PMULL) != 0 {
        return unsafe { ghash_mul_hw(x, y) };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if (crate::hwcap() & cairn_abi::hwcap::X86_PCLMUL) != 0 {
        return unsafe { ghash_mul_hw(x, y) };
    }
    gf128_mul_sw(x, y)
}

fn ghash_update(h: u128, y: &mut u128, data: &[u8]) {
    #[cfg(target_arch = "aarch64")]
    if (crate::hwcap() & cairn_abi::hwcap::AARCH64_PMULL) != 0 {
        unsafe {
            ghash_update_hw(h, y, data);
        }
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if (crate::hwcap() & cairn_abi::hwcap::X86_PCLMUL) != 0 {
        unsafe {
            ghash_update_hw(h, y, data);
        }
        return;
    }
    for chunk in data.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        *y = gf128_mul_sw(*y ^ u128::from_be_bytes(blk), h);
    }
}

fn aes_gcm_tag(rk: &[[u8; 16]], j0: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let h = u128::from_be_bytes(aes_encrypt_block_rk(rk, &[0u8; 16]));
    let mut y = 0u128;
    ghash_update(h, &mut y, aad);
    ghash_update(h, &mut y, ciphertext);
    let len_blk = (((aad.len() as u64).wrapping_mul(8) as u128) << 64)
        | ((ciphertext.len() as u64).wrapping_mul(8) as u128);
    y = gf128_mul(y ^ len_blk, h);
    let e_j0 = u128::from_be_bytes(aes_encrypt_block_rk(rk, j0));
    (y ^ e_j0).to_be_bytes()
}

fn aes_gctr(rk: &[[u8; 16]], nonce: &[u8; 12], data: &mut [u8]) {
    #[cfg(target_arch = "aarch64")]
    if (crate::hwcap() & cairn_abi::hwcap::AARCH64_AES) != 0 {
        unsafe {
            aes_gctr_hw(rk, nonce, data);
        }
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if (crate::hwcap() & cairn_abi::hwcap::X86_AES) != 0 {
        unsafe {
            aes_gctr_hw(rk, nonce, data);
        }
        return;
    }
    let mut ctr = 2u32;
    let mut cb = [0u8; 16];
    cb[..12].copy_from_slice(nonce);
    for chunk in data.chunks_mut(16) {
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes_encrypt_block_rk_sw(rk, &cb);
        for (dst, &k) in chunk.iter_mut().zip(ks.iter()) {
            *dst ^= k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

fn aes_gcm_seal_rk(
    rk: &[[u8; 16]],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ciphertext = plaintext.to_vec();
    aes_gctr(rk, nonce, &mut ciphertext);
    let tag = aes_gcm_tag(rk, &j0, aad, &ciphertext);
    (ciphertext, tag)
}

fn aes_gcm_open_rk(
    rk: &[[u8; 16]],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, i64> {
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let expected = aes_gcm_tag(rk, &j0, aad, ciphertext);
    if !ct_eq(&expected, tag) {
        return Err(ERR_INVAL);
    }

    let mut plaintext = ciphertext.to_vec();
    aes_gctr(rk, nonce, &mut plaintext);
    Ok(plaintext)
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
    aes_gcm_seal_rk(&rk, nonce, aad, plaintext)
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
    aes_gcm_open_rk(&rk, nonce, aad, ciphertext, tag)
}

/// Encrypts `plaintext` with `AEAD_AES_256_GCM` (NIST SP 800-38D), returning
/// `(ciphertext, 16-byte tag)`.
pub fn aes256_gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let rk = aes256_expand_key(key);
    aes_gcm_seal_rk(&rk, nonce, aad, plaintext)
}

/// Authenticates and decrypts `ciphertext` + `tag` with `AEAD_AES_256_GCM` (NIST SP 800-38D).
pub fn aes256_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, i64> {
    let rk = aes256_expand_key(key);
    aes_gcm_open_rk(&rk, nonce, aad, ciphertext, tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hex::{hex, hex32};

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
            Err(ERR_INVAL)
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

        // Flip 1 bit in tag / ciphertext -> rejected.
        let mut bad_tag = tag4;
        bad_tag[0] ^= 0x01;
        assert_eq!(
            aes128_gcm_open(&key3, &iv3, &aad4, &ct4, &bad_tag),
            Err(ERR_INVAL)
        );
        let mut bad_ct = ct4.clone();
        bad_ct[10] ^= 0x80;
        assert_eq!(
            aes128_gcm_open(&key3, &iv3, &aad4, &bad_ct, &tag4),
            Err(ERR_INVAL)
        );
    }

    #[test]
    fn aes256_and_gcm_nist_sp800_38d_vectors() {
        // FIPS 197 Appendix C.3 AES-256 block test vector.
        let fips_key = hex32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let mut fips_pt = [0u8; 16];
        fips_pt.copy_from_slice(&hex("00112233445566778899aabbccddeeff"));
        let fips_ct = aes256_encrypt_block(&fips_key, &fips_pt);
        assert_eq!(
            fips_ct.as_slice(),
            hex("8ea2b7ca516745bfeafc49904b496089").as_slice()
        );

        // NIST SP 800-38D / GCM Test Case 13: zero key, zero IV, empty PT & AAD.
        let (ct13, tag13) = aes256_gcm_seal(&[0u8; 32], &[0u8; 12], &[], &[]);
        assert!(ct13.is_empty());
        assert_eq!(
            tag13.as_slice(),
            hex("530f8afbc74536b9a963b4f1c4cb738b").as_slice()
        );

        // NIST SP 800-38D / GCM Test Case 14: zero key, zero IV, 16-byte zero PT, empty AAD.
        let (ct14, tag14) = aes256_gcm_seal(&[0u8; 32], &[0u8; 12], &[], &[0u8; 16]);
        assert_eq!(
            ct14.as_slice(),
            hex("cea7403d4d606b6e074ec5d3baf39d18").as_slice()
        );
        assert_eq!(
            tag14.as_slice(),
            hex("d0d1c8a799996bf0265b98b5d48ab919").as_slice()
        );

        // NIST SP 800-38D / GCM Test Case 15: 64-byte plaintext, empty AAD.
        let key15 = hex32("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let mut iv15 = [0u8; 12];
        iv15.copy_from_slice(&hex("cafebabefacedbaddecaf888"));
        let pt15 = hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let expected_ct15 = hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        );
        let expected_tag15 = hex("b094dac5d93471bdec1a502270e3cc6c");
        let (ct15, tag15) = aes256_gcm_seal(&key15, &iv15, &[], &pt15);
        assert_eq!(ct15, expected_ct15);
        assert_eq!(tag15.as_slice(), expected_tag15.as_slice());

        // NIST SP 800-38D / GCM Test Case 16: 60-byte plaintext + 20-byte AAD.
        let pt16 = hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad16 = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let expected_ct16 = hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        );
        let expected_tag16 = hex("76fc6ece0f4e1768cddf8853bb2d551b");
        let (ct16, tag16) = aes256_gcm_seal(&key15, &iv15, &aad16, &pt16);
        assert_eq!(ct16, expected_ct16);
        assert_eq!(tag16.as_slice(), expected_tag16.as_slice());

        let opened16 = aes256_gcm_open(&key15, &iv15, &aad16, &ct16, &tag16).expect("gcm256 open");
        assert_eq!(opened16, pt16);

        let mut bad_tag = tag16;
        bad_tag[15] ^= 0x01;
        assert_eq!(
            aes256_gcm_open(&key15, &iv15, &aad16, &ct16, &bad_tag),
            Err(ERR_INVAL)
        );
        let mut bad_ct = ct16.clone();
        bad_ct[0] ^= 0x40;
        assert_eq!(
            aes256_gcm_open(&key15, &iv15, &aad16, &bad_ct, &tag16),
            Err(ERR_INVAL)
        );
    }

    #[test]
    fn aes_gcm_hw_matches_sw_across_payload_sizes() {
        let _guard = crate::HWCAP_TEST_LOCK.lock().unwrap();
        let prev = crate::hwcap();
        let host = crate::detect_host_hwcap();

        #[cfg(target_arch = "aarch64")]
        {
            assert_ne!(
                host & cairn_abi::hwcap::AARCH64_AES,
                0,
                "expected AArch64 AES crypto extension on host"
            );
            assert_ne!(
                host & cairn_abi::hwcap::AARCH64_PMULL,
                0,
                "expected AArch64 PMULL crypto extension on host"
            );
        }

        // Verify GF(2^128) multiplication HW == SW on edge cases & pseudorandom pairs.
        let gf_pairs: [(u128, u128); 6] = [
            (0, 0),
            (1, 1),
            (1u128 << 127, 1u128 << 127),
            (u128::MAX, u128::MAX),
            (
                0x66e9_4bd4_ef8a_2c3b_884c_fa59_ca34_2b2e,
                0x0388_dace_60b6_a392_f328_c2b9_71b2_fe78,
            ),
            (
                0xdead_beef_cafe_babe_0123_4567_89ab_cdef,
                0xfedc_ba98_7654_3210_1122_3344_5566_7788,
            ),
        ];
        for (x, y) in gf_pairs {
            crate::set_hwcap(0);
            let sw = gf128_mul(x, y);
            crate::set_hwcap(host);
            let hw = gf128_mul(x, y);
            assert_eq!(hw, sw, "GF(2^128) mismatch for ({x:#x}, {y:#x})");
        }

        // Verify FIPS 197 single-block AES-128 & AES-256 on both SW and HW.
        let mut k128 = [0u8; 16];
        k128.copy_from_slice(&hex("2b7e151628aed2a6abf7158809cf4f3c"));
        let mut pt_blk = [0u8; 16];
        pt_blk.copy_from_slice(&hex("3243f6a8885a308d313198a2e0370734"));
        let k256 = hex32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let mut pt_blk256 = [0u8; 16];
        pt_blk256.copy_from_slice(&hex("00112233445566778899aabbccddeeff"));

        for mask in [0u64, host] {
            crate::set_hwcap(mask);
            assert_eq!(
                aes128_encrypt_block(&k128, &pt_blk).as_slice(),
                hex("3925841d02dc09fbdc118597196a0b32").as_slice()
            );
            assert_eq!(
                aes256_encrypt_block(&k256, &pt_blk256).as_slice(),
                hex("8ea2b7ca516745bfeafc49904b496089").as_slice()
            );
        }

        // Verify AES-128-GCM & AES-256-GCM bit-for-bit parity between SW and HW
        // (and AES-only without PMULL/PCLMUL) across empty, short, multi-block, and 64 KiB payloads.
        let nonce: [u8; 12] = [
            0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
        ];
        let aads: [&[u8]; 3] = [
            b"",
            b"short-aad",
            b"multi-block-associated-data-spanning-more-than-thirty-two-bytes!",
        ];
        let lengths = [0usize, 1, 15, 16, 17, 63, 64, 65, 127, 128, 255, 4096, 65536];

        #[cfg(target_arch = "aarch64")]
        let hw_modes = [host & cairn_abi::hwcap::AARCH64_AES, host];
        #[cfg(target_arch = "x86_64")]
        let hw_modes = [host & cairn_abi::hwcap::X86_AES, host];
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        let hw_modes = [host];

        for (idx, &len) in lengths.iter().enumerate() {
            let aad = aads[idx % aads.len()];
            let mut pt = Vec::with_capacity(len);
            for i in 0..len {
                pt.push(((i.wrapping_mul(73).wrapping_add(idx * 19 + 5)) & 0xFF) as u8);
            }

            crate::set_hwcap(0);
            let (sw_ct128, sw_tag128) = aes128_gcm_seal(&k128, &nonce, aad, &pt);
            let (sw_ct256, sw_tag256) = aes256_gcm_seal(&k256, &nonce, aad, &pt);

            for &mode in &hw_modes {
                crate::set_hwcap(mode);
                let (hw_ct128, hw_tag128) = aes128_gcm_seal(&k128, &nonce, aad, &pt);
                assert_eq!(hw_ct128, sw_ct128, "AES-128-GCM ct mismatch len={len} mode={mode:#x}");
                assert_eq!(hw_tag128, sw_tag128, "AES-128-GCM tag mismatch len={len} mode={mode:#x}");
                let dec128 = aes128_gcm_open(&k128, &nonce, aad, &hw_ct128, &hw_tag128)
                    .expect("AES-128-GCM hw open");
                assert_eq!(dec128, pt);

                let (hw_ct256, hw_tag256) = aes256_gcm_seal(&k256, &nonce, aad, &pt);
                assert_eq!(hw_ct256, sw_ct256, "AES-256-GCM ct mismatch len={len} mode={mode:#x}");
                assert_eq!(hw_tag256, sw_tag256, "AES-256-GCM tag mismatch len={len} mode={mode:#x}");
                let dec256 = aes256_gcm_open(&k256, &nonce, aad, &hw_ct256, &hw_tag256)
                    .expect("AES-256-GCM hw open");
                assert_eq!(dec256, pt);
            }
        }

        crate::set_hwcap(prev);
    }
}
