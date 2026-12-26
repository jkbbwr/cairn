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
    let r0 = rv & 0x03FF_FFFF;
    let r1 = (rv >> 26) & 0x03FF_FFFF;
    let r2 = (rv >> 52) & 0x03FF_FFFF;
    let r3 = (rv >> 78) & 0x03FF_FFFF;
    let r4 = (rv >> 104) & 0x03FF_FFFF;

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
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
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

fn aes_encrypt_block_rk(rk: &[[u8; 16]], input: &[u8; 16]) -> [u8; 16] {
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
    let mut ctr = 2u32;
    let mut cb = [0u8; 16];
    cb[..12].copy_from_slice(nonce);
    for chunk in data.chunks_mut(16) {
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes_encrypt_block_rk(rk, &cb);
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
}
