#![forbid(unsafe_code)]
//! Pure `#![no_std]` RFC 7693 Blake2b and RFC 9106 Argon2id password-based KDF.
//!
//! Zero external dependencies (`core` + `alloc`), `#![forbid(unsafe_code)]`:
//! - [`Blake2b`], [`blake2b`], [`blake2b_512`], [`blake2b_keyed`]: RFC 7693 Blake2b with
//!   variable digest length (`1..=64` bytes) and optional key (`0..=64` bytes).
//! - [`Argon2Params`], [`argon2id_hash`], [`argon2id_hash_full`]: RFC 9106 Argon2id (v0x13)
//!   memory-hard key derivation with volatile zeroization of all working memory blocks
//!   before returning.

use alloc::vec;
use alloc::vec::Vec;

use crate::{ERR_INVAL, zeroize_bytes, zeroize_u64s};

// ============================================================================
// RFC 7693 Blake2b (variable output 1..=64 bytes)
// ============================================================================

/// Blake2b initialization vector (identical to SHA-512 IV, RFC 7693 §2.6).
const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// Blake2b message word permutation schedule (RFC 7693 §2.7).
const BLAKE2B_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Blake2b input block size in bytes.
pub const BLAKE2B_BLOCK_LEN: usize = 128;

/// Maximum Blake2b digest and key length in bytes.
pub const BLAKE2B_MAX_OUT_LEN: usize = 64;

#[inline(always)]
fn blake2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// Incremental RFC 7693 Blake2b hasher supporting `1..=64` byte digests and optional keys.
pub struct Blake2b {
    h: [u64; 8],
    t0: u64,
    t1: u64,
    buf: [u8; BLAKE2B_BLOCK_LEN],
    buf_len: usize,
    out_len: usize,
}

impl Drop for Blake2b {
    fn drop(&mut self) {
        zeroize_u64s(&mut self.h);
        zeroize_bytes(&mut self.buf);
    }
}

impl Blake2b {
    /// Creates an unkeyed Blake2b hasher with digest length `out_len` (`1..=64`).
    pub fn new(out_len: usize) -> Result<Self, i64> {
        Self::new_keyed(out_len, &[])
    }

    /// Creates a Blake2b hasher with digest length `out_len` (`1..=64`) and optional `key`
    /// (`0..=64` bytes).
    pub fn new_keyed(out_len: usize, key: &[u8]) -> Result<Self, i64> {
        if out_len == 0 || out_len > BLAKE2B_MAX_OUT_LEN || key.len() > BLAKE2B_MAX_OUT_LEN {
            return Err(ERR_INVAL);
        }

        let mut h = BLAKE2B_IV;
        // RFC 7693 §2.5 parameter block word 0: fanout=1, depth=1, key_len, digest_len.
        h[0] ^= 0x0101_0000u64 ^ ((key.len() as u64) << 8) ^ (out_len as u64);

        let mut buf = [0u8; BLAKE2B_BLOCK_LEN];
        let buf_len = if !key.is_empty() {
            buf[..key.len()].copy_from_slice(key);
            BLAKE2B_BLOCK_LEN
        } else {
            0
        };

        Ok(Self {
            h,
            t0: 0,
            t1: 0,
            buf,
            buf_len,
            out_len,
        })
    }

    #[inline]
    fn add_counter(&mut self, inc: u64) {
        let (next_t0, carry) = self.t0.overflowing_add(inc);
        self.t0 = next_t0;
        if carry {
            self.t1 = self.t1.wrapping_add(1);
        }
    }

    fn compress(&mut self, block: &[u8; BLAKE2B_BLOCK_LEN], last: bool) {
        let mut m = [0u64; 16];
        for i in 0..16 {
            let o = i * 8;
            m[i] = u64::from_le_bytes([
                block[o],
                block[o + 1],
                block[o + 2],
                block[o + 3],
                block[o + 4],
                block[o + 5],
                block[o + 6],
                block[o + 7],
            ]);
        }

        let mut v = [0u64; 16];
        v[0..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&BLAKE2B_IV);
        v[12] ^= self.t0;
        v[13] ^= self.t1;
        if last {
            v[14] = !v[14];
        }

        for r in 0..12 {
            let s = &BLAKE2B_SIGMA[r % 10];
            blake2b_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            blake2b_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            blake2b_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            blake2b_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            blake2b_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            blake2b_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            blake2b_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            blake2b_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }

        zeroize_u64s(&mut m);
        zeroize_u64s(&mut v);
    }

    /// Absorbs `data` into the Blake2b state.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }

        // Only compress a full buffered block once we know at least 1 more byte follows,
        // so `finalize` always flags the true final block with `last = true`.
        if self.buf_len == BLAKE2B_BLOCK_LEN {
            let block = self.buf;
            self.add_counter(BLAKE2B_BLOCK_LEN as u64);
            self.compress(&block, false);
            self.buf_len = 0;
        }

        let need = BLAKE2B_BLOCK_LEN - self.buf_len;
        if data.len() <= need {
            self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
            self.buf_len += data.len();
            return;
        }

        if self.buf_len > 0 {
            self.buf[self.buf_len..BLAKE2B_BLOCK_LEN].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.add_counter(BLAKE2B_BLOCK_LEN as u64);
            self.compress(&block, false);
            self.buf_len = 0;
            data = &data[need..];
        }

        while data.len() > BLAKE2B_BLOCK_LEN {
            let mut block = [0u8; BLAKE2B_BLOCK_LEN];
            block.copy_from_slice(&data[..BLAKE2B_BLOCK_LEN]);
            self.add_counter(BLAKE2B_BLOCK_LEN as u64);
            self.compress(&block, false);
            zeroize_bytes(&mut block);
            data = &data[BLAKE2B_BLOCK_LEN..];
        }

        self.buf[..data.len()].copy_from_slice(data);
        self.buf_len = data.len();
    }

    /// Finalizes the hash and writes `self.out_len` bytes into `out`.
    pub fn finalize_into(mut self, out: &mut [u8]) -> Result<(), i64> {
        if out.len() != self.out_len {
            return Err(ERR_INVAL);
        }

        self.add_counter(self.buf_len as u64);
        for b in &mut self.buf[self.buf_len..BLAKE2B_BLOCK_LEN] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block, true);

        let mut full = [0u8; BLAKE2B_MAX_OUT_LEN];
        for i in 0..8 {
            full[i * 8..(i + 1) * 8].copy_from_slice(&self.h[i].to_le_bytes());
        }
        out.copy_from_slice(&full[..self.out_len]);
        zeroize_bytes(&mut full);
        Ok(())
    }

    /// Finalizes a 64-byte Blake2b-512 hash.
    pub fn finalize_64(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = self.finalize_into(&mut out);
        out
    }
}

/// Computes an unkeyed RFC 7693 Blake2b digest of length `out.len()` (`1..=64`).
pub fn blake2b(data: &[u8], out: &mut [u8]) -> Result<(), i64> {
    let mut h = Blake2b::new(out.len())?;
    h.update(data);
    h.finalize_into(out)
}

/// Computes a keyed RFC 7693 Blake2b digest of length `out.len()` (`1..=64`).
pub fn blake2b_keyed(key: &[u8], data: &[u8], out: &mut [u8]) -> Result<(), i64> {
    let mut h = Blake2b::new_keyed(out.len(), key)?;
    h.update(data);
    h.finalize_into(out)
}

/// Computes the 64-byte RFC 7693 Blake2b-512 digest of `data`.
pub fn blake2b_512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let _ = blake2b(data, &mut out);
    out
}

// ============================================================================
// RFC 9106 Argon2id (Version 0x13, Type = 2)
// ============================================================================

/// RFC 9106 Argon2 version 1.3 (`0x13`).
pub const ARGON2_VERSION: u32 = 0x13;

/// RFC 9106 Argon2id algorithm type identifier (`2`).
pub const ARGON2ID_TYPE: u32 = 2;

/// Number of synchronization slices per pass (RFC 9106 §3.1).
const SYNC_POINTS: usize = 4;

/// Number of `u64` words in a 1024-byte Argon2 memory block.
const BLOCK_QWORDS: usize = 128;

/// Size of one Argon2 memory block in bytes.
const BLOCK_BYTES: usize = 1024;

/// Maximum supported Argon2 parallelism lanes (guards against pathological allocations).
pub const ARGON2_MAX_LANES: u32 = 64;

/// Maximum supported Argon2 memory cost in KiB (256 MiB).
pub const ARGON2_MAX_M_COST_KIB: u32 = 256 * 1024;

/// Configurable RFC 9106 Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (`>= 8 * lanes`, rounded down to a multiple of `4 * lanes`).
    pub m_cost_kib: u32,
    /// Time cost (number of passes, `>= 1`).
    pub t_cost: u32,
    /// Degree of parallelism (`lanes >= 1`).
    pub lanes: u32,
}

impl Argon2Params {
    /// Balanced default for Cairn OS interactive vault unlock (1 MiB, 3 passes, 1 lane).
    pub const DEFAULT: Self = Self {
        m_cost_kib: 1024,
        t_cost: 3,
        lanes: 1,
    };

    /// Stronger desktop/server profile (19 MiB, 2 passes, 1 lane — OWASP minimum).
    pub const HIGH_SECURITY: Self = Self {
        m_cost_kib: 19_456,
        t_cost: 2,
        lanes: 1,
    };

    /// Lightweight profile for deterministic fast unit tests (32 KiB, 2 passes, 1 lane).
    pub const FAST_TEST: Self = Self {
        m_cost_kib: 32,
        t_cost: 2,
        lanes: 1,
    };

    /// Creates a new [`Argon2Params`] instance.
    #[inline]
    pub const fn new(m_cost_kib: u32, t_cost: u32, lanes: u32) -> Self {
        Self {
            m_cost_kib,
            t_cost,
            lanes,
        }
    }

    /// Validates parameter bounds per RFC 9106 §3.1 and Cairn memory safety caps.
    pub const fn validate(&self) -> Result<(), i64> {
        if self.lanes == 0 || self.lanes > ARGON2_MAX_LANES {
            return Err(ERR_INVAL);
        }
        if self.t_cost == 0 {
            return Err(ERR_INVAL);
        }
        let min_m = self.lanes.saturating_mul(8);
        if self.m_cost_kib < min_m || self.m_cost_kib > ARGON2_MAX_M_COST_KIB {
            return Err(ERR_INVAL);
        }
        Ok(())
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// 1024-byte Argon2 working memory block stored as 128 little-endian `u64` words.
#[derive(Clone)]
struct Block([u64; BLOCK_QWORDS]);

impl Block {
    const ZERO: Self = Self([0u64; BLOCK_QWORDS]);

    fn from_le_bytes(bytes: &[u8; BLOCK_BYTES]) -> Self {
        let mut out = [0u64; BLOCK_QWORDS];
        for i in 0..BLOCK_QWORDS {
            let o = i * 8;
            out[i] = u64::from_le_bytes([
                bytes[o],
                bytes[o + 1],
                bytes[o + 2],
                bytes[o + 3],
                bytes[o + 4],
                bytes[o + 5],
                bytes[o + 6],
                bytes[o + 7],
            ]);
        }
        Self(out)
    }

    fn to_le_bytes(&self) -> [u8; BLOCK_BYTES] {
        let mut out = [0u8; BLOCK_BYTES];
        for i in 0..BLOCK_QWORDS {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    #[inline]
    fn xor_assign(&mut self, rhs: &Self) {
        for i in 0..BLOCK_QWORDS {
            self.0[i] ^= rhs.0[i];
        }
    }

    #[inline]
    fn zeroize(&mut self) {
        zeroize_u64s(&mut self.0);
    }
}

/// RFC 9106 §3.6 `fBlaMka(x, y) = x + y + 2 * (x mod 2^32) * (y mod 2^32) mod 2^64`.
#[inline(always)]
fn f_blamka(x: u64, y: u64) -> u64 {
    let xy = (x as u32 as u64).wrapping_mul(y as u32 as u64);
    x.wrapping_add(y).wrapping_add(xy.wrapping_shl(1))
}

/// RFC 9106 §3.6 Blake2b-based round function `GB(a, b, c, d)`.
#[inline(always)]
fn gb(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
    *a = f_blamka(*a, *b);
    *d = (*d ^ *a).rotate_right(32);
    *c = f_blamka(*c, *d);
    *b = (*b ^ *c).rotate_right(24);
    *a = f_blamka(*a, *b);
    *d = (*d ^ *a).rotate_right(16);
    *c = f_blamka(*c, *d);
    *b = (*b ^ *c).rotate_right(63);
}

/// RFC 9106 §3.5 permutation `P` over 16 `u64` words (8 x 16-byte registers).
#[inline(always)]
fn blamka_round(v: &mut [u64; 16]) {
    let [
        mut v0,
        mut v1,
        mut v2,
        mut v3,
        mut v4,
        mut v5,
        mut v6,
        mut v7,
        mut v8,
        mut v9,
        mut v10,
        mut v11,
        mut v12,
        mut v13,
        mut v14,
        mut v15,
    ] = *v;

    gb(&mut v0, &mut v4, &mut v8, &mut v12);
    gb(&mut v1, &mut v5, &mut v9, &mut v13);
    gb(&mut v2, &mut v6, &mut v10, &mut v14);
    gb(&mut v3, &mut v7, &mut v11, &mut v15);

    gb(&mut v0, &mut v5, &mut v10, &mut v15);
    gb(&mut v1, &mut v6, &mut v11, &mut v12);
    gb(&mut v2, &mut v7, &mut v8, &mut v13);
    gb(&mut v3, &mut v4, &mut v9, &mut v14);

    *v = [
        v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
    ];
}

/// RFC 9106 §3.5 Argon2 compression function `G(X, Y)`.
fn compress_block(x: &Block, y: &Block) -> Block {
    let mut r = Block::ZERO;
    for i in 0..BLOCK_QWORDS {
        r.0[i] = x.0[i] ^ y.0[i];
    }
    let mut z = r.clone();

    // Apply P row-wise to 8 rows of 16 u64 words (each row = 8 x 16-byte registers).
    for row in 0..8 {
        let base = row * 16;
        let mut slice = [0u64; 16];
        slice.copy_from_slice(&z.0[base..base + 16]);
        blamka_round(&mut slice);
        z.0[base..base + 16].copy_from_slice(&slice);
    }

    // Apply P column-wise to 8 columns of 8 x 16-byte registers.
    for col in 0..8 {
        let c = col * 2;
        let mut slice = [
            z.0[c],
            z.0[c + 1],
            z.0[16 + c],
            z.0[16 + c + 1],
            z.0[32 + c],
            z.0[32 + c + 1],
            z.0[48 + c],
            z.0[48 + c + 1],
            z.0[64 + c],
            z.0[64 + c + 1],
            z.0[80 + c],
            z.0[80 + c + 1],
            z.0[96 + c],
            z.0[96 + c + 1],
            z.0[112 + c],
            z.0[112 + c + 1],
        ];
        blamka_round(&mut slice);
        z.0[c] = slice[0];
        z.0[c + 1] = slice[1];
        z.0[16 + c] = slice[2];
        z.0[16 + c + 1] = slice[3];
        z.0[32 + c] = slice[4];
        z.0[32 + c + 1] = slice[5];
        z.0[48 + c] = slice[6];
        z.0[48 + c + 1] = slice[7];
        z.0[64 + c] = slice[8];
        z.0[64 + c + 1] = slice[9];
        z.0[80 + c] = slice[10];
        z.0[80 + c + 1] = slice[11];
        z.0[96 + c] = slice[12];
        z.0[96 + c + 1] = slice[13];
        z.0[112 + c] = slice[14];
        z.0[112 + c + 1] = slice[15];
    }

    z.xor_assign(&r);
    r.zeroize();
    z
}

/// RFC 9106 §3.3 variable-length Blake2b hash `H'^T(input)`.
fn blake2b_long(input: &[u8], out: &mut [u8]) -> Result<(), i64> {
    let out_len = out.len();
    if out_len < 4 || out_len > u32::MAX as usize {
        return Err(ERR_INVAL);
    }
    let out_len_le = (out_len as u32).to_le_bytes();

    if out_len <= BLAKE2B_MAX_OUT_LEN {
        let mut h = Blake2b::new(out_len)?;
        h.update(&out_len_le);
        h.update(input);
        return h.finalize_into(out);
    }

    let mut v = [0u8; BLAKE2B_MAX_OUT_LEN];
    {
        let mut h = Blake2b::new(BLAKE2B_MAX_OUT_LEN)?;
        h.update(&out_len_le);
        h.update(input);
        h.finalize_into(&mut v)?;
    }
    out[..32].copy_from_slice(&v[..32]);

    let mut pos = 32usize;
    while out_len - pos > BLAKE2B_MAX_OUT_LEN {
        let mut next = [0u8; BLAKE2B_MAX_OUT_LEN];
        blake2b(&v, &mut next)?;
        v = next;
        out[pos..pos + 32].copy_from_slice(&v[..32]);
        pos += 32;
    }

    let rem = out_len - pos;
    blake2b(&v, &mut out[pos..pos + rem])?;
    zeroize_bytes(&mut v);
    Ok(())
}

/// Computes the next 1024-byte data-independent address block per RFC 9106 §3.4.1.1.
fn next_address_block(addr_block: &mut Block, input_block: &mut Block) {
    input_block.0[6] = input_block.0[6].wrapping_add(1);
    let zero = Block::ZERO;
    let first = compress_block(&zero, input_block);
    *addr_block = compress_block(&zero, &first);
}

/// Maps pseudo-random `j1` onto a valid reference block index within `ref_lane` (RFC 9106 §3.4.2).
fn map_ref_index(
    pass: usize,
    slice: usize,
    index: usize,
    lane: usize,
    ref_lane: usize,
    lane_len: usize,
    seg_len: usize,
    j1: u32,
) -> usize {
    let ref_area_size = if pass == 0 {
        if slice == 0 {
            index - 1
        } else if ref_lane == lane {
            slice * seg_len + index - 1
        } else {
            slice * seg_len - usize::from(index == 0)
        }
    } else if ref_lane == lane {
        lane_len - seg_len + index - 1
    } else {
        lane_len - seg_len - usize::from(index == 0)
    };

    let mut rel_pos = j1 as u64;
    rel_pos = (rel_pos * rel_pos) >> 32;
    rel_pos = (ref_area_size as u64) - 1 - (((ref_area_size as u64) * rel_pos) >> 32);

    let start_pos = if pass != 0 && slice != SYNC_POINTS - 1 {
        (slice + 1) * seg_len
    } else {
        0
    };

    (start_pos + rel_pos as usize) % lane_len
}

/// Derives a cryptographic key using RFC 9106 **Argon2id** (v0x13) with empty secret and
/// associated data.
///
/// All internal working memory blocks and intermediate digests are volatile-zeroized
/// before returning.
pub fn argon2id_hash(
    password: &[u8],
    salt: &[u8],
    params: Argon2Params,
    out: &mut [u8],
) -> Result<(), i64> {
    argon2id_hash_full(password, salt, &[], &[], params, out)
}

/// Derives a cryptographic key using RFC 9106 **Argon2id** (v0x13) with optional
/// `secret` (`K`) and associated data `ad` (`X`).
///
/// All internal working memory blocks and intermediate digests are volatile-zeroized
/// before returning.
pub fn argon2id_hash_full(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    params: Argon2Params,
    out: &mut [u8],
) -> Result<(), i64> {
    params.validate()?;
    if salt.len() < 8 || out.len() < 4 {
        return Err(ERR_INVAL);
    }
    if password.len() > u32::MAX as usize
        || salt.len() > u32::MAX as usize
        || secret.len() > u32::MAX as usize
        || ad.len() > u32::MAX as usize
        || out.len() > u32::MAX as usize
    {
        return Err(ERR_INVAL);
    }

    let p = params.lanes as usize;
    let t = params.t_cost as usize;
    let sync_mul = SYNC_POINTS * p;
    let m_prime = ((params.m_cost_kib as usize) / sync_mul) * sync_mul;
    let lane_len = m_prime / p;
    let seg_len = lane_len / SYNC_POINTS;

    // 1. Compute H_0 = Blake2b-512(p || T || m || t || v || y || len(P) || P || ...).
    let mut h0 = [0u8; 64];
    {
        let mut hasher = Blake2b::new(64)?;
        hasher.update(&params.lanes.to_le_bytes());
        hasher.update(&(out.len() as u32).to_le_bytes());
        hasher.update(&params.m_cost_kib.to_le_bytes());
        hasher.update(&params.t_cost.to_le_bytes());
        hasher.update(&ARGON2_VERSION.to_le_bytes());
        hasher.update(&ARGON2ID_TYPE.to_le_bytes());
        hasher.update(&(password.len() as u32).to_le_bytes());
        hasher.update(password);
        hasher.update(&(salt.len() as u32).to_le_bytes());
        hasher.update(salt);
        hasher.update(&(secret.len() as u32).to_le_bytes());
        hasher.update(secret);
        hasher.update(&(ad.len() as u32).to_le_bytes());
        hasher.update(ad);
        hasher.finalize_into(&mut h0)?;
    }

    // 2. Allocate working memory matrix B[p][lane_len] (each block = 1024 bytes).
    let mut blocks: Vec<Block> = vec![Block::ZERO; m_prime];

    // Initialize B[lane][0] and B[lane][1] for every lane.
    let mut seed_buf = [0u8; 72];
    seed_buf[..64].copy_from_slice(&h0);
    let mut block_bytes = [0u8; BLOCK_BYTES];
    for lane in 0..p {
        seed_buf[68..72].copy_from_slice(&(lane as u32).to_le_bytes());

        seed_buf[64..68].copy_from_slice(&0u32.to_le_bytes());
        blake2b_long(&seed_buf, &mut block_bytes)?;
        blocks[lane * lane_len] = Block::from_le_bytes(&block_bytes);

        seed_buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        blake2b_long(&seed_buf, &mut block_bytes)?;
        blocks[lane * lane_len + 1] = Block::from_le_bytes(&block_bytes);
    }
    zeroize_bytes(&mut seed_buf);
    zeroize_bytes(&mut h0);

    // 3. Fill all passes, synchronization slices, and lanes.
    let mut addr_block = Block::ZERO;
    let mut input_block = Block::ZERO;

    for pass in 0..t {
        for slice in 0..SYNC_POINTS {
            // Argon2id: data-independent addressing in pass 0, slices 0 and 1;
            // data-dependent addressing everywhere else (RFC 9106 §3.4).
            let data_independent = pass == 0 && slice < 2;

            for lane in 0..p {
                if data_independent {
                    input_block.zeroize();
                    input_block.0[0] = pass as u64;
                    input_block.0[1] = lane as u64;
                    input_block.0[2] = slice as u64;
                    input_block.0[3] = m_prime as u64;
                    input_block.0[4] = t as u64;
                    input_block.0[5] = ARGON2ID_TYPE as u64;
                    if pass == 0 && slice == 0 {
                        next_address_block(&mut addr_block, &mut input_block);
                    }
                }

                let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 };
                let lane_base = lane * lane_len;

                for idx in start_idx..seg_len {
                    let curr_off = slice * seg_len + idx;
                    let prev_off = if curr_off == 0 {
                        lane_len - 1
                    } else {
                        curr_off - 1
                    };

                    let pseudo_rand = if data_independent {
                        if idx % BLOCK_QWORDS == 0 {
                            next_address_block(&mut addr_block, &mut input_block);
                        }
                        addr_block.0[idx % BLOCK_QWORDS]
                    } else {
                        blocks[lane_base + prev_off].0[0]
                    };

                    let j1 = pseudo_rand as u32;
                    let j2 = (pseudo_rand >> 32) as u32;
                    let ref_lane = if pass == 0 && slice == 0 {
                        lane
                    } else {
                        (j2 as usize) % p
                    };
                    let ref_off = map_ref_index(
                        pass, slice, idx, lane, ref_lane, lane_len, seg_len, j1,
                    );

                    let computed = compress_block(
                        &blocks[lane_base + prev_off],
                        &blocks[ref_lane * lane_len + ref_off],
                    );

                    if pass == 0 {
                        blocks[lane_base + curr_off] = computed;
                    } else {
                        blocks[lane_base + curr_off].xor_assign(&computed);
                    }
                }
            }
        }
    }

    // 4. Finalize C = B[0][q-1] ^ B[1][q-1] ^ ... ^ B[p-1][q-1] and compute H'^T(C).
    let mut final_block = blocks[lane_len - 1].clone();
    for lane in 1..p {
        final_block.xor_assign(&blocks[lane * lane_len + lane_len - 1]);
    }
    block_bytes = final_block.to_le_bytes();
    let res = blake2b_long(&block_bytes, out);

    // 5. Volatile-zeroize all working memory blocks and intermediate secrets before returning.
    addr_block.zeroize();
    input_block.zeroize();
    final_block.zeroize();
    zeroize_bytes(&mut block_bytes);
    for blk in &mut blocks {
        blk.zeroize();
    }

    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hex::hex;

    #[test]
    fn blake2b_512_rfc7693_vectors() {
        // RFC 7693 Appendix A: Blake2b-512("abc")
        let digest_abc = blake2b_512(b"abc");
        let expected_abc = hex(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
        );
        assert_eq!(digest_abc.as_slice(), expected_abc.as_slice());

        // Blake2b-512("")
        let digest_empty = blake2b_512(b"");
        let expected_empty = hex(
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
        );
        assert_eq!(digest_empty.as_slice(), expected_empty.as_slice());

        // Incremental streaming over multi-block boundary (> 128 bytes) matches one-shot.
        let mut msg = Vec::with_capacity(300);
        for i in 0..300usize {
            msg.push((i & 0xFF) as u8);
        }
        let oneshot = blake2b_512(&msg);
        let mut streamed = Blake2b::new(64).unwrap();
        streamed.update(&msg[..13]);
        streamed.update(&msg[13..128]);
        streamed.update(&msg[128..129]);
        streamed.update(&msg[129..256]);
        streamed.update(&msg[256..]);
        assert_eq!(streamed.finalize_64(), oneshot);

        // Variable output length (32 bytes) + keyed MAC validation.
        let mut out32 = [0u8; 32];
        blake2b(b"abc", &mut out32).unwrap();
        let expected_256 =
            hex("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
        assert_eq!(out32.as_slice(), expected_256.as_slice());

        let mut mac1 = [0u8; 32];
        let mut mac2 = [0u8; 32];
        blake2b_keyed(b"secret-key", b"message", &mut mac1).unwrap();
        blake2b_keyed(b"secret-kez", b"message", &mut mac2).unwrap();
        assert_ne!(mac1, mac2);

        // Reject invalid lengths.
        assert_eq!(blake2b(b"x", &mut []), Err(ERR_INVAL));
        let mut too_big = [0u8; 65];
        assert_eq!(blake2b(b"x", &mut too_big), Err(ERR_INVAL));
        assert_eq!(blake2b_keyed(&[0u8; 65], b"x", &mut out32), Err(ERR_INVAL));
    }

    #[test]
    fn argon2id_rfc9106_section_5_3_vector() {
        // Official RFC 9106 §5.3 Argon2id test vector:
        // t = 3, m = 32 KiB, p = 4, taglen = 32, v = 0x13
        let password = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let secret = [0x03u8; 8];
        let ad = [0x04u8; 12];
        let params = Argon2Params::new(32, 3, 4);

        let mut tag = [0u8; 32];
        argon2id_hash_full(&password, &salt, &secret, &ad, params, &mut tag)
            .expect("RFC 9106 Argon2id vector");

        let expected = hex(
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
        );
        assert_eq!(tag.as_slice(), expected.as_slice());
    }

    #[test]
    fn argon2id_multi_address_block_and_sensitivity() {
        // m = 1024 KiB, p = 1 -> q = 1024, seg_len = 256 > 128, exercising address-block refill.
        let params = Argon2Params::new(1024, 2, 1);
        let salt = [0x5Au8; 16];
        let mut out_a = [0u8; 32];
        let mut out_b = [0u8; 32];
        let mut out_c = [0u8; 32];

        argon2id_hash(b"correct horse battery staple", &salt, params, &mut out_a).unwrap();
        argon2id_hash(b"correct horse battery staple", &salt, params, &mut out_b).unwrap();
        argon2id_hash(b"correct horse battery staplf", &salt, params, &mut out_c).unwrap();

        assert_eq!(out_a, out_b);
        assert_ne!(out_a, out_c);

        // Long output > 64 bytes exercises H'^T multi-round expansion.
        let mut out_long = [0u8; 96];
        argon2id_hash(b"pass", &salt, Argon2Params::FAST_TEST, &mut out_long).unwrap();
        assert_ne!(out_long, [0u8; 96]);
    }

    #[test]
    fn argon2id_rejects_invalid_params() {
        let salt = [0x11u8; 16];
        let mut out = [0u8; 32];

        assert_eq!(
            argon2id_hash(b"pw", &salt, Argon2Params::new(32, 0, 1), &mut out),
            Err(ERR_INVAL)
        );
        assert_eq!(
            argon2id_hash(b"pw", &salt, Argon2Params::new(32, 1, 0), &mut out),
            Err(ERR_INVAL)
        );
        assert_eq!(
            argon2id_hash(b"pw", &salt, Argon2Params::new(16, 1, 4), &mut out),
            Err(ERR_INVAL)
        );
        assert_eq!(
            argon2id_hash(b"pw", &[0u8; 7], Argon2Params::FAST_TEST, &mut out),
            Err(ERR_INVAL)
        );
        let mut tiny = [0u8; 3];
        assert_eq!(
            argon2id_hash(b"pw", &salt, Argon2Params::FAST_TEST, &mut tiny),
            Err(ERR_INVAL)
        );
    }
}
