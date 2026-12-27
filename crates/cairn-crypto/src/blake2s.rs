#![forbid(unsafe_code)]
//! Pure `#![no_std]` RFC 7693 BLAKE2s, HMAC-BLAKE2s, and WireGuard HKDF-BLAKE2s (`kdf1`/`kdf2`/`kdf3`).
//!
//! Zero external dependencies (`core` only), `#![forbid(unsafe_code)]`, with volatile
//! zeroization of internal hash state and key buffers on drop:
//! - [`Blake2s`]: Incremental RFC 7693 BLAKE2s with variable digest length (`1..=32` bytes)
//!   and optional key (`0..=32` bytes).
//! - [`Blake2s256`]: Incremental 256-bit BLAKE2s hasher.
//! - [`Blake2s128`]: Incremental 128-bit BLAKE2s keyed MAC (WireGuard `mac1`/`mac2`).
//! - [`blake2s_256`], [`blake2s_mac`], [`hmac_blake2s`], [`kdf1`], [`kdf2`], [`kdf3`].

use crate::{ERR_INVAL, zeroize_bytes, zeroize_u32s};

/// BLAKE2s initialization vector (identical to SHA-256 IV, RFC 7693 §2.6).
const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

/// BLAKE2s message word permutation schedule for its 10 rounds (RFC 7693 §2.7).
const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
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

/// BLAKE2s input block size in bytes.
pub const BLAKE2S_BLOCK_LEN: usize = 64;

/// Maximum BLAKE2s digest length in bytes.
pub const BLAKE2S_MAX_OUT_LEN: usize = 32;

/// Maximum BLAKE2s key length in bytes.
pub const BLAKE2S_MAX_KEY_LEN: usize = 32;

/// Digest length in bytes for BLAKE2s-256.
pub const BLAKE2S_256_LEN: usize = 32;

/// Digest length in bytes for BLAKE2s-128 (WireGuard `mac1`/`mac2`).
pub const BLAKE2S_128_LEN: usize = 16;

#[inline(always)]
fn blake2s_g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// Incremental RFC 7693 BLAKE2s hasher supporting `1..=32` byte digests and optional
/// `0..=32` byte keys.
pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buf: [u8; BLAKE2S_BLOCK_LEN],
    buf_len: usize,
    out_len: usize,
}

impl Drop for Blake2s {
    fn drop(&mut self) {
        zeroize_u32s(&mut self.h);
        zeroize_bytes(&mut self.buf);
    }
}

impl Blake2s {
    /// Creates an unkeyed BLAKE2s hasher with digest length `out_len` (`1..=32`).
    pub fn new(out_len: usize) -> Result<Self, i64> {
        Self::new_keyed(out_len, &[])
    }

    /// Creates a BLAKE2s hasher with digest length `out_len` (`1..=32`) and optional
    /// `key` (`0..=32` bytes).
    pub fn new_keyed(out_len: usize, key: &[u8]) -> Result<Self, i64> {
        if out_len == 0 || out_len > BLAKE2S_MAX_OUT_LEN || key.len() > BLAKE2S_MAX_KEY_LEN {
            return Err(ERR_INVAL);
        }

        let mut h = BLAKE2S_IV;
        // RFC 7693 §2.5 parameter block word 0: fanout=1, depth=1, key_len, digest_len.
        h[0] ^= 0x0101_0000u32 ^ ((key.len() as u32) << 8) ^ (out_len as u32);

        let mut buf = [0u8; BLAKE2S_BLOCK_LEN];
        let buf_len = if !key.is_empty() {
            buf[..key.len()].copy_from_slice(key);
            BLAKE2S_BLOCK_LEN
        } else {
            0
        };

        Ok(Self {
            h,
            t: 0,
            buf,
            buf_len,
            out_len,
        })
    }

    fn compress(&mut self, block: &[u8; BLAKE2S_BLOCK_LEN], last: bool) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            let o = i * 4;
            m[i] = u32::from_le_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }

        let mut v = [0u32; 16];
        v[0..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if last {
            v[14] = !v[14];
        }

        for s in &BLAKE2S_SIGMA {
            blake2s_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            blake2s_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            blake2s_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            blake2s_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            blake2s_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            blake2s_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            blake2s_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            blake2s_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }

        zeroize_u32s(&mut m);
        zeroize_u32s(&mut v);
    }

    /// Absorbs `data` into the BLAKE2s state.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }

        // Only compress a full buffered block once at least 1 more byte follows so
        // `finalize_into` always flags the true final block with `last = true`.
        if self.buf_len == BLAKE2S_BLOCK_LEN {
            let block = self.buf;
            self.t = self.t.wrapping_add(BLAKE2S_BLOCK_LEN as u64);
            self.compress(&block, false);
            self.buf_len = 0;
        }

        let need = BLAKE2S_BLOCK_LEN - self.buf_len;
        if data.len() <= need {
            self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
            self.buf_len += data.len();
            return;
        }

        if self.buf_len > 0 {
            self.buf[self.buf_len..BLAKE2S_BLOCK_LEN].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.t = self.t.wrapping_add(BLAKE2S_BLOCK_LEN as u64);
            self.compress(&block, false);
            self.buf_len = 0;
            data = &data[need..];
        }

        while data.len() > BLAKE2S_BLOCK_LEN {
            let mut block = [0u8; BLAKE2S_BLOCK_LEN];
            block.copy_from_slice(&data[..BLAKE2S_BLOCK_LEN]);
            self.t = self.t.wrapping_add(BLAKE2S_BLOCK_LEN as u64);
            self.compress(&block, false);
            zeroize_bytes(&mut block);
            data = &data[BLAKE2S_BLOCK_LEN..];
        }

        self.buf[..data.len()].copy_from_slice(data);
        self.buf_len = data.len();
    }

    /// Finalizes the hash and writes `self.out_len` bytes into `out`.
    pub fn finalize_into(mut self, out: &mut [u8]) -> Result<(), i64> {
        if out.len() != self.out_len {
            return Err(ERR_INVAL);
        }

        self.t = self.t.wrapping_add(self.buf_len as u64);
        for b in &mut self.buf[self.buf_len..BLAKE2S_BLOCK_LEN] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block, true);

        let mut full = [0u8; BLAKE2S_MAX_OUT_LEN];
        for i in 0..8 {
            full[i * 4..(i + 1) * 4].copy_from_slice(&self.h[i].to_le_bytes());
        }
        out.copy_from_slice(&full[..self.out_len]);
        zeroize_bytes(&mut full);
        Ok(())
    }

    /// Finalizes a 32-byte BLAKE2s-256 hash.
    pub fn finalize_32(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let _ = self.finalize_into(&mut out);
        out
    }

    /// Finalizes a 16-byte BLAKE2s-128 hash or MAC.
    pub fn finalize_16(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        let _ = self.finalize_into(&mut out);
        out
    }
}

/// Incremental unkeyed (or keyed) 256-bit RFC 7693 BLAKE2s hasher.
pub struct Blake2s256(Blake2s);

impl Default for Blake2s256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2s256 {
    /// Creates an unkeyed BLAKE2s-256 hasher.
    pub fn new() -> Self {
        Self(Blake2s::new(BLAKE2S_256_LEN).expect("32 is a valid BLAKE2s digest length"))
    }

    /// Creates a keyed BLAKE2s-256 hasher with `key` (`0..=32` bytes).
    pub fn new_keyed(key: &[u8]) -> Result<Self, i64> {
        Ok(Self(Blake2s::new_keyed(BLAKE2S_256_LEN, key)?))
    }

    /// Absorbs `data` into the hasher state.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finalizes and returns the 32-byte digest.
    #[inline]
    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize_32()
    }
}

/// Incremental 128-bit RFC 7693 BLAKE2s keyed MAC (used for WireGuard `mac1`/`mac2`).
pub struct Blake2s128(Blake2s);

impl Default for Blake2s128 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2s128 {
    /// Creates an unkeyed BLAKE2s-128 hasher.
    pub fn new() -> Self {
        Self(Blake2s::new(BLAKE2S_128_LEN).expect("16 is a valid BLAKE2s digest length"))
    }

    /// Creates a keyed BLAKE2s-128 MAC hasher with `key` (`0..=32` bytes).
    pub fn new_keyed(key: &[u8]) -> Result<Self, i64> {
        Ok(Self(Blake2s::new_keyed(BLAKE2S_128_LEN, key)?))
    }

    /// Absorbs `data` into the MAC state.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finalizes and returns the 16-byte MAC tag.
    #[inline]
    pub fn finalize(self) -> [u8; 16] {
        self.0.finalize_16()
    }
}

/// Computes an unkeyed RFC 7693 BLAKE2s digest of length `out.len()` (`1..=32`).
pub fn blake2s(data: &[u8], out: &mut [u8]) -> Result<(), i64> {
    let mut h = Blake2s::new(out.len())?;
    h.update(data);
    h.finalize_into(out)
}

/// Computes a keyed RFC 7693 BLAKE2s digest of length `out.len()` (`1..=32`).
pub fn blake2s_keyed(key: &[u8], data: &[u8], out: &mut [u8]) -> Result<(), i64> {
    let mut h = Blake2s::new_keyed(out.len(), key)?;
    h.update(data);
    h.finalize_into(out)
}

/// Computes the 32-byte unkeyed RFC 7693 BLAKE2s-256 digest of `data`.
pub fn blake2s_256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    h.finalize()
}

/// Computes the 16-byte keyed RFC 7693 BLAKE2s-128 MAC of `data` under `key` (`0..=32` bytes).
///
/// Used by WireGuard for `mac1` (32-byte key) and `mac2` (16-byte cookie key).
///
/// # Panics
/// Panics if `key.len() > BLAKE2S_MAX_KEY_LEN` (32 bytes). Use [`blake2s_keyed`] for a
/// fallible interface when accepting untrusted key lengths.
pub fn blake2s_mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut h = Blake2s128::new_keyed(key).expect("BLAKE2s MAC key must be <= 32 bytes");
    h.update(data);
    h.finalize()
}

/// Computes RFC 2104 HMAC-BLAKE2s-256 over `data` using `key` (block size 64 bytes).
pub fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; BLAKE2S_BLOCK_LEN];
    if key.len() > BLAKE2S_BLOCK_LEN {
        let hashed = blake2s_256(key);
        key_block[..BLAKE2S_256_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLAKE2S_BLOCK_LEN];
    let mut opad = [0x5Cu8; BLAKE2S_BLOCK_LEN];
    for i in 0..BLAKE2S_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Blake2s256::new();
    inner.update(&ipad);
    inner.update(data);
    let mut inner_hash = inner.finalize();

    let mut outer = Blake2s256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let out = outer.finalize();

    zeroize_bytes(&mut key_block);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner_hash);
    out
}

/// WireGuard HKDF-BLAKE2s 1-output KDF (`Kdf1(key, input)`):
/// `t0 = HMAC(key, input)`, returns `t1 = HMAC(t0, [0x01])`.
pub fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut t0 = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&t0, &[0x01]);
    zeroize_bytes(&mut t0);
    t1
}

/// WireGuard HKDF-BLAKE2s 2-output KDF (`Kdf2(key, input)`):
/// `t0 = HMAC(key, input)`, `t1 = HMAC(t0, [0x01])`, `t2 = HMAC(t0, t1 || [0x02])`.
pub fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut t0 = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&t0, &[0x01]);

    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&t1);
    buf[32] = 0x02;
    let t2 = hmac_blake2s(&t0, &buf);

    zeroize_bytes(&mut buf);
    zeroize_bytes(&mut t0);
    (t1, t2)
}

/// WireGuard HKDF-BLAKE2s 3-output KDF (`Kdf3(key, input)`):
/// `t0 = HMAC(key, input)`, `t1 = HMAC(t0, [0x01])`, `t2 = HMAC(t0, t1 || [0x02])`,
/// `t3 = HMAC(t0, t2 || [0x03])`.
pub fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut t0 = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&t0, &[0x01]);

    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&t1);
    buf[32] = 0x02;
    let t2 = hmac_blake2s(&t0, &buf);

    buf[..32].copy_from_slice(&t2);
    buf[32] = 0x03;
    let t3 = hmac_blake2s(&t0, &buf);

    zeroize_bytes(&mut buf);
    zeroize_bytes(&mut t0);
    (t1, t2, t3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hex::{hex, hex32};

    fn hex16(s: &str) -> [u8; 16] {
        let v = hex(s);
        let mut out = [0u8; 16];
        out.copy_from_slice(&v);
        out
    }

    #[test]
    fn blake2s_256_rfc7693_vectors() {
        // RFC 7693 / BLAKE2s-256 official test vectors: "" and "abc".
        assert_eq!(
            blake2s_256(b""),
            hex32("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")
        );
        assert_eq!(
            blake2s_256(b"abc"),
            hex32("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
        );

        // WireGuard CONSTRUCTION and IDENTIFIER initial chain key & hash.
        let c0 = blake2s_256(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
        assert_eq!(
            c0,
            hex32("60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36")
        );
        let mut h = Blake2s256::new();
        h.update(&c0);
        h.update(b"WireGuard v1 zx2c4 Jason@zx2c4.com");
        assert_eq!(
            h.finalize(),
            hex32("2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3")
        );
    }

    #[test]
    fn blake2s_keyed_and_128_mac_vectors() {
        let mut key32 = [0u8; 32];
        for (i, b) in key32.iter_mut().enumerate() {
            *b = i as u8;
        }

        // Unkeyed BLAKE2s-128.
        let mut h_empty = Blake2s128::new();
        h_empty.update(b"");
        assert_eq!(h_empty.finalize(), hex16("64550d6ffe2c0a01a14aba1eade0200c"));
        let mut h_abc = Blake2s128::new();
        h_abc.update(b"abc");
        assert_eq!(h_abc.finalize(), hex16("aa4938119b1dc7b87cbad0ffd200d0ae"));

        // Keyed BLAKE2s-256.
        let mut out32 = [0u8; 32];
        blake2s_keyed(&key32, b"", &mut out32).expect("keyed 256 empty");
        assert_eq!(
            out32,
            hex32("48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49")
        );
        blake2s_keyed(&key32, b"abc", &mut out32).expect("keyed 256 abc");
        assert_eq!(
            out32,
            hex32("a281f725754969a702f6fe36fc591b7def866e4b70173ece402fc01c064d6b65")
        );

        // Keyed BLAKE2s-128 MAC (32-byte key and 16-byte cookie key).
        assert_eq!(
            blake2s_mac(&key32, b"abc"),
            hex16("61ba5f165c194692e09d12520cc4c74a")
        );

        // Multi-block streaming consistency (257 bytes > 4 blocks).
        let mut long_msg = [0u8; 257];
        for (i, b) in long_msg.iter_mut().enumerate() {
            *b = ((i * 7 + 3) & 0xFF) as u8;
        }
        assert_eq!(
            blake2s_256(&long_msg),
            hex32("3479d996655879f4c3125aea805ea2790e1718545874f753979f3e46debed559")
        );
        assert_eq!(
            blake2s_mac(&key32[..16], &long_msg),
            hex16("5216e59db79a756fddf87f6c7f2cc2df")
        );

        // Chunked incremental feeding (1, 13, 64, 65, remainder bytes) matches one-shot.
        let mut stream = Blake2s256::new();
        stream.update(&long_msg[0..1]);
        stream.update(&long_msg[1..14]);
        stream.update(&long_msg[14..78]);
        stream.update(&long_msg[78..143]);
        stream.update(&long_msg[143..]);
        assert_eq!(stream.finalize(), blake2s_256(&long_msg));

        // Exact block boundary (64 bytes, 128 bytes) chunked vs one-shot.
        let mut s64 = Blake2s256::new();
        s64.update(&long_msg[..64]);
        assert_eq!(s64.finalize(), blake2s_256(&long_msg[..64]));

        let mut s128 = Blake2s128::new_keyed(&key32[..16]).expect("keyed 128");
        s128.update(&long_msg[..64]);
        s128.update(&long_msg[64..128]);
        assert_eq!(s128.finalize(), blake2s_mac(&key32[..16], &long_msg[..128]));

        // Reject invalid parameters.
        assert_eq!(Blake2s::new(0).err(), Some(ERR_INVAL));
        assert_eq!(Blake2s::new(33).err(), Some(ERR_INVAL));
        assert_eq!(Blake2s::new_keyed(32, &[0u8; 33]).err(), Some(ERR_INVAL));
    }

    #[test]
    fn hmac_blake2s_and_wireguard_kdf_vectors() {
        assert_eq!(
            hmac_blake2s(b"key", b"The quick brown fox jumps over the lazy dog"),
            hex32("f93215bb90d4af4c3061cd932fb169fb8bb8a91d0b4022baea1271e1323cd9a0")
        );

        let mut long_key = [0u8; 80];
        for (i, b) in long_key.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(
            hmac_blake2s(&long_key, b"wireguard-kdf-test"),
            hex32("00a9e76b2237d33e4a8a9140860bf43967edd8cbd66550c77e67d3df09ceeed2")
        );

        let c0 = blake2s_256(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
        let exp1 = hex32("b58cc55b688b51fcda705a763c82c5a1ea46dab2cfaeedc9c8f6bc0df2871ad8");
        let exp2 = hex32("3064288b2ce6072476471566eabb2ab5bbbb06904ba6b0b8e0e785b713b31fc8");
        let exp3 = hex32("a6e4e28580f50a3ad5f3fdcc00254bc616a28d39ecb88ff1dafb94b8ec21d8af");

        assert_eq!(kdf1(&c0, b"input"), exp1);
        assert_eq!(kdf2(&c0, b"input"), (exp1, exp2));
        assert_eq!(kdf3(&c0, b"input"), (exp1, exp2, exp3));
    }
}
