//! Pure `#![no_std]` RFC 1950 (zlib + Adler-32) and RFC 1951 (DEFLATE) codec.
//!
//! Supports full decompression of stored (type 0), fixed Huffman (type 1), and
//! dynamic Huffman (type 2) DEFLATE streams, plus fixed-Huffman LZ77 / stored
//! compression for writing standard Git-compatible loose objects.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::{GitError, GitResult};

const ADLER_MOD: u32 = 65521;
/// Hard safety limit on inflated output (64 MiB) to guard against corrupt streams.
const MAX_INFLATE_BYTES: usize = 64 * 1024 * 1024;

/// Compute RFC 1950 Adler-32 checksum.
pub fn adler32(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= ADLER_MOD;
        s2 %= ADLER_MOD;
    }
    (s2 << 16) | s1
}

/// Length base values for symbols 257..=285 (RFC 1951 §3.2.5).
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];

/// Extra bits for length symbols 257..=285.
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

/// Distance base values for symbols 0..=29 (RFC 1951 §3.2.5).
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

/// Extra bits for distance symbols 0..=29.
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Order of code length code lengths in dynamic Huffman header (RFC 1951 §3.2.7).
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn read_bits(&mut self, n: u8) -> GitResult<u32> {
        if n == 0 {
            return Ok(0);
        }
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(GitError::CorruptZlib("unexpected EOF in deflate stream"));
            }
            self.bit_buf |= (self.data[self.byte_pos] as u32) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        let mask = (1u32 << n) - 1;
        let val = self.bit_buf & mask;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bit_count % 8;
        self.bit_buf >>= discard;
        self.bit_count -= discard;
        // Rewind any full unused bytes buffered (normally 0 because bit_count < 8).
        let unread_bytes = (self.bit_count / 8) as usize;
        self.byte_pos -= unread_bytes;
        self.bit_buf = 0;
        self.bit_count = 0;
    }

    fn read_u16_le(&mut self) -> GitResult<u16> {
        self.align_to_byte();
        if self.byte_pos + 2 > self.data.len() {
            return Err(GitError::CorruptZlib("unexpected EOF reading u16"));
        }
        let v = u16::from_le_bytes([self.data[self.byte_pos], self.data[self.byte_pos + 1]]);
        self.byte_pos += 2;
        Ok(v)
    }

    fn read_exact_slice(&mut self, len: usize) -> GitResult<&'a [u8]> {
        self.align_to_byte();
        let end = self
            .byte_pos
            .checked_add(len)
            .ok_or(GitError::CorruptZlib("stored block length overflow"))?;
        if end > self.data.len() {
            return Err(GitError::CorruptZlib("truncated stored block"));
        }
        let slice = &self.data[self.byte_pos..end];
        self.byte_pos = end;
        Ok(slice)
    }
}

struct HuffmanDecoder {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanDecoder {
    fn from_lengths(lengths: &[u8]) -> GitResult<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(GitError::CorruptZlib("huffman code length > 15"));
            }
            if len > 0 {
                counts[len as usize] += 1;
            }
        }

        // Verify code tree is not over-subscribed.
        let mut left: i32 = 1;
        for &c in &counts[1..=15] {
            left <<= 1;
            left -= c as i32;
            if left < 0 {
                return Err(GitError::CorruptZlib("oversubscribed huffman tree"));
            }
        }

        let mut offsets = [0usize; 16];
        let mut total = 0usize;
        for len in 1..=15 {
            offsets[len] = total;
            total += counts[len] as usize;
        }

        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize];
                symbols[idx] = sym as u16;
                offsets[len as usize] = idx + 1;
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> GitResult<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=15 {
            code |= reader.read_bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                let pos = index + (code - first) as usize;
                return self
                    .symbols
                    .get(pos)
                    .copied()
                    .ok_or(GitError::CorruptZlib("huffman symbol index out of range"));
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(GitError::CorruptZlib("invalid huffman code"))
    }
}

fn fixed_huffman_tables() -> (HuffmanDecoder, HuffmanDecoder) {
    let mut lit_lengths = [0u8; 288];
    for b in &mut lit_lengths[0..=143] {
        *b = 8;
    }
    for b in &mut lit_lengths[144..=255] {
        *b = 9;
    }
    for b in &mut lit_lengths[256..=279] {
        *b = 7;
    }
    for b in &mut lit_lengths[280..=287] {
        *b = 8;
    }
    let dist_lengths = [5u8; 32];
    let lit = HuffmanDecoder::from_lengths(&lit_lengths).expect("valid fixed litlen table");
    let dist = HuffmanDecoder::from_lengths(&dist_lengths).expect("valid fixed dist table");
    (lit, dist)
}

fn read_dynamic_tables(reader: &mut BitReader<'_>) -> GitResult<(HuffmanDecoder, HuffmanDecoder)> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 32 {
        return Err(GitError::CorruptZlib("invalid dynamic huffman header counts"));
    }

    let mut cl_lengths = [0u8; 19];
    for &idx in &CL_ORDER[..hclen] {
        cl_lengths[idx] = reader.read_bits(3)? as u8;
    }
    let cl_dec = HuffmanDecoder::from_lengths(&cl_lengths)?;

    let total = hlit + hdist;
    let mut all_lengths = Vec::with_capacity(total);
    while all_lengths.len() < total {
        let sym = cl_dec.decode(reader)?;
        match sym {
            0..=15 => all_lengths.push(sym as u8),
            16 => {
                let prev = *all_lengths
                    .last()
                    .ok_or(GitError::CorruptZlib("repeat code 16 with no previous length"))?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if all_lengths.len() + repeat > total {
                    return Err(GitError::CorruptZlib("code length overflow on 16"));
                }
                for _ in 0..repeat {
                    all_lengths.push(prev);
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if all_lengths.len() + repeat > total {
                    return Err(GitError::CorruptZlib("code length overflow on 17"));
                }
                for _ in 0..repeat {
                    all_lengths.push(0);
                }
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if all_lengths.len() + repeat > total {
                    return Err(GitError::CorruptZlib("code length overflow on 18"));
                }
                for _ in 0..repeat {
                    all_lengths.push(0);
                }
            }
            _ => return Err(GitError::CorruptZlib("invalid code length symbol")),
        }
    }

    let lit_dec = HuffmanDecoder::from_lengths(&all_lengths[..hlit])?;
    let dist_dec = HuffmanDecoder::from_lengths(&all_lengths[hlit..])?;
    Ok((lit_dec, dist_dec))
}

fn inflate_huffman_block(
    reader: &mut BitReader<'_>,
    lit_dec: &HuffmanDecoder,
    dist_dec: &HuffmanDecoder,
    out: &mut Vec<u8>,
) -> GitResult<()> {
    loop {
        let sym = lit_dec.decode(reader)?;
        if sym < 256 {
            if out.len() >= MAX_INFLATE_BYTES {
                return Err(GitError::CorruptZlib("inflated output exceeds size limit"));
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else if sym <= 285 {
            let len_idx = (sym - 257) as usize;
            let extra_len = reader.read_bits(LEN_EXTRA[len_idx])? as usize;
            let length = LEN_BASE[len_idx] as usize + extra_len;

            let dist_sym = dist_dec.decode(reader)? as usize;
            if dist_sym >= DIST_BASE.len() {
                return Err(GitError::CorruptZlib("invalid distance symbol"));
            }
            let extra_dist = reader.read_bits(DIST_EXTRA[dist_sym])? as usize;
            let distance = DIST_BASE[dist_sym] as usize + extra_dist;
            if distance == 0 || distance > out.len() {
                return Err(GitError::CorruptZlib("distance exceeds output history"));
            }
            if out.len().saturating_add(length) > MAX_INFLATE_BYTES {
                return Err(GitError::CorruptZlib("inflated output exceeds size limit"));
            }

            let start = out.len() - distance;
            for i in 0..length {
                let b = out[start + i];
                out.push(b);
            }
        } else {
            return Err(GitError::CorruptZlib("invalid literal/length symbol"));
        }
    }
}

/// Decompress a raw RFC 1951 DEFLATE stream, returning `(output, bytes_consumed)`.
pub fn inflate_raw_with_consumed(input: &[u8]) -> GitResult<(Vec<u8>, usize)> {
    let mut reader = BitReader::new(input);
    let mut out = Vec::new();

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                let len = reader.read_u16_le()?;
                let nlen = reader.read_u16_le()?;
                if len != !nlen {
                    return Err(GitError::CorruptZlib("stored block len/nlen mismatch"));
                }
                let slice = reader.read_exact_slice(len as usize)?;
                if out.len().saturating_add(slice.len()) > MAX_INFLATE_BYTES {
                    return Err(GitError::CorruptZlib("inflated output exceeds size limit"));
                }
                out.extend_from_slice(slice);
            }
            1 => {
                let (lit, dist) = fixed_huffman_tables();
                inflate_huffman_block(&mut reader, &lit, &dist, &mut out)?;
            }
            2 => {
                let (lit, dist) = read_dynamic_tables(&mut reader)?;
                inflate_huffman_block(&mut reader, &lit, &dist, &mut out)?;
            }
            _ => return Err(GitError::CorruptZlib("reserved deflate block type 3")),
        }

        if bfinal != 0 {
            break;
        }
    }

    reader.align_to_byte();
    Ok((out, reader.byte_pos))
}

/// Decompress an RFC 1950 zlib stream, returning `(decompressed, total_bytes_consumed)`.
///
/// Essential for Git packfiles where zlib streams are concatenated back-to-back.
pub fn inflate_zlib_with_consumed(input: &[u8]) -> GitResult<(Vec<u8>, usize)> {
    if input.len() < 6 {
        return Err(GitError::CorruptZlib("zlib stream too short"));
    }
    let cmf = input[0];
    let flg = input[1];
    if (cmf & 0x0F) != 8 {
        return Err(GitError::CorruptZlib("unsupported zlib compression method"));
    }
    if (cmf >> 4) > 7 {
        return Err(GitError::CorruptZlib("invalid zlib window size"));
    }
    if ((cmf as u16) * 256 + (flg as u16)) % 31 != 0 {
        return Err(GitError::CorruptZlib("zlib header checksum mismatch"));
    }
    if (flg & 0x20) != 0 {
        return Err(GitError::Unsupported("zlib preset dictionary"));
    }

    let (out, deflate_consumed) = inflate_raw_with_consumed(&input[2..])?;
    let trailer_pos = 2 + deflate_consumed;
    if trailer_pos + 4 > input.len() {
        return Err(GitError::CorruptZlib("truncated zlib adler32 trailer"));
    }
    let expected = u32::from_be_bytes([
        input[trailer_pos],
        input[trailer_pos + 1],
        input[trailer_pos + 2],
        input[trailer_pos + 3],
    ]);
    let actual = adler32(&out);
    if expected != actual {
        return Err(GitError::CorruptZlib("adler32 checksum mismatch"));
    }

    Ok((out, trailer_pos + 4))
}

/// Decompress an RFC 1950 zlib stream.
pub fn inflate_zlib(input: &[u8]) -> GitResult<Vec<u8>> {
    let (out, _) = inflate_zlib_with_consumed(input)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// RFC 1951 DEFLATE encoder (fixed-Huffman LZ77 with stored-block fallback)
// ---------------------------------------------------------------------------

struct BitWriter {
    out: Vec<u8>,
    bit_buf: u32,
    bit_count: u8,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    /// Write `nbits` LSB-first (standard DEFLATE order for headers & extra bits).
    fn write_bits_lsb(&mut self, val: u32, nbits: u8) {
        if nbits == 0 {
            return;
        }
        self.bit_buf |= (val & ((1u32 << nbits) - 1)) << self.bit_count;
        self.bit_count += nbits;
        while self.bit_count >= 8 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    /// Write `nbits` MSB-first (standard DEFLATE order for Huffman codes).
    fn write_bits_msb(&mut self, code: u32, nbits: u8) {
        let mut rev = 0u32;
        for i in 0..nbits {
            if (code >> (nbits - 1 - i)) & 1 != 0 {
                rev |= 1 << i;
            }
        }
        self.write_bits_lsb(rev, nbits);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bit_count > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf = 0;
            self.bit_count = 0;
        }
        self.out
    }
}

fn write_fixed_litlen(w: &mut BitWriter, sym: u16) {
    match sym {
        0..=143 => w.write_bits_msb(0x30 + sym as u32, 8),
        144..=255 => w.write_bits_msb(0x190 + (sym - 144) as u32, 9),
        256..=279 => w.write_bits_msb((sym - 256) as u32, 7),
        280..=287 => w.write_bits_msb(0xC0 + (sym - 280) as u32, 8),
        _ => {}
    }
}

fn encode_length_symbol(length: usize) -> (u16, u8, u32) {
    if length == 258 {
        return (285, 0, 0);
    }
    for i in (0..28).rev() {
        let base = LEN_BASE[i] as usize;
        if length >= base {
            return (257 + i as u16, LEN_EXTRA[i], (length - base) as u32);
        }
    }
    (257, 0, 0)
}

fn encode_distance_symbol(dist: usize) -> (u16, u8, u32) {
    for i in (0..DIST_BASE.len()).rev() {
        let base = DIST_BASE[i] as usize;
        if dist >= base {
            return (i as u16, DIST_EXTRA[i], (dist - base) as u32);
        }
    }
    (0, 0, 0)
}

#[inline]
fn hash3(data: &[u8], pos: usize) -> usize {
    let v = ((data[pos] as usize) << 10)
        ^ ((data[pos + 1] as usize) << 5)
        ^ (data[pos + 2] as usize);
    v & 0x0FFF
}

fn deflate_fixed_lz77(input: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::with_capacity(input.len() / 2 + 16);
    // Final block (1), fixed Huffman (01).
    w.write_bits_lsb(1, 1);
    w.write_bits_lsb(1, 2);

    const HASH_SIZE: usize = 4096;
    const WINDOW: usize = 32768;
    const MAX_CHAIN: usize = 16;

    let mut head = vec![-1i32; HASH_SIZE];
    let mut prev = vec![-1i32; input.len().min(WINDOW)];

    let mut pos = 0usize;
    while pos < input.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + 3 <= input.len() {
            let h = hash3(input, pos);
            let mut cur = head[h];
            let mut steps = 0usize;
            let max_len = (input.len() - pos).min(258);

            while cur >= 0 && steps < MAX_CHAIN {
                let cand = cur as usize;
                let dist = pos - cand;
                if dist == 0 || dist > WINDOW {
                    break;
                }
                if input[cand] == input[pos]
                    && input[cand + 1] == input[pos + 1]
                    && input[cand + 2] == input[pos + 2]
                {
                    let mut mlen = 3usize;
                    while mlen < max_len && input[cand + mlen] == input[pos + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_dist = dist;
                        if best_len == max_len {
                            break;
                        }
                    }
                }
                cur = prev[cand & (WINDOW - 1)];
                steps += 1;
            }

            if !prev.is_empty() {
                prev[pos & (WINDOW - 1)] = head[h];
            }
            head[h] = pos as i32;
        }

        if best_len >= 3 {
            let (lsym, lextra, lval) = encode_length_symbol(best_len);
            write_fixed_litlen(&mut w, lsym);
            w.write_bits_lsb(lval, lextra);

            let (dsym, dextra, dval) = encode_distance_symbol(best_dist);
            w.write_bits_msb(dsym as u32, 5);
            w.write_bits_lsb(dval, dextra);

            // Insert intermediate positions into hash chain for better ratios.
            let end = (pos + best_len).min(input.len());
            for p in (pos + 1)..end {
                if p + 3 <= input.len() {
                    let h = hash3(input, p);
                    if !prev.is_empty() {
                        prev[p & (WINDOW - 1)] = head[h];
                    }
                    head[h] = p as i32;
                }
            }
            pos += best_len;
        } else {
            write_fixed_litlen(&mut w, input[pos] as u16);
            pos += 1;
        }
    }

    // End of block symbol 256.
    write_fixed_litlen(&mut w, 256);
    w.finish()
}

fn deflate_stored(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + (input.len() / 65535 + 1) * 5);
    if input.is_empty() {
        out.push(0x01); // bfinal=1, btype=00
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
        return out;
    }
    let chunks = input.chunks(65535);
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        let bfinal = if idx + 1 == total_chunks { 1u8 } else { 0u8 };
        out.push(bfinal);
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Compress `input` into a valid RFC 1950 zlib stream (compatible with Git and Python `zlib`).
pub fn deflate_zlib(input: &[u8]) -> Vec<u8> {
    let compressed = deflate_fixed_lz77(input);
    let stored_est = input.len() + (input.len() / 65535 + 1) * 5;
    let deflate_body = if compressed.len() <= stored_est {
        compressed
    } else {
        deflate_stored(input)
    };

    let mut out = Vec::with_capacity(2 + deflate_body.len() + 4);
    // Standard zlib header: CMF=0x78 (DEFLATE, 32K window), FLG=0x9C (default level).
    out.push(0x78);
    out.push(0x9C);
    out.extend_from_slice(&deflate_body);
    out.extend_from_slice(&adler32(input).to_be_bytes());
    out
}
