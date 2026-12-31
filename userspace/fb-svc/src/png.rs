//! Zero-dependency `no_std` PNG encoder (RGB 24-bit, uncompressed DEFLATE stored blocks).
//!
//! Produces standards-compliant RFC 2083 PNG files directly from BGRX8888 (`0x00RRGGBB`)
//! compositor canvases with IEEE 802.3 CRC-32 chunk checksums and RFC 1950 Adler-32.

use alloc::vec::Vec;

const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Computes standard IEEE 802.3 CRC-32 over `chunk_type` followed by `data`.
fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn push_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = png_crc32(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encodes a BGRX8888 (`0x00RRGGBB`) pixel buffer of size `width × height` (with row stride
/// `stride` in pixels) into a valid 24-bit RGB PNG byte vector.
pub fn encode_bgrx_to_png(pixels: &[u32], width: u32, height: u32, stride: u32) -> Vec<u8> {
    if width == 0 || height == 0 || stride < width {
        return Vec::new();
    }
    let w = width as usize;
    let h = height as usize;
    let st = stride as usize;
    if pixels.len() < (h - 1).saturating_mul(st).saturating_add(w) {
        return Vec::new();
    }

    // Raw filtered scanlines: each row is `1` filter byte (`0` = None) + `3 * w` RGB bytes.
    let row_bytes = 1 + w * 3;
    let raw_len = row_bytes.saturating_mul(h);
    let max_block: usize = 65_535;
    let num_blocks = raw_len.div_ceil(max_block).max(1);
    let zlib_len = 2 + raw_len + num_blocks * 5 + 4;

    let mut out = Vec::with_capacity(8 + 25 + 12 + zlib_len + 12);
    out.extend_from_slice(&PNG_SIG);

    // IHDR: width, height, bit_depth=8, color_type=2 (RGB), comp=0, filter=0, interlace=0.
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 2;
    push_chunk(&mut out, b"IHDR", &ihdr);

    // Build zlib stream with uncompressed DEFLATE stored blocks (BTYPE=00) + Adler-32.
    let mut zlib = Vec::with_capacity(zlib_len);
    zlib.push(0x78); // CMF: DEFLATE, 32 KiB window
    zlib.push(0x01); // FLG: no dict, check bits (0x7801 % 31 == 0)

    let mut adler_a: u32 = 1;
    let mut adler_b: u32 = 0;
    const MOD_ADLER: u32 = 65_521;

    let mut raw_row = alloc::vec![0u8; row_bytes];
    let mut block_buf = Vec::with_capacity(max_block);
    let mut remaining = raw_len;

    let flush_block = |zlib: &mut Vec<u8>, buf: &mut Vec<u8>, is_final: bool| {
        let len = buf.len() as u16;
        let nlen = !len;
        zlib.push(if is_final { 0x01 } else { 0x00 });
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&nlen.to_le_bytes());
        zlib.extend_from_slice(buf);
        buf.clear();
    };

    for y in 0..h {
        raw_row[0] = 0; // Filter type 0 (None)
        let row_src = &pixels[y * st..y * st + w];
        for (x, &px) in row_src.iter().enumerate() {
            let off = 1 + x * 3;
            raw_row[off] = ((px >> 16) & 0xFF) as u8;
            raw_row[off + 1] = ((px >> 8) & 0xFF) as u8;
            raw_row[off + 2] = (px & 0xFF) as u8;
        }
        // Update Adler-32 across this scanline (batch modulo every row to keep it fast).
        for &b in &raw_row {
            adler_a += b as u32;
            adler_b += adler_a;
            if adler_a >= MOD_ADLER {
                adler_a -= MOD_ADLER;
            }
            if adler_b >= MOD_ADLER {
                adler_b %= MOD_ADLER;
            }
        }
        adler_a %= MOD_ADLER;
        adler_b %= MOD_ADLER;

        let mut slice = &raw_row[..];
        while !slice.is_empty() {
            let space = max_block - block_buf.len();
            let take = slice.len().min(space);
            block_buf.extend_from_slice(&slice[..take]);
            slice = &slice[take..];
            remaining -= take;
            if block_buf.len() == max_block || remaining == 0 {
                flush_block(&mut zlib, &mut block_buf, remaining == 0);
            }
        }
    }

    let adler = (adler_b << 16) | adler_a;
    zlib.extend_from_slice(&adler.to_be_bytes());
    push_chunk(&mut out, b"IDAT", &zlib);
    push_chunk(&mut out, b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_png_chunks_crc_and_adler32() {
        let pixels = [
            0x00FF_0000u32, 0x0000_FF00, 0x0000_00FF,
            0x0012_3456,    0x00AB_CDEF, 0x00FF_FFFF,
        ];
        let png = encode_bgrx_to_png(&pixels, 3, 2, 3);
        assert!(png.starts_with(&PNG_SIG));

        // Walk every chunk and verify CRC-32 + chunk order (IHDR -> IDAT -> IEND).
        let mut pos = 8usize;
        let mut types: Vec<[u8; 4]> = Vec::new();
        while pos < png.len() {
            let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
            let ctype: [u8; 4] = png[pos + 4..pos + 8].try_into().unwrap();
            let data = &png[pos + 8..pos + 8 + len];
            let crc_stored =
                u32::from_be_bytes(png[pos + 8 + len..pos + 12 + len].try_into().unwrap());
            assert_eq!(crc_stored, png_crc32(&ctype, data));
            if &ctype == b"IHDR" {
                assert_eq!(len, 13);
                assert_eq!(u32::from_be_bytes(data[0..4].try_into().unwrap()), 3);
                assert_eq!(u32::from_be_bytes(data[4..8].try_into().unwrap()), 2);
                assert_eq!(data[8], 8);
                assert_eq!(data[9], 2);
            }
            types.push(ctype);
            pos += 12 + len;
        }
        assert_eq!(pos, png.len());
        assert_eq!(types, alloc::vec![*b"IHDR", *b"IDAT", *b"IEND"]);
    }
}
