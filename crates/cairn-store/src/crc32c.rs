//! Castagnoli CRC32C checksum implementation (`0x82F63B78` reflected polynomial).
//!
//! `#![no_std]` compile-time generated slice-by-8 lookup tables.

/// Reflected Castagnoli CRC32C polynomial.
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Compile-time generated slice-by-8 lookup tables (`8 × 256 × 4 = 8 KiB` in `.rodata`).
const CRC32C_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
};

/// Computes the Castagnoli CRC32C checksum of `data`.
#[inline]
pub const fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Extends an existing CRC32C checksum `prev` with additional bytes `data` using slice-by-8.
#[inline]
pub const fn crc32c_update(prev: u32, data: &[u8]) -> u32 {
    let mut crc = !prev;
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let lo = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        let hi = u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]);
        let x = crc ^ lo;
        crc = CRC32C_TABLES[7][(x & 0xFF) as usize]
            ^ CRC32C_TABLES[6][((x >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[5][((x >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[4][((x >> 24) & 0xFF) as usize]
            ^ CRC32C_TABLES[3][(hi & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((hi >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((hi >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][((hi >> 24) & 0xFF) as usize];
        i += 8;
    }
    while i < data.len() {
        let idx = ((crc ^ (data[i] as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLES[0][idx];
        i += 1;
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3720_check_value() {
        // Standard RFC 3720 / iSCSI CRC32C check value for ASCII "123456789".
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn incremental_matches_oneshot() {
        let full = crc32c(b"CAIRNSTR-cow-checksum-verification");
        let part1 = crc32c_update(0, b"CAIRNSTR-cow-");
        let part2 = crc32c_update(part1, b"checksum-verification");
        assert_eq!(full, part2);
    }

    #[test]
    fn empty_input() {
        assert_eq!(crc32c(b""), 0x0000_0000);
    }
}
