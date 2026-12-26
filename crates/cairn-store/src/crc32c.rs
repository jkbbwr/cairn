//! Castagnoli CRC32C checksum implementation (`0x82F63B78` reflected polynomial).
//!
//! Pure `#![no_std]`, zero external dependencies, compile-time generated 256-entry lookup table.

/// Reflected Castagnoli CRC32C polynomial.
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Compile-time generated 256-entry lookup table for CRC32C.
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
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
        table[i] = crc;
        i += 1;
    }
    table
};

/// Computes the Castagnoli CRC32C checksum of `data`.
#[inline]
pub const fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Extends an existing CRC32C checksum `prev` with additional bytes `data`.
#[inline]
pub const fn crc32c_update(prev: u32, data: &[u8]) -> u32 {
    let mut crc = !prev;
    let mut i = 0usize;
    while i < data.len() {
        let idx = ((crc ^ (data[i] as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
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
