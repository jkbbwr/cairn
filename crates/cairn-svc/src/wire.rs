//! Bounds-checked zero-allocation binary and text wire codecs for Cairn SPSC RPCs.
//!
//! Provides:
//! - [`WireWriter`] and [`WireReader`]: little-endian binary framing with checkpoint/rewind
//!   for `BufferSlab` RPC payloads across `cairn.sh.v1`, `cairn.proc.v1`, and future protocols.
//! - [`TextWriter`]: lightweight `#![no_std]` UTF-8/decimal/hex formatter for `SVC_OP_DESCRIBE`
//!   self-description payloads in out-of-process service daemons.

/// Bounds-checked zero-alloc binary encoder for Cairn `BufferSlab` RPC messages.
pub struct WireWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> WireWriter<'a> {
    /// Creates a new [`WireWriter`] targeting `buf`.
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Current write cursor in bytes.
    #[inline]
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// Remaining writable bytes in the backing slice.
    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Saves the current write cursor so a partially written record can be rolled back.
    #[inline]
    pub fn checkpoint(&self) -> usize {
        self.pos
    }

    /// Rewinds the write cursor to an earlier [`Self::checkpoint`] position.
    #[inline]
    pub fn rewind(&mut self, pos: usize) {
        if pos <= self.pos {
            self.pos = pos;
        }
    }

    /// Writes a single byte.
    #[inline]
    pub fn write_u8(&mut self, v: u8) -> bool {
        if self.remaining() < 1 {
            return false;
        }
        self.buf[self.pos] = v;
        self.pos += 1;
        true
    }

    /// Writes a boolean as a single byte (`0` or `1`).
    #[inline]
    pub fn write_bool(&mut self, v: bool) -> bool {
        self.write_u8(u8::from(v))
    }

    /// Writes a little-endian `u16`.
    #[inline]
    pub fn write_u16(&mut self, v: u16) -> bool {
        if self.remaining() < 2 {
            return false;
        }
        self.buf[self.pos..self.pos + 2].copy_from_slice(&v.to_le_bytes());
        self.pos += 2;
        true
    }

    /// Overwrites a previously reserved little-endian `u16` at `offset`.
    #[inline]
    pub fn patch_u16(&mut self, offset: usize, v: u16) -> bool {
        let Some(end) = offset.checked_add(2) else {
            return false;
        };
        if end > self.pos {
            return false;
        }
        self.buf[offset..end].copy_from_slice(&v.to_le_bytes());
        true
    }

    /// Writes a little-endian `u32`.
    #[inline]
    pub fn write_u32(&mut self, v: u32) -> bool {
        if self.remaining() < 4 {
            return false;
        }
        self.buf[self.pos..self.pos + 4].copy_from_slice(&v.to_le_bytes());
        self.pos += 4;
        true
    }

    /// Writes a little-endian `u64`.
    #[inline]
    pub fn write_u64(&mut self, v: u64) -> bool {
        if self.remaining() < 8 {
            return false;
        }
        self.buf[self.pos..self.pos + 8].copy_from_slice(&v.to_le_bytes());
        self.pos += 8;
        true
    }

    /// Writes a little-endian `i64`.
    #[inline]
    pub fn write_i64(&mut self, v: i64) -> bool {
        self.write_u64(v as u64)
    }

    /// Writes a `u16` length prefix followed by `data` bytes.
    pub fn write_bytes16(&mut self, data: &[u8]) -> bool {
        let Ok(len) = u16::try_from(data.len()) else {
            return false;
        };
        if self.remaining() < 2 + data.len() {
            return false;
        }
        self.buf[self.pos..self.pos + 2].copy_from_slice(&len.to_le_bytes());
        self.pos += 2;
        self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
        self.pos += data.len();
        true
    }

    /// Writes a `u16` length prefix followed by UTF-8 bytes of `s`.
    #[inline]
    pub fn write_str16(&mut self, s: &str) -> bool {
        self.write_bytes16(s.as_bytes())
    }

    /// Writes an optional UTF-8 string as `(present: u8, [str16])`, rewinding on overflow.
    pub fn write_opt_str16(&mut self, opt: Option<&str>) -> bool {
        let mark = self.checkpoint();
        match opt {
            Some(s) => {
                if !self.write_u8(1) || !self.write_str16(s) {
                    self.rewind(mark);
                    return false;
                }
                true
            }
            None => self.write_u8(0),
        }
    }

    /// Writes a `u16` pair count followed by `(key: str16, val: str16)` pairs.
    pub fn write_kv_list(&mut self, pairs: &[(&str, &str)]) -> bool {
        let Ok(count) = u16::try_from(pairs.len()) else {
            return false;
        };
        let mark = self.checkpoint();
        if !self.write_u16(count) {
            return false;
        }
        for &(k, v) in pairs {
            if !self.write_str16(k) || !self.write_str16(v) {
                self.rewind(mark);
                return false;
            }
        }
        true
    }

    /// Consumes the writer and returns total encoded byte length.
    #[inline]
    pub fn finish(self) -> usize {
        self.pos
    }
}

/// Bounds-checked zero-alloc binary decoder for Cairn `BufferSlab` RPC messages.
pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    /// Creates a new [`WireReader`] over `buf`.
    #[inline]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Current read cursor in bytes.
    #[inline]
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// Remaining unread bytes.
    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Reads a single byte.
    #[inline]
    pub fn read_u8(&mut self) -> Option<u8> {
        if self.remaining() < 1 {
            return None;
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Some(v)
    }

    /// Reads a single-byte boolean (`0` = false, `1` = true; rejects other values).
    #[inline]
    pub fn read_bool(&mut self) -> Option<bool> {
        match self.read_u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    /// Reads a little-endian `u16`.
    #[inline]
    pub fn read_u16(&mut self) -> Option<u16> {
        if self.remaining() < 2 {
            return None;
        }
        let v = u16::from_le_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Some(v)
    }

    /// Reads a little-endian `u32`.
    #[inline]
    pub fn read_u32(&mut self) -> Option<u32> {
        if self.remaining() < 4 {
            return None;
        }
        let v = u32::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Some(v)
    }

    /// Reads a little-endian `u64`.
    #[inline]
    pub fn read_u64(&mut self) -> Option<u64> {
        if self.remaining() < 8 {
            return None;
        }
        let v = u64::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
            self.buf[self.pos + 4],
            self.buf[self.pos + 5],
            self.buf[self.pos + 6],
            self.buf[self.pos + 7],
        ]);
        self.pos += 8;
        Some(v)
    }

    /// Reads a little-endian `i64`.
    #[inline]
    pub fn read_i64(&mut self) -> Option<i64> {
        self.read_u64().map(|v| v as i64)
    }

    /// Reads a `u16`-length-prefixed byte slice.
    pub fn read_bytes16(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u16()? as usize;
        if self.remaining() < len {
            return None;
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Some(slice)
    }

    /// Reads a `u16`-length-prefixed UTF-8 string slice.
    #[inline]
    pub fn read_str16(&mut self) -> Option<&'a str> {
        let bytes = self.read_bytes16()?;
        core::str::from_utf8(bytes).ok()
    }

    /// Reads an optional UTF-8 string encoded by [`WireWriter::write_opt_str16`].
    pub fn read_opt_str16(&mut self) -> Option<Option<&'a str>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some(self.read_str16()?)),
            _ => None,
        }
    }
}

/// Truncating zero-alloc UTF-8 text formatter targeting a fixed byte slice.
///
/// Used by out-of-process service daemons (`blk-svc`, `tty-svc`, `net-svc`, `broker-svc`)
/// to format `SVC_OP_DESCRIBE` responses directly into shared `BufferSlab` memory.
pub struct TextWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> TextWriter<'a> {
    /// Creates a new [`TextWriter`] targeting `buf`.
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Appends raw bytes, truncating silently at buffer capacity.
    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
    }

    /// Appends a UTF-8 string slice, truncating cleanly at buffer capacity.
    #[inline]
    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    /// Formats an unsigned 64-bit integer in base 10.
    pub fn write_u64(&mut self, mut n: u64) {
        let mut tmp = [0u8; 20];
        let mut idx = tmp.len();
        loop {
            idx -= 1;
            tmp[idx] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.write_bytes(&tmp[idx..]);
    }

    /// Formats a byte as two lowercase hexadecimal digits.
    #[inline]
    pub fn write_hex_byte(&mut self, b: u8) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.write_bytes(&[HEX[(b >> 4) as usize], HEX[(b & 0x0F) as usize]]);
    }

    /// Formats a 6-byte MAC address as `aa:bb:cc:dd:ee:ff`.
    pub fn write_mac(&mut self, mac: [u8; 6]) {
        for (i, &b) in mac.iter().enumerate() {
            if i > 0 {
                self.write_str(":");
            }
            self.write_hex_byte(b);
        }
    }

    /// Formats a 4-byte IPv4 address in dotted-quad notation.
    pub fn write_ipv4(&mut self, ip: [u8; 4]) {
        for (i, &oct) in ip.iter().enumerate() {
            if i > 0 {
                self.write_str(".");
            }
            self.write_u64(oct as u64);
        }
    }

    /// Total bytes written so far.
    #[inline]
    pub fn written(&self) -> usize {
        self.pos
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_primitives_and_kv_roundtrip() {
        let mut buf = [0u8; 128];
        let mut w = WireWriter::new(&mut buf);
        let count_off = w.pos();
        assert!(w.write_u16(0));
        assert!(w.write_u8(0xAB));
        assert!(w.write_bool(true));
        assert!(w.write_bool(false));
        assert!(w.write_u32(0x1234_5678));
        assert!(w.write_u64(0xDEAD_BEEF_CAFE_BABE));
        assert!(w.write_i64(-987_654_321));
        assert!(w.write_bytes16(&[1, 2, 3, 4]));
        assert!(w.write_str16("cairn"));
        assert!(w.write_opt_str16(Some("tag-val")));
        assert!(w.write_opt_str16(None));
        assert!(w.write_kv_list(&[("env", "prod"), ("owner", "init")]));
        assert!(w.patch_u16(count_off, 42));
        let len = w.finish();

        let mut r = WireReader::new(&buf[..len]);
        assert_eq!(r.read_u16(), Some(42));
        assert_eq!(r.read_u8(), Some(0xAB));
        assert_eq!(r.read_bool(), Some(true));
        assert_eq!(r.read_bool(), Some(false));
        assert_eq!(r.read_u32(), Some(0x1234_5678));
        assert_eq!(r.read_u64(), Some(0xDEAD_BEEF_CAFE_BABE));
        assert_eq!(r.read_i64(), Some(-987_654_321));
        assert_eq!(r.read_bytes16(), Some(&[1, 2, 3, 4][..]));
        assert_eq!(r.read_str16(), Some("cairn"));
        assert_eq!(r.read_opt_str16(), Some(Some("tag-val")));
        assert_eq!(r.read_opt_str16(), Some(None));
        assert_eq!(r.read_u16(), Some(2));
        assert_eq!(r.read_str16(), Some("env"));
        assert_eq!(r.read_str16(), Some("prod"));
        assert_eq!(r.read_str16(), Some("owner"));
        assert_eq!(r.read_str16(), Some("init"));
        assert_eq!(r.remaining(), 0);
        assert_eq!(r.read_u8(), None);
    }

    #[test]
    fn wire_bounds_checks_and_rewind() {
        let mut buf = [0u8; 10];
        let mut w = WireWriter::new(&mut buf);
        assert!(w.write_u32(1));
        assert!(!w.patch_u16(3, 9)); // past current pos
        assert!(!w.patch_u16(usize::MAX, 9));
        let mark = w.checkpoint();
        // 6 bytes remaining: opt_str16(Some("hello")) needs 1 + 2 + 5 = 8 bytes -> fails & rewinds.
        assert!(!w.write_opt_str16(Some("hello")));
        assert_eq!(w.pos(), mark);
        // kv_list needs 2 + (2+2) + (2+2) = 10 > 6 -> fails & rewinds.
        assert!(!w.write_kv_list(&[("aa", "bb")]));
        assert_eq!(w.pos(), mark);

        // Invalid UTF-8 and invalid bool / opt tag rejected on decode.
        let bad_utf8 = [2u8, 0, 0xFF, 0xFE];
        assert_eq!(WireReader::new(&bad_utf8).read_str16(), None);
        let bad_bool = [2u8];
        assert_eq!(WireReader::new(&bad_bool).read_bool(), None);
        let bad_opt = [2u8];
        assert_eq!(WireReader::new(&bad_opt).read_opt_str16(), None);
        let truncated_str = [5u8, 0, b'a', b'b'];
        assert_eq!(WireReader::new(&truncated_str).read_str16(), None);
    }

    #[test]
    fn text_writer_formats_and_truncates() {
        let mut buf = [0u8; 64];
        let mut w = TextWriter::new(&mut buf);
        w.write_str("mac=");
        w.write_mac([0x52, 0x54, 0x00, 0x0a, 0xbc, 0xde]);
        w.write_str(" ip=");
        w.write_ipv4([10, 0, 2, 15]);
        w.write_str(" n=");
        w.write_u64(0);
        let n = w.written();
        assert_eq!(
            core::str::from_utf8(&buf[..n]).unwrap(),
            "mac=52:54:00:0a:bc:de ip=10.0.2.15 n=0"
        );

        let mut tiny = [0u8; 5];
        let mut tw = TextWriter::new(&mut tiny);
        tw.write_str("hello world");
        assert_eq!(tw.written(), 5);
        assert_eq!(&tiny, b"hello");
    }
}
