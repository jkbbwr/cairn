//! Zero-dependency POSIX USTAR archive parser for userspace `initrd.tar` bundles.
//!
//! Operates directly over an immutable byte slice `&'a [u8]` with zero heap allocation,
//! validating all bounds with checked arithmetic so truncated or malformed archives
//! terminate iteration safely without panicking.

const BLOCK_SIZE: usize = 512;
const NAME_OFFSET: usize = 0;
const NAME_LEN: usize = 100;
const SIZE_OFFSET: usize = 124;
const SIZE_LEN: usize = 12;
const TYPEFLAG_OFFSET: usize = 156;
const MAGIC_OFFSET: usize = 257;
const MAGIC_LEN: usize = 5;
const PREFIX_OFFSET: usize = 345;
const PREFIX_LEN: usize = 155;

/// A single decoded entry from a [`TarArchive`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TarEntry<'a> {
    /// Entry path with any leading `./` stripped.
    pub name: &'a str,
    /// Raw file payload bytes (empty for directories).
    pub data: &'a [u8],
    /// `true` for directory entries (`typeflag == b'5'`), `false` for regular files.
    pub is_dir: bool,
}

/// Read-only view over a POSIX USTAR tar archive in memory.
#[derive(Clone, Copy, Debug)]
pub struct TarArchive<'a>(&'a [u8]);

impl<'a> TarArchive<'a> {
    /// Wraps a raw byte slice containing a POSIX USTAR archive.
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying archive byte slice.
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Returns an iterator over all file and directory entries in the archive.
    #[inline]
    pub fn iter(&self) -> TarIter<'a> {
        TarIter {
            bytes: self.0,
            offset: 0,
        }
    }

    /// Looks up a regular file by exact path OR basename match (e.g. `"ping.elf"` matches
    /// `"./ping.elf"`, `"bin/ping.elf"`, or USTAR prefix `"bin"` + name `"ping.elf"`).
    ///
    /// Exact full-path matches take precedence over basename matches.
    pub fn find(&self, name: &str) -> Option<&'a [u8]> {
        let query = strip_leading_dot_slash(name);
        if query.is_empty() {
            return None;
        }

        let mut iter = self.iter();
        let mut basename_match: Option<&'a [u8]> = None;
        let mut stem_match: Option<&'a [u8]> = None;
        let query_stem = query.strip_suffix(".elf").unwrap_or(query);

        while let Some((prefix, entry)) = iter.next_with_prefix() {
            if entry.is_dir {
                continue;
            }

            if matches_exact(prefix, entry.name, query) {
                return Some(entry.data);
            }

            let base = basename(entry.name);
            if basename_match.is_none() && base == query {
                basename_match = Some(entry.data);
            } else if stem_match.is_none()
                && base.strip_suffix(".elf").unwrap_or(base) == query_stem
            {
                stem_match = Some(entry.data);
            }
        }

        basename_match.or(stem_match)
    }

    /// Counts the total number of entries yielded by [`Self::iter`].
    #[inline]
    pub fn count(&self) -> usize {
        self.iter().count()
    }
}

impl<'a> IntoIterator for TarArchive<'a> {
    type Item = TarEntry<'a>;
    type IntoIter = TarIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Iterator over entries in a [`TarArchive`].
#[derive(Clone, Debug)]
pub struct TarIter<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> TarIter<'a> {
    fn next_with_prefix(&mut self) -> Option<(&'a str, TarEntry<'a>)> {
        loop {
            let header_end = self.offset.checked_add(BLOCK_SIZE)?;
            if header_end > self.bytes.len() {
                self.offset = self.bytes.len();
                return None;
            }

            let header = &self.bytes[self.offset..header_end];

            // POSIX tar terminates with two 512-byte zero blocks (any all-zero header ends the stream).
            if is_zero_block(header) {
                self.offset = self.bytes.len();
                return None;
            }

            let Some(size) = parse_octal(&header[SIZE_OFFSET..SIZE_OFFSET + SIZE_LEN]) else {
                self.offset = self.bytes.len();
                return None;
            };

            let data_start = header_end;
            let Some(data_end) = data_start.checked_add(size) else {
                self.offset = self.bytes.len();
                return None;
            };
            if data_end > self.bytes.len() {
                self.offset = self.bytes.len();
                return None;
            }

            let Some(padded_size) = round_up_block(size) else {
                self.offset = self.bytes.len();
                return None;
            };
            self.offset = data_start
                .checked_add(padded_size)
                .map_or(self.bytes.len(), |n| n.min(self.bytes.len()));

            let typeflag = header[TYPEFLAG_OFFSET];
            let is_dir = match typeflag {
                b'0' | 0 => false,
                b'5' => true,
                // Skip extended PAX/GNU metadata headers or non-regular entries cleanly.
                _ => continue,
            };

            let Some(raw_name) = parse_cstr(&header[NAME_OFFSET..NAME_OFFSET + NAME_LEN]) else {
                continue;
            };
            let prefix = if &header[MAGIC_OFFSET..MAGIC_OFFSET + MAGIC_LEN] == b"ustar" {
                parse_cstr(&header[PREFIX_OFFSET..PREFIX_OFFSET + PREFIX_LEN])
                    .map(strip_leading_dot_slash)
                    .unwrap_or("")
            } else {
                ""
            };

            let name = normalize_entry_name(raw_name, prefix);
            let data = if is_dir {
                &self.bytes[data_start..data_start]
            } else {
                &self.bytes[data_start..data_end]
            };

            return Some((prefix, TarEntry { name, data, is_dir }));
        }
    }
}

impl<'a> Iterator for TarIter<'a> {
    type Item = TarEntry<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.next_with_prefix().map(|(_, entry)| entry)
    }
}

#[inline]
fn is_zero_block(block: &[u8]) -> bool {
    block.iter().all(|&b| b == 0)
}

#[inline]
fn round_up_block(size: usize) -> Option<usize> {
    size.checked_add(BLOCK_SIZE - 1)
        .map(|v| v & !(BLOCK_SIZE - 1))
}

fn parse_octal(field: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < field.len() && (field[i] == b' ' || field[i] == 0) {
        i += 1;
    }
    let mut value: usize = 0;
    while i < field.len() {
        let b = field[i];
        if b == 0 || b == b' ' {
            break;
        }
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        value = value.checked_mul(8)?.checked_add((b - b'0') as usize)?;
        i += 1;
    }
    Some(value)
}

fn parse_cstr(field: &[u8]) -> Option<&str> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    core::str::from_utf8(&field[..end]).ok()
}

fn strip_leading_dot_slash(mut s: &str) -> &str {
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s
}

fn normalize_entry_name<'a>(raw_name: &'a str, prefix: &'a str) -> &'a str {
    let had_dot_slash = raw_name.starts_with("./");
    let stripped = strip_leading_dot_slash(raw_name);
    if !stripped.is_empty() {
        stripped
    } else if !prefix.is_empty() {
        prefix
    } else if had_dot_slash {
        "."
    } else {
        ""
    }
}

#[inline]
fn basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

fn matches_exact(prefix: &str, name: &str, query: &str) -> bool {
    if prefix.is_empty() {
        name == query
    } else {
        query
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|rest| rest == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn append_ustar_entry(
        out: &mut Vec<u8>,
        prefix: &str,
        name: &str,
        typeflag: u8,
        data: &[u8],
    ) {
        let mut hdr = [0u8; 512];
        let name_bytes = name.as_bytes();
        assert!(name_bytes.len() <= 100);
        hdr[..name_bytes.len()].copy_from_slice(name_bytes);

        // Mode 0644 / 0755
        hdr[100..108].copy_from_slice(b"0000644\0");
        // Size in 11 octal digits + NUL
        let mut size = data.len();
        let mut octal = [b'0'; 11];
        for i in (0..11).rev() {
            octal[i] = b'0' + (size & 7) as u8;
            size >>= 3;
        }
        hdr[124..135].copy_from_slice(&octal);
        hdr[135] = 0;
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");

        if !prefix.is_empty() {
            let pbytes = prefix.as_bytes();
            assert!(pbytes.len() <= 155);
            hdr[345..345 + pbytes.len()].copy_from_slice(pbytes);
        }

        // Compute USTAR header checksum (checksum field treated as spaces).
        hdr[148..156].fill(b' ');
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let mut csum = [b'0'; 6];
        let mut rem = sum;
        for i in (0..6).rev() {
            csum[i] = b'0' + (rem & 7) as u8;
            rem >>= 3;
        }
        hdr[148..154].copy_from_slice(&csum);
        hdr[154] = 0;
        hdr[155] = b' ';

        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }

    fn finish_tar(out: &mut Vec<u8>) {
        out.resize(out.len() + 1024, 0);
    }

    #[test]
    fn parse_multiple_entries_with_dot_slash_and_prefix() {
        let mut buf = Vec::new();
        append_ustar_entry(&mut buf, "", "./bin/", b'5', &[]);
        append_ustar_entry(&mut buf, "", "./ping.elf", b'0', b"\x7fELF-ping");
        append_ustar_entry(&mut buf, "", "bin/pong.elf", 0, b"\x7fELF-pong-payload");
        append_ustar_entry(&mut buf, "usr/sbin", "blk.elf", b'0', b"blk-driver");
        finish_tar(&mut buf);

        let archive = TarArchive::new(&buf);
        assert_eq!(archive.count(), 4);

        let entries: Vec<TarEntry<'_>> = archive.iter().collect();
        assert_eq!(
            entries[0],
            TarEntry {
                name: "bin/",
                data: &[],
                is_dir: true,
            }
        );
        assert_eq!(
            entries[1],
            TarEntry {
                name: "ping.elf",
                data: b"\x7fELF-ping",
                is_dir: false,
            }
        );
        assert_eq!(
            entries[2],
            TarEntry {
                name: "bin/pong.elf",
                data: b"\x7fELF-pong-payload",
                is_dir: false,
            }
        );
        assert_eq!(
            entries[3],
            TarEntry {
                name: "blk.elf",
                data: b"blk-driver",
                is_dir: false,
            }
        );

        // Exact and basename matching
        assert_eq!(archive.find("ping.elf"), Some(b"\x7fELF-ping".as_slice()));
        assert_eq!(archive.find("./ping.elf"), Some(b"\x7fELF-ping".as_slice()));
        assert_eq!(
            archive.find("bin/pong.elf"),
            Some(b"\x7fELF-pong-payload".as_slice())
        );
        assert_eq!(
            archive.find("pong.elf"),
            Some(b"\x7fELF-pong-payload".as_slice())
        );
        assert_eq!(
            archive.find("usr/sbin/blk.elf"),
            Some(b"blk-driver".as_slice())
        );
        assert_eq!(archive.find("blk.elf"), Some(b"blk-driver".as_slice()));
        assert_eq!(archive.find("bin/"), None);
        assert_eq!(archive.find("missing.elf"), None);
    }

    #[test]
    fn exact_match_wins_over_basename_match() {
        let mut buf = Vec::new();
        append_ustar_entry(&mut buf, "", "alt/tool", b'0', b"alt-copy");
        append_ustar_entry(&mut buf, "", "tool", b'0', b"root-copy");
        finish_tar(&mut buf);

        let archive = TarArchive::new(&buf);
        assert_eq!(archive.find("tool"), Some(b"root-copy".as_slice()));
        assert_eq!(archive.find("alt/tool"), Some(b"alt-copy".as_slice()));
    }

    #[test]
    fn empty_and_zero_block_archives() {
        let empty = TarArchive::new(&[]);
        assert_eq!(empty.count(), 0);
        assert_eq!(empty.find("anything"), None);

        let zeros = vec![0u8; 1024];
        let zarchive = TarArchive::new(&zeros);
        assert_eq!(zarchive.count(), 0);
        assert_eq!(zarchive.find("anything"), None);
    }

    #[test]
    fn truncated_archive_terminates_safely() {
        let mut buf = Vec::new();
        append_ustar_entry(&mut buf, "", "ok.txt", b'0', b"hello");
        append_ustar_entry(&mut buf, "", "cut.bin", b'0', &[0x42; 700]);
        // Truncate inside second file's payload.
        buf.truncate(1024 + 512 + 100);

        let archive = TarArchive::new(&buf);
        assert_eq!(archive.count(), 1);
        assert_eq!(archive.find("ok.txt"), Some(b"hello".as_slice()));
        assert_eq!(archive.find("cut.bin"), None);

        // Truncated inside a header (< 512 bytes).
        let short = TarArchive::new(&buf[..200]);
        assert_eq!(short.count(), 0);
    }
}
