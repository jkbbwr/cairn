use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::rt::{try_with_runtime, with_runtime};

/// Maximum single-RPC payload size (shared `BufferSlab` slot capacity).
pub fn max_transfer_size() -> usize {
    #[cfg(not(target_os = "none"))]
    if crate::mock::with_active_mock(|_| ()).is_some() {
        return 4096;
    }
    with_runtime(|rt| {
        rt.proc
            .as_ref()
            .map(|p| p.slab().slot_size() as usize)
            .unwrap_or(0)
    })
    .unwrap_or(0)
}

/// Maximum streaming read size (`4 MiB`) to protect bounded child domain memory quotas.
const MAX_STREAM_READ_BYTES: usize = 128 * 1024 * 1024;

/// One directory entry returned by [`read_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

/// File or directory metadata returned by [`metadata`] and [`File::metadata`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub is_dir: bool,
    pub size: u64,
}

/// Enumeration of possible methods to seek within an open [`File`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeekFrom {
    Start(u64),
    Current(i64),
    End(i64),
}

pub(crate) fn decode_dir_entries(raw: &[u8]) -> Result<Vec<DirEntry>> {
    let mut r = cairn_svc::WireReader::new(raw);
    let count = r
        .read_u16()
        .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let entry = cairn_svc::proc::decode_fs_dir_entry(&mut r)
            .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
        out.push(DirEntry {
            name: String::from(entry.name),
            is_dir: entry.is_dir,
            size: entry.size,
        });
    }
    Ok(out)
}

pub(crate) fn compute_seek_offset(
    cur_pos: u64,
    pos: SeekFrom,
    file_len: impl FnOnce() -> Result<u64>,
) -> Result<u64> {
    let target: i128 = match pos {
        SeekFrom::Start(n) => i128::from(n),
        SeekFrom::Current(delta) => i128::from(cur_pos) + i128::from(delta),
        SeekFrom::End(delta) => i128::from(file_len()?) + i128::from(delta),
    };
    if target < 0 {
        return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
    }
    u64::try_from(target).map_err(|_| Error::Errno(cairn_abi::errno::ERR_OVERFLOW))
}

/// List directory entries at `path` (e.g. `"/ext4"`, `"/boot"`, or `"/"`).
pub fn read_dir(path: &str) -> Result<Vec<DirEntry>> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.fs_read_dir(path)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let slot_size = proc.slab().slot_size() as usize;
        if slot_size == 0 {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        let mut buf = vec![0u8; slot_size];
        let mut all = Vec::new();
        let mut cursor = 0usize;
        loop {
            let (n, next) = proc.fs_list_dir_page(&mut rt.sys, path, cursor, &mut buf)?;
            let page = decode_dir_entries(&buf[..n])?;
            let got = page.len();
            all.extend(page);
            if next == 0 || next <= cursor || got == 0 {
                break;
            }
            cursor = next;
        }
        Ok(all)
    })
}

/// Create a directory at `path` (requires writable `/ext4/...` path).
pub fn create_dir(path: &str) -> Result<()> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.fs_create_dir(path)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        proc.fs_mkdir(&mut rt.sys, path)?;
        Ok(())
    })
}

/// Remove a file or empty directory at `path` (requires writable `/ext4/...` path).
pub fn remove(path: &str) -> Result<()> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.fs_remove(path)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        proc.fs_remove(&mut rt.sys, path)?;
        Ok(())
    })
}

/// Query file or directory metadata for `path`.
pub fn metadata(path: &str) -> Result<Metadata> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.fs_metadata(path)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let stat = proc.fs_stat(&mut rt.sys, path)?;
        if !stat.exists {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        Ok(Metadata {
            is_dir: stat.is_dir,
            size: stat.size,
        })
    })
}

/// Returns `true` if a file or directory exists at `path`.
pub fn exists(path: &str) -> bool {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.fs_metadata(path).is_ok()) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let stat = proc.fs_stat(&mut rt.sys, path)?;
        Ok(stat.exists)
    })
    .unwrap_or(false)
}

/// Streaming seekable file handle backed by chunked `cairn.proc.v1` `FS_READ`/`FS_WRITE`
/// offset operations.
#[derive(Clone, Debug)]
pub struct File {
    path: String,
    pos: u64,
    writable: bool,
}

impl File {
    /// Open an existing file at `path` for reading.
    pub fn open(path: &str) -> Result<Self> {
        let meta = metadata(path)?;
        if meta.is_dir {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        Ok(Self {
            path: String::from(path),
            pos: 0,
            writable: false,
        })
    }

    /// Create or truncate a file at `path` for reading and writing.
    pub fn create(path: &str) -> Result<Self> {
        write(path, &[])?;
        Ok(Self {
            path: String::from(path),
            pos: 0,
            writable: true,
        })
    }

    /// Read up to `buf.len()` bytes starting at the current cursor, advancing the cursor.
    /// Returns `Ok(0)` at EOF.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let offset = self.pos;
        let path = self.path.as_str();
        #[cfg(not(target_os = "none"))]
        if let Some(res) = crate::mock::with_active_mock(|m| m.fs_read_at(path, offset, buf)) {
            let n = res?;
            self.pos = self.pos.saturating_add(n as u64);
            return Ok(n);
        }
        let n = try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let slot_size = proc.slab().slot_size() as usize;
            if slot_size == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            let req_len = buf.len().min(slot_size);
            let n = proc.fs_read_at(&mut rt.sys, path, offset, &mut buf[..req_len])?;
            Ok(n.min(req_len))
        })?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }

    /// Read all remaining bytes from the current cursor until EOF into `buf`.
    pub fn read_to_end(&mut self, buf: &mut Vec<u8>) -> Result<usize> {
        let chunk_size = max_transfer_size().max(1);
        let mut chunk = vec![0u8; chunk_size];
        let mut total = 0usize;
        loop {
            let n = self.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            total = total.saturating_add(n);
            if total >= MAX_STREAM_READ_BYTES {
                break;
            }
        }
        Ok(total)
    }

    /// Write up to one slab chunk from `buf` at the current cursor, advancing the cursor.
    pub fn write(&mut self, buf: &[u8]) -> Result<usize> {
        if !self.writable {
            return Err(Error::Errno(cairn_abi::errno::ERR_PERM));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let offset = self.pos;
        let path = self.path.as_str();
        #[cfg(not(target_os = "none"))]
        if let Some(res) = crate::mock::with_active_mock(|m| m.fs_write_at(path, offset, buf)) {
            let written = res?;
            self.pos = self.pos.saturating_add(written as u64);
            return Ok(written);
        }
        let written = try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let slot_size = proc.slab().slot_size() as usize;
            if slot_size == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            let chunk_len = buf.len().min(slot_size);
            proc.fs_write_at(&mut rt.sys, path, offset, &buf[..chunk_len])?;
            Ok(chunk_len)
        })?;
        self.pos = self.pos.saturating_add(written as u64);
        Ok(written)
    }

    /// Write the entire `buf` across as many chunks as needed.
    pub fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = self.write(buf)?;
            if n == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_AGAIN));
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    /// Seek to a new byte offset in the file and return the resulting position.
    pub fn seek(&mut self, pos: SeekFrom) -> Result<u64> {
        let next = compute_seek_offset(self.pos, pos, || Ok(self.metadata()?.size))?;
        self.pos = next;
        Ok(next)
    }

    /// Reset the file cursor to byte offset 0.
    #[inline]
    pub fn rewind(&mut self) -> Result<()> {
        self.seek(SeekFrom::Start(0)).map(|_| ())
    }

    /// Flush buffered file writes (writes commit synchronously through the host block device).
    #[inline]
    pub fn flush(&mut self) -> Result<()> {
        Ok(())
    }

    /// Query metadata for the underlying file.
    #[inline]
    pub fn metadata(&self) -> Result<Metadata> {
        metadata(&self.path)
    }
}

/// Read a file at `path` (e.g. `"/ext4/notes.txt"` or `"/boot/README.TXT"`), streaming
/// seamlessly across multiple slab chunks for files larger than 4 KiB.
pub fn read(path: &str) -> Result<Vec<u8>> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.fs_read(path)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let chunk_size = proc.slab().slot_size() as usize;
        if chunk_size == 0 {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        let mut out = Vec::new();
        let mut chunk = vec![0u8; chunk_size];
        let mut offset = 0u64;
        loop {
            let n = proc.fs_read_at(&mut rt.sys, path, offset, &mut chunk)?;
            let n = n.min(chunk_size);
            out.extend_from_slice(&chunk[..n]);
            offset += n as u64;
            if n < chunk_size || out.len() >= MAX_STREAM_READ_BYTES {
                break;
            }
        }
        Ok(out)
    })
}

/// Read a UTF-8 file at `path` into a [`String`].
pub fn read_to_string(path: &str) -> Result<String> {
    let bytes = read(path)?;
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// Write `data` to `path` (e.g. `"/ext4/notes.txt"`), streaming across multiple slab chunks
/// cleanly for files larger than 4 KiB.
pub fn write(path: &str, data: &[u8]) -> Result<()> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.fs_write(path, data)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let chunk_size = proc.slab().slot_size() as usize;
        if chunk_size == 0 {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        if data.is_empty() {
            proc.fs_write_chunk(&mut rt.sys, path, &[], false)?;
            return Ok(());
        }
        for (idx, chunk) in data.chunks(chunk_size).enumerate() {
            proc.fs_write_chunk(&mut rt.sys, path, chunk, idx > 0)?;
        }
        Ok(())
    })
}

/// Write `data` to `path` across as many chunks as needed. Returns `(bytes_written, false)`.
pub fn write_capped(path: &str, data: &[u8]) -> Result<(usize, bool)> {
    write(path, data)?;
    Ok((data.len(), false))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn cap_utf8_slice(data: &[u8], max_len: usize) -> (&[u8], bool) {
    let capped = data.len() > max_len;
    let mut len = data.len().min(max_len);
    while len > 0 && core::str::from_utf8(&data[..len]).is_err() {
        len -= 1;
    }
    (&data[..len], capped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_dir_entries_and_seek_calculations() {
        let mut buf = [0u8; 128];
        let mut w = cairn_svc::WireWriter::new(&mut buf);
        assert!(w.write_u16(2));
        assert!(cairn_svc::proc::encode_fs_dir_entry(&mut w, "hello.txt", false, 64));
        assert!(cairn_svc::proc::encode_fs_dir_entry(&mut w, "docs", true, 0));
        let len = w.finish();

        let entries = decode_dir_entries(&buf[..len]).expect("decode_dir_entries");
        assert_eq!(
            entries,
            vec![
                DirEntry {
                    name: String::from("hello.txt"),
                    is_dir: false,
                    size: 64,
                },
                DirEntry {
                    name: String::from("docs"),
                    is_dir: true,
                    size: 0,
                },
            ]
        );
        assert!(decode_dir_entries(&buf[..1]).is_err());

        assert_eq!(
            compute_seek_offset(10, SeekFrom::Start(42), || Ok(100)),
            Ok(42)
        );
        assert_eq!(
            compute_seek_offset(10, SeekFrom::Current(-4), || Ok(100)),
            Ok(6)
        );
        assert_eq!(
            compute_seek_offset(10, SeekFrom::Current(-11), || Ok(100)),
            Err(Error::Errno(cairn_abi::errno::ERR_INVAL))
        );
        assert_eq!(
            compute_seek_offset(10, SeekFrom::End(-25), || Ok(100)),
            Ok(75)
        );
        assert_eq!(
            compute_seek_offset(10, SeekFrom::End(-101), || Ok(100)),
            Err(Error::Errno(cairn_abi::errno::ERR_INVAL))
        );

        assert!(!exists("/ext4/none"));
        assert!(matches!(read_dir("/ext4"), Err(Error::NotAvailable(_))));
        assert!(matches!(create_dir("/ext4/d"), Err(Error::NotAvailable(_))));
        assert!(matches!(remove("/ext4/d"), Err(Error::NotAvailable(_))));
        assert!(matches!(metadata("/ext4/f"), Err(Error::NotAvailable(_))));
        assert!(matches!(File::open("/ext4/f"), Err(Error::NotAvailable(_))));
        assert!(matches!(File::create("/ext4/f"), Err(Error::NotAvailable(_))));
    }
}
