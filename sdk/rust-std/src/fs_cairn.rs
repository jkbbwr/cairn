//! Cairn OS `std::fs` backend over `cairn_fs_*` (`cairn.proc.v1` -> `fs-svc` / `/ext4` / `/boot`).

#![allow(unsafe_op_in_unsafe_fn)]

use crate::ffi::{CString, OsString, c_char};
use crate::fmt;
use crate::fs::TryLockError;
use crate::hash::{Hash, Hasher};
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut, SeekFrom};
use crate::path::{Path, PathBuf};
use crate::sync::{Arc, Mutex};
pub use crate::sys::fs::common::{Dir, ExtraHomeDirs, ExtraMediaDirs};
use crate::sys::pal::{ffi, map_cairn_error};
use crate::sys::time::SystemTime;
use crate::sys::unsupported;

fn resolve_path_string(path: &Path) -> io::Result<String> {
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        crate::env::current_dir()?.join(path)
    };
    full.to_str()
        .map(String::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8"))
}

fn cstring_path(path: &str) -> io::Result<CString> {
    CString::new(path)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))
}

fn stat_str(path: &str) -> io::Result<FileAttr> {
    let mut is_dir: u8 = 0;
    let mut size: u64 = 0;
    let rc = unsafe {
        ffi::cairn_fs_stat(
            path.as_ptr() as *const c_char,
            path.len(),
            &mut is_dir,
            &mut size,
        )
    };
    if rc < 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, "file not found"));
    }
    Ok(FileAttr {
        is_dir: is_dir != 0,
        size,
    })
}

fn read_entire_file(cpath: &CString) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut offset = 0u64;
    let mut chunk = [0u8; 4096];
    loop {
        let n = unsafe {
            ffi::cairn_fs_read_at(cpath.as_ptr(), offset, chunk.as_mut_ptr(), chunk.len())
        };
        if n < 0 {
            return Err(map_cairn_error(n));
        }
        if n == 0 {
            break;
        }
        let got = n as usize;
        out.extend_from_slice(&chunk[..got]);
        offset += got as u64;
        if got < chunk.len() {
            break;
        }
    }
    Ok(out)
}

struct FileState {
    pos: u64,
    write_buf: Option<Vec<u8>>,
    dirty: bool,
}

pub struct File {
    path: String,
    cpath: CString,
    readable: bool,
    writable: bool,
    append: bool,
    state: Arc<Mutex<FileState>>,
}

#[derive(Clone)]
pub struct FileAttr {
    is_dir: bool,
    size: u64,
}

pub struct ReadDir {
    entries: crate::vec::IntoIter<DirEntry>,
}

pub struct DirEntry {
    path: PathBuf,
    name: OsString,
    attr: FileAttr,
}

#[derive(Clone, Debug)]
pub struct OpenOptions {
    read: bool,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
    create_new: bool,
    pub(super) nofollow: bool,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct FileTimes {}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FilePermissions {
    readonly: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileType {
    is_dir: bool,
}

#[derive(Debug)]
pub struct DirBuilder {}

impl Drop for File {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl FileAttr {
    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn perm(&self) -> FilePermissions {
        FilePermissions { readonly: false }
    }

    pub fn file_type(&self) -> FileType {
        FileType { is_dir: self.is_dir }
    }

    pub fn modified(&self) -> io::Result<SystemTime> {
        unsupported()
    }

    pub fn accessed(&self) -> io::Result<SystemTime> {
        unsupported()
    }

    pub fn created(&self) -> io::Result<SystemTime> {
        unsupported()
    }
}

impl FilePermissions {
    pub fn readonly(&self) -> bool {
        self.readonly
    }

    pub fn set_readonly(&mut self, readonly: bool) {
        self.readonly = readonly;
    }
}

impl FileTimes {
    pub fn set_accessed(&mut self, _t: SystemTime) {}
    pub fn set_modified(&mut self, _t: SystemTime) {}
}

impl FileType {
    pub fn is_dir(&self) -> bool {
        self.is_dir
    }

    pub fn is_file(&self) -> bool {
        !self.is_dir
    }

    pub fn is_symlink(&self) -> bool {
        false
    }
}

impl Hash for FileType {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.is_dir.hash(h);
    }
}

impl ReadDir {
    pub fn dir(&self) -> io::Result<Dir> {
        unsupported()
    }
}

impl fmt::Debug for ReadDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadDir").finish()
    }
}

impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;

    fn next(&mut self) -> Option<io::Result<DirEntry>> {
        self.entries.next().map(Ok)
    }
}

impl DirEntry {
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }

    pub fn file_name(&self) -> OsString {
        self.name.clone()
    }

    pub fn metadata(&self) -> io::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    pub fn file_type(&self) -> io::Result<FileType> {
        Ok(self.attr.file_type())
    }
}

impl OpenOptions {
    pub fn new() -> OpenOptions {
        OpenOptions {
            read: false,
            write: false,
            append: false,
            truncate: false,
            create: false,
            create_new: false,
            nofollow: false,
        }
    }

    pub fn read(&mut self, read: bool) {
        self.read = read;
    }
    pub fn write(&mut self, write: bool) {
        self.write = write;
    }
    pub fn append(&mut self, append: bool) {
        self.append = append;
    }
    pub fn truncate(&mut self, truncate: bool) {
        self.truncate = truncate;
    }
    pub fn create(&mut self, create: bool) {
        self.create = create;
    }
    pub fn create_new(&mut self, create_new: bool) {
        self.create_new = create_new;
    }
    pub fn nofollow(&mut self, nofollow: bool) {
        self.nofollow = nofollow;
    }
}

impl File {
    pub fn open(path: &Path, opts: &OpenOptions) -> io::Result<File> {
        let path_str = resolve_path_string(path)?;
        let cpath = cstring_path(&path_str)?;
        let writable = opts.write || opts.append;
        let existing = stat_str(&path_str).ok();

        if opts.create_new && existing.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "file already exists",
            ));
        }

        if let Some(ref attr) = existing {
            if attr.is_dir {
                return Err(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    "path is a directory",
                ));
            }
        } else if writable && (opts.create || opts.create_new) {
            let rc = unsafe { ffi::cairn_fs_write(cpath.as_ptr(), core::ptr::null(), 0) };
            if rc < 0 {
                return Err(map_cairn_error(rc));
            }
        } else if !writable {
            // Verify readability directly (handles virtual/archive paths that lack stat).
            let mut probe = [0u8; 1];
            let rc = unsafe { ffi::cairn_fs_read_at(cpath.as_ptr(), 0, probe.as_mut_ptr(), 1) };
            if rc < 0 {
                return Err(io::Error::new(io::ErrorKind::NotFound, "file not found"));
            }
        } else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "file not found"));
        }

        let (write_buf, pos, dirty) = if writable {
            let mut data = if opts.truncate || existing.is_none() {
                Vec::new()
            } else {
                read_entire_file(&cpath).unwrap_or_default()
            };
            if opts.truncate {
                data.clear();
            }
            let start_pos = if opts.append { data.len() as u64 } else { 0 };
            (Some(data), start_pos, opts.truncate)
        } else {
            (None, 0, false)
        };

        Ok(File {
            path: path_str,
            cpath,
            readable: opts.read || !writable,
            writable,
            append: opts.append,
            state: Arc::new(Mutex::new(FileState {
                pos,
                write_buf,
                dirty,
            })),
        })
    }

    pub fn file_attr(&self) -> io::Result<FileAttr> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref buf) = st.write_buf {
            return Ok(FileAttr {
                is_dir: false,
                size: buf.len() as u64,
            });
        }
        drop(st);
        stat_str(&self.path)
    }

    pub fn fsync(&self) -> io::Result<()> {
        self.flush()
    }

    pub fn datasync(&self) -> io::Result<()> {
        self.flush()
    }

    pub fn lock(&self) -> io::Result<()> {
        unsupported()
    }

    pub fn lock_shared(&self) -> io::Result<()> {
        unsupported()
    }

    pub fn try_lock(&self) -> Result<(), TryLockError> {
        Err(TryLockError::Error(io::Error::UNSUPPORTED_PLATFORM))
    }

    pub fn try_lock_shared(&self) -> Result<(), TryLockError> {
        Err(TryLockError::Error(io::Error::UNSUPPORTED_PLATFORM))
    }

    pub fn unlock(&self) -> io::Result<()> {
        unsupported()
    }

    pub fn truncate(&self, size: u64) -> io::Result<()> {
        if !self.writable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "file not opened for writing",
            ));
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut buf) = st.write_buf {
            buf.resize(size as usize, 0);
            st.dirty = true;
        }
        drop(st);
        self.flush()
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.readable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "file not opened for reading",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref data) = st.write_buf {
            let pos = st.pos as usize;
            if pos >= data.len() {
                return Ok(0);
            }
            let n = (data.len() - pos).min(buf.len());
            buf[..n].copy_from_slice(&data[pos..pos + n]);
            st.pos += n as u64;
            return Ok(n);
        }
        let n = unsafe {
            ffi::cairn_fs_read_at(self.cpath.as_ptr(), st.pos, buf.as_mut_ptr(), buf.len())
        };
        if n < 0 {
            return Err(map_cairn_error(n));
        }
        st.pos += n as u64;
        Ok(n as usize)
    }

    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        crate::io::default_read_vectored(|b| self.read(b), bufs)
    }

    pub fn is_read_vectored(&self) -> bool {
        false
    }

    pub fn read_buf(&self, cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        crate::io::default_read_buf(|b| self.read(b), cursor)
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        if !self.writable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "file not opened for writing",
            ));
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let st = &mut *guard;
        if let Some(ref mut data) = st.write_buf {
            if self.append {
                st.pos = data.len() as u64;
            }
            let pos = st.pos as usize;
            let end = pos.saturating_add(buf.len());
            if end > data.len() {
                data.resize(end, 0);
            }
            data[pos..end].copy_from_slice(buf);
            st.pos = end as u64;
            st.dirty = true;
            return Ok(buf.len());
        }
        Err(io::Error::new(io::ErrorKind::Other, "write buffer missing"))
    }

    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        crate::io::default_write_vectored(|b| self.write(b), bufs)
    }

    pub fn is_write_vectored(&self) -> bool {
        false
    }

    pub fn flush(&self) -> io::Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.dirty {
            return Ok(());
        }
        if let Some(ref data) = st.write_buf {
            let rc = unsafe { ffi::cairn_fs_write(self.cpath.as_ptr(), data.as_ptr(), data.len()) };
            if rc < 0 {
                return Err(map_cairn_error(rc));
            }
            st.dirty = false;
        }
        Ok(())
    }

    pub fn seek(&self, pos: SeekFrom) -> io::Result<u64> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let len = if let Some(ref buf) = st.write_buf {
            buf.len() as i64
        } else {
            stat_str(&self.path).map(|a| a.size as i64).unwrap_or(0)
        };
        let next = match pos {
            SeekFrom::Start(n) => n as i64,
            SeekFrom::End(n) => len.saturating_add(n),
            SeekFrom::Current(n) => (st.pos as i64).saturating_add(n),
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to negative offset",
            ));
        }
        st.pos = next as u64;
        Ok(st.pos)
    }

    pub fn size(&self) -> Option<io::Result<u64>> {
        Some(self.file_attr().map(|a| a.size))
    }

    pub fn tell(&self) -> io::Result<u64> {
        Ok(self.state.lock().unwrap_or_else(|e| e.into_inner()).pos)
    }

    pub fn duplicate(&self) -> io::Result<File> {
        Ok(File {
            path: self.path.clone(),
            cpath: self.cpath.clone(),
            readable: self.readable,
            writable: self.writable,
            append: self.append,
            state: Arc::clone(&self.state),
        })
    }

    pub fn set_permissions(&self, _perm: FilePermissions) -> io::Result<()> {
        Ok(())
    }

    pub fn set_times(&self, _times: FileTimes) -> io::Result<()> {
        unsupported()
    }
}

impl DirBuilder {
    pub fn new() -> DirBuilder {
        DirBuilder {}
    }

    pub fn mkdir(&self, p: &Path) -> io::Result<()> {
        let path_str = resolve_path_string(p)?;
        let rc = unsafe { ffi::cairn_fs_mkdir(path_str.as_ptr() as *const c_char, path_str.len()) };
        if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(()) }
    }
}

impl fmt::Debug for File {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("File").field("path", &self.path).finish()
    }
}

pub fn readdir(p: &Path) -> io::Result<ReadDir> {
    let path_str = resolve_path_string(p)?;
    let need = unsafe {
        ffi::cairn_fs_list_dir(
            path_str.as_ptr() as *const c_char,
            path_str.len(),
            core::ptr::null_mut(),
            0,
        )
    };
    if need < 0 {
        return Err(map_cairn_error(need));
    }
    let mut buf = vec![0u8; need as usize];
    if need > 0 {
        let n = unsafe {
            ffi::cairn_fs_list_dir(
                path_str.as_ptr() as *const c_char,
                path_str.len(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(map_cairn_error(n));
        }
        buf.truncate(n as usize);
    }

    let base = PathBuf::from(&path_str);
    let mut entries = Vec::new();
    if let Ok(text) = core::str::from_utf8(&buf) {
        for line in text.lines() {
            let mut parts = line.split('\t');
            let Some(name) = parts.next() else { continue };
            let Some(kind) = parts.next() else { continue };
            let size = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            entries.push(DirEntry {
                path: base.join(name),
                name: OsString::from(name),
                attr: FileAttr {
                    is_dir: kind == "dir",
                    size,
                },
            });
        }
    }
    Ok(ReadDir {
        entries: entries.into_iter(),
    })
}

pub fn unlink(p: &Path) -> io::Result<()> {
    let path_str = resolve_path_string(p)?;
    let rc = unsafe { ffi::cairn_fs_remove(path_str.as_ptr() as *const c_char, path_str.len()) };
    if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(()) }
}

pub fn rename(old: &Path, new: &Path) -> io::Result<()> {
    let old_str = resolve_path_string(old)?;
    let new_str = resolve_path_string(new)?;
    if old_str == new_str {
        let _ = stat_str(&old_str)?;
        return Ok(());
    }
    let _ = copy(old, new)?;
    unlink(old)
}

pub fn rename_noreplace(old: &Path, new: &Path) -> io::Result<()> {
    if exists(new)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination already exists",
        ));
    }
    rename(old, new)
}

pub fn set_perm(_p: &Path, _perm: FilePermissions) -> io::Result<()> {
    Ok(())
}

pub fn set_perm_nofollow(_p: &Path, _perm: FilePermissions) -> io::Result<()> {
    Ok(())
}

pub fn set_times(_p: &Path, _times: FileTimes) -> io::Result<()> {
    unsupported()
}

pub fn set_times_nofollow(_p: &Path, _times: FileTimes) -> io::Result<()> {
    unsupported()
}

pub fn rmdir(p: &Path) -> io::Result<()> {
    unlink(p)
}

pub fn remove_dir_all(path: &Path) -> io::Result<()> {
    for entry in readdir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_dir_all(&entry.path())?;
        } else {
            unlink(&entry.path())?;
        }
    }
    rmdir(path)
}

pub fn exists(path: &Path) -> io::Result<bool> {
    match stat(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn readlink(_p: &Path) -> io::Result<PathBuf> {
    unsupported()
}

pub fn symlink(_original: &Path, _link: &Path) -> io::Result<()> {
    unsupported()
}

pub fn link(_src: &Path, _dst: &Path) -> io::Result<()> {
    unsupported()
}

pub fn stat(p: &Path) -> io::Result<FileAttr> {
    let path_str = resolve_path_string(p)?;
    stat_str(&path_str)
}

pub fn lstat(p: &Path) -> io::Result<FileAttr> {
    stat(p)
}

pub fn canonicalize(p: &Path) -> io::Result<PathBuf> {
    let resolved = resolve_path_string(p)?;
    let mut parts: Vec<&str> = Vec::new();
    for seg in resolved.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = String::from("/");
    for (idx, seg) in parts.iter().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    let _ = stat_str(&out)?;
    Ok(PathBuf::from(out))
}

pub fn copy(from: &Path, to: &Path) -> io::Result<u64> {
    let from_str = resolve_path_string(from)?;
    let to_str = resolve_path_string(to)?;
    let cfrom = cstring_path(&from_str)?;
    let cto = cstring_path(&to_str)?;
    let data = read_entire_file(&cfrom)?;
    let rc = unsafe { ffi::cairn_fs_write(cto.as_ptr(), data.as_ptr(), data.len()) };
    if rc < 0 {
        return Err(map_cairn_error(rc));
    }
    Ok(data.len() as u64)
}
