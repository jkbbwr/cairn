//! Per-domain Level-1 userspace POSIX environment (`PosixEnv`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::errno::{
    AT_FDCWD, CLOCK_MONOTONIC, CLOCK_REALTIME, Dirent, EACCES, EAGAIN, EBADF, EEXIST, EINVAL,
    EISDIR, EMFILE, ENOENT, ENOTDIR, EPIPE, ESPIPE, O_ACCMODE, O_APPEND, O_CREAT, O_DIRECTORY,
    O_EXCL, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT,
    PROT_EXEC, PROT_READ, PROT_WRITE, PollFd, PosixResult, S_IFCHR, S_IFIFO, SEEK_CUR, SEEK_END,
    SEEK_SET, Stat, Timespec,
};
use crate::mount::{PosixClock, PosixMount, confine_path, confine_under_dirfd};

/// Maximum number of open file descriptors per `PosixEnv` instance.
pub const MAX_FDS: usize = 256;

/// Ring buffer capacity (in bytes) for each userspace POSIX pipe.
pub const PIPE_BUF_SIZE: usize = 4096;

#[derive(Clone, Debug)]
enum FileDescKind {
    ConsoleStdin,
    ConsoleStdout,
    ConsoleStderr,
    RegularFile {
        ino: u64,
        offset: u64,
        readable: bool,
        writable: bool,
        append: bool,
    },
    Directory {
        path: String,
        ino: u64,
    },
    PipeRead {
        pipe_id: usize,
    },
    PipeWrite {
        pipe_id: usize,
    },
}

#[derive(Clone, Debug)]
struct OpenFileDesc {
    refcount: usize,
    kind: FileDescKind,
}

#[derive(Clone, Debug)]
struct PipeBuf {
    buf: Vec<u8>,
    head: usize,
    len: usize,
    readers: usize,
    writers: usize,
}

impl PipeBuf {
    fn new() -> Self {
        Self {
            buf: vec![0u8; PIPE_BUF_SIZE],
            head: 0,
            len: 0,
            readers: 1,
            writers: 1,
        }
    }

    fn read(&mut self, dst: &mut [u8]) -> PosixResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.len == 0 {
            if self.writers == 0 {
                return Ok(0);
            }
            return Err(EAGAIN);
        }
        let n = dst.len().min(self.len);
        let first = n.min(PIPE_BUF_SIZE - self.head);
        dst[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        if n > first {
            dst[first..n].copy_from_slice(&self.buf[..n - first]);
        }
        self.head = (self.head + n) % PIPE_BUF_SIZE;
        self.len -= n;
        Ok(n)
    }

    fn write(&mut self, src: &[u8]) -> PosixResult<usize> {
        if self.readers == 0 {
            return Err(EPIPE);
        }
        if src.is_empty() {
            return Ok(0);
        }
        let space = PIPE_BUF_SIZE - self.len;
        if space == 0 {
            return Err(EAGAIN);
        }
        let n = src.len().min(space);
        let tail = (self.head + self.len) % PIPE_BUF_SIZE;
        let first = n.min(PIPE_BUF_SIZE - tail);
        self.buf[tail..tail + first].copy_from_slice(&src[..first]);
        if n > first {
            self.buf[..n - first].copy_from_slice(&src[first..n]);
        }
        self.len += n;
        Ok(n)
    }
}

struct MmapRegion {
    data: Vec<u8>,
    prot: u32,
}

/// Per-domain Level-1 userspace POSIX environment backed by delegated Cairn capabilities.
pub struct PosixEnv<M: PosixMount, C: PosixClock> {
    mount: M,
    clock: C,
    cwd: String,
    fds: Vec<Option<usize>>,
    descs: Vec<Option<OpenFileDesc>>,
    pipes: Vec<Option<PipeBuf>>,
    mmaps: BTreeMap<usize, MmapRegion>,
    next_mmap_id: usize,
    stdin_buf: VecDeque<u8>,
    stdout_buf: Vec<u8>,
}

impl<M: PosixMount, C: PosixClock> PosixEnv<M, C> {
    /// Construct a new per-domain `PosixEnv` with fd 0/1/2 bound to console stdin/stdout/stderr
    /// and `cwd` initialized to `"/"`.
    pub fn new(mount: M, clock: C) -> Self {
        let mut fds = vec![None; MAX_FDS];
        let descs = vec![
            Some(OpenFileDesc {
                refcount: 1,
                kind: FileDescKind::ConsoleStdin,
            }),
            Some(OpenFileDesc {
                refcount: 1,
                kind: FileDescKind::ConsoleStdout,
            }),
            Some(OpenFileDesc {
                refcount: 1,
                kind: FileDescKind::ConsoleStderr,
            }),
        ];
        fds[0] = Some(0);
        fds[1] = Some(1);
        fds[2] = Some(2);

        Self {
            mount,
            clock,
            cwd: String::from("/"),
            fds,
            descs,
            pipes: Vec::new(),
            mmaps: BTreeMap::new(),
            next_mmap_id: 1,
            stdin_buf: VecDeque::new(),
            stdout_buf: Vec::new(),
        }
    }

    /// Borrow the underlying capability mount.
    #[inline]
    pub fn mount(&self) -> &M {
        &self.mount
    }

    /// Mutably borrow the underlying capability mount.
    #[inline]
    pub fn mount_mut(&mut self) -> &mut M {
        &mut self.mount
    }

    /// Borrow the underlying monotonic clock.
    #[inline]
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// Mutably borrow the underlying monotonic clock.
    #[inline]
    pub fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }

    /// Enqueue bytes to be read from console stdin (fd 0).
    pub fn push_stdin(&mut self, data: &[u8]) {
        self.stdin_buf.extend(data.iter().copied());
    }

    /// Drain and return all bytes captured from console stdout/stderr (fd 1 / fd 2).
    pub fn take_stdout(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.stdout_buf)
    }

    fn alloc_fd_slot(&self) -> PosixResult<usize> {
        self.fds
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(EMFILE)
    }

    fn alloc_two_fd_slots(&self) -> PosixResult<(usize, usize)> {
        let mut iter = self
            .fds
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| slot.is_none().then_some(idx));
        let first = iter.next().ok_or(EMFILE)?;
        let second = iter.next().ok_or(EMFILE)?;
        Ok((first, second))
    }

    fn insert_desc(&mut self, kind: FileDescKind) -> usize {
        let desc = OpenFileDesc { refcount: 1, kind };
        if let Some(idx) = self.descs.iter().position(|d| d.is_none()) {
            self.descs[idx] = Some(desc);
            idx
        } else {
            self.descs.push(Some(desc));
            self.descs.len() - 1
        }
    }

    fn insert_pipe(&mut self, pipe: PipeBuf) -> usize {
        if let Some(idx) = self.pipes.iter().position(|p| p.is_none()) {
            self.pipes[idx] = Some(pipe);
            idx
        } else {
            self.pipes.push(Some(pipe));
            self.pipes.len() - 1
        }
    }

    fn desc_id_for_fd(&self, fd: i32) -> PosixResult<usize> {
        if fd < 0 {
            return Err(EBADF);
        }
        let idx = fd as usize;
        if idx >= self.fds.len() {
            return Err(EBADF);
        }
        self.fds[idx].ok_or(EBADF)
    }

    fn release_desc(&mut self, desc_id: usize) {
        let mut drop_kind = None;
        if let Some(Some(desc)) = self.descs.get_mut(desc_id) {
            desc.refcount = desc.refcount.saturating_sub(1);
            if desc.refcount == 0 {
                drop_kind = Some(desc.kind.clone());
                self.descs[desc_id] = None;
            }
        }
        if let Some(kind) = drop_kind {
            match kind {
                FileDescKind::PipeRead { pipe_id } => {
                    if let Some(Some(pipe)) = self.pipes.get_mut(pipe_id) {
                        pipe.readers = pipe.readers.saturating_sub(1);
                        if pipe.readers == 0 && pipe.writers == 0 {
                            self.pipes[pipe_id] = None;
                        }
                    }
                }
                FileDescKind::PipeWrite { pipe_id } => {
                    if let Some(Some(pipe)) = self.pipes.get_mut(pipe_id) {
                        pipe.writers = pipe.writers.saturating_sub(1);
                        if pipe.readers == 0 && pipe.writers == 0 {
                            self.pipes[pipe_id] = None;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Open a file or directory relative to `cwd` (or root `"/"` if absolute),
    /// strictly confined to the capability mount.
    pub fn open(&mut self, path: &str, flags: u32, mode: u32) -> PosixResult<i32> {
        self.openat(AT_FDCWD, path, flags, mode)
    }

    /// Open a file or directory relative to `dirfd` (or `cwd` when `dirfd == AT_FDCWD`).
    ///
    /// When `dirfd != AT_FDCWD`, path resolution is strictly confined to `dirfd`'s directory
    /// capability root: absolute paths and any `..` traversal escaping `dirfd` return `Err(EACCES)`.
    pub fn openat(&mut self, dirfd: i32, path: &str, flags: u32, _mode: u32) -> PosixResult<i32> {
        let (readable, writable) = match flags & O_ACCMODE {
            O_RDONLY => (true, false),
            O_WRONLY => (false, true),
            O_RDWR => (true, true),
            _ => return Err(EINVAL),
        };
        let creat = (flags & O_CREAT) != 0;
        let excl = (flags & O_EXCL) != 0;
        let trunc = (flags & O_TRUNC) != 0;
        let append = (flags & O_APPEND) != 0;
        let want_dir = (flags & O_DIRECTORY) != 0;

        let resolved = if dirfd == AT_FDCWD {
            confine_path(&self.cwd, path)?
        } else {
            let dir_desc_id = self.desc_id_for_fd(dirfd)?;
            let dir_path = match self.descs.get(dir_desc_id).and_then(|d| d.as_ref()) {
                Some(OpenFileDesc {
                    kind: FileDescKind::Directory { path, .. },
                    ..
                }) => path.clone(),
                Some(_) => return Err(ENOTDIR),
                None => return Err(EBADF),
            };
            confine_under_dirfd(&dir_path, path)?
        };

        let fd_slot = self.alloc_fd_slot()?;

        let kind = match self.mount.stat(&resolved) {
            Ok(st) => {
                if creat && excl {
                    return Err(EEXIST);
                }
                if st.is_dir() {
                    if writable || trunc {
                        return Err(EISDIR);
                    }
                    FileDescKind::Directory {
                        path: resolved,
                        ino: st.st_ino,
                    }
                } else {
                    if want_dir {
                        return Err(ENOTDIR);
                    }
                    if trunc {
                        if !writable {
                            return Err(EACCES);
                        }
                        self.mount.truncate(st.st_ino, 0)?;
                    }
                    FileDescKind::RegularFile {
                        ino: st.st_ino,
                        offset: 0,
                        readable,
                        writable,
                        append,
                    }
                }
            }
            Err(ENOENT) => {
                if !creat {
                    return Err(ENOENT);
                }
                if want_dir {
                    return Err(EINVAL);
                }
                let ino = self.mount.create_file(&resolved)?;
                FileDescKind::RegularFile {
                    ino,
                    offset: 0,
                    readable,
                    writable,
                    append,
                }
            }
            Err(e) => return Err(e),
        };

        let desc_id = self.insert_desc(kind);
        self.fds[fd_slot] = Some(desc_id);
        Ok(fd_slot as i32)
    }

    /// Close an open file descriptor.
    pub fn close(&mut self, fd: i32) -> PosixResult<()> {
        let desc_id = self.desc_id_for_fd(fd)?;
        self.fds[fd as usize] = None;
        self.release_desc(desc_id);
        Ok(())
    }

    /// Duplicate `oldfd` onto the lowest available file descriptor number.
    pub fn dup(&mut self, oldfd: i32) -> PosixResult<i32> {
        let desc_id = self.desc_id_for_fd(oldfd)?;
        let new_slot = self.alloc_fd_slot()?;
        if let Some(Some(desc)) = self.descs.get_mut(desc_id) {
            desc.refcount += 1;
        } else {
            return Err(EBADF);
        }
        self.fds[new_slot] = Some(desc_id);
        Ok(new_slot as i32)
    }

    /// Duplicate `oldfd` onto `newfd`, closing `newfd` first if it was already open.
    pub fn dup2(&mut self, oldfd: i32, newfd: i32) -> PosixResult<i32> {
        let desc_id = self.desc_id_for_fd(oldfd)?;
        if newfd < 0 || (newfd as usize) >= self.fds.len() {
            return Err(EBADF);
        }
        if oldfd == newfd {
            return Ok(newfd);
        }
        if let Some(prev_desc_id) = self.fds[newfd as usize].take() {
            self.release_desc(prev_desc_id);
        }
        if let Some(Some(desc)) = self.descs.get_mut(desc_id) {
            desc.refcount += 1;
        } else {
            return Err(EBADF);
        }
        self.fds[newfd as usize] = Some(desc_id);
        Ok(newfd)
    }

    /// Read bytes from `fd` into `dst`.
    pub fn read(&mut self, fd: i32, dst: &mut [u8]) -> PosixResult<usize> {
        let desc_id = self.desc_id_for_fd(fd)?;
        let kind_snapshot = self
            .descs
            .get(desc_id)
            .and_then(|d| d.as_ref())
            .ok_or(EBADF)?
            .kind
            .clone();

        match kind_snapshot {
            FileDescKind::RegularFile {
                ino,
                offset,
                readable,
                ..
            } => {
                if !readable {
                    return Err(EBADF);
                }
                let n = self.mount.read_at(ino, offset, dst)?;
                if let Some(Some(OpenFileDesc {
                    kind: FileDescKind::RegularFile { offset: off, .. },
                    ..
                })) = self.descs.get_mut(desc_id)
                {
                    *off = off.saturating_add(n as u64);
                }
                Ok(n)
            }
            FileDescKind::Directory { .. } => Err(EISDIR),
            FileDescKind::PipeRead { pipe_id } => {
                let pipe = self
                    .pipes
                    .get_mut(pipe_id)
                    .and_then(|p| p.as_mut())
                    .ok_or(EBADF)?;
                pipe.read(dst)
            }
            FileDescKind::PipeWrite { .. } => Err(EBADF),
            FileDescKind::ConsoleStdin => {
                let n = dst.len().min(self.stdin_buf.len());
                for byte in dst.iter_mut().take(n) {
                    if let Some(b) = self.stdin_buf.pop_front() {
                        *byte = b;
                    }
                }
                Ok(n)
            }
            FileDescKind::ConsoleStdout | FileDescKind::ConsoleStderr => Err(EBADF),
        }
    }

    /// Write bytes from `src` to `fd`.
    pub fn write(&mut self, fd: i32, src: &[u8]) -> PosixResult<usize> {
        let desc_id = self.desc_id_for_fd(fd)?;
        let kind_snapshot = self
            .descs
            .get(desc_id)
            .and_then(|d| d.as_ref())
            .ok_or(EBADF)?
            .kind
            .clone();

        match kind_snapshot {
            FileDescKind::RegularFile {
                ino,
                offset,
                writable,
                append,
                ..
            } => {
                if !writable {
                    return Err(EBADF);
                }
                let write_pos = if append {
                    self.mount.stat_ino(ino)?.st_size
                } else {
                    offset
                };
                let n = self.mount.write_at(ino, write_pos, src)?;
                if let Some(Some(OpenFileDesc {
                    kind: FileDescKind::RegularFile { offset: off, .. },
                    ..
                })) = self.descs.get_mut(desc_id)
                {
                    *off = write_pos.saturating_add(n as u64);
                }
                Ok(n)
            }
            FileDescKind::Directory { .. } => Err(EISDIR),
            FileDescKind::PipeWrite { pipe_id } => {
                let pipe = self
                    .pipes
                    .get_mut(pipe_id)
                    .and_then(|p| p.as_mut())
                    .ok_or(EBADF)?;
                pipe.write(src)
            }
            FileDescKind::PipeRead { .. } => Err(EBADF),
            FileDescKind::ConsoleStdout | FileDescKind::ConsoleStderr => {
                self.stdout_buf.extend_from_slice(src);
                Ok(src.len())
            }
            FileDescKind::ConsoleStdin => Err(EBADF),
        }
    }

    /// Positional read at `offset` without modifying the file descriptor's cursor.
    pub fn pread(&mut self, fd: i32, dst: &mut [u8], offset: u64) -> PosixResult<usize> {
        let desc_id = self.desc_id_for_fd(fd)?;
        let kind = &self
            .descs
            .get(desc_id)
            .and_then(|d| d.as_ref())
            .ok_or(EBADF)?
            .kind;
        match *kind {
            FileDescKind::RegularFile { ino, readable, .. } => {
                if !readable {
                    return Err(EBADF);
                }
                self.mount.read_at(ino, offset, dst)
            }
            FileDescKind::Directory { .. } => Err(EISDIR),
            FileDescKind::PipeRead { .. }
            | FileDescKind::PipeWrite { .. }
            | FileDescKind::ConsoleStdin
            | FileDescKind::ConsoleStdout
            | FileDescKind::ConsoleStderr => Err(ESPIPE),
        }
    }

    /// Positional write at `offset` without modifying the file descriptor's cursor.
    pub fn pwrite(&mut self, fd: i32, src: &[u8], offset: u64) -> PosixResult<usize> {
        let desc_id = self.desc_id_for_fd(fd)?;
        let kind = &self
            .descs
            .get(desc_id)
            .and_then(|d| d.as_ref())
            .ok_or(EBADF)?
            .kind;
        match *kind {
            FileDescKind::RegularFile { ino, writable, .. } => {
                if !writable {
                    return Err(EBADF);
                }
                self.mount.write_at(ino, offset, src)
            }
            FileDescKind::Directory { .. } => Err(EISDIR),
            FileDescKind::PipeRead { .. }
            | FileDescKind::PipeWrite { .. }
            | FileDescKind::ConsoleStdin
            | FileDescKind::ConsoleStdout
            | FileDescKind::ConsoleStderr => Err(ESPIPE),
        }
    }

    /// Reposition the read/write offset of a regular file descriptor.
    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> PosixResult<u64> {
        let desc_id = self.desc_id_for_fd(fd)?;
        let (ino, cur_off) = match self.descs.get(desc_id).and_then(|d| d.as_ref()) {
            Some(OpenFileDesc {
                kind:
                    FileDescKind::RegularFile {
                        ino,
                        offset: cur_off,
                        ..
                    },
                ..
            }) => (*ino, *cur_off),
            Some(OpenFileDesc {
                kind: FileDescKind::Directory { .. },
                ..
            }) => return Err(EISDIR),
            Some(_) => return Err(ESPIPE),
            None => return Err(EBADF),
        };

        let base: i128 = match whence {
            SEEK_SET => 0,
            SEEK_CUR => cur_off as i128,
            SEEK_END => self.mount.stat_ino(ino)?.st_size as i128,
            _ => return Err(EINVAL),
        };

        let new_pos = base + (offset as i128);
        if new_pos < 0 || new_pos > u64::MAX as i128 {
            return Err(EINVAL);
        }
        let final_off = new_pos as u64;
        if let Some(Some(OpenFileDesc {
            kind: FileDescKind::RegularFile { offset: off, .. },
            ..
        })) = self.descs.get_mut(desc_id)
        {
            *off = final_off;
        }
        Ok(final_off)
    }

    /// Query file metadata for an open file descriptor.
    pub fn fstat(&mut self, fd: i32) -> PosixResult<Stat> {
        let desc_id = self.desc_id_for_fd(fd)?;
        let kind = self
            .descs
            .get(desc_id)
            .and_then(|d| d.as_ref())
            .ok_or(EBADF)?
            .kind
            .clone();

        match kind {
            FileDescKind::RegularFile { ino, .. } | FileDescKind::Directory { ino, .. } => {
                self.mount.stat_ino(ino)
            }
            FileDescKind::PipeRead { pipe_id } | FileDescKind::PipeWrite { pipe_id } => {
                let len = self
                    .pipes
                    .get(pipe_id)
                    .and_then(|p| p.as_ref())
                    .map_or(0, |p| p.len as u64);
                Ok(Stat {
                    st_ino: 0,
                    st_mode: S_IFIFO | 0o600,
                    st_nlink: 1,
                    st_size: len,
                })
            }
            FileDescKind::ConsoleStdin
            | FileDescKind::ConsoleStdout
            | FileDescKind::ConsoleStderr => Ok(Stat {
                st_ino: 0,
                st_mode: S_IFCHR | 0o600,
                st_nlink: 1,
                st_size: 0,
            }),
        }
    }

    /// Query file metadata by path (confined to the capability mount).
    pub fn stat(&mut self, path: &str) -> PosixResult<Stat> {
        let resolved = confine_path(&self.cwd, path)?;
        self.mount.stat(&resolved)
    }

    /// List entries of an opened directory file descriptor.
    pub fn readdir(&mut self, dirfd: i32) -> PosixResult<Vec<Dirent>> {
        let desc_id = self.desc_id_for_fd(dirfd)?;
        let path = match self.descs.get(desc_id).and_then(|d| d.as_ref()) {
            Some(OpenFileDesc {
                kind: FileDescKind::Directory { path, .. },
                ..
            }) => path.clone(),
            Some(_) => return Err(ENOTDIR),
            None => return Err(EBADF),
        };
        self.mount.list_dir(&path)
    }

    /// Create a directory at `path` (confined to the capability mount).
    pub fn mkdir(&mut self, path: &str, _mode: u32) -> PosixResult<()> {
        let resolved = confine_path(&self.cwd, path)?;
        self.mount.mkdir(&resolved)
    }

    /// Unlink a file (or empty directory) at `path` (confined to the capability mount).
    pub fn unlink(&mut self, path: &str) -> PosixResult<()> {
        let resolved = confine_path(&self.cwd, path)?;
        self.mount.unlink(&resolved)
    }

    /// Change the current working directory within the capability mount.
    pub fn chdir(&mut self, path: &str) -> PosixResult<()> {
        let resolved = confine_path(&self.cwd, path)?;
        let st = self.mount.stat(&resolved)?;
        if !st.is_dir() {
            return Err(ENOTDIR);
        }
        self.cwd = resolved;
        Ok(())
    }

    /// Return the current working directory canonical path.
    #[inline]
    pub fn getcwd(&self) -> &str {
        &self.cwd
    }

    /// Create an in-domain unidirectional pipe, returning `(read_fd, write_fd)`.
    pub fn pipe(&mut self) -> PosixResult<(i32, i32)> {
        let (r_slot, w_slot) = self.alloc_two_fd_slots()?;
        let pipe_id = self.insert_pipe(PipeBuf::new());
        let r_desc = self.insert_desc(FileDescKind::PipeRead { pipe_id });
        let w_desc = self.insert_desc(FileDescKind::PipeWrite { pipe_id });
        self.fds[r_slot] = Some(r_desc);
        self.fds[w_slot] = Some(w_desc);
        Ok((r_slot as i32, w_slot as i32))
    }

    /// Non-blocking readiness check over a slice of `PollFd` entries.
    pub fn poll(&mut self, fds: &mut [PollFd], _timeout_ms: i32) -> PosixResult<usize> {
        let mut ready = 0usize;
        for pfd in fds.iter_mut() {
            pfd.revents = 0;
            if pfd.fd < 0 {
                continue;
            }
            let desc_id = match self.desc_id_for_fd(pfd.fd) {
                Ok(id) => id,
                Err(_) => {
                    pfd.revents = POLLNVAL;
                    ready += 1;
                    continue;
                }
            };
            let Some(Some(desc)) = self.descs.get(desc_id) else {
                pfd.revents = POLLNVAL;
                ready += 1;
                continue;
            };

            let mut revents: i16 = 0;
            match &desc.kind {
                FileDescKind::RegularFile {
                    readable, writable, ..
                } => {
                    if (pfd.events & POLLIN) != 0 && *readable {
                        revents |= POLLIN;
                    }
                    if (pfd.events & POLLOUT) != 0 && *writable {
                        revents |= POLLOUT;
                    }
                }
                FileDescKind::Directory { .. } => {
                    if (pfd.events & POLLIN) != 0 {
                        revents |= POLLIN;
                    }
                }
                FileDescKind::PipeRead { pipe_id } => {
                    if let Some(Some(pipe)) = self.pipes.get(*pipe_id) {
                        if pipe.len > 0 && (pfd.events & POLLIN) != 0 {
                            revents |= POLLIN;
                        }
                        if pipe.writers == 0 {
                            revents |= POLLHUP;
                        }
                    } else {
                        revents |= POLLERR;
                    }
                }
                FileDescKind::PipeWrite { pipe_id } => {
                    if let Some(Some(pipe)) = self.pipes.get(*pipe_id) {
                        if pipe.readers == 0 {
                            revents |= POLLERR;
                        } else if pipe.len < PIPE_BUF_SIZE && (pfd.events & POLLOUT) != 0 {
                            revents |= POLLOUT;
                        }
                    } else {
                        revents |= POLLERR;
                    }
                }
                FileDescKind::ConsoleStdin => {
                    if !self.stdin_buf.is_empty() && (pfd.events & POLLIN) != 0 {
                        revents |= POLLIN;
                    }
                }
                FileDescKind::ConsoleStdout | FileDescKind::ConsoleStderr => {
                    if (pfd.events & POLLOUT) != 0 {
                        revents |= POLLOUT;
                    }
                }
            }

            pfd.revents = revents;
            if revents != 0 {
                ready += 1;
            }
        }
        Ok(ready)
    }

    /// Allocate a zero-filled anonymous memory region, returning a non-zero mapping handle.
    pub fn mmap_anon(&mut self, len: usize, prot: u32) -> PosixResult<usize> {
        if len == 0 {
            return Err(EINVAL);
        }
        let valid_prot = PROT_READ | PROT_WRITE | PROT_EXEC;
        if (prot & !valid_prot) != 0 {
            return Err(EINVAL);
        }
        let id = self.next_mmap_id;
        self.next_mmap_id = self.next_mmap_id.checked_add(1).ok_or(EINVAL)?;
        self.mmaps.insert(
            id,
            MmapRegion {
                data: vec![0u8; len],
                prot,
            },
        );
        Ok(id)
    }

    /// Borrow an anonymous mapping for reading (requires `PROT_READ`).
    pub fn mmap_slice(&self, id: usize) -> PosixResult<&[u8]> {
        let region = self.mmaps.get(&id).ok_or(EINVAL)?;
        if (region.prot & PROT_READ) == 0 {
            return Err(EACCES);
        }
        Ok(&region.data)
    }

    /// Mutably borrow an anonymous mapping for writing (requires `PROT_WRITE`).
    pub fn mmap_slice_mut(&mut self, id: usize) -> PosixResult<&mut [u8]> {
        let region = self.mmaps.get_mut(&id).ok_or(EINVAL)?;
        if (region.prot & PROT_WRITE) == 0 {
            return Err(EACCES);
        }
        Ok(&mut region.data)
    }

    /// Release a previously mapped anonymous memory region.
    pub fn munmap(&mut self, id: usize) -> PosixResult<()> {
        self.mmaps.remove(&id).map(|_| ()).ok_or(EINVAL)
    }

    /// Read the domain's monotonic or realtime clock as a POSIX `Timespec`.
    pub fn clock_gettime(&mut self, clock_id: i32) -> PosixResult<Timespec> {
        match clock_id {
            CLOCK_MONOTONIC | CLOCK_REALTIME => {
                let ns = self.clock.monotonic_ns();
                Ok(Timespec {
                    tv_sec: (ns / 1_000_000_000) as i64,
                    tv_nsec: (ns % 1_000_000_000) as i64,
                })
            }
            _ => Err(EINVAL),
        }
    }
}
