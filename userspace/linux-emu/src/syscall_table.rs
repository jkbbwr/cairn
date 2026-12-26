//! Architecture-aware Linux syscall translation table (`aarch64`, `x86_64`, `riscv64`)
//! backed purely by Cairn native services (`cairn::std::{io, fs, store, time}`) and [`GuestMem`].

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::{Cqe, SyscallTrapFrame, trap_arch};

use crate::guest_mem::{EFAULT, EINVAL, GuestMem};

// Standard Linux negative errno values.
const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EACCES: i64 = -13;
const EMFILE: i64 = -24;
const ENOTTY: i64 = -25;
const ESPIPE: i64 = -29;
const ERANGE: i64 = -34;
const ENOSYS: i64 = -38;

// Linux `openat` constants.
const AT_FDCWD: i32 = -100;
const O_ACCMODE: u64 = 0x3;
const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;

// Linux `lseek` whence values.
const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;

// Linux `mmap` flags.
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;

// Linux `ioctl` terminal requests used by musl stdio.
const TCGETS: u64 = 0x5401;
const TIOCGWINSZ: u64 = 0x5413;

// Linux `fcntl` commands.
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;

// Linux `clock_gettime` clocks.
const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
const CLOCK_THREAD_CPUTIME_ID: u64 = 3;
const CLOCK_MONOTONIC_RAW: u64 = 4;
const CLOCK_REALTIME_COARSE: u64 = 5;
const CLOCK_MONOTONIC_COARSE: u64 = 6;
const CLOCK_BOOTTIME: u64 = 7;

// Linux x86_64 `arch_prctl` codes.
const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;

// Linux `S_IF*` file mode types.
const S_IFCHR: u32 = 0o020000;
const S_IFREG: u32 = 0o100000;

const MAX_GUEST_FDS: usize = 64;
const MAX_IO_CHUNK: usize = 64 * 1024;

/// Action returned by the Linux syscall emulator to the main trap loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallAction {
    Resume(i64),
    ResumeSetTls { ret: i64, tls_base: u64 },
    Terminate(i32),
}

/// Decoded architecture-independent Linux syscall identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinuxSyscall {
    Getcwd,
    Dup,
    Dup2,
    Dup3,
    Fcntl,
    Ioctl,
    Open,
    Openat,
    Close,
    Lseek,
    Read,
    Write,
    Readv,
    Writev,
    Stat,
    Lstat,
    Fstat,
    Newfstatat,
    Exit,
    ExitGroup,
    SetTidAddress,
    SetRobustList,
    Nanosleep,
    ClockGettime,
    RtSigaction,
    RtSigprocmask,
    Uname,
    Getpid,
    Getppid,
    Getuid,
    Geteuid,
    Getgid,
    Getegid,
    Gettid,
    Brk,
    Munmap,
    Mmap,
    Mprotect,
    Madvise,
    Prlimit64,
    Getrandom,
    ArchPrctl,
    RiscvFlushIcache,
    Access,
    Faccessat,
    Unknown(u64),
}

fn decode_syscall(arch_id: u32, nr: u64) -> LinuxSyscall {
    match arch_id {
        trap_arch::X86_64 => match nr {
            0 => LinuxSyscall::Read,
            1 => LinuxSyscall::Write,
            2 => LinuxSyscall::Open,
            3 => LinuxSyscall::Close,
            4 => LinuxSyscall::Stat,
            5 => LinuxSyscall::Fstat,
            6 => LinuxSyscall::Lstat,
            8 => LinuxSyscall::Lseek,
            9 => LinuxSyscall::Mmap,
            10 => LinuxSyscall::Mprotect,
            11 => LinuxSyscall::Munmap,
            12 => LinuxSyscall::Brk,
            13 => LinuxSyscall::RtSigaction,
            14 => LinuxSyscall::RtSigprocmask,
            16 => LinuxSyscall::Ioctl,
            19 => LinuxSyscall::Readv,
            20 => LinuxSyscall::Writev,
            21 => LinuxSyscall::Access,
            28 => LinuxSyscall::Madvise,
            32 => LinuxSyscall::Dup,
            33 => LinuxSyscall::Dup2,
            35 => LinuxSyscall::Nanosleep,
            39 => LinuxSyscall::Getpid,
            60 => LinuxSyscall::Exit,
            63 => LinuxSyscall::Uname,
            72 => LinuxSyscall::Fcntl,
            79 => LinuxSyscall::Getcwd,
            102 => LinuxSyscall::Getuid,
            104 => LinuxSyscall::Getgid,
            107 => LinuxSyscall::Geteuid,
            108 => LinuxSyscall::Getegid,
            110 => LinuxSyscall::Getppid,
            158 => LinuxSyscall::ArchPrctl,
            186 => LinuxSyscall::Gettid,
            218 => LinuxSyscall::SetTidAddress,
            228 => LinuxSyscall::ClockGettime,
            231 => LinuxSyscall::ExitGroup,
            257 => LinuxSyscall::Openat,
            262 => LinuxSyscall::Newfstatat,
            269 => LinuxSyscall::Faccessat,
            273 => LinuxSyscall::SetRobustList,
            292 => LinuxSyscall::Dup3,
            302 => LinuxSyscall::Prlimit64,
            318 => LinuxSyscall::Getrandom,
            other => LinuxSyscall::Unknown(other),
        },
        // `aarch64` and `riscv64` both use Linux `asm-generic/unistd.h` numbers.
        trap_arch::AARCH64 | trap_arch::RISCV64 => match nr {
            17 => LinuxSyscall::Getcwd,
            23 => LinuxSyscall::Dup,
            24 => LinuxSyscall::Dup3,
            25 => LinuxSyscall::Fcntl,
            29 => LinuxSyscall::Ioctl,
            48 => LinuxSyscall::Faccessat,
            56 => LinuxSyscall::Openat,
            57 => LinuxSyscall::Close,
            62 => LinuxSyscall::Lseek,
            63 => LinuxSyscall::Read,
            64 => LinuxSyscall::Write,
            65 => LinuxSyscall::Readv,
            66 => LinuxSyscall::Writev,
            79 => LinuxSyscall::Newfstatat,
            80 => LinuxSyscall::Fstat,
            93 => LinuxSyscall::Exit,
            94 => LinuxSyscall::ExitGroup,
            96 => LinuxSyscall::SetTidAddress,
            99 => LinuxSyscall::SetRobustList,
            101 => LinuxSyscall::Nanosleep,
            113 => LinuxSyscall::ClockGettime,
            134 => LinuxSyscall::RtSigaction,
            135 => LinuxSyscall::RtSigprocmask,
            160 => LinuxSyscall::Uname,
            172 => LinuxSyscall::Getpid,
            173 => LinuxSyscall::Getppid,
            174 => LinuxSyscall::Getuid,
            175 => LinuxSyscall::Geteuid,
            176 => LinuxSyscall::Getgid,
            177 => LinuxSyscall::Getegid,
            178 => LinuxSyscall::Gettid,
            214 => LinuxSyscall::Brk,
            215 => LinuxSyscall::Munmap,
            222 => LinuxSyscall::Mmap,
            226 => LinuxSyscall::Mprotect,
            233 => LinuxSyscall::Madvise,
            259 if arch_id == trap_arch::RISCV64 => LinuxSyscall::RiscvFlushIcache,
            261 => LinuxSyscall::Prlimit64,
            278 => LinuxSyscall::Getrandom,
            other => LinuxSyscall::Unknown(other),
        },
        _ => LinuxSyscall::Unknown(nr),
    }
}

#[derive(Clone, Debug)]
enum BackingKind {
    Stdin,
    Stdout,
    Stderr,
    DevNull,
    DevRandom,
    File {
        path: String,
        is_store: bool,
        data: Vec<u8>,
        pos: usize,
        readable: bool,
        writable: bool,
        append: bool,
        dirty: bool,
    },
}

#[derive(Clone, Debug)]
struct GuestFd {
    kind: BackingKind,
    fd_flags: u32,
    open_flags: u32,
}

/// Per-guest emulated Linux process state (file descriptors, cwd, PRNG, TID).
pub struct LinuxEmuState {
    pub pid: u32,
    pub cwd: String,
    fds: Vec<Option<GuestFd>>,
    rng_state: u64,
    clear_child_tid: u64,
}

impl LinuxEmuState {
    pub fn new(pid: u32) -> Self {
        let mut fds = vec![None; MAX_GUEST_FDS];
        fds[0] = Some(GuestFd {
            kind: BackingKind::Stdin,
            fd_flags: 0,
            open_flags: O_RDONLY as u32,
        });
        fds[1] = Some(GuestFd {
            kind: BackingKind::Stdout,
            fd_flags: 0,
            open_flags: O_WRONLY as u32,
        });
        fds[2] = Some(GuestFd {
            kind: BackingKind::Stderr,
            fd_flags: 0,
            open_flags: O_WRONLY as u32,
        });
        let seed = cairn::std::time::now_ns() ^ ((pid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        Self {
            pid,
            cwd: String::from("/"),
            fds,
            rng_state: seed.max(1),
            clear_child_tid: 0,
        }
    }

    fn next_rand_u64(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn alloc_fd(&mut self, min_fd: usize, entry: GuestFd) -> Result<i64, i64> {
        for fd in min_fd..self.fds.len() {
            if self.fds[fd].is_none() {
                self.fds[fd] = Some(entry);
                return Ok(fd as i64);
            }
        }
        Err(EMFILE)
    }

    fn resolve_path(&self, raw: &str) -> String {
        if raw.starts_with('/') {
            String::from(raw)
        } else if self.cwd == "/" {
            format!("/{raw}")
        } else {
            format!("{}/{raw}", self.cwd.trim_end_matches('/'))
        }
    }

    fn flush_file(fd: &mut GuestFd) -> Result<(), i64> {
        if let BackingKind::File {
            path,
            is_store,
            data,
            dirty,
            ..
        } = &mut fd.kind
        {
            if *dirty {
                let res = if *is_store {
                    cairn::std::store::put(path, data)
                } else {
                    cairn::std::fs::write(path, data)
                };
                if res.is_err() {
                    return Err(EACCES);
                }
                *dirty = false;
            }
        }
        Ok(())
    }

    pub fn flush_all(&mut self) {
        for slot in &mut self.fds {
            if let Some(fd) = slot.as_mut() {
                let _ = Self::flush_file(fd);
            }
        }
        cairn::std::io::flush();
    }

    /// Dispatch a trapped Linux syscall from `frame` and return the kernel reply action.
    pub fn dispatch(
        &mut self,
        mem: &mut GuestMem,
        frame: &SyscallTrapFrame,
        pending: &mut VecDeque<Cqe>,
    ) -> SyscallAction {
        let a = frame.args;
        match decode_syscall(frame.arch_id, frame.nr) {
            LinuxSyscall::Read => SyscallAction::Resume(self.sys_read(mem, a[0] as i32, a[1], a[2] as usize)),
            LinuxSyscall::Write => SyscallAction::Resume(self.sys_write(mem, a[0] as i32, a[1], a[2] as usize)),
            LinuxSyscall::Readv => SyscallAction::Resume(self.sys_readv(mem, a[0] as i32, a[1], a[2] as usize)),
            LinuxSyscall::Writev => SyscallAction::Resume(self.sys_writev(mem, a[0] as i32, a[1], a[2] as usize)),
            LinuxSyscall::Open => SyscallAction::Resume(self.sys_openat(mem, AT_FDCWD, a[0], a[1], a[2])),
            LinuxSyscall::Openat => SyscallAction::Resume(self.sys_openat(mem, a[0] as i32, a[1], a[2], a[3])),
            LinuxSyscall::Close => SyscallAction::Resume(self.sys_close(a[0] as i32)),
            LinuxSyscall::Lseek => SyscallAction::Resume(self.sys_lseek(a[0] as i32, a[1] as i64, a[2])),
            LinuxSyscall::Fstat => SyscallAction::Resume(self.sys_fstat(mem, frame.arch_id, a[0] as i32, a[1])),
            LinuxSyscall::Stat | LinuxSyscall::Lstat => {
                SyscallAction::Resume(self.sys_newfstatat(mem, frame.arch_id, AT_FDCWD, a[0], a[1]))
            }
            LinuxSyscall::Newfstatat => {
                SyscallAction::Resume(self.sys_newfstatat(mem, frame.arch_id, a[0] as i32, a[1], a[2]))
            }
            LinuxSyscall::Brk => SyscallAction::Resume(mem.set_brk(a[0], pending) as i64),
            LinuxSyscall::Mmap => {
                let addr = a[0];
                let len = a[1];
                let prot = a[2];
                let flags = a[3];
                let fd = a[4] as i32;
                let fixed = (flags & MAP_FIXED) != 0;
                let anon = (flags & MAP_ANONYMOUS) != 0 || fd < 0;
                if !anon {
                    return SyscallAction::Resume(ENOSYS);
                }
                match mem.mmap_anon(addr, len, prot, fixed, pending) {
                    Ok(va) => SyscallAction::Resume(va as i64),
                    Err(e) => SyscallAction::Resume(e),
                }
            }
            LinuxSyscall::Munmap => SyscallAction::Resume(mem.munmap(a[0], a[1], pending)),
            LinuxSyscall::Mprotect => SyscallAction::Resume(mem.mprotect(a[0], a[1], a[2], pending)),
            LinuxSyscall::Madvise | LinuxSyscall::RiscvFlushIcache => SyscallAction::Resume(0),
            LinuxSyscall::Ioctl => SyscallAction::Resume(self.sys_ioctl(mem, a[0] as i32, a[1], a[2])),
            LinuxSyscall::Fcntl => SyscallAction::Resume(self.sys_fcntl(a[0] as i32, a[1], a[2])),
            LinuxSyscall::Dup => SyscallAction::Resume(self.sys_dup(a[0] as i32, None)),
            LinuxSyscall::Dup2 | LinuxSyscall::Dup3 => {
                SyscallAction::Resume(self.sys_dup(a[0] as i32, Some(a[1] as i32)))
            }
            LinuxSyscall::Getcwd => SyscallAction::Resume(self.sys_getcwd(mem, a[0], a[1] as usize)),
            LinuxSyscall::Getpid | LinuxSyscall::Gettid => SyscallAction::Resume(self.pid as i64),
            LinuxSyscall::Getppid => SyscallAction::Resume(1),
            LinuxSyscall::Getuid
            | LinuxSyscall::Geteuid
            | LinuxSyscall::Getgid
            | LinuxSyscall::Getegid => SyscallAction::Resume(0),
            LinuxSyscall::Uname => SyscallAction::Resume(self.sys_uname(mem, frame.arch_id, a[0])),
            LinuxSyscall::SetTidAddress => {
                self.clear_child_tid = a[0];
                SyscallAction::Resume(self.pid as i64)
            }
            LinuxSyscall::SetRobustList
            | LinuxSyscall::RtSigaction
            | LinuxSyscall::RtSigprocmask => SyscallAction::Resume(0),
            LinuxSyscall::ClockGettime => SyscallAction::Resume(self.sys_clock_gettime(mem, a[0], a[1])),
            LinuxSyscall::Nanosleep => SyscallAction::Resume(self.sys_nanosleep(mem, a[0], a[1])),
            LinuxSyscall::Getrandom => SyscallAction::Resume(self.sys_getrandom(mem, a[0], a[1] as usize)),
            LinuxSyscall::Prlimit64 => SyscallAction::Resume(self.sys_prlimit64(mem, a[1], a[3])),
            LinuxSyscall::Access => SyscallAction::Resume(self.sys_faccessat(mem, AT_FDCWD, a[0])),
            LinuxSyscall::Faccessat => SyscallAction::Resume(self.sys_faccessat(mem, a[0] as i32, a[1])),
            LinuxSyscall::ArchPrctl => self.sys_arch_prctl(mem, frame, a[0], a[1]),
            LinuxSyscall::Exit | LinuxSyscall::ExitGroup => {
                self.flush_all();
                SyscallAction::Terminate((a[0] & 0xFF) as i32)
            }
            LinuxSyscall::Unknown(_) => SyscallAction::Resume(ENOSYS),
        }
    }

    fn sys_write_bytes(&mut self, fd_num: i32, data: &[u8]) -> i64 {
        if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
            return EBADF;
        }
        let Some(fd) = self.fds[fd_num as usize].as_mut() else {
            return EBADF;
        };
        match &mut fd.kind {
            BackingKind::Stdout | BackingKind::Stderr => {
                write_console_crlf(data);
                data.len() as i64
            }
            BackingKind::DevNull | BackingKind::DevRandom => data.len() as i64,
            BackingKind::Stdin => EBADF,
            BackingKind::File {
                data: file_buf,
                pos,
                writable,
                append,
                dirty,
                ..
            } => {
                if !*writable {
                    return EBADF;
                }
                if *append {
                    *pos = file_buf.len();
                }
                let end = pos.saturating_add(data.len());
                if end > file_buf.len() {
                    file_buf.resize(end, 0);
                }
                file_buf[*pos..end].copy_from_slice(data);
                *pos = end;
                *dirty = true;
                if let Err(e) = Self::flush_file(fd) {
                    return e;
                }
                data.len() as i64
            }
        }
    }

    fn sys_write(&mut self, mem: &GuestMem, fd_num: i32, buf_va: u64, count: usize) -> i64 {
        if count == 0 {
            return 0;
        }
        let capped = count.min(MAX_IO_CHUNK);
        let mut tmp = vec![0u8; capped];
        if let Err(e) = mem.read_guest(buf_va, &mut tmp) {
            return e;
        }
        self.sys_write_bytes(fd_num, &tmp)
    }

    fn sys_writev(&mut self, mem: &GuestMem, fd_num: i32, iov_va: u64, iovcnt: usize) -> i64 {
        if iovcnt > 1024 {
            return EINVAL;
        }
        let mut total = 0i64;
        for i in 0..iovcnt {
            let entry_va = iov_va.wrapping_add((i * 16) as u64);
            let Ok(base) = mem.read_guest_u64(entry_va) else {
                return if total > 0 { total } else { EFAULT };
            };
            let Ok(len) = mem.read_guest_u64(entry_va + 8) else {
                return if total > 0 { total } else { EFAULT };
            };
            if len == 0 {
                continue;
            }
            let rc = self.sys_write(mem, fd_num, base, len as usize);
            if rc < 0 {
                return if total > 0 { total } else { rc };
            }
            total += rc;
        }
        total
    }

    fn sys_read(&mut self, mem: &GuestMem, fd_num: i32, buf_va: u64, count: usize) -> i64 {
        if count == 0 {
            return 0;
        }
        if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
            return EBADF;
        }
        let capped = count.min(MAX_IO_CHUNK);
        let mut tmp = vec![0u8; capped];

        let kind_tag = match self.fds[fd_num as usize].as_ref() {
            None => return EBADF,
            Some(fd) => match &fd.kind {
                BackingKind::Stdin => 0,
                BackingKind::DevNull => 1,
                BackingKind::DevRandom => 2,
                BackingKind::File { .. } => 3,
                BackingKind::Stdout | BackingKind::Stderr => return EBADF,
            },
        };

        let n = match kind_tag {
            0 => match cairn::std::io::read_stdin(&mut tmp) {
                Ok(n) => n,
                Err(_) => 0,
            },
            1 => 0,
            2 => {
                let mut i = 0;
                while i < capped {
                    let r = self.next_rand_u64().to_le_bytes();
                    let take = (capped - i).min(8);
                    tmp[i..i + take].copy_from_slice(&r[..take]);
                    i += take;
                }
                capped
            }
            3 => {
                let Some(fd) = self.fds[fd_num as usize].as_mut() else {
                    return EBADF;
                };
                if let BackingKind::File {
                    data,
                    pos,
                    readable,
                    ..
                } = &mut fd.kind
                {
                    if !*readable {
                        return EBADF;
                    }
                    if *pos >= data.len() {
                        0
                    } else {
                        let avail = (data.len() - *pos).min(capped);
                        tmp[..avail].copy_from_slice(&data[*pos..*pos + avail]);
                        *pos += avail;
                        avail
                    }
                } else {
                    return EBADF;
                }
            }
            _ => return EBADF,
        };

        if n > 0 {
            if let Err(e) = mem.write_guest(buf_va, &tmp[..n]) {
                return e;
            }
        }
        n as i64
    }

    fn sys_readv(&mut self, mem: &GuestMem, fd_num: i32, iov_va: u64, iovcnt: usize) -> i64 {
        if iovcnt > 1024 {
            return EINVAL;
        }
        let mut total = 0i64;
        for i in 0..iovcnt {
            let entry_va = iov_va.wrapping_add((i * 16) as u64);
            let Ok(base) = mem.read_guest_u64(entry_va) else {
                return if total > 0 { total } else { EFAULT };
            };
            let Ok(len) = mem.read_guest_u64(entry_va + 8) else {
                return if total > 0 { total } else { EFAULT };
            };
            if len == 0 {
                continue;
            }
            let rc = self.sys_read(mem, fd_num, base, len as usize);
            if rc < 0 {
                return if total > 0 { total } else { rc };
            }
            total += rc;
            if (rc as u64) < len {
                break;
            }
        }
        total
    }

    fn sys_openat(
        &mut self,
        mem: &GuestMem,
        dirfd: i32,
        path_va: u64,
        flags: u64,
        _mode: u64,
    ) -> i64 {
        let raw_path = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if dirfd != AT_FDCWD && !raw_path.starts_with('/') {
            return ENOENT;
        }
        let full_path = self.resolve_path(&raw_path);

        if full_path == "/dev/null" {
            return match self.alloc_fd(
                3,
                GuestFd {
                    kind: BackingKind::DevNull,
                    fd_flags: 0,
                    open_flags: flags as u32,
                },
            ) {
                Ok(fd) => fd,
                Err(e) => e,
            };
        }
        if full_path == "/dev/urandom" || full_path == "/dev/random" {
            return match self.alloc_fd(
                3,
                GuestFd {
                    kind: BackingKind::DevRandom,
                    fd_flags: 0,
                    open_flags: flags as u32,
                },
            ) {
                Ok(fd) => fd,
                Err(e) => e,
            };
        }

        let acc = flags & O_ACCMODE;
        let readable = acc == O_RDONLY || acc == O_RDWR;
        let writable = acc == O_WRONLY || acc == O_RDWR;
        let creat = (flags & O_CREAT) != 0;
        let trunc = (flags & O_TRUNC) != 0;
        let append = (flags & O_APPEND) != 0;

        let (is_store, target_name) = if let Some(rest) = full_path.strip_prefix("/store/") {
            (true, String::from(rest))
        } else {
            (false, full_path.clone())
        };

        let existing = if is_store {
            cairn::std::store::get(&target_name).ok()
        } else {
            cairn::std::fs::read(&target_name).ok()
        };

        let (data, dirty) = match existing {
            Some(buf) => {
                if trunc && writable {
                    (Vec::new(), true)
                } else {
                    (buf, false)
                }
            }
            None => {
                if creat && writable {
                    (Vec::new(), true)
                } else {
                    return ENOENT;
                }
            }
        };

        let pos = if append { data.len() } else { 0 };
        let mut entry = GuestFd {
            kind: BackingKind::File {
                path: target_name,
                is_store,
                data,
                pos,
                readable,
                writable,
                append,
                dirty,
            },
            fd_flags: 0,
            open_flags: flags as u32,
        };
        if dirty {
            if let Err(e) = Self::flush_file(&mut entry) {
                return e;
            }
        }
        match self.alloc_fd(3, entry) {
            Ok(fd) => fd,
            Err(e) => e,
        }
    }

    fn sys_close(&mut self, fd_num: i32) -> i64 {
        if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
            return EBADF;
        }
        let Some(mut fd) = self.fds[fd_num as usize].take() else {
            return EBADF;
        };
        let _ = Self::flush_file(&mut fd);
        0
    }

    fn sys_lseek(&mut self, fd_num: i32, offset: i64, whence: u64) -> i64 {
        if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
            return EBADF;
        }
        let Some(fd) = self.fds[fd_num as usize].as_mut() else {
            return EBADF;
        };
        match &mut fd.kind {
            BackingKind::File { data, pos, .. } => {
                let base = match whence {
                    SEEK_SET => 0i64,
                    SEEK_CUR => *pos as i64,
                    SEEK_END => data.len() as i64,
                    _ => return EINVAL,
                };
                let next = base.saturating_add(offset);
                if next < 0 {
                    return EINVAL;
                }
                *pos = next as usize;
                next
            }
            _ => ESPIPE,
        }
    }

    fn sys_fstat(&self, mem: &GuestMem, arch_id: u32, fd_num: i32, stat_va: u64) -> i64 {
        if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
            return EBADF;
        }
        let Some(fd) = self.fds[fd_num as usize].as_ref() else {
            return EBADF;
        };
        let (mode, size, ino) = match &fd.kind {
            BackingKind::Stdin | BackingKind::Stdout | BackingKind::Stderr => {
                (S_IFCHR | 0o620, 0i64, (fd_num + 1) as u64)
            }
            BackingKind::DevNull | BackingKind::DevRandom => {
                (S_IFCHR | 0o666, 0i64, (fd_num + 10) as u64)
            }
            BackingKind::File { data, .. } => (S_IFREG | 0o644, data.len() as i64, 100 + fd_num as u64),
        };
        write_linux_stat(mem, arch_id, stat_va, ino, mode, size)
    }

    fn sys_newfstatat(
        &self,
        mem: &GuestMem,
        arch_id: u32,
        dirfd: i32,
        path_va: u64,
        stat_va: u64,
    ) -> i64 {
        let raw_path = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if raw_path.is_empty() && dirfd >= 0 {
            return self.sys_fstat(mem, arch_id, dirfd, stat_va);
        }
        let full_path = self.resolve_path(&raw_path);
        if full_path == "/dev/null" || full_path == "/dev/urandom" || full_path == "/dev/random" {
            return write_linux_stat(mem, arch_id, stat_va, 11, S_IFCHR | 0o666, 0);
        }
        let data = if let Some(rest) = full_path.strip_prefix("/store/") {
            cairn::std::store::get(rest).ok()
        } else {
            cairn::std::fs::read(&full_path).ok()
        };
        match data {
            Some(buf) => write_linux_stat(mem, arch_id, stat_va, 200, S_IFREG | 0o644, buf.len() as i64),
            None => ENOENT,
        }
    }

    fn sys_faccessat(&self, mem: &GuestMem, dirfd: i32, path_va: u64) -> i64 {
        let raw_path = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if dirfd != AT_FDCWD && !raw_path.starts_with('/') {
            return ENOENT;
        }
        let full_path = self.resolve_path(&raw_path);
        if full_path == "/" || full_path == "/dev/null" || full_path == "/dev/urandom" {
            return 0;
        }
        let exists = if let Some(rest) = full_path.strip_prefix("/store/") {
            cairn::std::store::get(rest).is_ok()
        } else {
            cairn::std::fs::read(&full_path).is_ok()
        };
        if exists { 0 } else { ENOENT }
    }

    fn sys_ioctl(&self, mem: &GuestMem, fd_num: i32, req: u64, arg: u64) -> i64 {
        if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
            return EBADF;
        }
        let Some(fd) = self.fds[fd_num as usize].as_ref() else {
            return EBADF;
        };
        let is_tty = matches!(
            fd.kind,
            BackingKind::Stdin | BackingKind::Stdout | BackingKind::Stderr
        );
        if !is_tty {
            return ENOTTY;
        }
        match req {
            TIOCGWINSZ => {
                // struct winsize { u16 ws_row, ws_col, ws_xpixel, ws_ypixel }
                let mut ws = [0u8; 8];
                ws[0..2].copy_from_slice(&24u16.to_le_bytes());
                ws[2..4].copy_from_slice(&80u16.to_le_bytes());
                if mem.write_guest(arg, &ws).is_err() {
                    return EFAULT;
                }
                0
            }
            TCGETS => {
                // Return zeroed termios structure (standard canonical terminal defaults).
                let termios = [0u8; 60];
                if mem.write_guest(arg, &termios).is_err() {
                    return EFAULT;
                }
                0
            }
            _ => ENOTTY,
        }
    }

    fn sys_fcntl(&mut self, fd_num: i32, cmd: u64, arg: u64) -> i64 {
        if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
            return EBADF;
        }
        match cmd {
            F_DUPFD | F_DUPFD_CLOEXEC => {
                let Some(mut cloned) = self.fds[fd_num as usize].clone() else {
                    return EBADF;
                };
                if cmd == F_DUPFD_CLOEXEC {
                    cloned.fd_flags |= 1;
                }
                match self.alloc_fd((arg as usize).min(MAX_GUEST_FDS), cloned) {
                    Ok(fd) => fd,
                    Err(e) => e,
                }
            }
            F_GETFD => match self.fds[fd_num as usize].as_ref() {
                Some(fd) => fd.fd_flags as i64,
                None => EBADF,
            },
            F_SETFD => match self.fds[fd_num as usize].as_mut() {
                Some(fd) => {
                    fd.fd_flags = arg as u32;
                    0
                }
                None => EBADF,
            },
            F_GETFL => match self.fds[fd_num as usize].as_ref() {
                Some(fd) => fd.open_flags as i64,
                None => EBADF,
            },
            F_SETFL => match self.fds[fd_num as usize].as_mut() {
                Some(fd) => {
                    fd.open_flags = arg as u32;
                    0
                }
                None => EBADF,
            },
            _ => EINVAL,
        }
    }

    fn sys_dup(&mut self, oldfd: i32, newfd: Option<i32>) -> i64 {
        if oldfd < 0 || (oldfd as usize) >= self.fds.len() {
            return EBADF;
        }
        let Some(cloned) = self.fds[oldfd as usize].clone() else {
            return EBADF;
        };
        match newfd {
            None => match self.alloc_fd(0, cloned) {
                Ok(fd) => fd,
                Err(e) => e,
            },
            Some(dst) => {
                if dst < 0 || (dst as usize) >= self.fds.len() {
                    return EBADF;
                }
                if dst == oldfd {
                    return dst as i64;
                }
                if let Some(mut prev) = self.fds[dst as usize].take() {
                    let _ = Self::flush_file(&mut prev);
                }
                self.fds[dst as usize] = Some(cloned);
                dst as i64
            }
        }
    }

    fn sys_getcwd(&self, mem: &GuestMem, buf_va: u64, size: usize) -> i64 {
        let bytes = self.cwd.as_bytes();
        let needed = bytes.len() + 1;
        if size < needed {
            return ERANGE;
        }
        if mem.write_guest(buf_va, bytes).is_err()
            || mem.write_guest(buf_va + bytes.len() as u64, &[0]).is_err()
        {
            return EFAULT;
        }
        buf_va as i64
    }

    fn sys_uname(&self, mem: &GuestMem, arch_id: u32, buf_va: u64) -> i64 {
        let machine = match arch_id {
            trap_arch::AARCH64 => "aarch64",
            trap_arch::X86_64 => "x86_64",
            trap_arch::RISCV64 => "riscv64",
            _ => "unknown",
        };
        // Linux `struct utsname`: 6 NUL-terminated 65-byte fields = 390 bytes.
        let mut uts = [0u8; 390];
        write_uts_field(&mut uts[0..65], "Linux");
        write_uts_field(&mut uts[65..130], "cairn");
        write_uts_field(&mut uts[130..195], "6.6.0-cairn");
        write_uts_field(&mut uts[195..260], "#1 SMP Cairn OS Layer-2");
        write_uts_field(&mut uts[260..325], machine);
        write_uts_field(&mut uts[325..390], "(none)");
        if mem.write_guest(buf_va, &uts).is_err() {
            return EFAULT;
        }
        0
    }

    fn sys_clock_gettime(&self, mem: &GuestMem, clk_id: u64, tp_va: u64) -> i64 {
        let mono_ns = cairn::std::time::now_ns();
        let (secs, nsecs) = match clk_id {
            CLOCK_REALTIME | CLOCK_REALTIME_COARSE => {
                let wall = cairn::std::time::wall_clock_unix_secs();
                if wall > 0 {
                    (wall as i64, (mono_ns % 1_000_000_000) as i64)
                } else {
                    ((mono_ns / 1_000_000_000) as i64, (mono_ns % 1_000_000_000) as i64)
                }
            }
            CLOCK_MONOTONIC
            | CLOCK_MONOTONIC_RAW
            | CLOCK_MONOTONIC_COARSE
            | CLOCK_BOOTTIME
            | CLOCK_PROCESS_CPUTIME_ID
            | CLOCK_THREAD_CPUTIME_ID => (
                (mono_ns / 1_000_000_000) as i64,
                (mono_ns % 1_000_000_000) as i64,
            ),
            _ => return EINVAL,
        };
        let mut ts = [0u8; 16];
        ts[0..8].copy_from_slice(&secs.to_le_bytes());
        ts[8..16].copy_from_slice(&nsecs.to_le_bytes());
        if mem.write_guest(tp_va, &ts).is_err() {
            return EFAULT;
        }
        0
    }

    fn sys_nanosleep(&self, mem: &GuestMem, req_va: u64, rem_va: u64) -> i64 {
        let mut ts = [0u8; 16];
        if mem.read_guest(req_va, &mut ts).is_err() {
            return EFAULT;
        }
        let secs = i64::from_le_bytes(ts[0..8].try_into().unwrap());
        let nsecs = i64::from_le_bytes(ts[8..16].try_into().unwrap());
        if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
            return EINVAL;
        }
        let total_ns = (secs as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nsecs as u64);
        cairn::std::time::sleep_ns(total_ns);
        if rem_va != 0 {
            let zero = [0u8; 16];
            let _ = mem.write_guest(rem_va, &zero);
        }
        0
    }

    fn sys_getrandom(&mut self, mem: &GuestMem, buf_va: u64, len: usize) -> i64 {
        let capped = len.min(MAX_IO_CHUNK);
        let mut buf = vec![0u8; capped];
        let mut i = 0usize;
        while i < capped {
            let r = self.next_rand_u64().to_le_bytes();
            let take = (capped - i).min(8);
            buf[i..i + take].copy_from_slice(&r[..take]);
            i += take;
        }
        if mem.write_guest(buf_va, &buf).is_err() {
            return EFAULT;
        }
        capped as i64
    }

    fn sys_prlimit64(&self, mem: &GuestMem, resource: u64, old_rlim_va: u64) -> i64 {
        if old_rlim_va != 0 {
            // RLIMIT_STACK = 3, RLIMIT_NOFILE = 7, others default to 16 MiB.
            let (cur, max) = match resource {
                3 => (1024 * 1024u64, 1024 * 1024u64),
                7 => (MAX_GUEST_FDS as u64, MAX_GUEST_FDS as u64),
                _ => (16 * 1024 * 1024u64, 16 * 1024 * 1024u64),
            };
            let mut buf = [0u8; 16];
            buf[0..8].copy_from_slice(&cur.to_le_bytes());
            buf[8..16].copy_from_slice(&max.to_le_bytes());
            if mem.write_guest(old_rlim_va, &buf).is_err() {
                return EFAULT;
            }
        }
        0
    }

    fn sys_arch_prctl(
        &self,
        mem: &GuestMem,
        frame: &SyscallTrapFrame,
        code: u64,
        addr: u64,
    ) -> SyscallAction {
        match code {
            ARCH_SET_FS => SyscallAction::ResumeSetTls {
                ret: 0,
                tls_base: addr,
            },
            ARCH_GET_FS => {
                if mem.write_guest_u64(addr, frame.tls_base).is_err() {
                    SyscallAction::Resume(EFAULT)
                } else {
                    SyscallAction::Resume(0)
                }
            }
            _ => SyscallAction::Resume(EINVAL),
        }
    }
}

fn write_uts_field(dst: &mut [u8], text: &str) {
    let bytes = text.as_bytes();
    let n = bytes.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&bytes[..n]);
    dst[n] = 0;
}

/// Write architecture-accurate Linux `struct stat` into `stat_va`.
fn write_linux_stat(
    mem: &GuestMem,
    arch_id: u32,
    stat_va: u64,
    ino: u64,
    mode: u32,
    size: i64,
) -> i64 {
    let blocks = (size.max(0) + 511) / 512;
    if arch_id == trap_arch::X86_64 {
        // x86_64 `struct stat` (144 bytes).
        let mut st = [0u8; 144];
        st[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
        st[8..16].copy_from_slice(&ino.to_le_bytes()); // st_ino
        st[16..24].copy_from_slice(&1u64.to_le_bytes()); // st_nlink
        st[24..28].copy_from_slice(&mode.to_le_bytes()); // st_mode
        st[48..56].copy_from_slice(&size.to_le_bytes()); // st_size
        st[56..64].copy_from_slice(&4096i64.to_le_bytes()); // st_blksize
        st[64..72].copy_from_slice(&blocks.to_le_bytes()); // st_blocks
        if mem.write_guest(stat_va, &st).is_err() {
            return EFAULT;
        }
    } else {
        // asm-generic `struct stat` (`aarch64` / `riscv64`, 128 bytes).
        let mut st = [0u8; 128];
        st[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
        st[8..16].copy_from_slice(&ino.to_le_bytes()); // st_ino
        st[16..20].copy_from_slice(&mode.to_le_bytes()); // st_mode
        st[20..24].copy_from_slice(&1u32.to_le_bytes()); // st_nlink
        st[48..56].copy_from_slice(&size.to_le_bytes()); // st_size
        st[56..60].copy_from_slice(&4096i32.to_le_bytes()); // st_blksize
        st[64..72].copy_from_slice(&blocks.to_le_bytes()); // st_blocks
        if mem.write_guest(stat_va, &st).is_err() {
            return EFAULT;
        }
    }
    0
}

/// Write guest stdout/stderr bytes to Cairn's console stream, translating bare `\n` -> `\r\n`
/// for clean serial/VT100 line rendering and flushing immediately on newline.
fn write_console_crlf(data: &[u8]) {
    let mut out = Vec::with_capacity(data.len() + 16);
    let mut prev_cr = false;
    let mut saw_nl = false;
    for &b in data {
        if b == b'\n' && !prev_cr {
            out.push(b'\r');
        }
        if b == b'\n' {
            saw_nl = true;
        }
        out.push(b);
        prev_cr = b == b'\r';
    }
    cairn::std::io::write_bytes(&out);
    if saw_nl {
        cairn::std::io::flush();
    }
}
