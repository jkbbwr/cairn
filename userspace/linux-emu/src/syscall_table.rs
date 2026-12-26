//! Architecture-aware Linux syscall translation table (`aarch64`, `x86_64`, `riscv64`)
//! backed purely by Cairn native services (`cairn::std::{io, fs, store, net, time, thread}`)
//! and [`GuestMem`].

use alloc::collections::VecDeque;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use cairn::std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use cairn_abi::{Cqe, SyscallTrapFrame, errno as cairn_errno, trap_arch};

use crate::guest_mem::{EFAULT, EINVAL, GuestMem};

// Standard Linux negative errno values.
const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const ENODEV: i64 = -19;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EMFILE: i64 = -24;
const ENOTTY: i64 = -25;
const ESPIPE: i64 = -29;
const EPIPE: i64 = -32;
const ERANGE: i64 = -34;
const ENOSYS: i64 = -38;
const ENOTSOCK: i64 = -88;
const EDESTADDRREQ: i64 = -89;
const EPROTOTYPE: i64 = -91;
const EPROTONOSUPPORT: i64 = -93;
const EOPNOTSUPP: i64 = -95;
const EAFNOSUPPORT: i64 = -97;
const ENOTCONN: i64 = -107;
const ETIMEDOUT: i64 = -110;
const ECONNREFUSED: i64 = -111;

// Linux `*at` / `openat` constants.
const AT_FDCWD: i32 = -100;
const AT_REMOVEDIR: u64 = 0x200;
const AT_EMPTY_PATH: u64 = 0x1000;
const O_ACCMODE: u64 = 0x3;
const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;
const O_NONBLOCK: u64 = 0o4000;
const O_DIRECTORY: u64 = 0o200000;
const O_CLOEXEC: u64 = 0o2000000;

// Linux `renameat2` flags.
const RENAME_NOREPLACE: u64 = 1 << 0;

// Linux `lseek` whence values.
const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;

// Linux `mmap` flags.
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;

// Linux `ioctl` terminal requests used by musl/glibc stdio.
const TCGETS: u64 = 0x5401;
const TIOCGWINSZ: u64 = 0x5413;

// Linux `fcntl` commands.
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;

// Linux `poll` event flags.
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

// Linux socket constants.
const AF_INET: u16 = 2;
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
const IPPROTO_TCP: u32 = 6;
const IPPROTO_UDP: u32 = 17;
const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SHUT_RD: i32 = 0;
const SHUT_WR: i32 = 1;
const SHUT_RDWR: i32 = 2;

// Linux `futex` commands (after masking off `FUTEX_PRIVATE_FLAG` / `FUTEX_CLOCK_REALTIME`).
const FUTEX_CMD_MASK: u64 = 0x7F;
const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;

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

// Linux `S_IF*` file mode types & `DT_*` directory entry types.
const S_IFIFO: u32 = 0o010000;
const S_IFCHR: u32 = 0o020000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFSOCK: u32 = 0o140000;
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;

const MAX_GUEST_FDS: usize = 64;
const MAX_IO_CHUNK: usize = 64 * 1024;
const PIPE_CAPACITY: usize = 64 * 1024;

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
    Chdir,
    Fchdir,
    Dup,
    Dup2,
    Dup3,
    Fcntl,
    Ioctl,
    Mkdir,
    Mkdirat,
    Rmdir,
    Unlink,
    Unlinkat,
    Rename,
    Renameat,
    Renameat2,
    Open,
    Openat,
    Close,
    Pipe,
    Pipe2,
    Getdents64,
    Lseek,
    Read,
    Write,
    Readv,
    Writev,
    Pread64,
    Pwrite64,
    Ftruncate,
    Poll,
    Ppoll,
    Select,
    Pselect6,
    Readlink,
    Readlinkat,
    Stat,
    Lstat,
    Fstat,
    Newfstatat,
    Statx,
    Exit,
    ExitGroup,
    SetTidAddress,
    Futex,
    SetRobustList,
    Nanosleep,
    ClockGettime,
    SchedYield,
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
    Socket,
    Bind,
    Listen,
    Accept,
    Accept4,
    Connect,
    Getsockname,
    Getpeername,
    Sendto,
    Recvfrom,
    Setsockopt,
    Getsockopt,
    Shutdown,
    Brk,
    Munmap,
    Mremap,
    Mmap,
    Mprotect,
    Madvise,
    Prlimit64,
    Getrandom,
    Rseq,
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
            7 => LinuxSyscall::Poll,
            8 => LinuxSyscall::Lseek,
            9 => LinuxSyscall::Mmap,
            10 => LinuxSyscall::Mprotect,
            11 => LinuxSyscall::Munmap,
            12 => LinuxSyscall::Brk,
            13 => LinuxSyscall::RtSigaction,
            14 => LinuxSyscall::RtSigprocmask,
            16 => LinuxSyscall::Ioctl,
            17 => LinuxSyscall::Pread64,
            18 => LinuxSyscall::Pwrite64,
            19 => LinuxSyscall::Readv,
            20 => LinuxSyscall::Writev,
            21 => LinuxSyscall::Access,
            22 => LinuxSyscall::Pipe,
            23 => LinuxSyscall::Select,
            24 => LinuxSyscall::SchedYield,
            25 => LinuxSyscall::Mremap,
            28 => LinuxSyscall::Madvise,
            32 => LinuxSyscall::Dup,
            33 => LinuxSyscall::Dup2,
            35 => LinuxSyscall::Nanosleep,
            39 => LinuxSyscall::Getpid,
            41 => LinuxSyscall::Socket,
            42 => LinuxSyscall::Connect,
            43 => LinuxSyscall::Accept,
            44 => LinuxSyscall::Sendto,
            45 => LinuxSyscall::Recvfrom,
            48 => LinuxSyscall::Shutdown,
            49 => LinuxSyscall::Bind,
            50 => LinuxSyscall::Listen,
            51 => LinuxSyscall::Getsockname,
            52 => LinuxSyscall::Getpeername,
            54 => LinuxSyscall::Setsockopt,
            55 => LinuxSyscall::Getsockopt,
            60 => LinuxSyscall::Exit,
            63 => LinuxSyscall::Uname,
            72 => LinuxSyscall::Fcntl,
            77 => LinuxSyscall::Ftruncate,
            79 => LinuxSyscall::Getcwd,
            80 => LinuxSyscall::Chdir,
            81 => LinuxSyscall::Fchdir,
            82 => LinuxSyscall::Rename,
            83 => LinuxSyscall::Mkdir,
            84 => LinuxSyscall::Rmdir,
            87 => LinuxSyscall::Unlink,
            89 => LinuxSyscall::Readlink,
            102 => LinuxSyscall::Getuid,
            104 => LinuxSyscall::Getgid,
            107 => LinuxSyscall::Geteuid,
            108 => LinuxSyscall::Getegid,
            110 => LinuxSyscall::Getppid,
            158 => LinuxSyscall::ArchPrctl,
            186 => LinuxSyscall::Gettid,
            202 => LinuxSyscall::Futex,
            217 => LinuxSyscall::Getdents64,
            218 => LinuxSyscall::SetTidAddress,
            228 => LinuxSyscall::ClockGettime,
            231 => LinuxSyscall::ExitGroup,
            257 => LinuxSyscall::Openat,
            258 => LinuxSyscall::Mkdirat,
            262 => LinuxSyscall::Newfstatat,
            263 => LinuxSyscall::Unlinkat,
            264 => LinuxSyscall::Renameat,
            267 => LinuxSyscall::Readlinkat,
            269 => LinuxSyscall::Faccessat,
            270 => LinuxSyscall::Pselect6,
            271 => LinuxSyscall::Ppoll,
            273 => LinuxSyscall::SetRobustList,
            288 => LinuxSyscall::Accept4,
            292 => LinuxSyscall::Dup3,
            293 => LinuxSyscall::Pipe2,
            302 => LinuxSyscall::Prlimit64,
            316 => LinuxSyscall::Renameat2,
            318 => LinuxSyscall::Getrandom,
            332 => LinuxSyscall::Statx,
            334 => LinuxSyscall::Rseq,
            other => LinuxSyscall::Unknown(other),
        },
        // `aarch64` and `riscv64` both use Linux `asm-generic/unistd.h` numbers.
        trap_arch::AARCH64 | trap_arch::RISCV64 => match nr {
            17 => LinuxSyscall::Getcwd,
            23 => LinuxSyscall::Dup,
            24 => LinuxSyscall::Dup3,
            25 => LinuxSyscall::Fcntl,
            29 => LinuxSyscall::Ioctl,
            34 => LinuxSyscall::Mkdirat,
            35 => LinuxSyscall::Unlinkat,
            38 => LinuxSyscall::Renameat,
            46 => LinuxSyscall::Ftruncate,
            48 => LinuxSyscall::Faccessat,
            49 => LinuxSyscall::Chdir,
            50 => LinuxSyscall::Fchdir,
            56 => LinuxSyscall::Openat,
            57 => LinuxSyscall::Close,
            59 => LinuxSyscall::Pipe2,
            61 => LinuxSyscall::Getdents64,
            62 => LinuxSyscall::Lseek,
            63 => LinuxSyscall::Read,
            64 => LinuxSyscall::Write,
            65 => LinuxSyscall::Readv,
            66 => LinuxSyscall::Writev,
            67 => LinuxSyscall::Pread64,
            68 => LinuxSyscall::Pwrite64,
            72 => LinuxSyscall::Pselect6,
            73 => LinuxSyscall::Ppoll,
            78 => LinuxSyscall::Readlinkat,
            79 => LinuxSyscall::Newfstatat,
            80 => LinuxSyscall::Fstat,
            93 => LinuxSyscall::Exit,
            94 => LinuxSyscall::ExitGroup,
            96 => LinuxSyscall::SetTidAddress,
            98 => LinuxSyscall::Futex,
            99 => LinuxSyscall::SetRobustList,
            101 => LinuxSyscall::Nanosleep,
            113 => LinuxSyscall::ClockGettime,
            124 => LinuxSyscall::SchedYield,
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
            198 => LinuxSyscall::Socket,
            200 => LinuxSyscall::Bind,
            201 => LinuxSyscall::Listen,
            202 => LinuxSyscall::Accept,
            203 => LinuxSyscall::Connect,
            204 => LinuxSyscall::Getsockname,
            205 => LinuxSyscall::Getpeername,
            206 => LinuxSyscall::Sendto,
            207 => LinuxSyscall::Recvfrom,
            208 => LinuxSyscall::Setsockopt,
            209 => LinuxSyscall::Getsockopt,
            210 => LinuxSyscall::Shutdown,
            214 => LinuxSyscall::Brk,
            215 => LinuxSyscall::Munmap,
            216 => LinuxSyscall::Mremap,
            222 => LinuxSyscall::Mmap,
            226 => LinuxSyscall::Mprotect,
            233 => LinuxSyscall::Madvise,
            242 => LinuxSyscall::Accept4,
            259 if arch_id == trap_arch::RISCV64 => LinuxSyscall::RiscvFlushIcache,
            261 => LinuxSyscall::Prlimit64,
            276 => LinuxSyscall::Renameat2,
            278 => LinuxSyscall::Getrandom,
            291 => LinuxSyscall::Statx,
            293 => LinuxSyscall::Rseq,
            other => LinuxSyscall::Unknown(other),
        },
        _ => LinuxSyscall::Unknown(nr),
    }
}

// ---------------------------------------------------------------------------
// Shared Open File Descriptions (`Rc<RefCell<OpenFile>>`)
// ---------------------------------------------------------------------------

struct PipeBuf {
    buf: VecDeque<u8>,
    cap: usize,
    readers: usize,
    writers: usize,
}

struct PipeReadEnd {
    pipe: Rc<RefCell<PipeBuf>>,
}

impl Drop for PipeReadEnd {
    fn drop(&mut self) {
        let mut p = self.pipe.borrow_mut();
        p.readers = p.readers.saturating_sub(1);
    }
}

struct PipeWriteEnd {
    pipe: Rc<RefCell<PipeBuf>>,
}

impl Drop for PipeWriteEnd {
    fn drop(&mut self) {
        let mut p = self.pipe.borrow_mut();
        p.writers = p.writers.saturating_sub(1);
    }
}

struct DirRecord {
    ino: u64,
    d_type: u8,
    name: String,
}

struct SocketDesc {
    sock_type: u32,
    tcp_stream: Option<TcpStream>,
    tcp_listener: Option<TcpListener>,
    udp_socket: Option<UdpSocket>,
    rx_buf: VecDeque<u8>,
    pending_accept: Option<(TcpStream, Ipv4Addr, u16)>,
    pending_dgram: Option<(Vec<u8>, Ipv4Addr, u16)>,
    local_ip: [u8; 4],
    local_port: u16,
    peer_ip: [u8; 4],
    peer_port: u16,
    bound: bool,
    connected: bool,
    shut_rd: bool,
    shut_wr: bool,
    eof: bool,
    reuse_addr: i32,
}

impl SocketDesc {
    fn new(sock_type: u32) -> Self {
        Self {
            sock_type,
            tcp_stream: None,
            tcp_listener: None,
            udp_socket: None,
            rx_buf: VecDeque::new(),
            pending_accept: None,
            pending_dgram: None,
            local_ip: [0; 4],
            local_port: 0,
            peer_ip: [0; 4],
            peer_port: 0,
            bound: false,
            connected: false,
            shut_rd: false,
            shut_wr: false,
            eof: false,
            reuse_addr: 0,
        }
    }
}

enum OpenFileKind {
    Stdin {
        buf: VecDeque<u8>,
    },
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
    Dir {
        path: String,
        entries: Vec<DirRecord>,
        pos: usize,
    },
    PipeRead(PipeReadEnd),
    PipeWrite(PipeWriteEnd),
    Socket(SocketDesc),
}

struct OpenFile {
    kind: OpenFileKind,
    open_flags: u32,
}

impl OpenFile {
    fn flush(&mut self) -> Result<(), i64> {
        if let OpenFileKind::File {
            path,
            is_store,
            data,
            dirty,
            ..
        } = &mut self.kind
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
}

struct GuestFd {
    file: Rc<RefCell<OpenFile>>,
    fd_flags: u32,
}

/// Per-guest emulated Linux process state (shared file descriptions, cwd, TID).
pub struct LinuxEmuState {
    pub pid: u32,
    pub cwd: String,
    exe_path: String,
    fds: Vec<Option<GuestFd>>,
    clear_child_tid: u64,
    next_ephemeral_port: u16,
}

impl LinuxEmuState {
    pub fn new(pid: u32, exe_path: &str) -> Self {
        let mut fds: Vec<Option<GuestFd>> = (0..MAX_GUEST_FDS).map(|_| None).collect();
        fds[0] = Some(GuestFd {
            file: Rc::new(RefCell::new(OpenFile {
                kind: OpenFileKind::Stdin {
                    buf: VecDeque::new(),
                },
                open_flags: O_RDONLY as u32,
            })),
            fd_flags: 0,
        });
        fds[1] = Some(GuestFd {
            file: Rc::new(RefCell::new(OpenFile {
                kind: OpenFileKind::Stdout,
                open_flags: O_WRONLY as u32,
            })),
            fd_flags: 0,
        });
        fds[2] = Some(GuestFd {
            file: Rc::new(RefCell::new(OpenFile {
                kind: OpenFileKind::Stderr,
                open_flags: O_WRONLY as u32,
            })),
            fd_flags: 0,
        });
        let normalized_exe = if exe_path.starts_with('/') {
            String::from(exe_path)
        } else {
            format!("/{exe_path}")
        };
        Self {
            pid,
            cwd: String::from("/"),
            exe_path: normalized_exe,
            fds,
            clear_child_tid: 0,
            next_ephemeral_port: 49152,
        }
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

    fn alloc_ephemeral_port(&mut self) -> u16 {
        let port = self.next_ephemeral_port;
        self.next_ephemeral_port = self.next_ephemeral_port.wrapping_add(1);
        if self.next_ephemeral_port < 49152 {
            self.next_ephemeral_port = 49152;
        }
        port
    }

    fn get_file(&self, fd_num: i32) -> Result<Rc<RefCell<OpenFile>>, i64> {
        if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
            return Err(EBADF);
        }
        self.fds[fd_num as usize]
            .as_ref()
            .map(|e| Rc::clone(&e.file))
            .ok_or(EBADF)
    }

    fn resolve_at(&self, dirfd: i32, raw: &str) -> Result<String, i64> {
        if raw.starts_with('/') {
            return Ok(normalize_path(raw));
        }
        let base = if dirfd == AT_FDCWD {
            self.cwd.clone()
        } else {
            let file_rc = self.get_file(dirfd)?;
            let f = file_rc.borrow();
            match &f.kind {
                OpenFileKind::Dir { path, .. } => path.clone(),
                _ => return Err(ENOTDIR),
            }
        };
        let joined = if base == "/" {
            format!("/{raw}")
        } else {
            format!("{}/{raw}", base.trim_end_matches('/'))
        };
        Ok(normalize_path(&joined))
    }

    pub fn flush_all(&mut self) {
        for slot in &mut self.fds {
            if let Some(fd) = slot.as_ref() {
                let _ = fd.file.borrow_mut().flush();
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
            LinuxSyscall::Read => {
                SyscallAction::Resume(self.sys_read(mem, a[0] as i32, a[1], a[2] as usize))
            }
            LinuxSyscall::Write => {
                SyscallAction::Resume(self.sys_write(mem, a[0] as i32, a[1], a[2] as usize))
            }
            LinuxSyscall::Readv => {
                SyscallAction::Resume(self.sys_readv(mem, a[0] as i32, a[1], a[2] as usize))
            }
            LinuxSyscall::Writev => {
                SyscallAction::Resume(self.sys_writev(mem, a[0] as i32, a[1], a[2] as usize))
            }
            LinuxSyscall::Pread64 => SyscallAction::Resume(self.sys_pread64(
                mem,
                a[0] as i32,
                a[1],
                a[2] as usize,
                a[3] as i64,
            )),
            LinuxSyscall::Pwrite64 => SyscallAction::Resume(self.sys_pwrite64(
                mem,
                a[0] as i32,
                a[1],
                a[2] as usize,
                a[3] as i64,
            )),
            LinuxSyscall::Ftruncate => {
                SyscallAction::Resume(self.sys_ftruncate(a[0] as i32, a[1] as i64))
            }
            LinuxSyscall::Open => {
                SyscallAction::Resume(self.sys_openat(mem, AT_FDCWD, a[0], a[1], a[2]))
            }
            LinuxSyscall::Openat => {
                SyscallAction::Resume(self.sys_openat(mem, a[0] as i32, a[1], a[2], a[3]))
            }
            LinuxSyscall::Close => SyscallAction::Resume(self.sys_close(a[0] as i32)),
            LinuxSyscall::Pipe => SyscallAction::Resume(self.sys_pipe2(mem, a[0], 0)),
            LinuxSyscall::Pipe2 => SyscallAction::Resume(self.sys_pipe2(mem, a[0], a[1])),
            LinuxSyscall::Getdents64 => {
                SyscallAction::Resume(self.sys_getdents64(mem, a[0] as i32, a[1], a[2] as usize))
            }
            LinuxSyscall::Lseek => {
                SyscallAction::Resume(self.sys_lseek(a[0] as i32, a[1] as i64, a[2]))
            }
            LinuxSyscall::Poll => {
                SyscallAction::Resume(self.sys_poll(mem, a[0], a[1] as usize, a[2] as i32))
            }
            LinuxSyscall::Ppoll => {
                SyscallAction::Resume(self.sys_ppoll(mem, a[0], a[1] as usize, a[2]))
            }
            LinuxSyscall::Select => {
                SyscallAction::Resume(self.sys_select(mem, a[0] as i32, a[1], a[2], a[3], a[4], false))
            }
            LinuxSyscall::Pselect6 => {
                SyscallAction::Resume(self.sys_select(mem, a[0] as i32, a[1], a[2], a[3], a[4], true))
            }
            LinuxSyscall::Fstat => {
                SyscallAction::Resume(self.sys_fstat(mem, frame.arch_id, a[0] as i32, a[1]))
            }
            LinuxSyscall::Stat | LinuxSyscall::Lstat => SyscallAction::Resume(
                self.sys_newfstatat(mem, frame.arch_id, AT_FDCWD, a[0], a[1], 0),
            ),
            LinuxSyscall::Newfstatat => SyscallAction::Resume(self.sys_newfstatat(
                mem,
                frame.arch_id,
                a[0] as i32,
                a[1],
                a[2],
                a[3],
            )),
            LinuxSyscall::Statx => SyscallAction::Resume(self.sys_statx(
                mem,
                a[0] as i32,
                a[1],
                a[2],
                a[3],
                a[4],
            )),
            LinuxSyscall::Chdir => SyscallAction::Resume(self.sys_chdir(mem, a[0])),
            LinuxSyscall::Fchdir => SyscallAction::Resume(self.sys_fchdir(a[0] as i32)),
            LinuxSyscall::Mkdir => {
                SyscallAction::Resume(self.sys_mkdirat(mem, AT_FDCWD, a[0], a[1]))
            }
            LinuxSyscall::Mkdirat => {
                SyscallAction::Resume(self.sys_mkdirat(mem, a[0] as i32, a[1], a[2]))
            }
            LinuxSyscall::Unlink => {
                SyscallAction::Resume(self.sys_unlinkat(mem, AT_FDCWD, a[0], 0))
            }
            LinuxSyscall::Rmdir => {
                SyscallAction::Resume(self.sys_unlinkat(mem, AT_FDCWD, a[0], AT_REMOVEDIR))
            }
            LinuxSyscall::Unlinkat => {
                SyscallAction::Resume(self.sys_unlinkat(mem, a[0] as i32, a[1], a[2]))
            }
            LinuxSyscall::Rename => {
                SyscallAction::Resume(self.sys_renameat2(mem, AT_FDCWD, a[0], AT_FDCWD, a[1], 0))
            }
            LinuxSyscall::Renameat => SyscallAction::Resume(self.sys_renameat2(
                mem,
                a[0] as i32,
                a[1],
                a[2] as i32,
                a[3],
                0,
            )),
            LinuxSyscall::Renameat2 => SyscallAction::Resume(self.sys_renameat2(
                mem,
                a[0] as i32,
                a[1],
                a[2] as i32,
                a[3],
                a[4],
            )),
            LinuxSyscall::Readlink => {
                SyscallAction::Resume(self.sys_readlinkat(mem, AT_FDCWD, a[0], a[1], a[2] as usize))
            }
            LinuxSyscall::Readlinkat => SyscallAction::Resume(self.sys_readlinkat(
                mem,
                a[0] as i32,
                a[1],
                a[2],
                a[3] as usize,
            )),
            LinuxSyscall::Socket => {
                SyscallAction::Resume(self.sys_socket(a[0], a[1], a[2]))
            }
            LinuxSyscall::Bind => {
                SyscallAction::Resume(self.sys_bind(mem, a[0] as i32, a[1], a[2] as u32))
            }
            LinuxSyscall::Listen => {
                SyscallAction::Resume(self.sys_listen(a[0] as i32, a[1] as i32))
            }
            LinuxSyscall::Accept => {
                SyscallAction::Resume(self.sys_accept4(mem, a[0] as i32, a[1], a[2], 0))
            }
            LinuxSyscall::Accept4 => {
                SyscallAction::Resume(self.sys_accept4(mem, a[0] as i32, a[1], a[2], a[3]))
            }
            LinuxSyscall::Connect => {
                SyscallAction::Resume(self.sys_connect(mem, a[0] as i32, a[1], a[2] as u32))
            }
            LinuxSyscall::Getsockname => {
                SyscallAction::Resume(self.sys_getsockname(mem, a[0] as i32, a[1], a[2], false))
            }
            LinuxSyscall::Getpeername => {
                SyscallAction::Resume(self.sys_getsockname(mem, a[0] as i32, a[1], a[2], true))
            }
            LinuxSyscall::Sendto => SyscallAction::Resume(self.sys_sendto(
                mem,
                a[0] as i32,
                a[1],
                a[2] as usize,
                a[3],
                a[4],
                a[5] as u32,
            )),
            LinuxSyscall::Recvfrom => SyscallAction::Resume(self.sys_recvfrom(
                mem,
                a[0] as i32,
                a[1],
                a[2] as usize,
                a[3],
                a[4],
                a[5],
            )),
            LinuxSyscall::Setsockopt => SyscallAction::Resume(self.sys_setsockopt(
                mem,
                a[0] as i32,
                a[1] as i32,
                a[2] as i32,
                a[3],
                a[4] as u32,
            )),
            LinuxSyscall::Getsockopt => SyscallAction::Resume(self.sys_getsockopt(
                mem,
                a[0] as i32,
                a[1] as i32,
                a[2] as i32,
                a[3],
                a[4],
            )),
            LinuxSyscall::Shutdown => {
                SyscallAction::Resume(self.sys_shutdown(a[0] as i32, a[1] as i32))
            }
            LinuxSyscall::Brk => SyscallAction::Resume(mem.set_brk(a[0], pending) as i64),
            LinuxSyscall::Mmap => {
                SyscallAction::Resume(self.sys_mmap(mem, a[0], a[1], a[2], a[3], a[4] as i32, a[5], pending))
            }
            LinuxSyscall::Munmap => SyscallAction::Resume(mem.munmap(a[0], a[1], pending)),
            LinuxSyscall::Mremap => match mem.mremap(a[0], a[1], a[2], a[3], a[4], pending) {
                Ok(va) => SyscallAction::Resume(va as i64),
                Err(e) => SyscallAction::Resume(e),
            },
            LinuxSyscall::Mprotect => {
                SyscallAction::Resume(mem.mprotect(a[0], a[1], a[2], pending))
            }
            LinuxSyscall::Madvise | LinuxSyscall::RiscvFlushIcache => SyscallAction::Resume(0),
            LinuxSyscall::Futex => {
                SyscallAction::Resume(self.sys_futex(mem, a[0], a[1], a[2], a[3]))
            }
            LinuxSyscall::SchedYield => {
                cairn::std::thread::yield_now();
                SyscallAction::Resume(0)
            }
            LinuxSyscall::Rseq => SyscallAction::Resume(ENOSYS),
            LinuxSyscall::Ioctl => {
                SyscallAction::Resume(self.sys_ioctl(mem, a[0] as i32, a[1], a[2]))
            }
            LinuxSyscall::Fcntl => {
                SyscallAction::Resume(self.sys_fcntl(a[0] as i32, a[1], a[2]))
            }
            LinuxSyscall::Dup => SyscallAction::Resume(self.sys_dup(a[0] as i32, None, 0, false)),
            LinuxSyscall::Dup2 => {
                SyscallAction::Resume(self.sys_dup(a[0] as i32, Some(a[1] as i32), 0, false))
            }
            LinuxSyscall::Dup3 => {
                SyscallAction::Resume(self.sys_dup(a[0] as i32, Some(a[1] as i32), a[2], true))
            }
            LinuxSyscall::Getcwd => {
                SyscallAction::Resume(self.sys_getcwd(mem, a[0], a[1] as usize))
            }
            LinuxSyscall::Getpid | LinuxSyscall::Gettid => SyscallAction::Resume(self.pid as i64),
            LinuxSyscall::Getppid => SyscallAction::Resume(1),
            LinuxSyscall::Getuid
            | LinuxSyscall::Geteuid
            | LinuxSyscall::Getgid
            | LinuxSyscall::Getegid => SyscallAction::Resume(0),
            LinuxSyscall::Uname => {
                SyscallAction::Resume(self.sys_uname(mem, frame.arch_id, a[0]))
            }
            LinuxSyscall::SetTidAddress => {
                self.clear_child_tid = a[0];
                SyscallAction::Resume(self.pid as i64)
            }
            LinuxSyscall::SetRobustList
            | LinuxSyscall::RtSigaction
            | LinuxSyscall::RtSigprocmask => SyscallAction::Resume(0),
            LinuxSyscall::ClockGettime => {
                SyscallAction::Resume(self.sys_clock_gettime(mem, a[0], a[1]))
            }
            LinuxSyscall::Nanosleep => {
                SyscallAction::Resume(self.sys_nanosleep(mem, a[0], a[1]))
            }
            LinuxSyscall::Getrandom => {
                SyscallAction::Resume(self.sys_getrandom(mem, a[0], a[1] as usize))
            }
            LinuxSyscall::Prlimit64 => {
                SyscallAction::Resume(self.sys_prlimit64(mem, a[1], a[3]))
            }
            LinuxSyscall::Access => {
                SyscallAction::Resume(self.sys_faccessat(mem, AT_FDCWD, a[0]))
            }
            LinuxSyscall::Faccessat => {
                SyscallAction::Resume(self.sys_faccessat(mem, a[0] as i32, a[1]))
            }
            LinuxSyscall::ArchPrctl => self.sys_arch_prctl(mem, frame, a[0], a[1]),
            LinuxSyscall::Exit | LinuxSyscall::ExitGroup => {
                self.flush_all();
                SyscallAction::Terminate((a[0] & 0xFF) as i32)
            }
            LinuxSyscall::Unknown(_) => SyscallAction::Resume(ENOSYS),
        }
    }

    // -----------------------------------------------------------------------
    // Memory mapping & futex
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn sys_mmap(
        &mut self,
        mem: &mut GuestMem,
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
        fd: i32,
        offset: u64,
        pending: &mut VecDeque<Cqe>,
    ) -> i64 {
        if (offset & 0xFFF) != 0 {
            return EINVAL;
        }
        let fixed = (flags & MAP_FIXED) != 0;
        let anon = (flags & MAP_ANONYMOUS) != 0;
        if anon {
            return match mem.mmap_anon(addr, len, prot, fixed, pending) {
                Ok(va) => va as i64,
                Err(e) => e,
            };
        }
        if fd < 0 {
            return EBADF;
        }
        // Support file-backed `MAP_PRIVATE` (and read-only `MAP_SHARED`) mappings.
        let is_private = (flags & MAP_PRIVATE) != 0;
        let is_writable = (prot & crate::guest_mem::PROT_WRITE) != 0;
        if !is_private && is_writable {
            return ENOSYS;
        }
        let file_rc = match self.get_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let f = file_rc.borrow();
        let OpenFileKind::File { data, readable, .. } = &f.kind else {
            return ENODEV;
        };
        if !*readable {
            return EACCES;
        }
        let off = offset as usize;
        let slice = if off < data.len() {
            &data[off..]
        } else {
            &[]
        };
        match mem.mmap_with_data(addr, len, prot, fixed, slice, pending) {
            Ok(va) => va as i64,
            Err(e) => e,
        }
    }

    fn sys_futex(
        &self,
        mem: &GuestMem,
        uaddr: u64,
        futex_op: u64,
        val: u64,
        timeout_va: u64,
    ) -> i64 {
        if (uaddr & 3) != 0 {
            return EINVAL;
        }
        let cmd = futex_op & FUTEX_CMD_MASK;
        match cmd {
            FUTEX_WAIT | FUTEX_WAIT_BITSET => {
                let Ok(cur) = mem.read_guest_u32(uaddr) else {
                    return EFAULT;
                };
                if cur != val as u32 {
                    return EAGAIN;
                }
                if timeout_va != 0 {
                    let mut ts = [0u8; 16];
                    if mem.read_guest(timeout_va, &mut ts).is_err() {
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
                    if total_ns > 0 {
                        cairn::std::time::sleep_ns(total_ns);
                    }
                    return ETIMEDOUT;
                }
                // Single-VCore guest: yield once and return EAGAIN to avoid self-deadlock.
                cairn::std::thread::yield_now();
                EAGAIN
            }
            FUTEX_WAKE | FUTEX_WAKE_BITSET => {
                // Verify user pointer is mapped, then report 0 woken waiters.
                if mem.read_guest_u32(uaddr).is_err() {
                    return EFAULT;
                }
                0
            }
            _ => ENOSYS,
        }
    }

    // -----------------------------------------------------------------------
    // Core read / write / pread / pwrite / ftruncate / lseek
    // -----------------------------------------------------------------------

    fn sys_write_bytes(&mut self, fd_num: i32, data: &[u8]) -> i64 {
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.borrow_mut();
        match &mut f.kind {
            OpenFileKind::Stdout | OpenFileKind::Stderr => {
                write_console_crlf(data);
                data.len() as i64
            }
            OpenFileKind::DevNull | OpenFileKind::DevRandom => data.len() as i64,
            OpenFileKind::Stdin { .. } | OpenFileKind::Dir { .. } | OpenFileKind::PipeRead(_) => {
                EBADF
            }
            OpenFileKind::PipeWrite(pw) => {
                let mut p = pw.pipe.borrow_mut();
                if p.readers == 0 {
                    return EPIPE;
                }
                let space = p.cap.saturating_sub(p.buf.len());
                if space == 0 {
                    return EAGAIN;
                }
                let take = data.len().min(space);
                p.buf.extend(&data[..take]);
                take as i64
            }
            OpenFileKind::Socket(sock) => {
                if sock.shut_wr {
                    return EPIPE;
                }
                if sock.sock_type == SOCK_STREAM {
                    let Some(stream) = sock.tcp_stream.as_mut() else {
                        return ENOTCONN;
                    };
                    match stream.write(data) {
                        Ok(n) => n as i64,
                        Err(e) => map_cairn_err(e),
                    }
                } else {
                    if !sock.connected {
                        return EDESTADDRREQ;
                    }
                    if sock.udp_socket.is_none() {
                        let port = if sock.bound && sock.local_port != 0 {
                            sock.local_port
                        } else {
                            let ep = self.alloc_ephemeral_port();
                            sock.local_port = ep;
                            sock.bound = true;
                            ep
                        };
                        sock.udp_socket = Some(UdpSocket::bind(port));
                    }
                    let udp = sock.udp_socket.as_ref().unwrap();
                    match udp.send_to(data, Ipv4Addr(sock.peer_ip), sock.peer_port) {
                        Ok(n) => n as i64,
                        Err(e) => map_cairn_err(e),
                    }
                }
            }
            OpenFileKind::File {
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
                if let Err(e) = f.flush() {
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
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let capped = count.min(MAX_IO_CHUNK);
        let mut tmp = vec![0u8; capped];

        let n_res: Result<usize, i64> = {
            let mut f = file_rc.borrow_mut();
            match &mut f.kind {
                OpenFileKind::Stdin { buf } => {
                    if !buf.is_empty() {
                        let take = buf.len().min(capped);
                        for slot in tmp.iter_mut().take(take) {
                            *slot = buf.pop_front().unwrap();
                        }
                        Ok(take)
                    } else {
                        match cairn::std::io::read_stdin(&mut tmp) {
                            Ok(n) => Ok(n),
                            Err(_) => Ok(0),
                        }
                    }
                }
                OpenFileKind::DevNull => Ok(0),
                OpenFileKind::DevRandom => {
                    cairn::std::random::fill_bytes(&mut tmp[..capped]);
                    Ok(capped)
                }
                OpenFileKind::Stdout | OpenFileKind::Stderr | OpenFileKind::PipeWrite(_) => {
                    Err(EBADF)
                }
                OpenFileKind::Dir { .. } => Err(EISDIR),
                OpenFileKind::PipeRead(pr) => {
                    let mut p = pr.pipe.borrow_mut();
                    if !p.buf.is_empty() {
                        let take = p.buf.len().min(capped);
                        for slot in tmp.iter_mut().take(take) {
                            *slot = p.buf.pop_front().unwrap();
                        }
                        Ok(take)
                    } else if p.writers == 0 {
                        Ok(0)
                    } else {
                        Err(EAGAIN)
                    }
                }
                OpenFileKind::Socket(sock) => {
                    if sock.shut_rd {
                        Ok(0)
                    } else if sock.sock_type == SOCK_STREAM {
                        if !sock.rx_buf.is_empty() {
                            let take = sock.rx_buf.len().min(capped);
                            for slot in tmp.iter_mut().take(take) {
                                *slot = sock.rx_buf.pop_front().unwrap();
                            }
                            Ok(take)
                        } else if sock.eof {
                            Ok(0)
                        } else if let Some(stream) = sock.tcp_stream.as_mut() {
                            match stream.read(&mut tmp[..capped]) {
                                Ok(0) => {
                                    sock.eof = true;
                                    Ok(0)
                                }
                                Ok(n) => Ok(n),
                                Err(e) => Err(map_cairn_err(e)),
                            }
                        } else {
                            Err(ENOTCONN)
                        }
                    } else if let Some((payload, _, _)) = sock.pending_dgram.take() {
                        let take = payload.len().min(capped);
                        tmp[..take].copy_from_slice(&payload[..take]);
                        Ok(take)
                    } else {
                        if sock.udp_socket.is_none() {
                            let port = if sock.bound && sock.local_port != 0 {
                                sock.local_port
                            } else {
                                let ep = self.alloc_ephemeral_port();
                                sock.local_port = ep;
                                sock.bound = true;
                                ep
                            };
                            sock.udp_socket = Some(UdpSocket::bind(port));
                        }
                        let udp = sock.udp_socket.as_ref().unwrap();
                        match udp.recv_from(&mut tmp[..capped]) {
                            Ok((n, _, _)) => Ok(n),
                            Err(e) => Err(map_cairn_err(e)),
                        }
                    }
                }
                OpenFileKind::File {
                    data,
                    pos,
                    readable,
                    ..
                } => {
                    if !*readable {
                        Err(EBADF)
                    } else if *pos >= data.len() {
                        Ok(0)
                    } else {
                        let avail = (data.len() - *pos).min(capped);
                        tmp[..avail].copy_from_slice(&data[*pos..*pos + avail]);
                        *pos += avail;
                        Ok(avail)
                    }
                }
            }
        };

        let n = match n_res {
            Ok(n) => n,
            Err(e) => return e,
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

    fn sys_pread64(
        &self,
        mem: &GuestMem,
        fd_num: i32,
        buf_va: u64,
        count: usize,
        offset: i64,
    ) -> i64 {
        if offset < 0 {
            return EINVAL;
        }
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let f = file_rc.borrow();
        let OpenFileKind::File { data, readable, .. } = &f.kind else {
            return ESPIPE;
        };
        if !*readable {
            return EBADF;
        }
        let off = offset as usize;
        if off >= data.len() || count == 0 {
            return 0;
        }
        let take = (data.len() - off).min(count.min(MAX_IO_CHUNK));
        if let Err(e) = mem.write_guest(buf_va, &data[off..off + take]) {
            return e;
        }
        take as i64
    }

    fn sys_pwrite64(
        &self,
        mem: &GuestMem,
        fd_num: i32,
        buf_va: u64,
        count: usize,
        offset: i64,
    ) -> i64 {
        if offset < 0 {
            return EINVAL;
        }
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let capped = count.min(MAX_IO_CHUNK);
        let mut tmp = vec![0u8; capped];
        if capped > 0 {
            if let Err(e) = mem.read_guest(buf_va, &mut tmp) {
                return e;
            }
        }
        let mut f = file_rc.borrow_mut();
        let OpenFileKind::File {
            data,
            writable,
            dirty,
            ..
        } = &mut f.kind
        else {
            return ESPIPE;
        };
        if !*writable {
            return EBADF;
        }
        if capped == 0 {
            return 0;
        }
        let off = offset as usize;
        let end = off.saturating_add(capped);
        if end > data.len() {
            data.resize(end, 0);
        }
        data[off..end].copy_from_slice(&tmp);
        *dirty = true;
        if let Err(e) = f.flush() {
            return e;
        }
        capped as i64
    }

    fn sys_ftruncate(&self, fd_num: i32, length: i64) -> i64 {
        if length < 0 {
            return EINVAL;
        }
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.borrow_mut();
        let OpenFileKind::File {
            data,
            writable,
            dirty,
            ..
        } = &mut f.kind
        else {
            return EINVAL;
        };
        if !*writable {
            return EINVAL;
        }
        data.resize(length as usize, 0);
        *dirty = true;
        if let Err(e) = f.flush() {
            return e;
        }
        0
    }

    // -----------------------------------------------------------------------
    // Pipes & Polling (`pipe`/`pipe2`/`poll`/`ppoll`/`select`/`pselect6`)
    // -----------------------------------------------------------------------

    fn sys_pipe2(&mut self, mem: &GuestMem, pipefd_va: u64, flags: u64) -> i64 {
        let allowed = O_CLOEXEC | O_NONBLOCK;
        if (flags & !allowed) != 0 {
            return EINVAL;
        }
        let shared = Rc::new(RefCell::new(PipeBuf {
            buf: VecDeque::new(),
            cap: PIPE_CAPACITY,
            readers: 1,
            writers: 1,
        }));
        let fd_flags = if (flags & O_CLOEXEC) != 0 { 1 } else { 0 };
        let nonblock = (flags & O_NONBLOCK) as u32;

        let rd_entry = GuestFd {
            file: Rc::new(RefCell::new(OpenFile {
                kind: OpenFileKind::PipeRead(PipeReadEnd {
                    pipe: Rc::clone(&shared),
                }),
                open_flags: (O_RDONLY as u32) | nonblock,
            })),
            fd_flags,
        };
        let rd_fd = match self.alloc_fd(3, rd_entry) {
            Ok(fd) => fd as i32,
            Err(e) => return e,
        };

        let wr_entry = GuestFd {
            file: Rc::new(RefCell::new(OpenFile {
                kind: OpenFileKind::PipeWrite(PipeWriteEnd { pipe: shared }),
                open_flags: (O_WRONLY as u32) | nonblock,
            })),
            fd_flags,
        };
        let wr_fd = match self.alloc_fd(3, wr_entry) {
            Ok(fd) => fd as i32,
            Err(e) => {
                self.fds[rd_fd as usize] = None;
                return e;
            }
        };

        let mut pair = [0u8; 8];
        pair[0..4].copy_from_slice(&rd_fd.to_le_bytes());
        pair[4..8].copy_from_slice(&wr_fd.to_le_bytes());
        if let Err(e) = mem.write_guest(pipefd_va, &pair) {
            self.fds[rd_fd as usize] = None;
            self.fds[wr_fd as usize] = None;
            return e;
        }
        0
    }

    fn probe_fd_events(&mut self, fd_num: i32, requested: i16) -> i16 {
        if fd_num < 0 {
            return 0;
        }
        let Ok(file_rc) = self.get_file(fd_num) else {
            return POLLNVAL;
        };
        let mut f = file_rc.borrow_mut();
        let mut revents: i16 = 0;
        match &mut f.kind {
            OpenFileKind::Stdin { buf } => {
                if (requested & POLLIN) != 0 {
                    if buf.is_empty() {
                        let mut tmp = [0u8; 64];
                        if let Ok(n) = cairn::std::io::read_stdin(&mut tmp) {
                            buf.extend(&tmp[..n]);
                        }
                    }
                    if !buf.is_empty() {
                        revents |= POLLIN;
                    }
                }
            }
            OpenFileKind::Stdout | OpenFileKind::Stderr => {
                if (requested & POLLOUT) != 0 {
                    revents |= POLLOUT;
                }
            }
            OpenFileKind::DevNull | OpenFileKind::DevRandom | OpenFileKind::Dir { .. } => {
                revents |= requested & (POLLIN | POLLOUT);
            }
            OpenFileKind::File {
                readable, writable, ..
            } => {
                if *readable && (requested & POLLIN) != 0 {
                    revents |= POLLIN;
                }
                if *writable && (requested & POLLOUT) != 0 {
                    revents |= POLLOUT;
                }
            }
            OpenFileKind::PipeRead(pr) => {
                let p = pr.pipe.borrow();
                if !p.buf.is_empty() && (requested & POLLIN) != 0 {
                    revents |= POLLIN;
                }
                if p.writers == 0 {
                    revents |= POLLHUP;
                    if (requested & POLLIN) != 0 {
                        revents |= POLLIN;
                    }
                }
            }
            OpenFileKind::PipeWrite(pw) => {
                let p = pw.pipe.borrow();
                if p.readers == 0 {
                    revents |= POLLERR;
                } else if p.buf.len() < p.cap && (requested & POLLOUT) != 0 {
                    revents |= POLLOUT;
                }
            }
            OpenFileKind::Socket(sock) => {
                if sock.sock_type == SOCK_STREAM {
                    if let Some(listener) = sock.tcp_listener.as_ref() {
                        if (requested & POLLIN) != 0 {
                            if sock.pending_accept.is_some() {
                                revents |= POLLIN;
                            } else if let Ok(conn) = listener.accept_timeout(1) {
                                sock.pending_accept = Some(conn);
                                revents |= POLLIN;
                            }
                        }
                    } else if let Some(stream) = sock.tcp_stream.as_mut() {
                        if (requested & POLLOUT) != 0 && !sock.shut_wr {
                            revents |= POLLOUT;
                        }
                        if (requested & POLLIN) != 0 {
                            if !sock.rx_buf.is_empty() || sock.eof || sock.shut_rd {
                                revents |= POLLIN;
                            } else {
                                let mut probe = [0u8; 1024];
                                match stream.try_read(&mut probe) {
                                    Ok(0) => {
                                        sock.eof = true;
                                        revents |= POLLIN | POLLHUP;
                                    }
                                    Ok(n) => {
                                        sock.rx_buf.extend(&probe[..n]);
                                        revents |= POLLIN;
                                    }
                                    Err(_) => {}
                                }
                            }
                        }
                    }
                } else {
                    if (requested & POLLOUT) != 0 && !sock.shut_wr {
                        revents |= POLLOUT;
                    }
                    if (requested & POLLIN) != 0 {
                        if sock.pending_dgram.is_some() {
                            revents |= POLLIN;
                        } else if let Some(udp) = sock.udp_socket.as_ref() {
                            let mut probe = [0u8; 2048];
                            if let Ok((n, ip, port)) = udp.recv_from(&mut probe) {
                                sock.pending_dgram = Some((probe[..n].to_vec(), ip, port));
                                revents |= POLLIN;
                            }
                        }
                    }
                }
            }
        }
        revents
    }

    fn poll_loop(&mut self, fds_in: &mut [(i32, i16, i16)], timeout_ns: Option<u64>) -> usize {
        let start = cairn::std::time::now_ns();
        loop {
            let mut ready = 0usize;
            for entry in fds_in.iter_mut() {
                let rev = self.probe_fd_events(entry.0, entry.1);
                entry.2 = rev;
                if rev != 0 {
                    ready += 1;
                }
            }
            if ready > 0 {
                return ready;
            }
            match timeout_ns {
                Some(0) => return 0,
                Some(limit) => {
                    let elapsed = cairn::std::time::now_ns().saturating_sub(start);
                    if elapsed >= limit {
                        return 0;
                    }
                    let rem = limit - elapsed;
                    cairn::std::time::sleep_ns(rem.min(1_000_000));
                }
                None => {
                    // Check if any polled FD can receive external events (stdin/socket).
                    let has_external = fds_in.iter().any(|(fd, _, _)| {
                        self.get_file(*fd)
                            .map(|rc| {
                                matches!(
                                    rc.borrow().kind,
                                    OpenFileKind::Stdin { .. } | OpenFileKind::Socket(_)
                                )
                            })
                            .unwrap_or(false)
                    });
                    if !has_external {
                        return 0;
                    }
                    cairn::std::time::sleep_ns(1_000_000);
                }
            }
        }
    }

    fn sys_poll(&mut self, mem: &GuestMem, fds_va: u64, nfds: usize, timeout_ms: i32) -> i64 {
        if nfds > MAX_GUEST_FDS {
            return EINVAL;
        }
        let timeout_ns = if timeout_ms < 0 {
            None
        } else {
            Some((timeout_ms as u64).saturating_mul(1_000_000))
        };
        self.run_poll_table(mem, fds_va, nfds, timeout_ns)
    }

    fn sys_ppoll(&mut self, mem: &GuestMem, fds_va: u64, nfds: usize, ts_va: u64) -> i64 {
        if nfds > MAX_GUEST_FDS {
            return EINVAL;
        }
        let timeout_ns = if ts_va == 0 {
            None
        } else {
            let mut ts = [0u8; 16];
            if mem.read_guest(ts_va, &mut ts).is_err() {
                return EFAULT;
            }
            let secs = i64::from_le_bytes(ts[0..8].try_into().unwrap());
            let nsecs = i64::from_le_bytes(ts[8..16].try_into().unwrap());
            if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
                return EINVAL;
            }
            Some(
                (secs as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(nsecs as u64),
            )
        };
        self.run_poll_table(mem, fds_va, nfds, timeout_ns)
    }

    fn run_poll_table(
        &mut self,
        mem: &GuestMem,
        fds_va: u64,
        nfds: usize,
        timeout_ns: Option<u64>,
    ) -> i64 {
        let mut entries: Vec<(i32, i16, i16)> = Vec::with_capacity(nfds);
        for i in 0..nfds {
            let mut raw = [0u8; 8];
            if mem.read_guest(fds_va.wrapping_add((i * 8) as u64), &mut raw).is_err() {
                return EFAULT;
            }
            let fd = i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let events = i16::from_le_bytes(raw[4..6].try_into().unwrap());
            entries.push((fd, events, 0));
        }

        let ready = self.poll_loop(&mut entries, timeout_ns);

        for (i, &(_, _, revents)) in entries.iter().enumerate() {
            if mem
                .write_guest(fds_va.wrapping_add((i * 8 + 6) as u64), &revents.to_le_bytes())
                .is_err()
            {
                return EFAULT;
            }
        }
        ready as i64
    }

    #[allow(clippy::too_many_arguments)]
    fn sys_select(
        &mut self,
        mem: &GuestMem,
        nfds: i32,
        readfds_va: u64,
        writefds_va: u64,
        exceptfds_va: u64,
        timeout_va: u64,
        is_timespec: bool,
    ) -> i64 {
        if nfds < 0 || nfds > 1024 {
            return EINVAL;
        }
        let n_bits = (nfds as usize).min(MAX_GUEST_FDS);
        let fdset_bytes = n_bits.div_ceil(8).max(8);

        let mut r_in = vec![0u8; fdset_bytes];
        let mut w_in = vec![0u8; fdset_bytes];
        let mut e_in = vec![0u8; fdset_bytes];
        if readfds_va != 0 && mem.read_guest(readfds_va, &mut r_in).is_err() {
            return EFAULT;
        }
        if writefds_va != 0 && mem.read_guest(writefds_va, &mut w_in).is_err() {
            return EFAULT;
        }
        if exceptfds_va != 0 && mem.read_guest(exceptfds_va, &mut e_in).is_err() {
            return EFAULT;
        }

        let timeout_ns = if timeout_va == 0 {
            None
        } else {
            let mut raw = [0u8; 16];
            if mem.read_guest(timeout_va, &mut raw).is_err() {
                return EFAULT;
            }
            let secs = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            let sub = i64::from_le_bytes(raw[8..16].try_into().unwrap());
            if secs < 0 || sub < 0 {
                return EINVAL;
            }
            let sub_ns = if is_timespec {
                if sub >= 1_000_000_000 {
                    return EINVAL;
                }
                sub as u64
            } else {
                (sub as u64).saturating_mul(1_000)
            };
            Some((secs as u64).saturating_mul(1_000_000_000).saturating_add(sub_ns))
        };

        let mut poll_list: Vec<(i32, i16, i16)> = Vec::new();
        for fd in 0..n_bits {
            let byte = fd / 8;
            let mask = 1u8 << (fd % 8);
            let mut ev = 0i16;
            if readfds_va != 0 && (r_in[byte] & mask) != 0 {
                ev |= POLLIN;
            }
            if writefds_va != 0 && (w_in[byte] & mask) != 0 {
                ev |= POLLOUT;
            }
            let want_exc = exceptfds_va != 0 && (e_in[byte] & mask) != 0;
            if ev != 0 || want_exc {
                if self.get_file(fd as i32).is_err() {
                    return EBADF;
                }
                poll_list.push((fd as i32, ev, 0));
            }
        }

        let _ = self.poll_loop(&mut poll_list, timeout_ns);

        let mut r_out = vec![0u8; fdset_bytes];
        let mut w_out = vec![0u8; fdset_bytes];
        let mut e_out = vec![0u8; fdset_bytes];
        let mut total_bits = 0i64;
        for &(fd, req, rev) in &poll_list {
            let byte = (fd as usize) / 8;
            let mask = 1u8 << ((fd as usize) % 8);
            if (req & POLLIN) != 0 && (rev & (POLLIN | POLLHUP | POLLERR)) != 0 {
                r_out[byte] |= mask;
                total_bits += 1;
            }
            if (req & POLLOUT) != 0 && (rev & (POLLOUT | POLLERR)) != 0 {
                w_out[byte] |= mask;
                total_bits += 1;
            }
            if exceptfds_va != 0 && (e_in[byte] & mask) != 0 && (rev & POLLERR) != 0 {
                e_out[byte] |= mask;
                total_bits += 1;
            }
        }

        if readfds_va != 0 && mem.write_guest(readfds_va, &r_out).is_err() {
            return EFAULT;
        }
        if writefds_va != 0 && mem.write_guest(writefds_va, &w_out).is_err() {
            return EFAULT;
        }
        if exceptfds_va != 0 && mem.write_guest(exceptfds_va, &e_out).is_err() {
            return EFAULT;
        }
        total_bits
    }

    // -----------------------------------------------------------------------
    // BSD Sockets (`socket`/`connect`/`bind`/`listen`/`accept`/`sendto`/`recvfrom`...)
    // -----------------------------------------------------------------------

    fn sys_socket(&mut self, domain: u64, sock_type: u64, protocol: u64) -> i64 {
        if domain as u16 != AF_INET {
            return EAFNOSUPPORT;
        }
        let base_type = (sock_type & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) as u32;
        let proto = protocol as u32;
        match base_type {
            SOCK_STREAM => {
                if proto != 0 && proto != IPPROTO_TCP {
                    return EPROTONOSUPPORT;
                }
            }
            SOCK_DGRAM => {
                if proto != 0 && proto != IPPROTO_UDP {
                    return EPROTONOSUPPORT;
                }
            }
            _ => return EPROTOTYPE,
        }
        let fd_flags = if (sock_type & SOCK_CLOEXEC) != 0 { 1 } else { 0 };
        let open_flags = (O_RDWR as u32)
            | if (sock_type & SOCK_NONBLOCK) != 0 {
                O_NONBLOCK as u32
            } else {
                0
            };
        let entry = GuestFd {
            file: Rc::new(RefCell::new(OpenFile {
                kind: OpenFileKind::Socket(SocketDesc::new(base_type)),
                open_flags,
            })),
            fd_flags,
        };
        match self.alloc_fd(3, entry) {
            Ok(fd) => fd,
            Err(e) => e,
        }
    }

    fn sys_bind(&mut self, mem: &GuestMem, sockfd: i32, addr_va: u64, addrlen: u32) -> i64 {
        let (ip, mut port) = match read_guest_sockaddr_in(mem, addr_va, addrlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if port == 0 {
            port = self.alloc_ephemeral_port();
        }
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.borrow_mut();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        sock.local_ip = ip;
        sock.local_port = port;
        sock.bound = true;
        if sock.sock_type == SOCK_DGRAM {
            sock.udp_socket = Some(UdpSocket::bind(port));
        }
        0
    }

    fn sys_listen(&mut self, sockfd: i32, _backlog: i32) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.borrow_mut();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        if sock.sock_type != SOCK_STREAM {
            return EOPNOTSUPP;
        }
        let port = if sock.bound && sock.local_port != 0 {
            sock.local_port
        } else {
            let ep = self.alloc_ephemeral_port();
            sock.local_port = ep;
            sock.bound = true;
            ep
        };
        match TcpListener::bind(port) {
            Ok(listener) => {
                sock.tcp_listener = Some(listener);
                0
            }
            Err(e) => map_cairn_err(e),
        }
    }

    fn sys_accept4(
        &mut self,
        mem: &GuestMem,
        sockfd: i32,
        addr_va: u64,
        addrlen_va: u64,
        flags: u64,
    ) -> i64 {
        let allowed = SOCK_NONBLOCK | SOCK_CLOEXEC;
        if (flags & !allowed) != 0 {
            return EINVAL;
        }
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let (stream, peer_ip, peer_port, local_ip, local_port) = {
            let mut f = file_rc.borrow_mut();
            let nonblock = (f.open_flags & (O_NONBLOCK as u32)) != 0;
            let OpenFileKind::Socket(sock) = &mut f.kind else {
                return ENOTSOCK;
            };
            if sock.sock_type != SOCK_STREAM {
                return EOPNOTSUPP;
            }
            let local_ip = sock.local_ip;
            let local_port = sock.local_port;
            let accepted = if let Some(pending) = sock.pending_accept.take() {
                Ok(pending)
            } else if let Some(listener) = sock.tcp_listener.as_ref() {
                if nonblock {
                    listener.accept_timeout(1)
                } else {
                    listener.accept()
                }
            } else {
                return EINVAL;
            };
            match accepted {
                Ok((s, ip, p)) => (s, ip.octets(), p, local_ip, local_port),
                Err(e) => return map_cairn_err(e),
            }
        };

        let mut client = SocketDesc::new(SOCK_STREAM);
        client.tcp_stream = Some(stream);
        client.connected = true;
        client.bound = true;
        client.local_ip = local_ip;
        client.local_port = local_port;
        client.peer_ip = peer_ip;
        client.peer_port = peer_port;

        let fd_flags = if (flags & SOCK_CLOEXEC) != 0 { 1 } else { 0 };
        let open_flags = (O_RDWR as u32)
            | if (flags & SOCK_NONBLOCK) != 0 {
                O_NONBLOCK as u32
            } else {
                0
            };
        let client_fd = match self.alloc_fd(
            3,
            GuestFd {
                file: Rc::new(RefCell::new(OpenFile {
                    kind: OpenFileKind::Socket(client),
                    open_flags,
                })),
                fd_flags,
            },
        ) {
            Ok(fd) => fd,
            Err(e) => return e,
        };

        if addr_va != 0 && addrlen_va != 0 {
            if let Err(e) = write_guest_sockaddr_in(mem, addr_va, addrlen_va, peer_ip, peer_port) {
                self.fds[client_fd as usize] = None;
                return e;
            }
        }
        client_fd
    }

    fn sys_connect(&mut self, mem: &GuestMem, sockfd: i32, addr_va: u64, addrlen: u32) -> i64 {
        let (ip, port) = match read_guest_sockaddr_in(mem, addr_va, addrlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.borrow_mut();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        if sock.sock_type == SOCK_STREAM {
            match TcpStream::connect(Ipv4Addr(ip), port) {
                Ok(stream) => {
                    sock.tcp_stream = Some(stream);
                    sock.connected = true;
                    sock.peer_ip = ip;
                    sock.peer_port = port;
                    if !sock.bound {
                        sock.local_port = self.alloc_ephemeral_port();
                        sock.bound = true;
                    }
                    0
                }
                Err(cairn::Error::Errno(cairn_errno::ERR_TIMEOUT)) => ETIMEDOUT,
                Err(_) => ECONNREFUSED,
            }
        } else {
            sock.peer_ip = ip;
            sock.peer_port = port;
            sock.connected = true;
            if !sock.bound {
                let ep = self.alloc_ephemeral_port();
                sock.local_port = ep;
                sock.bound = true;
                sock.udp_socket = Some(UdpSocket::bind(ep));
            }
            0
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sys_sendto(
        &mut self,
        mem: &GuestMem,
        sockfd: i32,
        buf_va: u64,
        len: usize,
        _flags: u64,
        dest_addr_va: u64,
        addrlen: u32,
    ) -> i64 {
        let capped = len.min(MAX_IO_CHUNK);
        let mut tmp = vec![0u8; capped];
        if capped > 0 {
            if let Err(e) = mem.read_guest(buf_va, &mut tmp) {
                return e;
            }
        }
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.borrow_mut();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        if sock.shut_wr {
            return EPIPE;
        }
        if sock.sock_type == SOCK_STREAM {
            let Some(stream) = sock.tcp_stream.as_mut() else {
                return ENOTCONN;
            };
            if capped == 0 {
                return 0;
            }
            return match stream.write(&tmp) {
                Ok(n) => n as i64,
                Err(e) => map_cairn_err(e),
            };
        }

        let (dst_ip, dst_port) = if dest_addr_va != 0 && addrlen > 0 {
            match read_guest_sockaddr_in(mem, dest_addr_va, addrlen) {
                Ok(v) => v,
                Err(e) => return e,
            }
        } else if sock.connected {
            (sock.peer_ip, sock.peer_port)
        } else {
            return EDESTADDRREQ;
        };

        if sock.udp_socket.is_none() {
            let port = if sock.bound && sock.local_port != 0 {
                sock.local_port
            } else {
                let ep = self.alloc_ephemeral_port();
                sock.local_port = ep;
                sock.bound = true;
                ep
            };
            sock.udp_socket = Some(UdpSocket::bind(port));
        }
        let udp = sock.udp_socket.as_ref().unwrap();
        match udp.send_to(&tmp, Ipv4Addr(dst_ip), dst_port) {
            Ok(n) => n as i64,
            Err(e) => map_cairn_err(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sys_recvfrom(
        &mut self,
        mem: &GuestMem,
        sockfd: i32,
        buf_va: u64,
        len: usize,
        _flags: u64,
        src_addr_va: u64,
        addrlen_va: u64,
    ) -> i64 {
        let capped = len.min(MAX_IO_CHUNK);
        let mut tmp = vec![0u8; capped];
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let (n, src_ip, src_port) = {
            let mut f = file_rc.borrow_mut();
            let OpenFileKind::Socket(sock) = &mut f.kind else {
                return ENOTSOCK;
            };
            if sock.shut_rd {
                return 0;
            }
            if sock.sock_type == SOCK_STREAM {
                if !sock.rx_buf.is_empty() {
                    let take = sock.rx_buf.len().min(capped);
                    for slot in tmp.iter_mut().take(take) {
                        *slot = sock.rx_buf.pop_front().unwrap();
                    }
                    (take, sock.peer_ip, sock.peer_port)
                } else if sock.eof {
                    (0, sock.peer_ip, sock.peer_port)
                } else if let Some(stream) = sock.tcp_stream.as_mut() {
                    match stream.read(&mut tmp[..capped]) {
                        Ok(0) => {
                            sock.eof = true;
                            (0, sock.peer_ip, sock.peer_port)
                        }
                        Ok(n) => (n, sock.peer_ip, sock.peer_port),
                        Err(e) => return map_cairn_err(e),
                    }
                } else {
                    return ENOTCONN;
                }
            } else if let Some((payload, ip, port)) = sock.pending_dgram.take() {
                let take = payload.len().min(capped);
                tmp[..take].copy_from_slice(&payload[..take]);
                (take, ip.octets(), port)
            } else {
                if sock.udp_socket.is_none() {
                    let port = if sock.bound && sock.local_port != 0 {
                        sock.local_port
                    } else {
                        let ep = self.alloc_ephemeral_port();
                        sock.local_port = ep;
                        sock.bound = true;
                        ep
                    };
                    sock.udp_socket = Some(UdpSocket::bind(port));
                }
                let udp = sock.udp_socket.as_ref().unwrap();
                match udp.recv_from(&mut tmp[..capped]) {
                    Ok((n, ip, port)) => (n, ip.octets(), port),
                    Err(e) => return map_cairn_err(e),
                }
            }
        };

        if n > 0 {
            if let Err(e) = mem.write_guest(buf_va, &tmp[..n]) {
                return e;
            }
        }
        if src_addr_va != 0 && addrlen_va != 0 {
            if let Err(e) = write_guest_sockaddr_in(mem, src_addr_va, addrlen_va, src_ip, src_port)
            {
                return e;
            }
        }
        n as i64
    }

    fn sys_setsockopt(
        &self,
        mem: &GuestMem,
        sockfd: i32,
        level: i32,
        optname: i32,
        optval_va: u64,
        optlen: u32,
    ) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.borrow_mut();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        if level == SOL_SOCKET && optname == SO_REUSEADDR && optval_va != 0 && optlen >= 4 {
            if let Ok(v) = mem.read_guest_u32(optval_va) {
                sock.reuse_addr = v as i32;
            }
        }
        0
    }

    fn sys_getsockopt(
        &self,
        mem: &GuestMem,
        sockfd: i32,
        level: i32,
        optname: i32,
        optval_va: u64,
        optlen_va: u64,
    ) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let f = file_rc.borrow();
        let OpenFileKind::Socket(sock) = &f.kind else {
            return ENOTSOCK;
        };
        let Ok(cur_len) = mem.read_guest_u32(optlen_va) else {
            return EFAULT;
        };
        if cur_len < 4 {
            return EINVAL;
        }
        let val: i32 = if level == SOL_SOCKET {
            match optname {
                SO_ERROR => 0,
                SO_TYPE => sock.sock_type as i32,
                SO_REUSEADDR => sock.reuse_addr,
                _ => 0,
            }
        } else {
            0
        };
        if mem.write_guest_u32(optval_va, val as u32).is_err()
            || mem.write_guest_u32(optlen_va, 4).is_err()
        {
            return EFAULT;
        }
        0
    }

    fn sys_getsockname(
        &self,
        mem: &GuestMem,
        sockfd: i32,
        addr_va: u64,
        addrlen_va: u64,
        peer: bool,
    ) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let f = file_rc.borrow();
        let OpenFileKind::Socket(sock) = &f.kind else {
            return ENOTSOCK;
        };
        let (ip, port) = if peer {
            if !sock.connected {
                return ENOTCONN;
            }
            (sock.peer_ip, sock.peer_port)
        } else {
            (sock.local_ip, sock.local_port)
        };
        match write_guest_sockaddr_in(mem, addr_va, addrlen_va, ip, port) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    fn sys_shutdown(&self, sockfd: i32, how: i32) -> i64 {
        if how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR {
            return EINVAL;
        }
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.borrow_mut();
        let OpenFileKind::Socket(sock) = &mut f.kind else {
            return ENOTSOCK;
        };
        if how == SHUT_RD || how == SHUT_RDWR {
            sock.shut_rd = true;
        }
        if how == SHUT_WR || how == SHUT_RDWR {
            sock.shut_wr = true;
        }
        if how == SHUT_RDWR {
            sock.tcp_stream = None;
            sock.connected = false;
        }
        0
    }

    // -----------------------------------------------------------------------
    // Filesystem, Directories & Stat (`openat`/`getdents64`/`chdir`/`mkdirat`...)
    // -----------------------------------------------------------------------

    fn open_directory(&mut self, full_path: String, flags: u64) -> i64 {
        let mut entries = Vec::new();
        entries.push(DirRecord {
            ino: 1,
            d_type: DT_DIR,
            name: String::from("."),
        });
        entries.push(DirRecord {
            ino: 2,
            d_type: DT_DIR,
            name: String::from(".."),
        });
        if let Ok(list) = cairn::std::fs::read_dir(&full_path) {
            for (idx, de) in list.into_iter().enumerate() {
                entries.push(DirRecord {
                    ino: 100 + idx as u64,
                    d_type: if de.is_dir { DT_DIR } else { DT_REG },
                    name: de.name,
                });
            }
        }
        let fd_flags = if (flags & O_CLOEXEC) != 0 { 1 } else { 0 };
        match self.alloc_fd(
            3,
            GuestFd {
                file: Rc::new(RefCell::new(OpenFile {
                    kind: OpenFileKind::Dir {
                        path: full_path,
                        entries,
                        pos: 0,
                    },
                    open_flags: flags as u32,
                })),
                fd_flags,
            },
        ) {
            Ok(fd) => fd,
            Err(e) => e,
        }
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
        let full_path = match self.resolve_at(dirfd, &raw_path) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let fd_flags = if (flags & O_CLOEXEC) != 0 { 1 } else { 0 };

        if full_path == "/dev/null" {
            return match self.alloc_fd(
                3,
                GuestFd {
                    file: Rc::new(RefCell::new(OpenFile {
                        kind: OpenFileKind::DevNull,
                        open_flags: flags as u32,
                    })),
                    fd_flags,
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
                    file: Rc::new(RefCell::new(OpenFile {
                        kind: OpenFileKind::DevRandom,
                        open_flags: flags as u32,
                    })),
                    fd_flags,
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
        let excl = (flags & O_EXCL) != 0;
        let trunc = (flags & O_TRUNC) != 0;
        let append = (flags & O_APPEND) != 0;
        let want_dir = (flags & O_DIRECTORY) != 0;

        let (is_store, target_name) = if let Some(rest) = full_path.strip_prefix("/store/") {
            (true, String::from(rest))
        } else {
            (false, full_path.clone())
        };

        // Handle directory opens cleanly via fast metadata check.
        if !is_store {
            let is_dir = if full_path == "/" {
                true
            } else {
                cairn::std::fs::metadata(&full_path)
                    .map(|m| m.is_dir)
                    .unwrap_or(false)
            };
            if is_dir {
                if writable || creat || trunc {
                    return EISDIR;
                }
                return self.open_directory(full_path, flags);
            }
            if want_dir {
                return if cairn::std::fs::exists(&full_path) {
                    ENOTDIR
                } else {
                    ENOENT
                };
            }
        } else if want_dir {
            return ENOTDIR;
        }

        let existing = if is_store {
            cairn::std::store::get(&target_name).ok()
        } else {
            cairn::std::fs::read(&target_name).ok()
        };

        let (data, dirty) = match existing {
            Some(buf) => {
                if creat && excl {
                    return EEXIST;
                }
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
        let mut open_file = OpenFile {
            kind: OpenFileKind::File {
                path: target_name,
                is_store,
                data,
                pos,
                readable,
                writable,
                append,
                dirty,
            },
            open_flags: flags as u32,
        };
        if dirty {
            if let Err(e) = open_file.flush() {
                return e;
            }
        }
        match self.alloc_fd(
            3,
            GuestFd {
                file: Rc::new(RefCell::new(open_file)),
                fd_flags,
            },
        ) {
            Ok(fd) => fd,
            Err(e) => e,
        }
    }

    fn sys_getdents64(&self, mem: &GuestMem, fd_num: i32, dirp_va: u64, count: usize) -> i64 {
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.borrow_mut();
        let OpenFileKind::Dir { entries, pos, .. } = &mut f.kind else {
            return ENOTDIR;
        };
        if *pos >= entries.len() {
            return 0;
        }
        let mut out: Vec<u8> = Vec::with_capacity(count.min(4096));
        while *pos < entries.len() {
            let rec = &entries[*pos];
            let name_bytes = rec.name.as_bytes();
            let raw_len = 19 + name_bytes.len() + 1;
            let reclen = (raw_len + 7) & !7;
            if out.len() + reclen > count {
                if out.is_empty() {
                    return EINVAL;
                }
                break;
            }
            let d_off = (*pos + 1) as i64;
            let start = out.len();
            out.resize(start + reclen, 0);
            out[start..start + 8].copy_from_slice(&rec.ino.to_le_bytes());
            out[start + 8..start + 16].copy_from_slice(&d_off.to_le_bytes());
            out[start + 16..start + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
            out[start + 18] = rec.d_type;
            out[start + 19..start + 19 + name_bytes.len()].copy_from_slice(name_bytes);
            out[start + 19 + name_bytes.len()] = 0;
            *pos += 1;
        }
        if !out.is_empty() && mem.write_guest(dirp_va, &out).is_err() {
            return EFAULT;
        }
        out.len() as i64
    }

    fn sys_chdir(&mut self, mem: &GuestMem, path_va: u64) -> i64 {
        let raw = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let full = match self.resolve_at(AT_FDCWD, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if full != "/" {
            match cairn::std::fs::metadata(&full) {
                Ok(m) if m.is_dir => {}
                Ok(_) => return ENOTDIR,
                Err(_) => return ENOENT,
            }
        }
        self.cwd = full;
        0
    }

    fn sys_fchdir(&mut self, fd_num: i32) -> i64 {
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let f = file_rc.borrow();
        let OpenFileKind::Dir { path, .. } = &f.kind else {
            return ENOTDIR;
        };
        self.cwd = path.clone();
        0
    }

    fn sys_mkdirat(&self, mem: &GuestMem, dirfd: i32, path_va: u64, _mode: u64) -> i64 {
        let raw = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let full = match self.resolve_at(dirfd, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if cairn::std::fs::exists(&full) {
            return EEXIST;
        }
        match cairn::std::fs::create_dir(&full) {
            Ok(()) => 0,
            Err(e) => map_cairn_err(e),
        }
    }

    fn sys_unlinkat(&self, mem: &GuestMem, dirfd: i32, path_va: u64, flags: u64) -> i64 {
        if (flags & !AT_REMOVEDIR) != 0 {
            return EINVAL;
        }
        let raw = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let full = match self.resolve_at(dirfd, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if let Some(rest) = full.strip_prefix("/store/") {
            if (flags & AT_REMOVEDIR) != 0 {
                return ENOTDIR;
            }
            return match cairn::std::store::delete(rest) {
                Ok(()) => 0,
                Err(_) => ENOENT,
            };
        }
        let meta = match cairn::std::fs::metadata(&full) {
            Ok(m) => m,
            Err(_) => return ENOENT,
        };
        if (flags & AT_REMOVEDIR) != 0 {
            if !meta.is_dir {
                return ENOTDIR;
            }
        } else if meta.is_dir {
            return EISDIR;
        }
        match cairn::std::fs::remove(&full) {
            Ok(()) => 0,
            Err(e) => map_cairn_err(e),
        }
    }

    fn sys_renameat2(
        &self,
        mem: &GuestMem,
        olddirfd: i32,
        oldpath_va: u64,
        newdirfd: i32,
        newpath_va: u64,
        flags: u64,
    ) -> i64 {
        if (flags & !RENAME_NOREPLACE) != 0 {
            return EINVAL;
        }
        let old_raw = match mem.read_guest_cstr(oldpath_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let new_raw = match mem.read_guest_cstr(newpath_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let old_full = match self.resolve_at(olddirfd, &old_raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let new_full = match self.resolve_at(newdirfd, &new_raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if old_full == new_full {
            return 0;
        }
        if (flags & RENAME_NOREPLACE) != 0 && cairn::std::fs::exists(&new_full) {
            return EEXIST;
        }
        let Ok(bytes) = cairn::std::fs::read(&old_full) else {
            return ENOENT;
        };
        if let Err(e) = cairn::std::fs::write(&new_full, &bytes) {
            return map_cairn_err(e);
        }
        let _ = cairn::std::fs::remove(&old_full);
        0
    }

    fn sys_readlinkat(
        &self,
        mem: &GuestMem,
        dirfd: i32,
        path_va: u64,
        buf_va: u64,
        bufsiz: usize,
    ) -> i64 {
        let raw = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let full = match self.resolve_at(dirfd, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if full == "/proc/self/exe" {
            let bytes = self.exe_path.as_bytes();
            let take = bytes.len().min(bufsiz);
            if take > 0 && mem.write_guest(buf_va, &bytes[..take]).is_err() {
                return EFAULT;
            }
            return take as i64;
        }
        if cairn::std::fs::exists(&full) {
            EINVAL
        } else {
            ENOENT
        }
    }

    fn sys_close(&mut self, fd_num: i32) -> i64 {
        if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
            return EBADF;
        }
        let Some(entry) = self.fds[fd_num as usize].take() else {
            return EBADF;
        };
        // Flush on last reference drop; PipeReadEnd/PipeWriteEnd & TcpStream close on Drop.
        if Rc::strong_count(&entry.file) == 1 {
            let _ = entry.file.borrow_mut().flush();
        }
        0
    }

    fn sys_lseek(&mut self, fd_num: i32, offset: i64, whence: u64) -> i64 {
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.borrow_mut();
        match &mut f.kind {
            OpenFileKind::File { data, pos, .. } => {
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
            OpenFileKind::Dir { entries, pos, .. } => {
                let base = match whence {
                    SEEK_SET => 0i64,
                    SEEK_CUR => *pos as i64,
                    SEEK_END => entries.len() as i64,
                    _ => return EINVAL,
                };
                let next = base.saturating_add(offset);
                if next < 0 {
                    return EINVAL;
                }
                *pos = (next as usize).min(entries.len());
                *pos as i64
            }
            _ => ESPIPE,
        }
    }

    fn stat_fd_info(&self, fd_num: i32) -> Result<(u64, u32, u32, i64), i64> {
        let file_rc = self.get_file(fd_num)?;
        let f = file_rc.borrow();
        let info = match &f.kind {
            OpenFileKind::Stdin { .. } | OpenFileKind::Stdout | OpenFileKind::Stderr => {
                ((fd_num + 1) as u64, S_IFCHR | 0o620, 1u32, 0i64)
            }
            OpenFileKind::DevNull | OpenFileKind::DevRandom => {
                ((fd_num + 10) as u64, S_IFCHR | 0o666, 1u32, 0i64)
            }
            OpenFileKind::File { data, .. } => {
                (100 + fd_num as u64, S_IFREG | 0o644, 1u32, data.len() as i64)
            }
            OpenFileKind::Dir { .. } => (200 + fd_num as u64, S_IFDIR | 0o755, 2u32, 0i64),
            OpenFileKind::PipeRead(_) | OpenFileKind::PipeWrite(_) => {
                (300 + fd_num as u64, S_IFIFO | 0o600, 1u32, 0i64)
            }
            OpenFileKind::Socket(_) => (400 + fd_num as u64, S_IFSOCK | 0o777, 1u32, 0i64),
        };
        Ok(info)
    }

    fn stat_path_info(&self, full_path: &str) -> Result<(u64, u32, u32, i64), i64> {
        if full_path == "/" {
            return Ok((2, S_IFDIR | 0o755, 2, 0));
        }
        if full_path == "/dev/null" || full_path == "/dev/urandom" || full_path == "/dev/random" {
            return Ok((11, S_IFCHR | 0o666, 1, 0));
        }
        if let Some(rest) = full_path.strip_prefix("/store/") {
            let Ok(buf) = cairn::std::store::get(rest) else {
                return Err(ENOENT);
            };
            return Ok((200, S_IFREG | 0o644, 1, buf.len() as i64));
        }
        match cairn::std::fs::metadata(full_path) {
            Ok(meta) => {
                if meta.is_dir {
                    Ok((201, S_IFDIR | 0o755, 2, meta.size as i64))
                } else {
                    Ok((200, S_IFREG | 0o644, 1, meta.size as i64))
                }
            }
            Err(_) => Err(ENOENT),
        }
    }

    fn sys_fstat(&self, mem: &GuestMem, arch_id: u32, fd_num: i32, stat_va: u64) -> i64 {
        let (ino, mode, nlink, size) = match self.stat_fd_info(fd_num) {
            Ok(v) => v,
            Err(e) => return e,
        };
        write_linux_stat(mem, arch_id, stat_va, ino, mode, nlink, size)
    }

    fn sys_newfstatat(
        &self,
        mem: &GuestMem,
        arch_id: u32,
        dirfd: i32,
        path_va: u64,
        stat_va: u64,
        flags: u64,
    ) -> i64 {
        let raw_path = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if raw_path.is_empty() && (dirfd >= 0 || (flags & AT_EMPTY_PATH) != 0) {
            return self.sys_fstat(mem, arch_id, dirfd, stat_va);
        }
        let full_path = match self.resolve_at(dirfd, &raw_path) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let (ino, mode, nlink, size) = match self.stat_path_info(&full_path) {
            Ok(v) => v,
            Err(e) => return e,
        };
        write_linux_stat(mem, arch_id, stat_va, ino, mode, nlink, size)
    }

    fn sys_statx(
        &self,
        mem: &GuestMem,
        dirfd: i32,
        path_va: u64,
        flags: u64,
        _mask: u64,
        statx_va: u64,
    ) -> i64 {
        let raw_path = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let (ino, mode, nlink, size) =
            if raw_path.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
                match self.stat_fd_info(dirfd) {
                    Ok(v) => v,
                    Err(e) => return e,
                }
            } else {
                let full_path = match self.resolve_at(dirfd, &raw_path) {
                    Ok(p) => p,
                    Err(e) => return e,
                };
                match self.stat_path_info(&full_path) {
                    Ok(v) => v,
                    Err(e) => return e,
                }
            };

        let blocks = ((size.max(0) as u64) + 511) / 512;
        let mut sx = [0u8; 256];
        // stx_mask: STATX_BASIC_STATS (0x07FF)
        sx[0..4].copy_from_slice(&0x0000_07FFu32.to_le_bytes());
        // stx_blksize
        sx[4..8].copy_from_slice(&4096u32.to_le_bytes());
        // stx_nlink
        sx[16..20].copy_from_slice(&nlink.to_le_bytes());
        // stx_mode (u16 at offset 28)
        sx[28..30].copy_from_slice(&(mode as u16).to_le_bytes());
        // stx_ino
        sx[32..40].copy_from_slice(&ino.to_le_bytes());
        // stx_size
        sx[40..48].copy_from_slice(&(size.max(0) as u64).to_le_bytes());
        // stx_blocks
        sx[48..56].copy_from_slice(&blocks.to_le_bytes());
        // stx_dev_minor = 1
        sx[140..144].copy_from_slice(&1u32.to_le_bytes());

        if mem.write_guest(statx_va, &sx).is_err() {
            return EFAULT;
        }
        0
    }

    fn sys_faccessat(&self, mem: &GuestMem, dirfd: i32, path_va: u64) -> i64 {
        let raw_path = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let full_path = match self.resolve_at(dirfd, &raw_path) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if full_path == "/" || full_path == "/dev/null" || full_path == "/dev/urandom" {
            return 0;
        }
        let exists = if let Some(rest) = full_path.strip_prefix("/store/") {
            cairn::std::store::exists(rest).unwrap_or(false)
        } else {
            cairn::std::fs::exists(&full_path)
        };
        if exists { 0 } else { ENOENT }
    }

    // -----------------------------------------------------------------------
    // Descriptor duplication (`dup`/`dup2`/`dup3`/`fcntl`) & ioctl
    // -----------------------------------------------------------------------

    fn sys_ioctl(&self, mem: &GuestMem, fd_num: i32, req: u64, arg: u64) -> i64 {
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let f = file_rc.borrow();
        let is_tty = matches!(
            f.kind,
            OpenFileKind::Stdin { .. } | OpenFileKind::Stdout | OpenFileKind::Stderr
        );
        if !is_tty {
            return ENOTTY;
        }
        match req {
            TIOCGWINSZ => {
                let mut ws = [0u8; 8];
                ws[0..2].copy_from_slice(&24u16.to_le_bytes());
                ws[2..4].copy_from_slice(&80u16.to_le_bytes());
                if mem.write_guest(arg, &ws).is_err() {
                    return EFAULT;
                }
                0
            }
            TCGETS => {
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
                let Some(existing) = self.fds[fd_num as usize].as_ref() else {
                    return EBADF;
                };
                let dup_entry = GuestFd {
                    file: Rc::clone(&existing.file),
                    fd_flags: if cmd == F_DUPFD_CLOEXEC { 1 } else { 0 },
                };
                match self.alloc_fd((arg as usize).min(MAX_GUEST_FDS), dup_entry) {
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
                Some(fd) => fd.file.borrow().open_flags as i64,
                None => EBADF,
            },
            F_SETFL => match self.fds[fd_num as usize].as_ref() {
                Some(fd) => {
                    fd.file.borrow_mut().open_flags = arg as u32;
                    0
                }
                None => EBADF,
            },
            _ => EINVAL,
        }
    }

    fn sys_dup(&mut self, oldfd: i32, newfd: Option<i32>, flags: u64, is_dup3: bool) -> i64 {
        if is_dup3 && (flags & !O_CLOEXEC) != 0 {
            return EINVAL;
        }
        let file_rc = match self.get_file(oldfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let fd_flags = if is_dup3 && (flags & O_CLOEXEC) != 0 {
            1
        } else {
            0
        };
        match newfd {
            None => match self.alloc_fd(
                0,
                GuestFd {
                    file: file_rc,
                    fd_flags: 0,
                },
            ) {
                Ok(fd) => fd,
                Err(e) => e,
            },
            Some(dst) => {
                if dst < 0 || (dst as usize) >= self.fds.len() {
                    return EBADF;
                }
                if dst == oldfd {
                    return if is_dup3 { EINVAL } else { dst as i64 };
                }
                if let Some(prev) = self.fds[dst as usize].take() {
                    if Rc::strong_count(&prev.file) == 1 {
                        let _ = prev.file.borrow_mut().flush();
                    }
                }
                self.fds[dst as usize] = Some(GuestFd {
                    file: file_rc,
                    fd_flags,
                });
                dst as i64
            }
        }
    }

    // -----------------------------------------------------------------------
    // Process info, clocks, sleep, random, prlimit, TLS
    // -----------------------------------------------------------------------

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
                    (
                        (mono_ns / 1_000_000_000) as i64,
                        (mono_ns % 1_000_000_000) as i64,
                    )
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
        cairn::std::random::fill_bytes(&mut buf);
        if mem.write_guest(buf_va, &buf).is_err() {
            return EFAULT;
        }
        capped as i64
    }

    fn sys_prlimit64(&self, mem: &GuestMem, resource: u64, old_rlim_va: u64) -> i64 {
        if old_rlim_va != 0 {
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

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(p);
        }
        out
    }
}

fn read_guest_sockaddr_in(mem: &GuestMem, addr_va: u64, addrlen: u32) -> Result<([u8; 4], u16), i64> {
    if addr_va == 0 || addrlen < 16 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 16];
    mem.read_guest(addr_va, &mut raw)?;
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    if family != AF_INET {
        return Err(EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let ip = [raw[4], raw[5], raw[6], raw[7]];
    Ok((ip, port))
}

fn write_guest_sockaddr_in(
    mem: &GuestMem,
    addr_va: u64,
    addrlen_va: u64,
    ip: [u8; 4],
    port: u16,
) -> Result<(), i64> {
    let max_len = mem.read_guest_u32(addrlen_va)? as usize;
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&AF_INET.to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[4..8].copy_from_slice(&ip);
    let copy_n = max_len.min(16);
    if copy_n > 0 {
        mem.write_guest(addr_va, &raw[..copy_n])?;
    }
    mem.write_guest_u32(addrlen_va, 16)?;
    Ok(())
}

fn map_cairn_err(err: cairn::Error) -> i64 {
    match err {
        cairn::Error::Errno(code) => match code {
            cairn_errno::ERR_AGAIN => EAGAIN,
            cairn_errno::ERR_TIMEOUT => ETIMEDOUT,
            cairn_errno::ERR_PERM => EACCES,
            cairn_errno::ERR_INVAL => EINVAL,
            cairn_errno::ERR_NOSYS => ENOSYS,
            _ => EACCES,
        },
        _ => EACCES,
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
    nlink: u32,
    size: i64,
) -> i64 {
    let blocks = (size.max(0) + 511) / 512;
    if arch_id == trap_arch::X86_64 {
        // x86_64 `struct stat` (144 bytes).
        let mut st = [0u8; 144];
        st[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
        st[8..16].copy_from_slice(&ino.to_le_bytes()); // st_ino
        st[16..24].copy_from_slice(&(nlink as u64).to_le_bytes()); // st_nlink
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
        st[20..24].copy_from_slice(&nlink.to_le_bytes()); // st_nlink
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
