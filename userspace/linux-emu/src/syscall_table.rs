//! Architecture-aware Linux syscall translation table (`aarch64`, `x86_64`, `riscv64`)
//! backed purely by Cairn native services (`cairn::std::{io, fs, store, net, time, thread}`)
//! and [`GuestMem`].

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use cairn::std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use cairn::std::sync::Mutex;
use cairn_abi::{CapId, Cqe, Sqe, SyscallTrapFrame, errno as cairn_errno, opcode, trap_arch};
use cairn_rt::sqe_futex_wake;

use crate::guest_mem::{
    CLONE_SLOT_STRIDE, EFAULT, EINVAL, GuestMem, MAX_CLONE_SLOTS, MapFixedMode, submit_sys_sqe,
};

// Standard Linux negative errno values.
const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
pub const EINTR: i64 = -4;
const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const ENODEV: i64 = -19;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EMFILE: i64 = -24;
const ENOTTY: i64 = -25;
const EFBIG: i64 = -27;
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
pub const ETIMEDOUT: i64 = -110;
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
const O_CLOEXEC: u64 = 0o2000000;

/// Architecture-accurate Linux `O_DIRECTORY` bit (`0o40000` on aarch64 vs `0o200000` on x86_64/riscv64).
#[inline]
pub const fn o_directory_flag(arch_id: u32) -> u64 {
    if arch_id == trap_arch::AARCH64 {
        0o40000
    } else {
        0o200000
    }
}

/// Architecture-accurate Linux `O_NOFOLLOW` bit (`0o100000` on aarch64 vs `0o400000` on x86_64/riscv64).
#[inline]
pub const fn o_nofollow_flag(arch_id: u32) -> u64 {
    if arch_id == trap_arch::AARCH64 {
        0o100000
    } else {
        0o400000
    }
}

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
const MAP_FIXED_NOREPLACE: u64 = 0x100000;

// Linux `clone` flags.
const CLONE_VM: u64 = 0x0000_0100;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_SETTLS: u64 = 0x0008_0000;
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

// Linux `ioctl` terminal requests used by musl/glibc stdio.
const TCGETS: u64 = 0x5401;
const TCGETS2: u64 = 0x802C_542A;
const TIOCGWINSZ: u64 = 0x5413;

// Linux `fcntl` commands.
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;

// Linux `prctl` options.
const PR_SET_PDEATHSIG: u64 = 1;
const PR_GET_PDEATHSIG: u64 = 2;
const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_DUMPABLE: u64 = 4;
const PR_SET_NAME: u64 = 15;
const PR_GET_NAME: u64 = 16;
const PR_CAPBSET_READ: u64 = 23;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;
const PR_SET_VMA: u64 = 0x5356_4D41;

// Linux `prlimit64` / `RLIMIT_*` resources (all unspecified slots default to `RLIM_INFINITY`).
const RLIMIT_STACK: u64 = 3;
const RLIMIT_CORE: u64 = 4;
const RLIMIT_NPROC: u64 = 6;
const RLIMIT_NOFILE: u64 = 7;
const RLIMIT_MEMLOCK: u64 = 8;
const RLIMIT_AS: u64 = 9;
const RLIM_INFINITY: u64 = u64::MAX;

// Linux signal constants.
const SIGKILL: u64 = 9;
const SIGABRT: u64 = 6;
const SIGTERM: u64 = 15;
const SIGSTOP: u64 = 19;
const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;
const SS_DISABLE: i32 = 2;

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
const FUTEX_CLOCK_REALTIME: u64 = 0x100;
const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;

// Linux `clock_gettime` / `clock_nanosleep` clocks & flags.
const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
const CLOCK_THREAD_CPUTIME_ID: u64 = 3;
const CLOCK_MONOTONIC_RAW: u64 = 4;
const CLOCK_REALTIME_COARSE: u64 = 5;
const CLOCK_MONOTONIC_COARSE: u64 = 6;
const CLOCK_BOOTTIME: u64 = 7;
const TIMER_ABSTIME: u64 = 1;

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

const MAX_GUEST_FDS: usize = 1024;
const MAX_IO_CHUNK: usize = 64 * 1024;
const MAX_GUEST_FILE_SIZE: usize = 16 * 1024 * 1024;
const PIPE_CAPACITY: usize = 64 * 1024;
const EXT4_SUPER_MAGIC: i64 = 0xEF53;

/// Action returned by the Linux syscall emulator to the main trap loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallAction {
    Resume(i64),
    ResumeSetTls { ret: i64, tls_base: u64 },
    /// Park using real kernel `OP_FUTEX(WAIT)` outside the emulator mutex.
    FutexWait {
        uaddr: u64,
        host_va: u64,
        expected: u32,
        timeout_ns: Option<u64>,
        vcore_id: u32,
        alive_threads: usize,
    },
    /// Stop only the exiting secondary guest thread (`OP_VCORE_STOP`) while keeping
    /// the rest of the thread group alive.
    ExitThread {
        vcore_cap: CapId,
        wake_futex_host_va: Option<u64>,
    },
    Terminate(i32),
}

/// Decoded architecture-independent Linux syscall identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinuxSyscall {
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
    Statfs,
    Fstatfs,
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
    GetRobustList,
    Nanosleep,
    ClockGettime,
    ClockGetres,
    ClockNanosleep,
    Gettimeofday,
    SchedSetAffinity,
    SchedGetAffinity,
    SchedYield,
    Kill,
    Tkill,
    Tgkill,
    Sigaltstack,
    RtSigaction,
    RtSigprocmask,
    Getresuid,
    Getresgid,
    Setpgid,
    Getpgid,
    Getpgrp,
    Getsid,
    Setsid,
    Uname,
    Getrlimit,
    Setrlimit,
    Umask,
    Prctl,
    Getpid,
    Getppid,
    Getuid,
    Geteuid,
    Getgid,
    Getegid,
    Gettid,
    Sysinfo,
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
    Clone,
    Clone3,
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
    Faccessat2,
    Unknown(u64),
}

pub(crate) fn decode_syscall(arch_id: u32, nr: u64) -> LinuxSyscall {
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
            56 => LinuxSyscall::Clone,
            60 => LinuxSyscall::Exit,
            62 => LinuxSyscall::Kill,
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
            95 => LinuxSyscall::Umask,
            96 => LinuxSyscall::Gettimeofday,
            97 => LinuxSyscall::Getrlimit,
            99 => LinuxSyscall::Sysinfo,
            102 => LinuxSyscall::Getuid,
            104 => LinuxSyscall::Getgid,
            107 => LinuxSyscall::Geteuid,
            108 => LinuxSyscall::Getegid,
            109 => LinuxSyscall::Setpgid,
            110 => LinuxSyscall::Getppid,
            111 => LinuxSyscall::Getpgrp,
            112 => LinuxSyscall::Setsid,
            118 => LinuxSyscall::Getresuid,
            120 => LinuxSyscall::Getresgid,
            121 => LinuxSyscall::Getpgid,
            124 => LinuxSyscall::Getsid,
            131 => LinuxSyscall::Sigaltstack,
            137 => LinuxSyscall::Statfs,
            138 => LinuxSyscall::Fstatfs,
            157 => LinuxSyscall::Prctl,
            158 => LinuxSyscall::ArchPrctl,
            160 => LinuxSyscall::Setrlimit,
            186 => LinuxSyscall::Gettid,
            200 => LinuxSyscall::Tkill,
            202 => LinuxSyscall::Futex,
            203 => LinuxSyscall::SchedSetAffinity,
            204 => LinuxSyscall::SchedGetAffinity,
            217 => LinuxSyscall::Getdents64,
            218 => LinuxSyscall::SetTidAddress,
            228 => LinuxSyscall::ClockGettime,
            229 => LinuxSyscall::ClockGetres,
            230 => LinuxSyscall::ClockNanosleep,
            231 => LinuxSyscall::ExitGroup,
            234 => LinuxSyscall::Tgkill,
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
            274 => LinuxSyscall::GetRobustList,
            288 => LinuxSyscall::Accept4,
            292 => LinuxSyscall::Dup3,
            293 => LinuxSyscall::Pipe2,
            302 => LinuxSyscall::Prlimit64,
            316 => LinuxSyscall::Renameat2,
            318 => LinuxSyscall::Getrandom,
            332 => LinuxSyscall::Statx,
            334 => LinuxSyscall::Rseq,
            435 => LinuxSyscall::Clone3,
            439 => LinuxSyscall::Faccessat2,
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
            43 => LinuxSyscall::Statfs,
            44 => LinuxSyscall::Fstatfs,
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
            100 => LinuxSyscall::GetRobustList,
            101 => LinuxSyscall::Nanosleep,
            113 => LinuxSyscall::ClockGettime,
            114 => LinuxSyscall::ClockGetres,
            115 => LinuxSyscall::ClockNanosleep,
            122 => LinuxSyscall::SchedSetAffinity,
            123 => LinuxSyscall::SchedGetAffinity,
            124 => LinuxSyscall::SchedYield,
            129 => LinuxSyscall::Kill,
            130 => LinuxSyscall::Tkill,
            131 => LinuxSyscall::Tgkill,
            132 => LinuxSyscall::Sigaltstack,
            134 => LinuxSyscall::RtSigaction,
            135 => LinuxSyscall::RtSigprocmask,
            148 => LinuxSyscall::Getresuid,
            150 => LinuxSyscall::Getresgid,
            154 => LinuxSyscall::Setpgid,
            155 => LinuxSyscall::Getpgid,
            156 => LinuxSyscall::Getsid,
            157 => LinuxSyscall::Setsid,
            160 => LinuxSyscall::Uname,
            163 => LinuxSyscall::Getrlimit,
            164 => LinuxSyscall::Setrlimit,
            166 => LinuxSyscall::Umask,
            167 => LinuxSyscall::Prctl,
            169 => LinuxSyscall::Gettimeofday,
            172 => LinuxSyscall::Getpid,
            173 => LinuxSyscall::Getppid,
            174 => LinuxSyscall::Getuid,
            175 => LinuxSyscall::Geteuid,
            176 => LinuxSyscall::Getgid,
            177 => LinuxSyscall::Getegid,
            178 => LinuxSyscall::Gettid,
            179 => LinuxSyscall::Sysinfo,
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
            220 => LinuxSyscall::Clone,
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
            435 => LinuxSyscall::Clone3,
            439 => LinuxSyscall::Faccessat2,
            other => LinuxSyscall::Unknown(other),
        },
        _ => LinuxSyscall::Unknown(nr),
    }
}

// ---------------------------------------------------------------------------
// Shared Open File Descriptions (`Arc<Mutex<OpenFile>>`)
// ---------------------------------------------------------------------------

struct PipeBuf {
    buf: VecDeque<u8>,
    cap: usize,
    readers: usize,
    writers: usize,
}

struct PipeReadEnd {
    pipe: Arc<Mutex<PipeBuf>>,
}

impl Drop for PipeReadEnd {
    fn drop(&mut self) {
        let mut p = self.pipe.lock();
        p.readers = p.readers.saturating_sub(1);
    }
}

struct PipeWriteEnd {
    pipe: Arc<Mutex<PipeBuf>>,
}

impl Drop for PipeWriteEnd {
    fn drop(&mut self) {
        let mut p = self.pipe.lock();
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
    file: Arc<Mutex<OpenFile>>,
    fd_flags: u32,
}

/// Per-thread state for multi-threaded (`clone(CLONE_THREAD)`) Linux guests.
#[derive(Clone, Debug)]
struct ThreadState {
    tid: u32,
    vcore_id: u32,
    vcore_cap: CapId,
    clear_child_tid: u64,
    robust_list_head: u64,
    robust_list_len: u64,
    sigmask: u64,
    altstack: [u8; 24],
    comm: [u8; 16],
    init_slot: Option<usize>,
    alive: bool,
}

impl ThreadState {
    fn new(tid: u32, vcore_id: u32, vcore_cap: CapId, comm: [u8; 16], init_slot: Option<usize>) -> Self {
        let mut altstack = [0u8; 24];
        altstack[8..12].copy_from_slice(&SS_DISABLE.to_le_bytes());
        Self {
            tid,
            vcore_id,
            vcore_cap,
            clear_child_tid: 0,
            robust_list_head: 0,
            robust_list_len: 0,
            sigmask: 0,
            altstack,
            comm,
            init_slot,
            alive: true,
        }
    }
}

/// Per-guest emulated Linux process state (shared file descriptions, cwd, thread table, signals).
pub struct LinuxEmuState {
    pub pid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub umask: u32,
    pub cwd: String,
    exe_path: String,
    fds: Vec<Option<GuestFd>>,
    threads: Vec<ThreadState>,
    clone_slots_used: [bool; MAX_CLONE_SLOTS],
    next_tid: u32,
    sigactions: [[u8; 32]; 64],
    rlimits: [(u64, u64); 16],
    next_ephemeral_port: u16,
}

impl LinuxEmuState {
    pub fn new(pid: u32, exe_path: &str) -> Self {
        let mut fds: Vec<Option<GuestFd>> = (0..64).map(|_| None).collect();
        fds[0] = Some(GuestFd {
            file: Arc::new(Mutex::new(OpenFile {
                kind: OpenFileKind::Stdin {
                    buf: VecDeque::new(),
                },
                open_flags: O_RDONLY as u32,
            })),
            fd_flags: 0,
        });
        fds[1] = Some(GuestFd {
            file: Arc::new(Mutex::new(OpenFile {
                kind: OpenFileKind::Stdout,
                open_flags: O_WRONLY as u32,
            })),
            fd_flags: 0,
        });
        fds[2] = Some(GuestFd {
            file: Arc::new(Mutex::new(OpenFile {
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
        let mut comm = [0u8; 16];
        let base = normalized_exe.rsplit('/').next().unwrap_or("guest").as_bytes();
        let copy_n = base.len().min(15);
        comm[..copy_n].copy_from_slice(&base[..copy_n]);

        let mut rlimits = [(RLIM_INFINITY, RLIM_INFINITY); 16];
        rlimits[RLIMIT_STACK as usize] = (8 * 1024 * 1024, RLIM_INFINITY);
        rlimits[RLIMIT_CORE as usize] = (0, RLIM_INFINITY);
        rlimits[RLIMIT_NPROC as usize] = (64, 64);
        rlimits[RLIMIT_NOFILE as usize] = (MAX_GUEST_FDS as u64, MAX_GUEST_FDS as u64);
        rlimits[RLIMIT_MEMLOCK as usize] = (65536, 65536);
        rlimits[RLIMIT_AS as usize] = (RLIM_INFINITY, RLIM_INFINITY);

        let mut threads = Vec::with_capacity(4);
        threads.push(ThreadState::new(pid, 0, CapId::INVALID, comm, None));

        Self {
            pid,
            pgid: pid,
            sid: pid,
            umask: 0o022,
            cwd: String::from("/"),
            exe_path: normalized_exe,
            fds,
            threads,
            clone_slots_used: [false; MAX_CLONE_SLOTS],
            next_tid: pid.saturating_add(1),
            sigactions: [[0u8; 32]; 64],
            rlimits,
            next_ephemeral_port: 49152,
        }
    }

    fn thread_for_vcore(&self, vcore_id: u32) -> &ThreadState {
        self.threads
            .iter()
            .find(|t| t.alive && t.vcore_id == vcore_id)
            .unwrap_or(&self.threads[0])
    }

    fn thread_for_vcore_mut(&mut self, vcore_id: u32) -> &mut ThreadState {
        if let Some(idx) = self
            .threads
            .iter()
            .position(|t| t.alive && t.vcore_id == vcore_id)
        {
            &mut self.threads[idx]
        } else {
            &mut self.threads[0]
        }
    }

    fn alive_thread_count(&self) -> usize {
        self.threads.iter().filter(|t| t.alive).count()
    }

    fn alloc_clone_slot(&mut self) -> Option<usize> {
        for (idx, used) in self.clone_slots_used.iter_mut().enumerate() {
            if !*used {
                *used = true;
                return Some(idx);
            }
        }
        None
    }

    /// Stop and revoke all secondary guest VCores (called on `exit_group` / teardown).
    pub fn stop_secondary_vcores(&mut self, pending: &mut VecDeque<Cqe>) {
        for t in &mut self.threads {
            if t.vcore_cap != CapId::INVALID {
                let cap = t.vcore_cap;
                t.vcore_cap = CapId::INVALID;
                t.alive = false;
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_VCORE_STOP,
                        cap_or_grant: cap.raw(),
                        ..Sqe::default()
                    },
                    pending,
                );
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_CAP_REVOKE,
                        cap_or_grant: cap.raw(),
                        ..Sqe::default()
                    },
                    pending,
                );
            }
        }
    }

    fn alloc_fd(&mut self, min_fd: usize, entry: GuestFd) -> Result<i64, i64> {
        if min_fd >= MAX_GUEST_FDS {
            return Err(EMFILE);
        }
        for fd in min_fd..self.fds.len() {
            if self.fds[fd].is_none() {
                self.fds[fd] = Some(entry);
                return Ok(fd as i64);
            }
        }
        if self.fds.len() < MAX_GUEST_FDS {
            let target = min_fd.max(self.fds.len());
            if target < MAX_GUEST_FDS {
                self.fds.resize_with(target + 1, || None);
                self.fds[target] = Some(entry);
                return Ok(target as i64);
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

    fn get_file(&self, fd_num: i32) -> Result<Arc<Mutex<OpenFile>>, i64> {
        if fd_num < 0 || (fd_num as usize) >= self.fds.len() {
            return Err(EBADF);
        }
        self.fds[fd_num as usize]
            .as_ref()
            .map(|e| Arc::clone(&e.file))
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
            let f = file_rc.lock();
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
                let _ = fd.file.lock().flush();
            }
        }
        cairn::std::io::flush();
    }

    /// Candidate `(vcore_id, fallback_ret)` pairs when a concurrent sibling VCore
    /// (`overwriting_vcore_id`) overwrote the single-slot `SyscallTrapFrame` before an
    /// earlier CQE (`cqe_nr`) was consumed.
    pub fn overwritten_trap_candidates(
        &self,
        arch_id: u32,
        cqe_nr: u64,
        overwriting_vcore_id: u32,
    ) -> Vec<(u32, i64)> {
        let decoded = decode_syscall(arch_id, cqe_nr);
        let mut out = Vec::new();
        for t in self.threads.iter().rev() {
            if !t.alive || t.vcore_id == overwriting_vcore_id {
                continue;
            }
            let ret = match decoded {
                LinuxSyscall::RtSigprocmask
                | LinuxSyscall::RtSigaction
                | LinuxSyscall::SchedYield
                | LinuxSyscall::Madvise
                | LinuxSyscall::SetRobustList
                | LinuxSyscall::Prctl
                | LinuxSyscall::RiscvFlushIcache => 0,
                LinuxSyscall::Getpid => self.pid as i64,
                LinuxSyscall::Gettid => t.tid as i64,
                LinuxSyscall::Getppid => 1,
                LinuxSyscall::Getuid
                | LinuxSyscall::Geteuid
                | LinuxSyscall::Getgid
                | LinuxSyscall::Getegid => 0,
                _ => EINTR,
            };
            out.push((t.vcore_id, ret));
        }
        out
    }

    /// Dispatch a trapped Linux syscall from `frame` and return the kernel reply action.
    pub fn dispatch(
        &mut self,
        mem: &mut GuestMem,
        frame: &SyscallTrapFrame,
        pending: &mut VecDeque<Cqe>,
    ) -> SyscallAction {
        mem.set_active_vcores(self.alive_thread_count());
        let a = frame.args;
        let action = match decode_syscall(frame.arch_id, frame.nr) {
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
            LinuxSyscall::Open => SyscallAction::Resume(self.sys_openat(
                mem,
                frame.arch_id,
                AT_FDCWD,
                a[0],
                a[1],
                a[2],
            )),
            LinuxSyscall::Openat => SyscallAction::Resume(self.sys_openat(
                mem,
                frame.arch_id,
                a[0] as i32,
                a[1],
                a[2],
                a[3],
            )),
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
            LinuxSyscall::Statfs => {
                SyscallAction::Resume(self.sys_statfs(mem, a[0], a[1]))
            }
            LinuxSyscall::Fstatfs => {
                SyscallAction::Resume(self.sys_fstatfs(mem, a[0] as i32, a[1]))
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
            LinuxSyscall::Clone => {
                SyscallAction::Resume(self.sys_clone(mem, frame, pending))
            }
            LinuxSyscall::Clone3 => SyscallAction::Resume(ENOSYS),
            LinuxSyscall::Futex => {
                self.sys_futex(mem, frame, a[0], a[1], a[2], a[3], pending)
            }
            LinuxSyscall::SchedYield => {
                cairn::std::thread::yield_now();
                SyscallAction::Resume(0)
            }
            LinuxSyscall::SchedGetAffinity => {
                SyscallAction::Resume(self.sys_sched_getaffinity(mem, a[0] as i32, a[1] as usize, a[2]))
            }
            LinuxSyscall::SchedSetAffinity => SyscallAction::Resume(0),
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
            LinuxSyscall::Getpid => SyscallAction::Resume(self.pid as i64),
            LinuxSyscall::Gettid => {
                SyscallAction::Resume(self.thread_for_vcore(frame.child_vcore_id).tid as i64)
            }
            LinuxSyscall::Getppid => SyscallAction::Resume(1),
            LinuxSyscall::Getpgid => SyscallAction::Resume(self.sys_getpgid(a[0] as u32)),
            LinuxSyscall::Setpgid => {
                SyscallAction::Resume(self.sys_setpgid(a[0] as u32, a[1] as u32))
            }
            LinuxSyscall::Getpgrp => SyscallAction::Resume(self.pgid as i64),
            LinuxSyscall::Getsid => SyscallAction::Resume(self.sys_getsid(a[0] as u32)),
            LinuxSyscall::Setsid => {
                self.sid = self.pid;
                self.pgid = self.pid;
                SyscallAction::Resume(self.sid as i64)
            }
            LinuxSyscall::Umask => {
                let prev = self.umask;
                self.umask = (a[0] as u32) & 0o777;
                SyscallAction::Resume(prev as i64)
            }
            LinuxSyscall::Getuid
            | LinuxSyscall::Geteuid
            | LinuxSyscall::Getgid
            | LinuxSyscall::Getegid => SyscallAction::Resume(0),
            LinuxSyscall::Getresuid | LinuxSyscall::Getresgid => {
                SyscallAction::Resume(self.sys_getres_id(mem, a[0], a[1], a[2]))
            }
            LinuxSyscall::Uname => {
                SyscallAction::Resume(self.sys_uname(mem, frame.arch_id, a[0]))
            }
            LinuxSyscall::SetTidAddress => {
                let t = self.thread_for_vcore_mut(frame.child_vcore_id);
                t.clear_child_tid = a[0];
                SyscallAction::Resume(t.tid as i64)
            }
            LinuxSyscall::SetRobustList => {
                SyscallAction::Resume(self.sys_set_robust_list(frame.child_vcore_id, a[0], a[1]))
            }
            LinuxSyscall::GetRobustList => SyscallAction::Resume(
                self.sys_get_robust_list(mem, frame.child_vcore_id, a[0] as u32, a[1], a[2]),
            ),
            LinuxSyscall::RtSigaction => {
                SyscallAction::Resume(self.sys_rt_sigaction(mem, a[0], a[1], a[2], a[3]))
            }
            LinuxSyscall::RtSigprocmask => SyscallAction::Resume(
                self.sys_rt_sigprocmask(mem, frame.child_vcore_id, a[0], a[1], a[2], a[3]),
            ),
            LinuxSyscall::Sigaltstack => {
                SyscallAction::Resume(self.sys_sigaltstack(mem, frame.child_vcore_id, a[0], a[1]))
            }
            LinuxSyscall::Tgkill => self.sys_signal_send(a[0] as i32, Some(a[1] as i32), a[2]),
            LinuxSyscall::Tkill => self.sys_signal_send(self.pid as i32, Some(a[0] as i32), a[1]),
            LinuxSyscall::Kill => self.sys_signal_send(a[0] as i32, None, a[1]),
            LinuxSyscall::ClockGettime => {
                SyscallAction::Resume(self.sys_clock_gettime(mem, a[0], a[1]))
            }
            LinuxSyscall::ClockGetres => {
                SyscallAction::Resume(self.sys_clock_getres(mem, a[0], a[1]))
            }
            LinuxSyscall::ClockNanosleep => {
                SyscallAction::Resume(self.sys_clock_nanosleep(mem, a[0], a[1], a[2], a[3]))
            }
            LinuxSyscall::Gettimeofday => {
                SyscallAction::Resume(self.sys_gettimeofday(mem, a[0], a[1]))
            }
            LinuxSyscall::Nanosleep => {
                SyscallAction::Resume(self.sys_nanosleep(mem, a[0], a[1]))
            }
            LinuxSyscall::Getrandom => {
                SyscallAction::Resume(self.sys_getrandom(mem, a[0], a[1] as usize))
            }
            LinuxSyscall::Prlimit64 => {
                SyscallAction::Resume(self.sys_prlimit64(mem, a[0] as u32, a[1], a[2], a[3]))
            }
            LinuxSyscall::Getrlimit => {
                SyscallAction::Resume(self.sys_prlimit64(mem, 0, a[0], 0, a[1]))
            }
            LinuxSyscall::Setrlimit => {
                SyscallAction::Resume(self.sys_prlimit64(mem, 0, a[0], a[1], 0))
            }
            LinuxSyscall::Prctl => SyscallAction::Resume(self.sys_prctl(
                mem,
                frame.child_vcore_id,
                a[0],
                a[1],
                a[2],
                a[3],
                a[4],
            )),
            LinuxSyscall::Sysinfo => SyscallAction::Resume(self.sys_sysinfo(mem, a[0])),
            LinuxSyscall::Access => {
                SyscallAction::Resume(self.sys_faccessat(mem, AT_FDCWD, a[0]))
            }
            LinuxSyscall::Faccessat | LinuxSyscall::Faccessat2 => {
                SyscallAction::Resume(self.sys_faccessat(mem, a[0] as i32, a[1]))
            }
            LinuxSyscall::ArchPrctl => self.sys_arch_prctl(mem, frame, a[0], a[1]),
            LinuxSyscall::Exit => self.sys_exit(mem, frame.child_vcore_id, (a[0] & 0xFF) as i32),
            LinuxSyscall::ExitGroup => {
                self.flush_all();
                self.stop_secondary_vcores(pending);
                SyscallAction::Terminate((a[0] & 0xFF) as i32)
            }
            LinuxSyscall::Unknown(_) => SyscallAction::Resume(ENOSYS),
        };
        mem.drain_deferred_cqes(pending);
        action
    }

    // -----------------------------------------------------------------------
    // Memory mapping, threading (`clone`/`exit`) & kernel-backed `futex`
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
        let fixed_mode = if (flags & MAP_FIXED_NOREPLACE) != 0 {
            MapFixedMode::FixedNoReplace
        } else if (flags & MAP_FIXED) != 0 {
            MapFixedMode::Fixed
        } else {
            MapFixedMode::None
        };
        let anon = (flags & MAP_ANONYMOUS) != 0;
        if anon {
            return match mem.mmap_anon(addr, len, prot, fixed_mode, pending) {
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
        let f = file_rc.lock();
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
        match mem.mmap_with_data(addr, len, prot, fixed_mode, slice, pending) {
            Ok(va) => va as i64,
            Err(e) => e,
        }
    }

    fn sys_clone(
        &mut self,
        mem: &mut GuestMem,
        frame: &SyscallTrapFrame,
        pending: &mut VecDeque<Cqe>,
    ) -> i64 {
        let (flags, newsp, ptid, tls, ctid) = decode_clone_args(frame.arch_id, &frame.args);
        if (flags & (CLONE_THREAD | CLONE_VM)) != (CLONE_THREAD | CLONE_VM) {
            return ENOSYS;
        }
        if newsp < cairn_abi::PAGE_SIZE as u64 {
            return EINVAL;
        }
        let Some(slot_idx) = self.alloc_clone_slot() else {
            return EAGAIN;
        };
        let (trampoline_va, data_va) = match mem.ensure_clone_trampoline(frame.arch_id, pending) {
            Ok(pair) => pair,
            Err(e) => {
                self.clone_slots_used[slot_idx] = false;
                return e;
            }
        };

        let child_tid = self.next_tid;
        self.next_tid = self.next_tid.saturating_add(1);

        // Write `CLONE_PARENT_SETTID` / `CLONE_CHILD_SETTID` before launching the VCore.
        if (flags & CLONE_PARENT_SETTID) != 0 && ptid != 0 {
            if mem.write_guest_u32(ptid, child_tid).is_err() {
                self.clone_slots_used[slot_idx] = false;
                return EFAULT;
            }
        }
        if (flags & CLONE_CHILD_SETTID) != 0 && ctid != 0 {
            if mem.write_guest_u32(ctid, child_tid).is_err() {
                self.clone_slots_used[slot_idx] = false;
                return EFAULT;
            }
        }

        // Populate `ThreadInitBlock` in `CLONE_DATA_VA + slot_idx * CLONE_SLOT_STRIDE`:
        //   +0 : entry_pc (instruction right after syscall)
        //   +8 : child_sp (`newsp`)
        //  +16 : tls_base (`tls` if CLONE_SETTLS, else inherited `frame.tls_base`)
        //  +24 : saved `r9` (`frame.args[5]`, used by x86_64 musl `__clone`)
        let init_block_va = data_va + (slot_idx as u64) * CLONE_SLOT_STRIDE;
        let child_tls = if (flags & CLONE_SETTLS) != 0 {
            tls
        } else {
            frame.tls_base
        };
        let mut init_buf = [0u8; 32];
        init_buf[0..8].copy_from_slice(&frame.pc.to_le_bytes());
        init_buf[8..16].copy_from_slice(&newsp.to_le_bytes());
        init_buf[16..24].copy_from_slice(&child_tls.to_le_bytes());
        init_buf[24..32].copy_from_slice(&frame.args[5].to_le_bytes());
        if mem.write_guest(init_block_va, &init_buf).is_err() {
            self.clone_slots_used[slot_idx] = false;
            return EFAULT;
        }

        // Spawn a new VCore inside the child domain sharing the exact same `GuestMem` VSpace.
        let vcore_cqe = submit_sys_sqe(
            Sqe {
                opcode: opcode::OP_VCORE_CREATE,
                cap_or_grant: mem.child_cap.raw(),
                args: [trampoline_va, newsp, init_block_va, 0],
                ..Sqe::default()
            },
            pending,
        );
        let (vcore_cap, vcore_id) = match vcore_cqe {
            Ok(cqe) if cqe.result >= 0 => (CapId(cqe.result as u32), cqe.aux32),
            _ => {
                self.clone_slots_used[slot_idx] = false;
                return ENOMEM;
            }
        };

        let parent = self.thread_for_vcore(frame.child_vcore_id);
        let parent_comm = parent.comm;
        let parent_sigmask = parent.sigmask;

        let mut child_state =
            ThreadState::new(child_tid, vcore_id, vcore_cap, parent_comm, Some(slot_idx));
        child_state.sigmask = parent_sigmask;
        if (flags & CLONE_CHILD_CLEARTID) != 0 {
            child_state.clear_child_tid = ctid;
        }
        // Drop any exited secondary thread records so reused `vcore_id` slots never shadow live entries.
        self.threads.retain(|t| t.alive || t.vcore_id == 0);
        self.threads.push(child_state);

        child_tid as i64
    }

    fn sys_exit(&mut self, mem: &mut GuestMem, vcore_id: u32, status: i32) -> SyscallAction {
        let Some(idx) = self
            .threads
            .iter()
            .position(|t| t.alive && t.vcore_id == vcore_id)
        else {
            if vcore_id > 0 {
                return SyscallAction::Resume(0);
            }
            self.flush_all();
            return SyscallAction::Terminate(status);
        };
        let (clear_tid_va, vcore_cap, init_slot) = {
            let t = &mut self.threads[idx];
            t.alive = false;
            let clear_va = t.clear_child_tid;
            t.clear_child_tid = 0;
            let cap = t.vcore_cap;
            t.vcore_cap = CapId::INVALID;
            let slot = t.init_slot.take();
            (clear_va, cap, slot)
        };
        if vcore_id > 0 {
            self.threads.remove(idx);
        }
        if let Some(slot) = init_slot {
            if slot < self.clone_slots_used.len() {
                self.clone_slots_used[slot] = false;
            }
        }

        // Handle `CLONE_CHILD_CLEARTID` / `set_tid_address`: atomically zero `*clear_child_tid`
        // (enforcing child RW permissions) and wake any `pthread_join` futex waiter via kernel `OP_FUTEX(WAKE, 1)`.
        let mut wake_futex_host_va = None;
        if clear_tid_va != 0 {
            if let Some(atom) = mem.guest_atomic_u32_rw(clear_tid_va) {
                atom.store(0, Ordering::Release);
                wake_futex_host_va = mem.translate_to_host_va_rw(clear_tid_va);
            }
        }

        if self.alive_thread_count() == 0 || vcore_id == 0 {
            self.flush_all();
            return SyscallAction::Terminate(status);
        }

        SyscallAction::ExitThread {
            vcore_cap,
            wake_futex_host_va,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sys_futex(
        &self,
        mem: &mut GuestMem,
        frame: &SyscallTrapFrame,
        uaddr: u64,
        futex_op: u64,
        val: u64,
        timeout_va: u64,
        pending: &mut VecDeque<Cqe>,
    ) -> SyscallAction {
        if (uaddr & 3) != 0 {
            return SyscallAction::Resume(EINVAL);
        }
        let Some(host_va) = mem.translate_to_host_va(uaddr) else {
            return SyscallAction::Resume(EFAULT);
        };
        let cmd = futex_op & FUTEX_CMD_MASK;
        match cmd {
            FUTEX_WAIT | FUTEX_WAIT_BITSET => {
                let Some(atom) = mem.guest_atomic_u32(uaddr) else {
                    return SyscallAction::Resume(EFAULT);
                };
                if atom.load(Ordering::Acquire) != val as u32 {
                    return SyscallAction::Resume(EAGAIN);
                }
                let timeout_ns = if timeout_va != 0 {
                    let mut ts = [0u8; 16];
                    if mem.read_guest(timeout_va, &mut ts).is_err() {
                        return SyscallAction::Resume(EFAULT);
                    }
                    let secs = i64::from_le_bytes(ts[0..8].try_into().unwrap());
                    let nsecs = i64::from_le_bytes(ts[8..16].try_into().unwrap());
                    if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
                        return SyscallAction::Resume(EINVAL);
                    }
                    let req_ns = (secs as u64)
                        .saturating_mul(1_000_000_000)
                        .saturating_add(nsecs as u64);
                    if cmd == FUTEX_WAIT_BITSET {
                        let now_ns = if (futex_op & FUTEX_CLOCK_REALTIME) != 0 {
                            current_realtime_ns()
                        } else {
                            cairn::std::time::now_ns()
                        };
                        if req_ns <= now_ns {
                            return SyscallAction::Resume(ETIMEDOUT);
                        }
                        Some(req_ns - now_ns)
                    } else {
                        Some(req_ns)
                    }
                } else {
                    None
                };

                SyscallAction::FutexWait {
                    uaddr,
                    host_va,
                    expected: val as u32,
                    timeout_ns,
                    vcore_id: frame.child_vcore_id,
                    alive_threads: self.alive_thread_count(),
                }
            }
            FUTEX_WAKE | FUTEX_WAKE_BITSET => {
                let count = (val as u32).min(i32::MAX as u32);
                let woken = match submit_sys_sqe(sqe_futex_wake(host_va, count, 0), pending) {
                    Ok(cqe) if cqe.result >= 0 => cqe.result,
                    _ => 0,
                };
                SyscallAction::Resume(woken)
            }
            _ => SyscallAction::Resume(ENOSYS),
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
        let mut f = file_rc.lock();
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
                let mut p = pw.pipe.lock();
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
                let Some(end) = pos.checked_add(data.len()) else {
                    return EFBIG;
                };
                if end > MAX_GUEST_FILE_SIZE {
                    return EFBIG;
                }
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

    fn sys_write(&mut self, mem: &mut GuestMem, fd_num: i32, buf_va: u64, count: usize) -> i64 {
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

    fn sys_writev(&mut self, mem: &mut GuestMem, fd_num: i32, iov_va: u64, iovcnt: usize) -> i64 {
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
            if (rc as u64) < len {
                break;
            }
        }
        total
    }

    fn sys_read(&mut self, mem: &mut GuestMem, fd_num: i32, buf_va: u64, count: usize) -> i64 {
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
            let mut f = file_rc.lock();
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
                    let mut p = pr.pipe.lock();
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

    fn sys_readv(&mut self, mem: &mut GuestMem, fd_num: i32, iov_va: u64, iovcnt: usize) -> i64 {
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
        mem: &mut GuestMem,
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
        let f = file_rc.lock();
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
        mem: &mut GuestMem,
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
        let mut f = file_rc.lock();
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
        let Some(end) = off.checked_add(capped) else {
            return EFBIG;
        };
        if end > MAX_GUEST_FILE_SIZE {
            return EFBIG;
        }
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
        if (length as u64) > MAX_GUEST_FILE_SIZE as u64 {
            return EFBIG;
        }
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.lock();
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

    fn sys_pipe2(&mut self, mem: &mut GuestMem, pipefd_va: u64, flags: u64) -> i64 {
        let allowed = O_CLOEXEC | O_NONBLOCK;
        if (flags & !allowed) != 0 {
            return EINVAL;
        }
        let shared = Arc::new(Mutex::new(PipeBuf {
            buf: VecDeque::new(),
            cap: PIPE_CAPACITY,
            readers: 1,
            writers: 1,
        }));
        let fd_flags = if (flags & O_CLOEXEC) != 0 { 1 } else { 0 };
        let nonblock = (flags & O_NONBLOCK) as u32;

        let rd_entry = GuestFd {
            file: Arc::new(Mutex::new(OpenFile {
                kind: OpenFileKind::PipeRead(PipeReadEnd {
                    pipe: Arc::clone(&shared),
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
            file: Arc::new(Mutex::new(OpenFile {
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
        let mut f = file_rc.lock();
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
                let p = pr.pipe.lock();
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
                let p = pw.pipe.lock();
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
                                    rc.lock().kind,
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

    fn sys_poll(&mut self, mem: &mut GuestMem, fds_va: u64, nfds: usize, timeout_ms: i32) -> i64 {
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

    fn sys_ppoll(&mut self, mem: &mut GuestMem, fds_va: u64, nfds: usize, ts_va: u64) -> i64 {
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
        mem: &mut GuestMem,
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
        mem: &mut GuestMem,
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
            file: Arc::new(Mutex::new(OpenFile {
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

    fn sys_bind(&mut self, mem: &mut GuestMem, sockfd: i32, addr_va: u64, addrlen: u32) -> i64 {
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
        let mut f = file_rc.lock();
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
        let mut f = file_rc.lock();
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
        mem: &mut GuestMem,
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
            let mut f = file_rc.lock();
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
                file: Arc::new(Mutex::new(OpenFile {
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

    fn sys_connect(&mut self, mem: &mut GuestMem, sockfd: i32, addr_va: u64, addrlen: u32) -> i64 {
        let (ip, port) = match read_guest_sockaddr_in(mem, addr_va, addrlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.lock();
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
        mem: &mut GuestMem,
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
        let mut f = file_rc.lock();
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
        mem: &mut GuestMem,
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
            let mut f = file_rc.lock();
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
        mem: &mut GuestMem,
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
        let mut f = file_rc.lock();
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
        mem: &mut GuestMem,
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
        let f = file_rc.lock();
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
        mem: &mut GuestMem,
        sockfd: i32,
        addr_va: u64,
        addrlen_va: u64,
        peer: bool,
    ) -> i64 {
        let file_rc = match self.get_file(sockfd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let f = file_rc.lock();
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
        let mut f = file_rc.lock();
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
                file: Arc::new(Mutex::new(OpenFile {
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
        mem: &mut GuestMem,
        arch_id: u32,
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
        let _no_follow = (flags & o_nofollow_flag(arch_id)) != 0;

        if full_path == "/dev/null" {
            return match self.alloc_fd(
                3,
                GuestFd {
                    file: Arc::new(Mutex::new(OpenFile {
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
                    file: Arc::new(Mutex::new(OpenFile {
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
        let want_dir = (flags & o_directory_flag(arch_id)) != 0;

        let (mut is_store, mut target_name) = if let Some(rest) = full_path.strip_prefix("/store/") {
            (true, String::from(rest))
        } else {
            (false, full_path.clone())
        };

        // Handle directory opens cleanly via fast metadata check (with `/ext4` sysroot fallback).
        if !is_store {
            let mut dir_candidate = full_path.clone();
            let mut is_dir = if full_path == "/" {
                true
            } else {
                cairn::std::fs::metadata(&full_path)
                    .map(|m| m.is_dir)
                    .unwrap_or(false)
            };
            if !is_dir && can_try_ext4_sysroot(&full_path) {
                let ext4_alt = format!("/ext4{full_path}");
                if cairn::std::fs::metadata(&ext4_alt)
                    .map(|m| m.is_dir)
                    .unwrap_or(false)
                {
                    is_dir = true;
                    dir_candidate = ext4_alt;
                }
            }
            if is_dir {
                if writable || creat || trunc {
                    return EISDIR;
                }
                return self.open_directory(dir_candidate, flags);
            }
            if want_dir {
                let exists_file = cairn::std::fs::exists(&full_path)
                    || (can_try_ext4_sysroot(&full_path)
                        && cairn::std::fs::exists(&format!("/ext4{full_path}")));
                return if exists_file { ENOTDIR } else { ENOENT };
            }
        } else if want_dir {
            return ENOTDIR;
        }

        let mut existing = if is_store {
            cairn::std::store::get(&target_name).ok()
        } else {
            cairn::std::fs::read(&target_name).ok()
        };

        // For read-only opens (e.g. `ld-linux.so` opening `/lib/libc.so.6` or `/etc/ld.so.cache`),
        // transparently resolve against `/ext4<path>` and `cairn-store` (`linux.lib.<basename>`).
        if existing.is_none() && !writable && !creat && !is_store {
            if let Some((buf, resolved_store, resolved_name)) = resolve_sysroot_read_file(&full_path)
            {
                existing = Some(buf);
                is_store = resolved_store;
                target_name = resolved_name;
            }
        }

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
                file: Arc::new(Mutex::new(open_file)),
                fd_flags,
            },
        ) {
            Ok(fd) => fd,
            Err(e) => e,
        }
    }

    fn sys_getdents64(&self, mem: &mut GuestMem, fd_num: i32, dirp_va: u64, count: usize) -> i64 {
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.lock();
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

    fn sys_chdir(&mut self, mem: &mut GuestMem, path_va: u64) -> i64 {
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
        let f = file_rc.lock();
        let OpenFileKind::Dir { path, .. } = &f.kind else {
            return ENOTDIR;
        };
        self.cwd = path.clone();
        0
    }

    fn sys_mkdirat(&self, mem: &mut GuestMem, dirfd: i32, path_va: u64, _mode: u64) -> i64 {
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

    fn sys_unlinkat(&self, mem: &mut GuestMem, dirfd: i32, path_va: u64, flags: u64) -> i64 {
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
        mem: &mut GuestMem,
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
        mem: &mut GuestMem,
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
        if Arc::strong_count(&entry.file) == 1 {
            let _ = entry.file.lock().flush();
        }
        0
    }

    fn sys_lseek(&mut self, fd_num: i32, offset: i64, whence: u64) -> i64 {
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut f = file_rc.lock();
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
        let f = file_rc.lock();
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
        if let Ok(meta) = cairn::std::fs::metadata(full_path) {
            return if meta.is_dir {
                Ok((201, S_IFDIR | 0o755, 2, meta.size as i64))
            } else {
                Ok((200, S_IFREG | 0o644, 1, meta.size as i64))
            };
        }
        if let Some(info) = resolve_sysroot_stat(full_path) {
            return Ok(info);
        }
        Err(ENOENT)
    }

    fn sys_fstat(&self, mem: &mut GuestMem, arch_id: u32, fd_num: i32, stat_va: u64) -> i64 {
        let (ino, mode, nlink, size) = match self.stat_fd_info(fd_num) {
            Ok(v) => v,
            Err(e) => return e,
        };
        write_linux_stat(mem, arch_id, stat_va, ino, mode, nlink, size)
    }

    fn sys_newfstatat(
        &self,
        mem: &mut GuestMem,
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
        mem: &mut GuestMem,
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

    fn sys_faccessat(&self, mem: &mut GuestMem, dirfd: i32, path_va: u64) -> i64 {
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
        } else if cairn::std::fs::exists(&full_path) {
            true
        } else {
            resolve_sysroot_stat(&full_path).is_some()
        };
        if exists { 0 } else { ENOENT }
    }

    // -----------------------------------------------------------------------
    // Descriptor duplication (`dup`/`dup2`/`dup3`/`fcntl`) & ioctl
    // -----------------------------------------------------------------------

    fn sys_ioctl(&self, mem: &mut GuestMem, fd_num: i32, req: u64, arg: u64) -> i64 {
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let f = file_rc.lock();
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
                // Return standard cooked-mode Linux `struct __kernel_termios` (36 bytes):
                // c_iflag (u32) = ICRNL (0x0100) | IXON (0x0400) = 0x0500
                // c_oflag (u32) = OPOST (0x0001) | ONLCR (0x0004) = 0x0005
                // c_cflag (u32) = B38400 (0x000F) | CS8 (0x0030) | CREAD (0x0080) = 0x00BF
                // c_lflag (u32) = ISIG (0x0001) | ICANON (0x0002) | ECHO (0x0008) | ECHOE (0x0010) | ECHOK (0x0020) = 0x003B
                // c_line  (u8)  + c_cc[19] (19 bytes) = 36 bytes total on x86_64/aarch64/riscv64.
                let mut termios = [0u8; 36];
                termios[0..4].copy_from_slice(&0x0500u32.to_le_bytes());
                termios[4..8].copy_from_slice(&0x0005u32.to_le_bytes());
                termios[8..12].copy_from_slice(&0x00BFu32.to_le_bytes());
                termios[12..16].copy_from_slice(&0x003Bu32.to_le_bytes());
                if mem.write_guest(arg, &termios).is_err() {
                    return EFAULT;
                }
                0
            }
            TCGETS2 => {
                // Return Linux `struct termios2` (44 bytes = 36-byte __kernel_termios + c_ispeed + c_ospeed).
                let mut termios2 = [0u8; 44];
                termios2[0..4].copy_from_slice(&0x0500u32.to_le_bytes());
                termios2[4..8].copy_from_slice(&0x0005u32.to_le_bytes());
                termios2[8..12].copy_from_slice(&0x00BFu32.to_le_bytes());
                termios2[12..16].copy_from_slice(&0x003Bu32.to_le_bytes());
                termios2[36..40].copy_from_slice(&38400u32.to_le_bytes());
                termios2[40..44].copy_from_slice(&38400u32.to_le_bytes());
                if mem.write_guest(arg, &termios2).is_err() {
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
                    file: Arc::clone(&existing.file),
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
                Some(fd) => fd.file.lock().open_flags as i64,
                None => EBADF,
            },
            F_SETFL => match self.fds[fd_num as usize].as_ref() {
                Some(fd) => {
                    fd.file.lock().open_flags = arg as u32;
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
                if dst < 0 || (dst as usize) >= MAX_GUEST_FDS {
                    return EBADF;
                }
                if dst == oldfd {
                    return if is_dup3 { EINVAL } else { dst as i64 };
                }
                if (dst as usize) >= self.fds.len() {
                    self.fds.resize_with((dst as usize) + 1, || None);
                }
                if let Some(prev) = self.fds[dst as usize].take() {
                    if Arc::strong_count(&prev.file) == 1 {
                        let _ = prev.file.lock().flush();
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

    fn sys_getcwd(&self, mem: &mut GuestMem, buf_va: u64, size: usize) -> i64 {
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
        needed as i64
    }

    fn sys_uname(&self, mem: &mut GuestMem, arch_id: u32, buf_va: u64) -> i64 {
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

    fn sys_clock_gettime(&self, mem: &mut GuestMem, clk_id: u64, tp_va: u64) -> i64 {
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

    fn sys_nanosleep(&self, mem: &mut GuestMem, req_va: u64, rem_va: u64) -> i64 {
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

    fn sys_getrandom(&mut self, mem: &mut GuestMem, buf_va: u64, len: usize) -> i64 {
        let capped = len.min(MAX_IO_CHUNK);
        let mut buf = vec![0u8; capped];
        cairn::std::random::fill_bytes(&mut buf);
        if mem.write_guest(buf_va, &buf).is_err() {
            return EFAULT;
        }
        capped as i64
    }

    fn sys_prlimit64(
        &mut self,
        mem: &mut GuestMem,
        pid: u32,
        resource: u64,
        new_rlim_va: u64,
        old_rlim_va: u64,
    ) -> i64 {
        if pid != 0 && pid != self.pid {
            return ESRCH;
        }
        let idx = resource as usize;
        if idx >= self.rlimits.len() {
            return EINVAL;
        }
        if old_rlim_va != 0 {
            let (cur, max) = self.rlimits[idx];
            let mut buf = [0u8; 16];
            buf[0..8].copy_from_slice(&cur.to_le_bytes());
            buf[8..16].copy_from_slice(&max.to_le_bytes());
            if mem.write_guest(old_rlim_va, &buf).is_err() {
                return EFAULT;
            }
        }
        if new_rlim_va != 0 {
            let mut buf = [0u8; 16];
            if mem.read_guest(new_rlim_va, &mut buf).is_err() {
                return EFAULT;
            }
            let new_cur = u64::from_le_bytes(buf[0..8].try_into().unwrap());
            let new_max = u64::from_le_bytes(buf[8..16].try_into().unwrap());
            if new_cur > new_max {
                return EINVAL;
            }
            if resource == RLIMIT_NOFILE {
                let cap = MAX_GUEST_FDS as u64;
                self.rlimits[idx] = (new_cur.min(cap), new_max.min(cap));
            } else {
                self.rlimits[idx] = (new_cur, new_max);
            }
        }
        0
    }

    #[allow(clippy::too_many_arguments)]
    fn sys_prctl(
        &mut self,
        mem: &mut GuestMem,
        vcore_id: u32,
        option: u64,
        arg2: u64,
        _arg3: u64,
        _arg4: u64,
        _arg5: u64,
    ) -> i64 {
        match option {
            PR_SET_NAME => {
                let mut raw = [0u8; 16];
                if mem.read_guest(arg2, &mut raw).is_err() {
                    // Fall back to C-string read if the name is near a page boundary.
                    let Ok(s) = mem.read_guest_cstr(arg2, 16) else {
                        return EFAULT;
                    };
                    let b = s.as_bytes();
                    let n = b.len().min(15);
                    raw[..n].copy_from_slice(&b[..n]);
                }
                raw[15] = 0;
                self.thread_for_vcore_mut(vcore_id).comm = raw;
                0
            }
            PR_GET_NAME => {
                let comm = self.thread_for_vcore(vcore_id).comm;
                if mem.write_guest(arg2, &comm).is_err() {
                    return EFAULT;
                }
                0
            }
            PR_SET_VMA | PR_SET_DUMPABLE | PR_SET_PDEATHSIG | PR_SET_NO_NEW_PRIVS => 0,
            PR_GET_DUMPABLE => 1,
            PR_GET_NO_NEW_PRIVS | PR_CAPBSET_READ => 0,
            PR_GET_PDEATHSIG => {
                if mem.write_guest_u32(arg2, 0).is_err() {
                    return EFAULT;
                }
                0
            }
            _ => EINVAL,
        }
    }

    fn sys_set_robust_list(&mut self, vcore_id: u32, head: u64, len: u64) -> i64 {
        if len != 24 {
            return EINVAL;
        }
        let t = self.thread_for_vcore_mut(vcore_id);
        t.robust_list_head = head;
        t.robust_list_len = len;
        0
    }

    fn sys_get_robust_list(
        &self,
        mem: &mut GuestMem,
        vcore_id: u32,
        pid: u32,
        head_ptr_va: u64,
        len_ptr_va: u64,
    ) -> i64 {
        let t = if pid == 0 {
            self.thread_for_vcore(vcore_id)
        } else if let Some(found) = self.threads.iter().find(|t| t.tid == pid && t.alive) {
            found
        } else {
            return ESRCH;
        };
        if mem.write_guest_u64(head_ptr_va, t.robust_list_head).is_err()
            || mem.write_guest_u64(len_ptr_va, t.robust_list_len).is_err()
        {
            return EFAULT;
        }
        0
    }

    fn sys_getpgid(&self, pid: u32) -> i64 {
        if pid == 0 || pid == self.pid {
            self.pgid as i64
        } else {
            ESRCH
        }
    }

    fn sys_setpgid(&mut self, pid: u32, pgid: u32) -> i64 {
        if pid != 0 && pid != self.pid {
            return ESRCH;
        }
        self.pgid = if pgid == 0 { self.pid } else { pgid };
        0
    }

    fn sys_getsid(&self, pid: u32) -> i64 {
        if pid == 0 || pid == self.pid {
            self.sid as i64
        } else {
            ESRCH
        }
    }

    fn sys_getres_id(&self, mem: &mut GuestMem, r_va: u64, e_va: u64, s_va: u64) -> i64 {
        if (r_va != 0 && mem.write_guest_u32(r_va, 0).is_err())
            || (e_va != 0 && mem.write_guest_u32(e_va, 0).is_err())
            || (s_va != 0 && mem.write_guest_u32(s_va, 0).is_err())
        {
            return EFAULT;
        }
        0
    }

    fn sys_rt_sigaction(
        &mut self,
        mem: &mut GuestMem,
        signum: u64,
        act_va: u64,
        oldact_va: u64,
        sigsetsize: u64,
    ) -> i64 {
        if signum == 0 || signum > 64 || sigsetsize != 8 {
            return EINVAL;
        }
        let idx = (signum - 1) as usize;
        if oldact_va != 0 && mem.write_guest(oldact_va, &self.sigactions[idx]).is_err() {
            return EFAULT;
        }
        if act_va != 0 {
            if signum == SIGKILL || signum == SIGSTOP {
                return EINVAL;
            }
            let mut raw = [0u8; 32];
            if mem.read_guest(act_va, &mut raw).is_err() {
                return EFAULT;
            }
            self.sigactions[idx] = raw;
        }
        0
    }

    fn sys_rt_sigprocmask(
        &mut self,
        mem: &mut GuestMem,
        vcore_id: u32,
        how: u64,
        set_va: u64,
        oldset_va: u64,
        sigsetsize: u64,
    ) -> i64 {
        if sigsetsize != 8 {
            return EINVAL;
        }
        let cur_mask = self.thread_for_vcore(vcore_id).sigmask;
        if oldset_va != 0 && mem.write_guest_u64(oldset_va, cur_mask).is_err() {
            return EFAULT;
        }
        if set_va != 0 {
            let Ok(new_bits) = mem.read_guest_u64(set_va) else {
                return EFAULT;
            };
            let unblockable = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));
            let next = match how {
                SIG_BLOCK => cur_mask | (new_bits & !unblockable),
                SIG_UNBLOCK => cur_mask & !new_bits,
                SIG_SETMASK => new_bits & !unblockable,
                _ => return EINVAL,
            };
            self.thread_for_vcore_mut(vcore_id).sigmask = next;
        }
        0
    }

    fn sys_sigaltstack(
        &mut self,
        mem: &mut GuestMem,
        vcore_id: u32,
        ss_va: u64,
        old_ss_va: u64,
    ) -> i64 {
        if old_ss_va != 0 {
            let cur = self.thread_for_vcore(vcore_id).altstack;
            if mem.write_guest(old_ss_va, &cur).is_err() {
                return EFAULT;
            }
        }
        if ss_va != 0 {
            let mut raw = [0u8; 24];
            if mem.read_guest(ss_va, &mut raw).is_err() {
                return EFAULT;
            }
            let ss_flags = i32::from_le_bytes(raw[8..12].try_into().unwrap());
            if (ss_flags & !SS_DISABLE) != 0 {
                return EINVAL;
            }
            self.thread_for_vcore_mut(vcore_id).altstack = raw;
        }
        0
    }

    fn sys_signal_send(&mut self, tgid: i32, tid: Option<i32>, sig: u64) -> SyscallAction {
        if sig > 64 {
            return SyscallAction::Resume(EINVAL);
        }
        let target_pid = self.pid as i32;
        if tgid > 0 && tgid != target_pid {
            return SyscallAction::Resume(ESRCH);
        }
        if let Some(t) = tid {
            if t <= 0 || !self.threads.iter().any(|th| th.tid == t as u32 && th.alive) {
                return SyscallAction::Resume(ESRCH);
            }
        }
        if sig == 0 {
            return SyscallAction::Resume(0);
        }
        if sig == SIGABRT || sig == SIGKILL || sig == SIGTERM {
            self.flush_all();
            return SyscallAction::Terminate((128 + sig) as i32);
        }
        SyscallAction::Resume(0)
    }

    fn sys_sched_getaffinity(
        &self,
        mem: &mut GuestMem,
        pid: i32,
        cpusetsize: usize,
        mask_va: u64,
    ) -> i64 {
        if pid < 0 {
            return EINVAL;
        }
        if pid != 0 && !self.threads.iter().any(|t| t.tid == pid as u32 && t.alive) {
            return ESRCH;
        }
        if cpusetsize < 8 {
            return EINVAL;
        }
        let n_cpus = cairn::std::thread::available_parallelism().clamp(1, 64);
        let mask: u64 = if n_cpus >= 64 {
            u64::MAX
        } else {
            (1u64 << n_cpus) - 1
        };
        let clear_len = cpusetsize.min(128);
        let mut buf = vec![0u8; clear_len];
        buf[0..8].copy_from_slice(&mask.to_le_bytes());
        if mem.write_guest(mask_va, &buf).is_err() {
            return EFAULT;
        }
        8
    }

    fn sys_clock_getres(&self, mem: &mut GuestMem, clk_id: u64, res_va: u64) -> i64 {
        match clk_id {
            CLOCK_REALTIME
            | CLOCK_REALTIME_COARSE
            | CLOCK_MONOTONIC
            | CLOCK_MONOTONIC_RAW
            | CLOCK_MONOTONIC_COARSE
            | CLOCK_BOOTTIME
            | CLOCK_PROCESS_CPUTIME_ID
            | CLOCK_THREAD_CPUTIME_ID => {}
            _ => return EINVAL,
        }
        if res_va != 0 {
            let mut ts = [0u8; 16];
            ts[8..16].copy_from_slice(&1i64.to_le_bytes());
            if mem.write_guest(res_va, &ts).is_err() {
                return EFAULT;
            }
        }
        0
    }

    fn sys_clock_nanosleep(
        &self,
        mem: &mut GuestMem,
        clk_id: u64,
        flags: u64,
        req_va: u64,
        rem_va: u64,
    ) -> i64 {
        match clk_id {
            CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME => {}
            _ => return EINVAL,
        }
        let mut ts = [0u8; 16];
        if mem.read_guest(req_va, &mut ts).is_err() {
            return EFAULT;
        }
        let secs = i64::from_le_bytes(ts[0..8].try_into().unwrap());
        let nsecs = i64::from_le_bytes(ts[8..16].try_into().unwrap());
        if secs < 0 || !(0..1_000_000_000).contains(&nsecs) {
            return EINVAL;
        }
        let req_ns = (secs as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nsecs as u64);
        let sleep_ns = if (flags & TIMER_ABSTIME) != 0 {
            let now_ns = if clk_id == CLOCK_REALTIME {
                current_realtime_ns()
            } else {
                cairn::std::time::now_ns()
            };
            req_ns.saturating_sub(now_ns)
        } else {
            req_ns
        };
        if sleep_ns > 0 {
            cairn::std::time::sleep_ns(sleep_ns);
        }
        if (flags & TIMER_ABSTIME) == 0 && rem_va != 0 {
            let zero = [0u8; 16];
            let _ = mem.write_guest(rem_va, &zero);
        }
        0
    }

    fn sys_gettimeofday(&self, mem: &mut GuestMem, tv_va: u64, tz_va: u64) -> i64 {
        if tv_va != 0 {
            let rt_ns = current_realtime_ns();
            let secs = (rt_ns / 1_000_000_000) as i64;
            let usecs = ((rt_ns % 1_000_000_000) / 1_000) as i64;
            let mut tv = [0u8; 16];
            tv[0..8].copy_from_slice(&secs.to_le_bytes());
            tv[8..16].copy_from_slice(&usecs.to_le_bytes());
            if mem.write_guest(tv_va, &tv).is_err() {
                return EFAULT;
            }
        }
        if tz_va != 0 {
            let zero = [0u8; 8];
            if mem.write_guest(tz_va, &zero).is_err() {
                return EFAULT;
            }
        }
        0
    }

    fn sys_sysinfo(&self, mem: &mut GuestMem, info_va: u64) -> i64 {
        let mono_ns = cairn::std::time::now_ns();
        let uptime = (mono_ns / 1_000_000_000) as i64;
        let (totalram, freeram, procs) = match cairn::std::sys::telemetry() {
            Ok(t) => (
                t.total_frames.saturating_mul(4096),
                t.free_frames.saturating_mul(4096),
                t.active_domains.max(self.alive_thread_count() as u32) as u16,
            ),
            Err(_) => (
                128 * 1024 * 1024u64,
                64 * 1024 * 1024u64,
                self.alive_thread_count().max(1) as u16,
            ),
        };
        let mut buf = [0u8; 112];
        buf[0..8].copy_from_slice(&uptime.to_le_bytes());
        buf[32..40].copy_from_slice(&totalram.to_le_bytes());
        buf[40..48].copy_from_slice(&freeram.to_le_bytes());
        buf[80..82].copy_from_slice(&procs.to_le_bytes());
        buf[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit = 1
        if mem.write_guest(info_va, &buf).is_err() {
            return EFAULT;
        }
        0
    }

    fn sys_statfs(&self, mem: &mut GuestMem, path_va: u64, buf_va: u64) -> i64 {
        let raw = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let full = match self.resolve_at(AT_FDCWD, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if self.stat_path_info(&full).is_err() {
            return ENOENT;
        }
        write_linux_statfs(mem, buf_va)
    }

    fn sys_fstatfs(&self, mem: &mut GuestMem, fd_num: i32, buf_va: u64) -> i64 {
        if self.get_file(fd_num).is_err() {
            return EBADF;
        }
        write_linux_statfs(mem, buf_va)
    }

    fn sys_arch_prctl(
        &self,
        mem: &mut GuestMem,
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

fn read_guest_sockaddr_in(mem: &mut GuestMem, addr_va: u64, addrlen: u32) -> Result<([u8; 4], u16), i64> {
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
    mem: &mut GuestMem,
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
    mem: &mut GuestMem,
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

/// Decode architecture-specific `clone()` syscall argument order into
/// `(flags, newsp, ptid, tls, ctid)`.
///
/// - `aarch64` / `riscv64`: `(flags, newsp, ptid, tls, ctid)`
/// - `x86_64`: `(flags, newsp, ptid, ctid, tls)` (note `ctid` and `tls` are swapped!)
#[inline]
pub(crate) fn decode_clone_args(arch_id: u32, a: &[u64; 6]) -> (u64, u64, u64, u64, u64) {
    if arch_id == trap_arch::X86_64 {
        (a[0], a[1], a[2], a[4], a[3])
    } else {
        (a[0], a[1], a[2], a[3], a[4])
    }
}

fn current_realtime_ns() -> u64 {
    let mono_ns = cairn::std::time::now_ns();
    let wall = cairn::std::time::wall_clock_unix_secs();
    if wall > 0 {
        wall.saturating_mul(1_000_000_000)
            .saturating_add(mono_ns % 1_000_000_000)
    } else {
        mono_ns
    }
}

/// True if `full_path` is a standard Linux root path that can transparently fall back to
/// `/ext4<full_path>` when not found directly in Cairn's VFS root.
#[inline]
fn can_try_ext4_sysroot(full_path: &str) -> bool {
    full_path.starts_with('/')
        && full_path != "/"
        && !full_path.starts_with("/ext4/")
        && !full_path.starts_with("/boot/")
        && !full_path.starts_with("/store/")
        && !full_path.starts_with("/dev/")
        && !full_path.starts_with("/proc/")
}

/// True if `full_path` looks like a dynamic linker or shared library path (`*.so*` under `/lib*`).
#[inline]
fn is_shared_lib_path(full_path: &str) -> bool {
    let basename = full_path.rsplit('/').next().unwrap_or("");
    full_path.starts_with("/lib/")
        || full_path.starts_with("/lib64/")
        || full_path.starts_with("/usr/lib/")
        || full_path.starts_with("/usr/lib64/")
        || basename.ends_with(".so")
        || basename.contains(".so.")
}

/// Transparently resolve read-only Linux sysroot paths (e.g. `/lib/libc.so.6`, `/etc/ld.so.cache`)
/// from `/ext4<path>` or immutable `cairn-store` objects (`linux.lib.<basename>` / `<basename>`).
fn resolve_sysroot_read_file(full_path: &str) -> Option<(Vec<u8>, bool, String)> {
    if can_try_ext4_sysroot(full_path) {
        let ext4_path = format!("/ext4{full_path}");
        if let Ok(bytes) = cairn::std::fs::read(&ext4_path) {
            return Some((bytes, false, ext4_path));
        }
    }
    if is_shared_lib_path(full_path) {
        if let Some(base) = full_path.rsplit('/').next().filter(|s| !s.is_empty()) {
            let store_key = format!("linux.lib.{base}");
            if let Ok(bytes) = cairn::std::store::get(&store_key) {
                return Some((bytes, true, store_key));
            }
            if let Ok(bytes) = cairn::std::store::get(base) {
                return Some((bytes, true, String::from(base)));
            }
        }
    }
    None
}

/// Transparently stat Linux sysroot paths via `/ext4<path>` or `cairn-store`.
fn resolve_sysroot_stat(full_path: &str) -> Option<(u64, u32, u32, i64)> {
    if can_try_ext4_sysroot(full_path) {
        let ext4_path = format!("/ext4{full_path}");
        if let Ok(meta) = cairn::std::fs::metadata(&ext4_path) {
            return if meta.is_dir {
                Some((201, S_IFDIR | 0o755, 2, meta.size as i64))
            } else {
                Some((200, S_IFREG | 0o644, 1, meta.size as i64))
            };
        }
    }
    if is_shared_lib_path(full_path) {
        if let Some(base) = full_path.rsplit('/').next().filter(|s| !s.is_empty()) {
            let store_key = format!("linux.lib.{base}");
            if let Ok(bytes) = cairn::std::store::get(&store_key) {
                return Some((200, S_IFREG | 0o755, 1, bytes.len() as i64));
            }
            if let Ok(bytes) = cairn::std::store::get(base) {
                return Some((200, S_IFREG | 0o755, 1, bytes.len() as i64));
            }
        }
    }
    None
}

/// Write a 120-byte 64-bit Linux `struct statfs` (`aarch64` / `x86_64` / `riscv64`).
fn write_linux_statfs(mem: &mut GuestMem, buf_va: u64) -> i64 {
    let mut sfs = [0u8; 120];
    sfs[0..8].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes()); // f_type
    sfs[8..16].copy_from_slice(&4096i64.to_le_bytes()); // f_bsize
    sfs[16..24].copy_from_slice(&65536u64.to_le_bytes()); // f_blocks
    sfs[24..32].copy_from_slice(&32768u64.to_le_bytes()); // f_bfree
    sfs[32..40].copy_from_slice(&32768u64.to_le_bytes()); // f_bavail
    sfs[40..48].copy_from_slice(&65536u64.to_le_bytes()); // f_files
    sfs[48..56].copy_from_slice(&60000u64.to_le_bytes()); // f_ffree
    sfs[56..60].copy_from_slice(&1i32.to_le_bytes()); // f_fsid[0]
    sfs[64..72].copy_from_slice(&255i64.to_le_bytes()); // f_namelen
    sfs[72..80].copy_from_slice(&4096i64.to_le_bytes()); // f_frsize
    if mem.write_guest(buf_va, &sfs).is_err() {
        return EFAULT;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_glibc_and_thread_syscalls_across_all_three_arches() {
        // aarch64 & riscv64 (asm-generic)
        for &arch in &[trap_arch::AARCH64, trap_arch::RISCV64] {
            assert_eq!(decode_syscall(arch, 96), LinuxSyscall::SetTidAddress);
            assert_eq!(decode_syscall(arch, 98), LinuxSyscall::Futex);
            assert_eq!(decode_syscall(arch, 99), LinuxSyscall::SetRobustList);
            assert_eq!(decode_syscall(arch, 100), LinuxSyscall::GetRobustList);
            assert_eq!(decode_syscall(arch, 114), LinuxSyscall::ClockGetres);
            assert_eq!(decode_syscall(arch, 123), LinuxSyscall::SchedGetAffinity);
            assert_eq!(decode_syscall(arch, 130), LinuxSyscall::Tkill);
            assert_eq!(decode_syscall(arch, 131), LinuxSyscall::Tgkill);
            assert_eq!(decode_syscall(arch, 132), LinuxSyscall::Sigaltstack);
            assert_eq!(decode_syscall(arch, 154), LinuxSyscall::Setpgid);
            assert_eq!(decode_syscall(arch, 155), LinuxSyscall::Getpgid);
            assert_eq!(decode_syscall(arch, 156), LinuxSyscall::Getsid);
            assert_eq!(decode_syscall(arch, 157), LinuxSyscall::Setsid);
            assert_eq!(decode_syscall(arch, 166), LinuxSyscall::Umask);
            assert_eq!(decode_syscall(arch, 167), LinuxSyscall::Prctl);
            assert_eq!(decode_syscall(arch, 178), LinuxSyscall::Gettid);
            assert_eq!(decode_syscall(arch, 179), LinuxSyscall::Sysinfo);
            assert_eq!(decode_syscall(arch, 220), LinuxSyscall::Clone);
            assert_eq!(decode_syscall(arch, 261), LinuxSyscall::Prlimit64);
            assert_eq!(decode_syscall(arch, 43), LinuxSyscall::Statfs);
            assert_eq!(decode_syscall(arch, 44), LinuxSyscall::Fstatfs);
            assert_eq!(decode_syscall(arch, 435), LinuxSyscall::Clone3);
            assert_eq!(decode_syscall(arch, 439), LinuxSyscall::Faccessat2);
        }

        // x86_64
        assert_eq!(decode_syscall(trap_arch::X86_64, 56), LinuxSyscall::Clone);
        assert_eq!(decode_syscall(trap_arch::X86_64, 95), LinuxSyscall::Umask);
        assert_eq!(decode_syscall(trap_arch::X86_64, 99), LinuxSyscall::Sysinfo);
        assert_eq!(decode_syscall(trap_arch::X86_64, 109), LinuxSyscall::Setpgid);
        assert_eq!(decode_syscall(trap_arch::X86_64, 111), LinuxSyscall::Getpgrp);
        assert_eq!(decode_syscall(trap_arch::X86_64, 112), LinuxSyscall::Setsid);
        assert_eq!(decode_syscall(trap_arch::X86_64, 121), LinuxSyscall::Getpgid);
        assert_eq!(decode_syscall(trap_arch::X86_64, 124), LinuxSyscall::Getsid);
        assert_eq!(decode_syscall(trap_arch::X86_64, 131), LinuxSyscall::Sigaltstack);
        assert_eq!(decode_syscall(trap_arch::X86_64, 137), LinuxSyscall::Statfs);
        assert_eq!(decode_syscall(trap_arch::X86_64, 138), LinuxSyscall::Fstatfs);
        assert_eq!(decode_syscall(trap_arch::X86_64, 157), LinuxSyscall::Prctl);
        assert_eq!(decode_syscall(trap_arch::X86_64, 186), LinuxSyscall::Gettid);
        assert_eq!(decode_syscall(trap_arch::X86_64, 200), LinuxSyscall::Tkill);
        assert_eq!(decode_syscall(trap_arch::X86_64, 202), LinuxSyscall::Futex);
        assert_eq!(decode_syscall(trap_arch::X86_64, 204), LinuxSyscall::SchedGetAffinity);
        assert_eq!(decode_syscall(trap_arch::X86_64, 218), LinuxSyscall::SetTidAddress);
        assert_eq!(decode_syscall(trap_arch::X86_64, 229), LinuxSyscall::ClockGetres);
        assert_eq!(decode_syscall(trap_arch::X86_64, 234), LinuxSyscall::Tgkill);
        assert_eq!(decode_syscall(trap_arch::X86_64, 273), LinuxSyscall::SetRobustList);
        assert_eq!(decode_syscall(trap_arch::X86_64, 274), LinuxSyscall::GetRobustList);
        assert_eq!(decode_syscall(trap_arch::X86_64, 302), LinuxSyscall::Prlimit64);
        assert_eq!(decode_syscall(trap_arch::X86_64, 435), LinuxSyscall::Clone3);
        assert_eq!(decode_syscall(trap_arch::X86_64, 439), LinuxSyscall::Faccessat2);
    }

    #[test]
    fn clone_arg_order_handles_x86_64_vs_arm_riscv_swap() {
        let raw = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        // aarch64 / riscv64: (flags, newsp, ptid, tls, ctid)
        assert_eq!(
            decode_clone_args(trap_arch::AARCH64, &raw),
            (0x11, 0x22, 0x33, 0x44, 0x55)
        );
        assert_eq!(
            decode_clone_args(trap_arch::RISCV64, &raw),
            (0x11, 0x22, 0x33, 0x44, 0x55)
        );
        // x86_64: (flags, newsp, ptid, ctid=a3, tls=a4) -> tls=0x55, ctid=0x44
        assert_eq!(
            decode_clone_args(trap_arch::X86_64, &raw),
            (0x11, 0x22, 0x33, 0x55, 0x44)
        );
    }

    #[test]
    fn arch_specific_open_flags_match_linux_abi() {
        assert_eq!(o_directory_flag(trap_arch::AARCH64), 0o40000);
        assert_eq!(o_nofollow_flag(trap_arch::AARCH64), 0o100000);
        assert_eq!(o_directory_flag(trap_arch::X86_64), 0o200000);
        assert_eq!(o_nofollow_flag(trap_arch::X86_64), 0o400000);
        assert_eq!(o_directory_flag(trap_arch::RISCV64), 0o200000);
        assert_eq!(o_nofollow_flag(trap_arch::RISCV64), 0o400000);
    }

    #[test]
    fn sysroot_path_classification_and_rlimits() {
        assert!(can_try_ext4_sysroot("/lib/ld-linux-aarch64.so.1"));
        assert!(can_try_ext4_sysroot("/etc/ld.so.cache"));
        assert!(!can_try_ext4_sysroot("/ext4/lib/libc.so.6"));
        assert!(!can_try_ext4_sysroot("/store/foo"));
        assert!(!can_try_ext4_sysroot("/dev/null"));
        assert!(is_shared_lib_path("/lib/libc.so.6"));
        assert!(is_shared_lib_path("/lib64/ld-linux-x86-64.so.2"));
        assert!(is_shared_lib_path("/custom/libfoo.so"));
        assert!(!is_shared_lib_path("/etc/passwd"));

        let st = LinuxEmuState::new(42, "/bin/app");
        assert_eq!(st.rlimits[RLIMIT_STACK as usize], (8 * 1024 * 1024, RLIM_INFINITY));
        assert_eq!(st.rlimits[RLIMIT_NOFILE as usize], (1024, 1024));
        assert_eq!(st.rlimits[RLIMIT_AS as usize], (RLIM_INFINITY, RLIM_INFINITY));
        assert_eq!(st.alive_thread_count(), 1);
    }
}
