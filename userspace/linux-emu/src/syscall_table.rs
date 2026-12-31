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

use cairn::std::sync::Mutex;
use cairn_abi::{CapId, Cqe, Sqe, SyscallTrapFrame, opcode, trap_arch};
use cairn_rt::sqe_futex_wake;

use crate::guest_mem::{
    CLONE_SLOT_STRIDE, EFAULT, EINVAL, GuestMem, MAX_CLONE_SLOTS, MapFixedMode, submit_sys_sqe,
};
use crate::net::{EpollDesc, SocketDesc, map_cairn_err, virtual_etc_file};

// Standard Linux negative errno values.
pub const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
pub const EINTR: i64 = -4;
pub(crate) const EBADF: i64 = -9;
pub const ECHILD: i64 = -10;
pub const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
pub(crate) const EACCES: i64 = -13;
pub(crate) const EEXIST: i64 = -17;
const ENODEV: i64 = -19;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
pub(crate) const EMFILE: i64 = -24;
const ENOTTY: i64 = -25;
const EFBIG: i64 = -27;
const ESPIPE: i64 = -29;
pub(crate) const EPIPE: i64 = -32;
const ERANGE: i64 = -34;
pub(crate) const ENOSYS: i64 = -38;
pub const ETIMEDOUT: i64 = -110;

// Linux `*at` / `openat` constants.
const AT_FDCWD: i32 = -100;
const AT_REMOVEDIR: u64 = 0x200;
const AT_EMPTY_PATH: u64 = 0x1000;
const O_ACCMODE: u64 = 0x3;
const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
pub(crate) const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;
pub(crate) const O_NONBLOCK: u64 = 0o4000;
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
const CLONE_VFORK: u64 = 0x0000_4000;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_SETTLS: u64 = 0x0008_0000;
pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

// Linux `wait4` options.
pub const WNOHANG: u32 = 1;

// Linux `ioctl` terminal requests used by musl/glibc stdio, busybox ash, and interactive REPLs.
const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TCSETSW: u64 = 0x5403;
const TCSETSF: u64 = 0x5404;
const TIOCGPGRP: u64 = 0x540F;
const TIOCSPGRP: u64 = 0x5410;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const TCGETS2: u64 = 0x802C_542A;
const TCSETS2: u64 = 0x402C_542B;
const TCSETSW2: u64 = 0x402C_542C;
const TCSETSF2: u64 = 0x402C_542D;

// Termios flag bits (`c_iflag`, `c_lflag`).
const TERMIOS_ICRNL: u32 = 0x0100;
const TERMIOS_ISIG: u32 = 0x0001;
const TERMIOS_ICANON: u32 = 0x0002;
const TERMIOS_ECHO: u32 = 0x0008;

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

pub(crate) const MAX_GUEST_FDS: usize = 1024;
pub(crate) const MAX_IO_CHUNK: usize = 64 * 1024;
const MAX_GUEST_FILE_SIZE: usize = 16 * 1024 * 1024;
const PIPE_CAPACITY: usize = 64 * 1024;
const EXT4_SUPER_MAGIC: i64 = 0xEF53;

/// Action returned by the Linux syscall emulator to the main trap loop.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// Fork/vfork a new isolated child guest process sharing open file descriptions.
    Fork {
        is_vfork: bool,
        child_sp: u64,
        ptid: u64,
        ctid: u64,
        flags: u64,
        vcore_id: u32,
    },
    /// Replace the current guest process image with a newly loaded ELF binary.
    Execve {
        path: String,
        argv: Vec<String>,
        envp: Vec<String>,
        vcore_id: u32,
    },
    /// Wait for a child guest process to terminate (`wait4` / `waitpid`).
    Wait4 {
        target_pid: i32,
        wstatus_va: u64,
        options: u32,
        rusage_va: u64,
        vcore_id: u32,
    },
    /// Park until bytes arrive on a blocking pipe read end or all writers close.
    BlockPipeRead {
        fd: i32,
        buf_va: u64,
        count: usize,
        vcore_id: u32,
    },
    /// Park until space frees on a blocking pipe write end or all readers close.
    BlockPipeWrite {
        fd: i32,
        buf_va: u64,
        count: usize,
        vcore_id: u32,
    },
    /// Park until interactive stdin input arrives (or Ctrl-C interrupts the process).
    BlockStdinRead {
        fd: i32,
        buf_va: u64,
        count: usize,
        vcore_id: u32,
    },
    /// Foreground process interrupted by interactive Ctrl-C (`SIGINT`, signal 2).
    Interrupt {
        vcore_id: u32,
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
    EpollCreate,
    EpollCreate1,
    EpollCtl,
    EpollWait,
    EpollPwait,
    EpollPwait2,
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
    Socketpair,
    Bind,
    Listen,
    Accept,
    Accept4,
    Connect,
    Getsockname,
    Getpeername,
    Sendto,
    Recvfrom,
    Sendmsg,
    Recvmsg,
    Setsockopt,
    Getsockopt,
    Shutdown,
    Brk,
    Munmap,
    Mremap,
    Clone,
    Clone3,
    Fork,
    Vfork,
    Execve,
    Wait4,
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
            46 => LinuxSyscall::Sendmsg,
            47 => LinuxSyscall::Recvmsg,
            48 => LinuxSyscall::Shutdown,
            49 => LinuxSyscall::Bind,
            50 => LinuxSyscall::Listen,
            51 => LinuxSyscall::Getsockname,
            52 => LinuxSyscall::Getpeername,
            53 => LinuxSyscall::Socketpair,
            54 => LinuxSyscall::Setsockopt,
            55 => LinuxSyscall::Getsockopt,
            56 => LinuxSyscall::Clone,
            57 => LinuxSyscall::Fork,
            58 => LinuxSyscall::Vfork,
            59 => LinuxSyscall::Execve,
            60 => LinuxSyscall::Exit,
            61 => LinuxSyscall::Wait4,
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
            213 => LinuxSyscall::EpollCreate,
            217 => LinuxSyscall::Getdents64,
            218 => LinuxSyscall::SetTidAddress,
            228 => LinuxSyscall::ClockGettime,
            229 => LinuxSyscall::ClockGetres,
            230 => LinuxSyscall::ClockNanosleep,
            231 => LinuxSyscall::ExitGroup,
            232 => LinuxSyscall::EpollWait,
            233 => LinuxSyscall::EpollCtl,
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
            281 => LinuxSyscall::EpollPwait,
            288 => LinuxSyscall::Accept4,
            291 => LinuxSyscall::EpollCreate1,
            292 => LinuxSyscall::Dup3,
            293 => LinuxSyscall::Pipe2,
            302 => LinuxSyscall::Prlimit64,
            316 => LinuxSyscall::Renameat2,
            318 => LinuxSyscall::Getrandom,
            332 => LinuxSyscall::Statx,
            334 => LinuxSyscall::Rseq,
            435 => LinuxSyscall::Clone3,
            439 => LinuxSyscall::Faccessat2,
            441 => LinuxSyscall::EpollPwait2,
            other => LinuxSyscall::Unknown(other),
        },
        // `aarch64` and `riscv64` both use Linux `asm-generic/unistd.h` numbers.
        trap_arch::AARCH64 | trap_arch::RISCV64 => match nr {
            17 => LinuxSyscall::Getcwd,
            20 => LinuxSyscall::EpollCreate1,
            21 => LinuxSyscall::EpollCtl,
            22 => LinuxSyscall::EpollPwait,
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
            199 => LinuxSyscall::Socketpair,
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
            211 => LinuxSyscall::Sendmsg,
            212 => LinuxSyscall::Recvmsg,
            214 => LinuxSyscall::Brk,
            215 => LinuxSyscall::Munmap,
            216 => LinuxSyscall::Mremap,
            220 => LinuxSyscall::Clone,
            221 => LinuxSyscall::Execve,
            222 => LinuxSyscall::Mmap,
            226 => LinuxSyscall::Mprotect,
            233 => LinuxSyscall::Madvise,
            242 => LinuxSyscall::Accept4,
            259 if arch_id == trap_arch::RISCV64 => LinuxSyscall::RiscvFlushIcache,
            260 => LinuxSyscall::Wait4,
            261 => LinuxSyscall::Prlimit64,
            276 => LinuxSyscall::Renameat2,
            278 => LinuxSyscall::Getrandom,
            291 => LinuxSyscall::Statx,
            293 => LinuxSyscall::Rseq,
            435 => LinuxSyscall::Clone3,
            439 => LinuxSyscall::Faccessat2,
            441 => LinuxSyscall::EpollPwait2,
            other => LinuxSyscall::Unknown(other),
        },
        _ => LinuxSyscall::Unknown(nr),
    }
}

// ---------------------------------------------------------------------------
// Shared Open File Descriptions (`Arc<Mutex<OpenFile>>`)
// ---------------------------------------------------------------------------

pub(crate) struct PipeBuf {
    pub(crate) buf: VecDeque<u8>,
    pub(crate) cap: usize,
    pub(crate) readers: usize,
    pub(crate) writers: usize,
}

pub(crate) struct PipeReadEnd {
    pub(crate) pipe: Arc<Mutex<PipeBuf>>,
}

impl Drop for PipeReadEnd {
    fn drop(&mut self) {
        let mut p = self.pipe.lock();
        p.readers = p.readers.saturating_sub(1);
    }
}

pub(crate) struct PipeWriteEnd {
    pub(crate) pipe: Arc<Mutex<PipeBuf>>,
}

impl Drop for PipeWriteEnd {
    fn drop(&mut self) {
        let mut p = self.pipe.lock();
        p.writers = p.writers.saturating_sub(1);
    }
}

pub(crate) struct DirRecord {
    pub(crate) ino: u64,
    pub(crate) d_type: u8,
    pub(crate) name: String,
}

pub(crate) enum OpenFileKind {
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
    Epoll(EpollDesc),
}

pub(crate) struct OpenFile {
    pub(crate) kind: OpenFileKind,
    pub(crate) open_flags: u32,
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

pub(crate) struct GuestFd {
    pub(crate) file: Arc<Mutex<OpenFile>>,
    pub(crate) fd_flags: u32,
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

/// Shared controlling TTY state (termios, window size, foreground PGID, canonical line buffer)
/// preserved across `fork()` and `execve()`.
pub(crate) struct TtyState {
    termios: [u8; 36],
    ispeed: u32,
    ospeed: u32,
    rows: u16,
    cols: u16,
    fg_pgid: u32,
    canon_line: Vec<u8>,
    pub(crate) ready: VecDeque<u8>,
    eof_pending: bool,
}

impl TtyState {
    fn new(fg_pgid: u32) -> Self {
        let mut termios = [0u8; 36];
        termios[0..4].copy_from_slice(&0x0500u32.to_le_bytes()); // ICRNL | IXON
        termios[4..8].copy_from_slice(&0x0005u32.to_le_bytes()); // OPOST | ONLCR
        termios[8..12].copy_from_slice(&0x00BFu32.to_le_bytes()); // B38400 | CS8 | CREAD
        termios[12..16].copy_from_slice(&0x003Bu32.to_le_bytes()); // ISIG | ICANON | ECHO | ECHOE | ECHOK
        // Standard control characters in `c_cc[0..19]` starting at byte offset 17.
        termios[17] = 0x03; // VINTR = ^C
        termios[17 + 1] = 0x1c; // VQUIT = ^\
        termios[17 + 2] = 0x7f; // VERASE = DEL
        termios[17 + 3] = 0x15; // VKILL = ^U
        termios[17 + 4] = 0x04; // VEOF = ^D
        Self {
            termios,
            ispeed: 38400,
            ospeed: 38400,
            rows: 24,
            cols: 80,
            fg_pgid,
            canon_line: Vec::new(),
            ready: VecDeque::new(),
            eof_pending: false,
        }
    }

    #[inline]
    fn iflag(&self) -> u32 {
        u32::from_le_bytes(self.termios[0..4].try_into().unwrap_or([0; 4]))
    }

    #[inline]
    fn lflag(&self) -> u32 {
        u32::from_le_bytes(self.termios[12..16].try_into().unwrap_or([0; 4]))
    }
}

/// Outcome of polling interactive stdin for a guest `read()` on a TTY descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdinPollResult {
    Ready(i64),
    WouldBlock,
    Interrupt,
}

/// Per-guest emulated Linux process state (shared file descriptions, cwd, thread table, signals).
pub struct LinuxEmuState {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub umask: u32,
    pub cwd: String,
    exe_path: String,
    pub(crate) fds: Vec<Option<GuestFd>>,
    pub(crate) tty: Arc<Mutex<TtyState>>,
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
            ppid: 1,
            pgid: pid,
            sid: pid,
            umask: 0o022,
            cwd: String::from("/"),
            exe_path: normalized_exe,
            fds,
            tty: Arc::new(Mutex::new(TtyState::new(pid))),
            threads,
            clone_slots_used: [false; MAX_CLONE_SLOTS],
            next_tid: pid.saturating_add(1),
            sigactions: [[0u8; 32]; 64],
            rlimits,
            next_ephemeral_port: 49152u16.saturating_add(((pid as u16).wrapping_mul(131)) % 10000),
        }
    }

    /// Return the normalized executable path reported by `/proc/self/exe`.
    pub fn exe_path(&self) -> &str {
        &self.exe_path
    }

    /// Clone process-level state for a `fork()` / `vfork()` child, sharing open file
    /// descriptions (`Arc<Mutex<OpenFile>>`) so pipes and file offsets obey POSIX semantics.
    pub fn fork_for_child(&self, child_pid: u32) -> Self {
        let fds: Vec<Option<GuestFd>> = self
            .fds
            .iter()
            .map(|opt| {
                opt.as_ref().map(|entry| GuestFd {
                    file: Arc::clone(&entry.file),
                    fd_flags: entry.fd_flags,
                })
            })
            .collect();
        let main_comm = self.threads.first().map(|t| t.comm).unwrap_or([0u8; 16]);
        let main_sigmask = self.threads.first().map(|t| t.sigmask).unwrap_or(0);
        let mut child_thread = ThreadState::new(child_pid, 0, CapId::INVALID, main_comm, None);
        child_thread.sigmask = main_sigmask;
        let mut threads = Vec::with_capacity(4);
        threads.push(child_thread);
        Self {
            pid: child_pid,
            ppid: self.pid,
            pgid: self.pgid,
            sid: self.sid,
            umask: self.umask,
            cwd: self.cwd.clone(),
            exe_path: self.exe_path.clone(),
            fds,
            tty: Arc::clone(&self.tty),
            threads,
            clone_slots_used: [false; MAX_CLONE_SLOTS],
            next_tid: child_pid.saturating_add(1),
            sigactions: self.sigactions,
            rlimits: self.rlimits,
            next_ephemeral_port: {
                let p = self.next_ephemeral_port.wrapping_add(257);
                if p < 49152 { 49152 + (p % 10000) } else { p }
            },
        }
    }

    /// Record `CLONE_CHILD_CLEARTID` on the main thread of a forked child.
    pub fn set_child_clear_tid(&mut self, ctid: u64) {
        if let Some(t) = self.threads.first_mut() {
            t.clear_child_tid = ctid;
        }
    }

    /// Apply POSIX `execve()` state transitions: close `FD_CLOEXEC` descriptors, update
    /// `/proc/self/exe` + `comm`, reset non-ignored signal handlers, and reset the thread table.
    pub fn reset_for_exec(&mut self, new_exe_path: &str) {
        for slot in &mut self.fds {
            if let Some(entry) = slot {
                if (entry.fd_flags & 1) != 0 {
                    *slot = None;
                }
            }
        }
        let normalized = if new_exe_path.starts_with('/') {
            String::from(new_exe_path)
        } else {
            format!("/{new_exe_path}")
        };
        let mut comm = [0u8; 16];
        let base = normalized.rsplit('/').next().unwrap_or("guest").as_bytes();
        let copy_n = base.len().min(15);
        comm[..copy_n].copy_from_slice(&base[..copy_n]);
        self.exe_path = normalized;
        for sa in &mut self.sigactions {
            let handler = u64::from_le_bytes(sa[0..8].try_into().unwrap_or([0; 8]));
            // Preserve `SIG_IGN` (1); reset custom handlers back to `SIG_DFL` (0).
            if handler != 1 {
                *sa = [0u8; 32];
            }
        }
        let sigmask = self.threads.first().map(|t| t.sigmask).unwrap_or(0);
        self.threads.clear();
        let mut main_t = ThreadState::new(self.pid, 0, CapId::INVALID, comm, None);
        main_t.sigmask = sigmask;
        self.threads.push(main_t);
        self.clone_slots_used = [false; MAX_CLONE_SLOTS];
        self.next_tid = self.pid.saturating_add(1);
    }

    /// Drop every open file descriptor immediately on process termination so shared pipe
    /// read/write ends decrement their refcounts and wake blocked peers right away.
    pub fn close_all_fds(&mut self) {
        self.flush_all();
        for slot in &mut self.fds {
            *slot = None;
        }
    }

    /// Returns true if `fd_num` is a blocking pipe or AF_UNIX socketpair read end with live peers and empty buffer.
    fn is_blocking_pipe_read(&self, fd_num: i32) -> bool {
        let Ok(file_rc) = self.get_file(fd_num) else {
            return false;
        };
        let f = file_rc.lock();
        if (f.open_flags & (O_NONBLOCK as u32)) != 0 {
            return false;
        }
        match &f.kind {
            OpenFileKind::PipeRead(pr) => {
                let p = pr.pipe.lock();
                p.buf.is_empty() && p.writers > 0
            }
            OpenFileKind::Socket(sock) => sock.is_blocking_unix_read(),
            _ => false,
        }
    }

    /// Returns true if `fd_num` is a blocking pipe or AF_UNIX socketpair write end with live peers and full buffer.
    fn is_blocking_pipe_write(&self, fd_num: i32) -> bool {
        let Ok(file_rc) = self.get_file(fd_num) else {
            return false;
        };
        let f = file_rc.lock();
        if (f.open_flags & (O_NONBLOCK as u32)) != 0 {
            return false;
        }
        match &f.kind {
            OpenFileKind::PipeWrite(pw) => {
                let p = pw.pipe.lock();
                p.readers > 0 && p.buf.len() >= p.cap
            }
            OpenFileKind::Socket(sock) => sock.is_blocking_unix_write(),
            _ => false,
        }
    }

    /// Returns true if `fd_num` refers to the guest's controlling stdin TTY descriptor.
    fn is_stdin_fd(&self, fd_num: i32) -> bool {
        let Ok(file_rc) = self.get_file(fd_num) else {
            return false;
        };
        let f = file_rc.lock();
        matches!(f.kind, OpenFileKind::Stdin { .. })
    }

    /// Poll interactive Cairn stdin through the guest's `termios` line discipline (`ISIG`,
    /// `ICANON`, `ECHO`, `ICRNL`, `^C` -> `SIGINT`, `^D` -> EOF).
    pub fn try_stdin_read(
        &mut self,
        mem: &mut GuestMem,
        fd_num: i32,
        buf_va: u64,
        count: usize,
    ) -> StdinPollResult {
        if count == 0 {
            return StdinPollResult::Ready(0);
        }
        let file_rc = match self.get_file(fd_num) {
            Ok(f) => f,
            Err(e) => return StdinPollResult::Ready(e),
        };
        let capped = count.min(MAX_IO_CHUNK);
        let nonblock = {
            let f = file_rc.lock();
            if !matches!(f.kind, OpenFileKind::Stdin { .. }) {
                return StdinPollResult::Ready(EBADF);
            }
            (f.open_flags & (O_NONBLOCK as u32)) != 0
        };

        // Ensure any interactive prompt written to stdout is flushed before waiting for keys.
        cairn::std::io::flush();

        // First drain any pre-seeded bytes stored directly in `OpenFileKind::Stdin { buf }`.
        {
            let mut f = file_rc.lock();
            if let OpenFileKind::Stdin { buf } = &mut f.kind {
                if !buf.is_empty() {
                    let take = buf.len().min(capped);
                    let mut tmp = vec![0u8; take];
                    for slot in tmp.iter_mut() {
                        *slot = buf.pop_front().unwrap();
                    }
                    if let Err(e) = mem.write_guest(buf_va, &tmp) {
                        return StdinPollResult::Ready(e);
                    }
                    return StdinPollResult::Ready(take as i64);
                }
            }
        }

        let interactive = cairn::std::env::is_interactive();
        let mut raw = [0u8; 64];
        let got = cairn::std::io::read_stdin(&mut raw).unwrap_or(0);

        let mut tty = self.tty.lock();
        let iflag = tty.iflag();
        let lflag = tty.lflag();
        let isig = (lflag & TERMIOS_ISIG) != 0;
        let icanon = (lflag & TERMIOS_ICANON) != 0;
        let echo = (lflag & TERMIOS_ECHO) != 0 && interactive;
        let icrnl = (iflag & TERMIOS_ICRNL) != 0;

        for &b in &raw[..got] {
            if isig && b == 0x03 {
                // Ctrl-C (`VINTR`)
                tty.canon_line.clear();
                tty.ready.clear();
                tty.eof_pending = false;
                if echo {
                    cairn::std::io::write_bytes(b"^C\r\n");
                    cairn::std::io::flush();
                }
                return StdinPollResult::Interrupt;
            }
            if icanon {
                match b {
                    0x7f | 0x08 => {
                        if tty.canon_line.pop().is_some() && echo {
                            cairn::std::io::write_bytes(b"\x08 \x08");
                            cairn::std::io::flush();
                        }
                    }
                    0x04 => {
                        // Ctrl-D (`VEOF`)
                        if tty.canon_line.is_empty() {
                            tty.eof_pending = true;
                        } else {
                            let drained: Vec<u8> = tty.canon_line.drain(..).collect();
                            tty.ready.extend(drained);
                        }
                    }
                    b'\r' | b'\n' => {
                        let out_b = if b == b'\r' && icrnl { b'\n' } else { b };
                        tty.canon_line.push(out_b);
                        let drained: Vec<u8> = tty.canon_line.drain(..).collect();
                        tty.ready.extend(drained);
                        if echo {
                            cairn::std::io::write_bytes(b"\r\n");
                            cairn::std::io::flush();
                        }
                    }
                    _ => {
                        tty.canon_line.push(b);
                        if echo {
                            cairn::std::io::write_bytes(&[b]);
                            cairn::std::io::flush();
                        }
                    }
                }
            } else {
                let out_b = if b == b'\r' && icrnl { b'\n' } else { b };
                tty.ready.push_back(out_b);
                if echo {
                    if out_b == b'\n' {
                        cairn::std::io::write_bytes(b"\r\n");
                    } else {
                        cairn::std::io::write_bytes(&[out_b]);
                    }
                    cairn::std::io::flush();
                }
            }
        }

        if !tty.ready.is_empty() {
            let take = tty.ready.len().min(capped);
            let mut tmp = vec![0u8; take];
            for slot in tmp.iter_mut() {
                *slot = tty.ready.pop_front().unwrap();
            }
            drop(tty);
            if let Err(e) = mem.write_guest(buf_va, &tmp) {
                return StdinPollResult::Ready(e);
            }
            return StdinPollResult::Ready(take as i64);
        }
        if tty.eof_pending {
            tty.eof_pending = false;
            return StdinPollResult::Ready(0);
        }
        if interactive {
            if nonblock {
                StdinPollResult::Ready(EAGAIN)
            } else {
                StdinPollResult::WouldBlock
            }
        } else {
            StdinPollResult::Ready(0)
        }
    }

    /// Retry a previously parked blocking pipe `read`; returns `None` if still empty with writers.
    pub fn try_pipe_read(
        &mut self,
        mem: &mut GuestMem,
        fd_num: i32,
        buf_va: u64,
        count: usize,
    ) -> Option<i64> {
        let rc = self.sys_read(mem, fd_num, buf_va, count);
        if rc == EAGAIN && self.is_blocking_pipe_read(fd_num) {
            None
        } else {
            Some(rc)
        }
    }

    /// Retry a previously parked blocking pipe `write`; returns `None` if still full with readers.
    pub fn try_pipe_write(
        &mut self,
        mem: &mut GuestMem,
        fd_num: i32,
        buf_va: u64,
        count: usize,
    ) -> Option<i64> {
        let rc = self.sys_write(mem, fd_num, buf_va, count);
        if rc == EAGAIN && self.is_blocking_pipe_write(fd_num) {
            None
        } else {
            Some(rc)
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

    pub(crate) fn alloc_fd(&mut self, min_fd: usize, entry: GuestFd) -> Result<i64, i64> {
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

    pub(crate) fn alloc_ephemeral_port(&mut self) -> u16 {
        let port = self.next_ephemeral_port;
        self.next_ephemeral_port = self.next_ephemeral_port.wrapping_add(1);
        if self.next_ephemeral_port < 49152 {
            self.next_ephemeral_port = 49152;
        }
        port
    }

    pub(crate) fn get_file(&self, fd_num: i32) -> Result<Arc<Mutex<OpenFile>>, i64> {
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
                let fd = a[0] as i32;
                if self.is_stdin_fd(fd) {
                    match self.try_stdin_read(mem, fd, a[1], a[2] as usize) {
                        StdinPollResult::Ready(rc) => SyscallAction::Resume(rc),
                        StdinPollResult::WouldBlock => SyscallAction::BlockStdinRead {
                            fd,
                            buf_va: a[1],
                            count: a[2] as usize,
                            vcore_id: frame.child_vcore_id,
                        },
                        StdinPollResult::Interrupt => SyscallAction::Interrupt {
                            vcore_id: frame.child_vcore_id,
                        },
                    }
                } else {
                    let rc = self.sys_read(mem, fd, a[1], a[2] as usize);
                    if rc == EAGAIN && self.is_blocking_pipe_read(fd) {
                        SyscallAction::BlockPipeRead {
                            fd,
                            buf_va: a[1],
                            count: a[2] as usize,
                            vcore_id: frame.child_vcore_id,
                        }
                    } else {
                        SyscallAction::Resume(rc)
                    }
                }
            }
            LinuxSyscall::Write => {
                let fd = a[0] as i32;
                let rc = self.sys_write(mem, fd, a[1], a[2] as usize);
                if rc == EAGAIN && self.is_blocking_pipe_write(fd) {
                    SyscallAction::BlockPipeWrite {
                        fd,
                        buf_va: a[1],
                        count: a[2] as usize,
                        vcore_id: frame.child_vcore_id,
                    }
                } else {
                    SyscallAction::Resume(rc)
                }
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
            LinuxSyscall::EpollCreate => {
                let rc = if (a[0] as i32) <= 0 {
                    EINVAL
                } else {
                    self.sys_epoll_create1(0)
                };
                SyscallAction::Resume(rc)
            }
            LinuxSyscall::EpollCreate1 => SyscallAction::Resume(self.sys_epoll_create1(a[0])),
            LinuxSyscall::EpollCtl => SyscallAction::Resume(self.sys_epoll_ctl(
                mem,
                frame.arch_id,
                a[0] as i32,
                a[1] as i32,
                a[2] as i32,
                a[3],
            )),
            LinuxSyscall::EpollWait | LinuxSyscall::EpollPwait => {
                SyscallAction::Resume(self.sys_epoll_wait(
                    mem,
                    frame.arch_id,
                    a[0] as i32,
                    a[1],
                    a[2] as i32,
                    a[3] as i32,
                ))
            }
            LinuxSyscall::EpollPwait2 => SyscallAction::Resume(self.sys_epoll_pwait2(
                mem,
                frame.arch_id,
                a[0] as i32,
                a[1],
                a[2] as i32,
                a[3],
            )),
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
            LinuxSyscall::Socketpair => {
                SyscallAction::Resume(self.sys_socketpair(mem, a[0], a[1], a[2], a[3]))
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
            LinuxSyscall::Sendmsg => {
                SyscallAction::Resume(self.sys_sendmsg(mem, a[0] as i32, a[1], a[2]))
            }
            LinuxSyscall::Recvmsg => {
                SyscallAction::Resume(self.sys_recvmsg(mem, a[0] as i32, a[1], a[2]))
            }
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
            LinuxSyscall::Clone => self.sys_clone(mem, frame, pending),
            LinuxSyscall::Clone3 => SyscallAction::Resume(ENOSYS),
            LinuxSyscall::Fork => SyscallAction::Fork {
                is_vfork: false,
                child_sp: 0,
                ptid: 0,
                ctid: 0,
                flags: 17, // SIGCHLD
                vcore_id: frame.child_vcore_id,
            },
            LinuxSyscall::Vfork => SyscallAction::Fork {
                is_vfork: true,
                child_sp: 0,
                ptid: 0,
                ctid: 0,
                flags: CLONE_VFORK | CLONE_VM | 17,
                vcore_id: frame.child_vcore_id,
            },
            LinuxSyscall::Execve => {
                self.sys_execve(mem, a[0], a[1], a[2], frame.child_vcore_id)
            }
            LinuxSyscall::Wait4 => SyscallAction::Wait4 {
                target_pid: a[0] as i32,
                wstatus_va: a[1],
                options: a[2] as u32,
                rusage_va: a[3],
                vcore_id: frame.child_vcore_id,
            },
            LinuxSyscall::Futex => {
                self.sys_futex(mem, frame, a[0], a[1], a[2], a[3], a[5], pending)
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
            LinuxSyscall::Getppid => SyscallAction::Resume(self.ppid as i64),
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
        if (offset & 0xFFF) != 0 || (flags & 0x0F) == 0 {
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

    fn sys_execve(
        &self,
        mem: &mut GuestMem,
        path_va: u64,
        argv_va: u64,
        envp_va: u64,
        vcore_id: u32,
    ) -> SyscallAction {
        let path = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return SyscallAction::Resume(e),
        };
        let mut argv = Vec::new();
        if argv_va != 0 {
            for i in 0..128usize {
                let Ok(ptr) = mem.read_guest_u64(argv_va.wrapping_add((i * 8) as u64)) else {
                    return SyscallAction::Resume(EFAULT);
                };
                if ptr == 0 {
                    break;
                }
                let Ok(s) = mem.read_guest_cstr(ptr, 4096) else {
                    return SyscallAction::Resume(EFAULT);
                };
                argv.push(s);
            }
        }
        let mut envp = Vec::new();
        if envp_va != 0 {
            for i in 0..128usize {
                let Ok(ptr) = mem.read_guest_u64(envp_va.wrapping_add((i * 8) as u64)) else {
                    return SyscallAction::Resume(EFAULT);
                };
                if ptr == 0 {
                    break;
                }
                let Ok(s) = mem.read_guest_cstr(ptr, 4096) else {
                    return SyscallAction::Resume(EFAULT);
                };
                envp.push(s);
            }
        }
        SyscallAction::Execve {
            path,
            argv,
            envp,
            vcore_id,
        }
    }

    fn sys_clone(
        &mut self,
        mem: &mut GuestMem,
        frame: &SyscallTrapFrame,
        pending: &mut VecDeque<Cqe>,
    ) -> SyscallAction {
        let (flags, newsp, ptid, tls, ctid) = decode_clone_args(frame.arch_id, &frame.args);
        if (flags & CLONE_THREAD) == 0 {
            return SyscallAction::Fork {
                is_vfork: (flags & CLONE_VFORK) != 0,
                child_sp: newsp,
                ptid,
                ctid,
                flags,
                vcore_id: frame.child_vcore_id,
            };
        }
        if (flags & CLONE_VM) == 0 {
            return SyscallAction::Resume(ENOSYS);
        }
        if newsp < cairn_abi::PAGE_SIZE as u64 {
            return SyscallAction::Resume(EINVAL);
        }
        let Some(slot_idx) = self.alloc_clone_slot() else {
            return SyscallAction::Resume(EAGAIN);
        };
        let (trampoline_va, data_va) = match mem.ensure_clone_trampoline(frame.arch_id, pending) {
            Ok(pair) => pair,
            Err(e) => {
                self.clone_slots_used[slot_idx] = false;
                return SyscallAction::Resume(e);
            }
        };

        let child_tid = self.next_tid;
        self.next_tid = self.next_tid.saturating_add(1);

        // Write `CLONE_PARENT_SETTID` / `CLONE_CHILD_SETTID` before launching the VCore.
        if (flags & CLONE_PARENT_SETTID) != 0 && ptid != 0 {
            if mem.write_guest_u32(ptid, child_tid).is_err() {
                self.clone_slots_used[slot_idx] = false;
                return SyscallAction::Resume(EFAULT);
            }
        }
        if (flags & CLONE_CHILD_SETTID) != 0 && ctid != 0 {
            if mem.write_guest_u32(ctid, child_tid).is_err() {
                self.clone_slots_used[slot_idx] = false;
                return SyscallAction::Resume(EFAULT);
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
            return SyscallAction::Resume(EFAULT);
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
                return SyscallAction::Resume(ENOMEM);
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

        SyscallAction::Resume(child_tid as i64)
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
        val3: u64,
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
                if cmd == FUTEX_WAIT && (futex_op & FUTEX_CLOCK_REALTIME) != 0 {
                    return SyscallAction::Resume(ENOSYS);
                }
                if cmd == FUTEX_WAIT_BITSET && (val3 as u32) == 0 {
                    return SyscallAction::Resume(EINVAL);
                }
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
                if cmd == FUTEX_WAKE_BITSET && (val3 as u32) == 0 {
                    return SyscallAction::Resume(EINVAL);
                }
                let nr_wake = val as i32;
                if nr_wake <= 0 {
                    return SyscallAction::Resume(0);
                }
                let count = nr_wake as u32;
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
            OpenFileKind::Stdin { .. }
            | OpenFileKind::Dir { .. }
            | OpenFileKind::PipeRead(_)
            | OpenFileKind::Epoll(_) => EBADF,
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
                let ep_candidate = self.alloc_ephemeral_port();
                match sock.write_bytes(data, None, || ep_candidate) {
                    Ok(n) => n as i64,
                    Err(e) => e,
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
        let is_socket = self
            .get_file(fd_num)
            .map(|rc| matches!(rc.lock().kind, OpenFileKind::Socket(_)))
            .unwrap_or(false);
        if is_socket {
            let mut gathered = Vec::new();
            for i in 0..iovcnt {
                let entry_va = iov_va.wrapping_add((i * 16) as u64);
                let Ok(base) = mem.read_guest_u64(entry_va) else {
                    return EFAULT;
                };
                let Ok(len) = mem.read_guest_u64(entry_va + 8) else {
                    return EFAULT;
                };
                if len == 0 {
                    continue;
                }
                let room = MAX_IO_CHUNK.saturating_sub(gathered.len());
                if room == 0 {
                    break;
                }
                let take = (len as usize).min(room);
                let start = gathered.len();
                gathered.resize(start + take, 0);
                if let Err(e) = mem.read_guest(base, &mut gathered[start..]) {
                    return e;
                }
            }
            return self.sys_write_bytes(fd_num, &gathered);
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
            let nonblock = (f.open_flags & (O_NONBLOCK as u32)) != 0;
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
                OpenFileKind::Epoll(_) => Err(EINVAL),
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
                    let ep_candidate = self.alloc_ephemeral_port();
                    sock.read_bytes(&mut tmp[..capped], nonblock, 0, || ep_candidate)
                        .map(|(copied, _, _, _)| copied)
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
                        Ok(avail)
                    }
                }
            }
        };

        let n = match n_res {
            Ok(v) => v,
            Err(e) => return e,
        };
        if n > 0 {
            if let Err(e) = mem.write_guest(buf_va, &tmp[..n]) {
                return e;
            }
            if let Ok(file_rc) = self.get_file(fd_num)
                && let OpenFileKind::File { pos, .. } = &mut file_rc.lock().kind
            {
                *pos = pos.saturating_add(n);
            }
        }
        n as i64
    }

    fn sys_readv(&mut self, mem: &mut GuestMem, fd_num: i32, iov_va: u64, iovcnt: usize) -> i64 {
        if iovcnt > 1024 {
            return EINVAL;
        }
        let is_socket = self
            .get_file(fd_num)
            .map(|rc| matches!(rc.lock().kind, OpenFileKind::Socket(_)))
            .unwrap_or(false);
        if is_socket {
            let mut iovs = Vec::with_capacity(iovcnt);
            let mut total_cap = 0usize;
            for i in 0..iovcnt {
                let entry_va = iov_va.wrapping_add((i * 16) as u64);
                let Ok(base) = mem.read_guest_u64(entry_va) else {
                    return EFAULT;
                };
                let Ok(len) = mem.read_guest_u64(entry_va + 8) else {
                    return EFAULT;
                };
                let take = (len as usize).min(MAX_IO_CHUNK.saturating_sub(total_cap));
                iovs.push((base, take));
                total_cap = total_cap.saturating_add(take);
            }
            let file_rc = match self.get_file(fd_num) {
                Ok(f) => f,
                Err(e) => return e,
            };
            let mut tmp = vec![0u8; total_cap];
            let ep_candidate = self.alloc_ephemeral_port();
            let copied = {
                let mut f = file_rc.lock();
                let nonblock = (f.open_flags & (O_NONBLOCK as u32)) != 0;
                let OpenFileKind::Socket(sock) = &mut f.kind else {
                    return EBADF;
                };
                match sock.read_bytes(&mut tmp, nonblock, 0, || ep_candidate) {
                    Ok((c, _, _, _)) => c,
                    Err(e) => return e,
                }
            };
            let mut offset = 0usize;
            for (base, len) in iovs {
                if offset >= copied {
                    break;
                }
                if len == 0 {
                    continue;
                }
                let take = len.min(copied - offset);
                if let Err(e) = mem.write_guest(base, &tmp[offset..offset + take]) {
                    return e;
                }
                offset += take;
            }
            return copied as i64;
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
                        && cairn::std::fs::exists(&format!("/ext4{full_path}")))
                    || virtual_etc_file(&full_path).is_some();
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
        // transparently resolve against `/ext4<path>`, `cairn-store` (`linux.lib.<basename>`),
        // and virtual `/etc/{resolv.conf,hosts,nsswitch.conf}` defaults.
        if existing.is_none() && !writable && !creat && !is_store {
            if let Some((buf, resolved_store, resolved_name)) = resolve_sysroot_read_file(&full_path)
            {
                existing = Some(buf);
                is_store = resolved_store;
                target_name = resolved_name;
            } else if let Some(virt) = virtual_etc_file(&full_path) {
                existing = Some(virt.to_vec());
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
        let mut next_pos = *pos;
        while next_pos < entries.len() {
            let rec = &entries[next_pos];
            let name_bytes = rec.name.as_bytes();
            let raw_len = 19 + name_bytes.len() + 1;
            let reclen = (raw_len + 7) & !7;
            if out.len() + reclen > count {
                if out.is_empty() {
                    return EINVAL;
                }
                break;
            }
            let d_off = (next_pos + 1) as i64;
            let start = out.len();
            out.resize(start + reclen, 0);
            out[start..start + 8].copy_from_slice(&rec.ino.to_le_bytes());
            out[start + 8..start + 16].copy_from_slice(&d_off.to_le_bytes());
            out[start + 16..start + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
            out[start + 18] = rec.d_type;
            out[start + 19..start + 19 + name_bytes.len()].copy_from_slice(name_bytes);
            out[start + 19 + name_bytes.len()] = 0;
            next_pos += 1;
        }
        if !out.is_empty() && mem.write_guest(dirp_va, &out).is_err() {
            return EFAULT;
        }
        *pos = next_pos;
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
            OpenFileKind::File {
                path,
                is_store,
                data,
                ..
            } => {
                let ino = if *is_store {
                    store_inode(path)
                } else {
                    path_inode(path)
                };
                (ino, file_mode_for_path(path), 1u32, data.len() as i64)
            }
            OpenFileKind::Dir { path, .. } => {
                let ino = if path == "/" { 2 } else { path_inode(path) };
                (ino, S_IFDIR | 0o755, 2u32, 0i64)
            }
            OpenFileKind::PipeRead(_) | OpenFileKind::PipeWrite(_) => {
                (300 + fd_num as u64, S_IFIFO | 0o600, 1u32, 0i64)
            }
            OpenFileKind::Socket(_) => (400 + fd_num as u64, S_IFSOCK | 0o777, 1u32, 0i64),
            OpenFileKind::Epoll(_) => (500 + fd_num as u64, 0o600, 1u32, 0i64),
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
            return Ok((
                store_inode(rest),
                file_mode_for_path(rest),
                1,
                buf.len() as i64,
            ));
        }
        if let Ok(meta) = cairn::std::fs::metadata(full_path) {
            return if meta.is_dir {
                Ok((path_inode(full_path), S_IFDIR | 0o755, 2, meta.size as i64))
            } else {
                Ok((
                    path_inode(full_path),
                    file_mode_for_path(full_path),
                    1,
                    meta.size as i64,
                ))
            };
        }
        if let Some(info) = resolve_sysroot_stat(full_path) {
            return Ok(info);
        }
        if let Some(virt) = virtual_etc_file(full_path) {
            return Ok((path_inode(full_path), S_IFREG | 0o644, 1, virt.len() as i64));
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
        if raw_path.is_empty() {
            if (flags & AT_EMPTY_PATH) == 0 {
                return ENOENT;
            }
            if dirfd == AT_FDCWD {
                let (ino, mode, nlink, size) = match self.stat_path_info(&self.cwd) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                return write_linux_stat(mem, arch_id, stat_va, ino, mode, nlink, size);
            }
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
        // Reject mutually exclusive AT_STATX_FORCE_SYNC (0x2000) | AT_STATX_DONT_SYNC (0x4000).
        if (flags & 0x6000) == 0x6000 {
            return EINVAL;
        }
        let raw_path = match mem.read_guest_cstr(path_va, 512) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let (ino, mode, nlink, size) = if raw_path.is_empty() {
            if (flags & AT_EMPTY_PATH) == 0 {
                return ENOENT;
            }
            if dirfd == AT_FDCWD {
                match self.stat_path_info(&self.cwd) {
                    Ok(v) => v,
                    Err(e) => return e,
                }
            } else {
                match self.stat_fd_info(dirfd) {
                    Ok(v) => v,
                    Err(e) => return e,
                }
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
        if full_path == "/"
            || full_path == "/dev/null"
            || full_path == "/dev/urandom"
            || full_path == "/proc/self/exe"
            || full_path == self.exe_path
        {
            return 0;
        }
        let exists = if let Some(rest) = full_path.strip_prefix("/store/") {
            cairn::std::store::exists(rest).unwrap_or(false)
        } else if cairn::std::fs::exists(&full_path) {
            true
        } else if resolve_sysroot_stat(&full_path).is_some() {
            true
        } else {
            virtual_etc_file(&full_path).is_some()
        };
        if exists { 0 } else { ENOENT }
    }

    // -----------------------------------------------------------------------
    // Descriptor duplication (`dup`/`dup2`/`dup3`/`fcntl`) & ioctl
    // -----------------------------------------------------------------------

    fn sys_ioctl(&mut self, mem: &mut GuestMem, fd_num: i32, req: u64, arg: u64) -> i64 {
        if let Some(rc) = self.try_common_ioctl(mem, fd_num, req, arg) {
            return rc;
        }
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
                let tty = self.tty.lock();
                let mut ws = [0u8; 8];
                ws[0..2].copy_from_slice(&tty.rows.to_le_bytes());
                ws[2..4].copy_from_slice(&tty.cols.to_le_bytes());
                drop(tty);
                if mem.write_guest(arg, &ws).is_err() {
                    return EFAULT;
                }
                0
            }
            TIOCSWINSZ => {
                let mut ws = [0u8; 8];
                if mem.read_guest(arg, &mut ws).is_err() {
                    return EFAULT;
                }
                let mut tty = self.tty.lock();
                let rows = u16::from_le_bytes([ws[0], ws[1]]);
                let cols = u16::from_le_bytes([ws[2], ws[3]]);
                if rows > 0 {
                    tty.rows = rows;
                }
                if cols > 0 {
                    tty.cols = cols;
                }
                0
            }
            TIOCGPGRP => {
                let pgid = self.tty.lock().fg_pgid;
                if mem.write_guest_u32(arg, pgid).is_err() {
                    return EFAULT;
                }
                0
            }
            TIOCSPGRP => {
                let Ok(pgid) = mem.read_guest_u32(arg) else {
                    return EFAULT;
                };
                self.tty.lock().fg_pgid = pgid;
                0
            }
            TCGETS => {
                let termios = self.tty.lock().termios;
                if mem.write_guest(arg, &termios).is_err() {
                    return EFAULT;
                }
                0
            }
            TCSETS | TCSETSW | TCSETSF => {
                let mut termios = [0u8; 36];
                if mem.read_guest(arg, &mut termios).is_err() {
                    return EFAULT;
                }
                let mut tty = self.tty.lock();
                tty.termios = termios;
                if req == TCSETSF {
                    tty.canon_line.clear();
                    tty.ready.clear();
                }
                0
            }
            TCGETS2 => {
                let tty = self.tty.lock();
                let mut termios2 = [0u8; 44];
                termios2[0..36].copy_from_slice(&tty.termios);
                termios2[36..40].copy_from_slice(&tty.ispeed.to_le_bytes());
                termios2[40..44].copy_from_slice(&tty.ospeed.to_le_bytes());
                drop(tty);
                if mem.write_guest(arg, &termios2).is_err() {
                    return EFAULT;
                }
                0
            }
            TCSETS2 | TCSETSW2 | TCSETSF2 => {
                let mut termios2 = [0u8; 44];
                if mem.read_guest(arg, &mut termios2).is_err() {
                    return EFAULT;
                }
                let mut tty = self.tty.lock();
                tty.termios.copy_from_slice(&termios2[0..36]);
                tty.ispeed = u32::from_le_bytes(termios2[36..40].try_into().unwrap_or([0; 4]));
                tty.ospeed = u32::from_le_bytes(termios2[40..44].try_into().unwrap_or([0; 4]));
                if req == TCSETSF2 {
                    tty.canon_line.clear();
                    tty.ready.clear();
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
                    let mut f = fd.file.lock();
                    let acc = f.open_flags & (O_ACCMODE as u32);
                    f.open_flags = acc | ((arg as u32) & !(O_ACCMODE as u32));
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
/// - `x86_64`: `(flags, newsp, ptid, ctid, tls)` (`ctid` and `tls` are swapped)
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

/// Transparently resolve read-only Linux sysroot paths (e.g. `/lib/libc.so.6`, `/usr/lib/libm.so.6`)
/// from `/ext4<path>`, merged `/ext4/lib/<basename>` / `/ext4/usr/lib/<basename>`, or immutable
/// `cairn-store` objects (`linux.lib.<basename>` / `<basename>`).
fn resolve_sysroot_read_file(full_path: &str) -> Option<(Vec<u8>, bool, String)> {
    if can_try_ext4_sysroot(full_path) {
        let ext4_path = format!("/ext4{full_path}");
        if let Ok(bytes) = cairn::std::fs::read(&ext4_path) {
            return Some((bytes, false, ext4_path));
        }
    }
    if is_shared_lib_path(full_path) {
        if let Some(base) = full_path.rsplit('/').next().filter(|s| !s.is_empty()) {
            let direct_lib = full_path == format!("/lib/{base}")
                || full_path == format!("/usr/lib/{base}")
                || full_path == format!("/lib64/{base}")
                || full_path == format!("/usr/lib64/{base}");
            if direct_lib {
                for dir in ["/ext4/lib", "/ext4/usr/lib"] {
                    let cand = format!("{dir}/{base}");
                    if let Ok(bytes) = cairn::std::fs::read(&cand) {
                        return Some((bytes, false, cand));
                    }
                }
            }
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

/// Deterministic FNV-1a 64-bit inode derived from a canonical VFS path (`>= 1000`,
/// avoiding collisions with reserved synthetic inodes `1..999` and preventing `ld-linux.so`
/// from falsely deduplicating distinct shared libraries opened on reused file descriptors).
#[inline]
pub(crate) fn path_inode(path: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    1000u64.saturating_add(h % (u64::MAX - 1000))
}

#[inline]
fn store_inode(name: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in b"store:".iter().chain(name.as_bytes()) {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    1000u64.saturating_add(h % (u64::MAX - 1000))
}

#[inline]
fn is_bin_path(path: &str) -> bool {
    path.starts_with("/bin/") || path.starts_with("/usr/bin/")
}

#[inline]
fn file_mode_for_path(path: &str) -> u32 {
    if is_shared_lib_path(path) || is_bin_path(path) {
        S_IFREG | 0o755
    } else {
        S_IFREG | 0o644
    }
}

/// Transparently stat Linux sysroot paths via `/ext4<path>` or `cairn-store`.
fn resolve_sysroot_stat(full_path: &str) -> Option<(u64, u32, u32, i64)> {
    if can_try_ext4_sysroot(full_path) {
        let ext4_path = format!("/ext4{full_path}");
        if let Ok(meta) = cairn::std::fs::metadata(&ext4_path) {
            return if meta.is_dir {
                Some((path_inode(&ext4_path), S_IFDIR | 0o755, 2, meta.size as i64))
            } else {
                Some((
                    path_inode(&ext4_path),
                    file_mode_for_path(&ext4_path),
                    1,
                    meta.size as i64,
                ))
            };
        }
    }
    if is_shared_lib_path(full_path) {
        if let Some(base) = full_path.rsplit('/').next().filter(|s| !s.is_empty()) {
            let direct_lib = full_path == format!("/lib/{base}")
                || full_path == format!("/usr/lib/{base}")
                || full_path == format!("/lib64/{base}")
                || full_path == format!("/usr/lib64/{base}");
            if direct_lib {
                for dir in ["/ext4/lib", "/ext4/usr/lib"] {
                    let cand = format!("{dir}/{base}");
                    if let Ok(meta) = cairn::std::fs::metadata(&cand)
                        && !meta.is_dir
                    {
                        return Some((
                            path_inode(&cand),
                            S_IFREG | 0o755,
                            1,
                            meta.size as i64,
                        ));
                    }
                }
            }
            let store_key = format!("linux.lib.{base}");
            if let Ok(bytes) = cairn::std::store::get(&store_key) {
                return Some((
                    store_inode(&store_key),
                    file_mode_for_path(&store_key),
                    1,
                    bytes.len() as i64,
                ));
            }
            if let Ok(bytes) = cairn::std::store::get(base) {
                return Some((
                    store_inode(base),
                    file_mode_for_path(base),
                    1,
                    bytes.len() as i64,
                ));
            }
        }
    }
    if is_bin_path(full_path) {
        if let Some(base) = full_path.rsplit('/').next().filter(|s| !s.is_empty()) {
            if let Ok(bytes) = cairn::std::store::get(base) {
                return Some((
                    store_inode(base),
                    S_IFREG | 0o755,
                    1,
                    bytes.len() as i64,
                ));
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

    fn trap_frame(arch_id: u32, nr: u64, args: [u64; 6], vcore_id: u32) -> SyscallTrapFrame {
        SyscallTrapFrame {
            nr,
            args,
            pc: 0x4000_1234,
            sp: 0x7EFF_F000,
            tls_base: 0x5000_9000,
            ret: 0,
            child_domain_id: 2,
            child_vcore_id: vcore_id,
            arch_id,
            _pad: 0,
        }
    }

    #[test]
    fn end_to_end_uname_and_rseq_across_all_arches() {
        use crate::guest_mem::test_mock_kernel::with_mock_guest_kernel;

        with_mock_guest_kernel(|| {
            let mut gm = GuestMem::new(CapId(1), CapId(2));
            let mut pending = VecDeque::new();
            let buf_va = gm
                .mmap_anon(0, 4096, 3, MapFixedMode::None, &mut pending)
                .unwrap();
            let mut emu = LinuxEmuState::new(10, "/bin/test");

            for &(arch, nr_uname, nr_rseq, expected_machine) in &[
                (trap_arch::AARCH64, 160u64, 293u64, "aarch64"),
                (trap_arch::X86_64, 63u64, 334u64, "x86_64"),
                (trap_arch::RISCV64, 160u64, 293u64, "riscv64"),
            ] {
                // `uname`
                let f = trap_frame(arch, nr_uname, [buf_va, 0, 0, 0, 0, 0], 0);
                assert_eq!(emu.dispatch(&mut gm, &f, &mut pending), SyscallAction::Resume(0));
                let mut uts = [0u8; 390];
                gm.read_guest(buf_va, &mut uts).unwrap();
                fn cstr(slice: &[u8]) -> &str {
                    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                    core::str::from_utf8(&slice[..nul]).unwrap()
                }
                assert_eq!(cstr(&uts[0..65]), "Linux");
                let release = cstr(&uts[130..195]);
                assert_eq!(release, "6.6.0-cairn");
                let mut parts = release.split(['.', '-']);
                let major: u32 = parts.next().unwrap().parse().unwrap();
                let minor: u32 = parts.next().unwrap().parse().unwrap();
                assert!((major, minor) >= (5, 15), "glibc requires release >= 5.15.0");
                assert_eq!(cstr(&uts[260..325]), expected_machine);

                // `rseq` must return `-ENOSYS` cleanly.
                let fr = trap_frame(arch, nr_rseq, [buf_va, 32, 0, 0x5305_3053, 0, 0], 0);
                assert_eq!(
                    emu.dispatch(&mut gm, &fr, &mut pending),
                    SyscallAction::Resume(ENOSYS)
                );
            }

            gm.cleanup(&mut pending);
        });
    }

    #[test]
    fn end_to_end_statx_fstat_newfstatat_parity_and_unique_inodes() {
        use crate::guest_mem::test_mock_kernel::with_mock_guest_kernel;
        use cairn::mock::{MockHost, MockStoreObj, with_mock_runtime};

        let mut host = MockHost::new()
            .with_file("/ext4/lib/libc.so.6", vec![0x7F; 8192])
            .with_file("/ext4/lib/libm.so.6", vec![0x55; 4096]);
        host.store.insert(
            String::from("linux.lib.libz.so.1"),
            MockStoreObj::new(1, vec![0xAA; 1234]),
        );

        let _ = with_mock_runtime(host, || {
            with_mock_guest_kernel(|| {
                let mut gm = GuestMem::new(CapId(1), CapId(2));
                let mut pending = VecDeque::new();
                let scratch = gm
                    .mmap_anon(0, 8192, 3, MapFixedMode::None, &mut pending)
                    .unwrap();
                let path_va = scratch;
                let stat_va = scratch + 512;
                let statx_va = scratch + 1024;
                let mut emu = LinuxEmuState::new(10, "/bin/app");

                // 1. Open `/lib/libc.so.6` (resolved via `/ext4/lib/libc.so.6`), check fstat/newfstatat/statx parity.
                gm.write_guest(path_va, b"/lib/libc.so.6\0").unwrap();
                let SyscallAction::Resume(fd_libc) = emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 56, [AT_FDCWD as u64, path_va, O_RDONLY, 0, 0, 0], 0),
                    &mut pending,
                ) else {
                    panic!("expected openat resume");
                };
                assert_eq!(fd_libc, 3);

                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 80, [fd_libc as u64, stat_va, 0, 0, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                let mut st_fd = [0u8; 128];
                gm.read_guest(stat_va, &mut st_fd).unwrap();
                let fd_ino = u64::from_le_bytes(st_fd[8..16].try_into().unwrap());
                let fd_mode = u32::from_le_bytes(st_fd[16..20].try_into().unwrap());
                let fd_size = i64::from_le_bytes(st_fd[48..56].try_into().unwrap());
                assert_eq!(fd_size, 8192);
                assert_eq!(fd_mode, S_IFREG | 0o755);

                // `newfstatat("/lib/libc.so.6")` must match `fstat(fd_libc)` exactly.
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(
                            trap_arch::AARCH64,
                            79,
                            [AT_FDCWD as u64, path_va, stat_va, 0, 0, 0],
                            0,
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                let mut st_path = [0u8; 128];
                gm.read_guest(stat_va, &mut st_path).unwrap();
                assert_eq!(st_fd, st_path, "newfstatat must match fstat byte-for-byte");

                // `statx("/lib/libc.so.6")` and `statx(fd_libc, "", AT_EMPTY_PATH)` must match too.
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(
                            trap_arch::AARCH64,
                            291,
                            [AT_FDCWD as u64, path_va, 0, 0x7FF, statx_va, 0],
                            0,
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                let mut sx = [0u8; 256];
                gm.read_guest(statx_va, &mut sx).unwrap();
                assert_eq!(u32::from_le_bytes(sx[0..4].try_into().unwrap()), 0x07FF);
                assert_eq!(u16::from_le_bytes(sx[28..30].try_into().unwrap()), fd_mode as u16);
                assert_eq!(u64::from_le_bytes(sx[32..40].try_into().unwrap()), fd_ino);
                assert_eq!(u64::from_le_bytes(sx[40..48].try_into().unwrap()), 8192);

                gm.write_guest(path_va, b"\0").unwrap();
                // Empty path WITHOUT `AT_EMPTY_PATH` must return `-ENOENT` for both `statx` and `newfstatat`.
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(
                            trap_arch::AARCH64,
                            291,
                            [AT_FDCWD as u64, path_va, 0, 0x7FF, statx_va, 0],
                            0,
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume(ENOENT)
                );
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(
                            trap_arch::AARCH64,
                            79,
                            [AT_FDCWD as u64, path_va, stat_va, 0, 0, 0],
                            0,
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume(ENOENT)
                );
                // Conflicting `AT_STATX_FORCE_SYNC | AT_STATX_DONT_SYNC` must return `-EINVAL`.
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(
                            trap_arch::AARCH64,
                            291,
                            [fd_libc as u64, path_va, AT_EMPTY_PATH | 0x6000, 0x7FF, statx_va, 0],
                            0,
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume(EINVAL)
                );
                // Empty path WITH `AT_EMPTY_PATH` stats `fd_libc`.
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(
                            trap_arch::AARCH64,
                            291,
                            [fd_libc as u64, path_va, AT_EMPTY_PATH, 0x7FF, statx_va, 0],
                            0,
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                let mut sx_fd = [0u8; 256];
                gm.read_guest(statx_va, &mut sx_fd).unwrap();
                assert_eq!(sx_fd, sx);

                // 2. Close fd 3 and open `/lib/libm.so.6` (reusing fd 3): inode MUST differ!
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 57, [fd_libc as u64, 0, 0, 0, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                gm.write_guest(path_va, b"/lib/libm.so.6\0").unwrap();
                let SyscallAction::Resume(fd_libm) = emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 56, [AT_FDCWD as u64, path_va, O_RDONLY, 0, 0, 0], 0),
                    &mut pending,
                ) else {
                    panic!();
                };
                assert_eq!(fd_libm, 3, "fd 3 reused like ld-linux.so");
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 80, [fd_libm as u64, stat_va, 0, 0, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                let mut st_libm = [0u8; 128];
                gm.read_guest(stat_va, &mut st_libm).unwrap();
                let libm_ino = u64::from_le_bytes(st_libm[8..16].try_into().unwrap());
                assert_ne!(libm_ino, fd_ino, "distinct .so files must have distinct st_ino");

                // 3. `statx` & `openat` over `cairn-store` (`linux.lib.libz.so.1`) agree on size & ino.
                gm.write_guest(path_va, b"/lib/libz.so.1\0").unwrap();
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(
                            trap_arch::AARCH64,
                            291,
                            [AT_FDCWD as u64, path_va, 0, 0x7FF, statx_va, 0],
                            0,
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                let mut sx_z = [0u8; 256];
                gm.read_guest(statx_va, &mut sx_z).unwrap();
                let z_ino = u64::from_le_bytes(sx_z[32..40].try_into().unwrap());
                assert_eq!(u64::from_le_bytes(sx_z[40..48].try_into().unwrap()), 1234);
                let SyscallAction::Resume(fd_z) = emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 56, [AT_FDCWD as u64, path_va, O_RDONLY, 0, 0, 0], 0),
                    &mut pending,
                ) else {
                    panic!();
                };
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 80, [fd_z as u64, stat_va, 0, 0, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                let mut st_z = [0u8; 128];
                gm.read_guest(stat_va, &mut st_z).unwrap();
                assert_eq!(u64::from_le_bytes(st_z[8..16].try_into().unwrap()), z_ino);

                gm.cleanup(&mut pending);
            });
        });
    }

    #[test]
    fn end_to_end_file_backed_mmap_map_fixed_mprotect_pread64_lseek() {
        use crate::guest_mem::test_mock_kernel::with_mock_guest_kernel;
        use crate::guest_mem::{PROT_EXEC, PROT_READ, PROT_WRITE};
        use cairn::mock::{MockHost, with_mock_runtime};

        // Construct a 3-page fake shared library in `/ext4/lib/libdemo.so`:
        //   page 0 [0x0000..0x1000): ELF header marker 0xAA
        //   page 1 [0x1000..0x2000): .text code marker 0xBB
        //   page 2 [0x2000..0x2800): 2 KiB initialized .data marker 0xCC (rest zero-padded .bss)
        let mut so_bytes = vec![0u8; 0x2800];
        so_bytes[0x0000..0x1000].fill(0xAA);
        so_bytes[0x1000..0x2000].fill(0xBB);
        so_bytes[0x2000..0x2800].fill(0xCC);
        so_bytes[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);

        let host = MockHost::new().with_file("/ext4/lib/libdemo.so", so_bytes);

        let _ = with_mock_runtime(host, || {
            with_mock_guest_kernel(|| {
                let mut gm = GuestMem::new(CapId(1), CapId(2));
                let mut pending = VecDeque::new();
                let scratch = gm
                    .mmap_anon(0, 4096, PROT_READ | PROT_WRITE, MapFixedMode::None, &mut pending)
                    .unwrap();
                let mut emu = LinuxEmuState::new(10, "/bin/app");

                // 1. `openat("/lib/libdemo.so", O_RDONLY)`
                gm.write_guest(scratch, b"/lib/libdemo.so\0").unwrap();
                let SyscallAction::Resume(fd) = emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 56, [AT_FDCWD as u64, scratch, O_RDONLY, 0, 0, 0], 0),
                    &mut pending,
                ) else {
                    panic!();
                };
                assert!(fd >= 3);

                // 2. `pread64(fd, buf, 16, 0x1000)` reads `.text` without moving cursor from 0.
                let io_buf = scratch + 256;
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 67, [fd as u64, io_buf, 16, 0x1000, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(16)
                );
                let mut got = [0u8; 16];
                gm.read_guest(io_buf, &mut got).unwrap();
                assert_eq!(got, [0xBB; 16]);

                // 3. `read(fd, buf, 4)` still reads from offset 0 (`\x7fELF`), then `lseek` works.
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 63, [fd as u64, io_buf, 4, 0, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(4)
                );
                let mut hdr = [0u8; 4];
                gm.read_guest(io_buf, &mut hdr).unwrap();
                assert_eq!(&hdr, b"\x7fELF");
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 62, [fd as u64, 0, SEEK_END, 0, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0x2800)
                );
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 62, [fd as u64, 0x2000, SEEK_SET, 0, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0x2000)
                );

                // 4. `ld-linux.so` mapping sequence:
                //    a) Reserve 4 pages PROT_NONE
                let SyscallAction::Resume(base_i64) = emu.dispatch(
                    &mut gm,
                    &trap_frame(
                        trap_arch::AARCH64,
                        222,
                        [0, 4 * 4096, 0, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0],
                        0,
                    ),
                    &mut pending,
                ) else {
                    panic!();
                };
                assert!(base_i64 > 0);
                let base = base_i64 as u64;

                //    b) `MAP_FIXED_NOREPLACE` over reservation must fail with `EEXIST`.
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(
                            trap_arch::AARCH64,
                            222,
                            [
                                base + 4096,
                                4096,
                                PROT_READ | PROT_EXEC,
                                MAP_PRIVATE | MAP_FIXED_NOREPLACE,
                                fd as u64,
                                0x1000,
                            ],
                            0,
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume(EEXIST)
                );

                //    c) `MAP_FIXED` `.text` (RX) at `base + 0x1000` from file offset `0x1000`.
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(
                            trap_arch::AARCH64,
                            222,
                            [
                                base + 0x1000,
                                4096,
                                PROT_READ | PROT_EXEC,
                                MAP_PRIVATE | MAP_FIXED,
                                fd as u64,
                                0x1000,
                            ],
                            0,
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume((base + 0x1000) as i64)
                );
                let mut text_b = [0u8; 4];
                gm.read_guest(base + 0x1000, &mut text_b).unwrap();
                assert_eq!(text_b, [0xBB; 4]);

                //    d) `MAP_FIXED` `.data + .bss` (2 pages RW) at `base + 0x2000` from offset `0x2000`.
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(
                            trap_arch::AARCH64,
                            222,
                            [
                                base + 0x2000,
                                8192,
                                PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_FIXED,
                                fd as u64,
                                0x2000,
                            ],
                            0,
                        ),
                        &mut pending,
                    ),
                    SyscallAction::Resume((base + 0x2000) as i64)
                );
                let mut data_head = [0u8; 4];
                let mut bss_tail = [0u8; 4];
                gm.read_guest(base + 0x2000, &mut data_head).unwrap();
                gm.read_guest(base + 0x2800, &mut bss_tail).unwrap();
                assert_eq!(data_head, [0xCC; 4]);
                assert_eq!(bss_tail, [0x00; 4], "file-backed mmap tail must be zero-padded");

                //    e) `mprotect` RELRO split: page 2 -> PROT_READ, page 3 remains PROT_READ|PROT_WRITE.
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 226, [base + 0x2000, 4096, PROT_READ, 0, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                assert_eq!(
                    gm.write_guest_u32(base + 0x2000, 0x1234),
                    Err(EFAULT),
                    "RELRO page must reject writes"
                );
                assert!(
                    gm.write_guest_u32(base + 0x3000, 0x1234).is_ok(),
                    "post-RELRO page must remain writable"
                );

                //    f) `munmap` & `close`
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 215, [base, 4 * 4096, 0, 0, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );
                assert_eq!(
                    emu.dispatch(
                        &mut gm,
                        &trap_frame(trap_arch::AARCH64, 57, [fd as u64, 0, 0, 0, 0, 0], 0),
                        &mut pending,
                    ),
                    SyscallAction::Resume(0)
                );

                gm.cleanup(&mut pending);
            });
        });
    }

    #[test]
    fn end_to_end_futex_wait_wake_bitset_and_multithread_clone_exit() {
        use crate::guest_mem::test_mock_kernel::{
            futex_wakes, spawned_vcores, with_mock_guest_kernel,
        };
        use crate::guest_mem::{CLONE_DATA_VA, CLONE_TRAMPOLINE_VA, PROT_READ, PROT_WRITE};

        with_mock_guest_kernel(|| {
            let mut gm = GuestMem::new(CapId(1), CapId(2));
            let mut pending = VecDeque::new();
            let page = gm
                .mmap_anon(0, 8192, PROT_READ | PROT_WRITE, MapFixedMode::None, &mut pending)
                .unwrap();
            let futex_va = page;
            let ts_va = page + 16;
            let ptid_va = page + 64;
            let ctid_va = page + 68;
            let robust_head_out = page + 80;
            let robust_len_out = page + 88;
            let child_stack_top = page + 8192;

            let mut emu = LinuxEmuState::new(42, "/bin/mt-app");
            gm.write_guest_u32(futex_va, 7).unwrap();

            // 1. `futex` WAIT mismatch -> EAGAIN
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 98, [futex_va, FUTEX_WAIT | 0x80, 99, 0, 0, 0], 0),
                    &mut pending,
                ),
                SyscallAction::Resume(EAGAIN)
            );
            // 2. `futex` WAIT with `FUTEX_CLOCK_REALTIME` -> ENOSYS
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(
                        trap_arch::AARCH64,
                        98,
                        [futex_va, FUTEX_WAIT | FUTEX_CLOCK_REALTIME, 7, 0, 0, 0],
                        0,
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(ENOSYS)
            );
            // 3. `futex` WAIT match -> `SyscallAction::FutexWait` with relative timeout
            gm.write_guest_u64(ts_va, 0).unwrap();
            gm.write_guest_u64(ts_va + 8, 5_000_000).unwrap();
            let act = emu.dispatch(
                &mut gm,
                &trap_frame(trap_arch::AARCH64, 98, [futex_va, FUTEX_WAIT | 0x80, 7, ts_va, 0, 0], 0),
                &mut pending,
            );
            match act {
                SyscallAction::FutexWait {
                    uaddr,
                    expected,
                    timeout_ns,
                    vcore_id,
                    alive_threads,
                    ..
                } => {
                    assert_eq!(uaddr, futex_va);
                    assert_eq!(expected, 7);
                    assert_eq!(timeout_ns, Some(5_000_000));
                    assert_eq!(vcore_id, 0);
                    assert_eq!(alive_threads, 1);
                }
                other => panic!("expected FutexWait, got {other:?}"),
            }
            // 4. `FUTEX_WAIT_BITSET` / `FUTEX_WAKE_BITSET` reject `val3 == 0` with `EINVAL`.
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(
                        trap_arch::AARCH64,
                        98,
                        [futex_va, FUTEX_WAIT_BITSET | 0x80, 7, 0, 0, 0],
                        0,
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(EINVAL)
            );
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(
                        trap_arch::AARCH64,
                        98,
                        [futex_va, FUTEX_WAKE_BITSET | 0x80, 1, 0, 0, 0],
                        0,
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(EINVAL)
            );
            // Valid `FUTEX_WAKE_BITSET` submits `OP_FUTEX(WAKE)`.
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(
                        trap_arch::AARCH64,
                        98,
                        [futex_va, FUTEX_WAKE_BITSET | 0x80, 2, 0, 0, u32::MAX as u64],
                        0,
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(futex_wakes().len(), 1);
            assert_eq!(futex_wakes()[0].1, 2);

            // 5. `set_tid_address`, `set_robust_list` / `get_robust_list`, `gettid`
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 96, [ptid_va, 0, 0, 0, 0, 0], 0),
                    &mut pending,
                ),
                SyscallAction::Resume(42)
            );
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 99, [0x5000_1234, 24, 0, 0, 0, 0], 0),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(
                        trap_arch::AARCH64,
                        100,
                        [0, robust_head_out, robust_len_out, 0, 0, 0],
                        0,
                    ),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(gm.read_guest_u64(robust_head_out).unwrap(), 0x5000_1234);
            assert_eq!(gm.read_guest_u64(robust_len_out).unwrap(), 24);

            // 6. `clone(CLONE_THREAD | CLONE_VM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)`
            let clone_flags = CLONE_THREAD
                | CLONE_VM
                | CLONE_SETTLS
                | CLONE_PARENT_SETTID
                | CLONE_CHILD_SETTID
                | CLONE_CHILD_CLEARTID;
            let child_tls = 0x5000_A000u64;
            let SyscallAction::Resume(child_tid) = emu.dispatch(
                &mut gm,
                &trap_frame(
                    trap_arch::AARCH64,
                    220,
                    [clone_flags, child_stack_top, ptid_va, child_tls, ctid_va, 0],
                    0,
                ),
                &mut pending,
            ) else {
                panic!("expected clone resume");
            };
            assert_eq!(child_tid, 43);
            assert_eq!(gm.read_guest_u32(ptid_va).unwrap(), 43);
            assert_eq!(gm.read_guest_u32(ctid_va).unwrap(), 43);

            // Verify `OP_VCORE_CREATE` launched trampoline + populated `ThreadInitBlock`.
            let vcs = spawned_vcores();
            assert_eq!(vcs.len(), 1);
            assert_eq!(vcs[0].entry_va, CLONE_TRAMPOLINE_VA);
            assert_eq!(vcs[0].sp, child_stack_top);
            assert_eq!(vcs[0].arg0, CLONE_DATA_VA);
            assert_eq!(gm.read_guest_u64(CLONE_DATA_VA).unwrap(), 0x4000_1234);
            assert_eq!(gm.read_guest_u64(CLONE_DATA_VA + 8).unwrap(), child_stack_top);
            assert_eq!(gm.read_guest_u64(CLONE_DATA_VA + 16).unwrap(), child_tls);

            // Secondary VCore `gettid` returns `43`, `tgkill` validates tid.
            let child_vcore = vcs[0].vcore_id;
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 178, [0; 6], child_vcore),
                    &mut pending,
                ),
                SyscallAction::Resume(43)
            );
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 131, [42, 43, 0, 0, 0, 0], 0),
                    &mut pending,
                ),
                SyscallAction::Resume(0)
            );
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 131, [42, 9999, 0, 0, 0, 0], 0),
                    &mut pending,
                ),
                SyscallAction::Resume(ESRCH)
            );

            // Secondary VCore `exit(0)` zeros `*ctid_va` and returns `ExitThread` with wake address.
            let exit_act = emu.dispatch(
                &mut gm,
                &trap_frame(trap_arch::AARCH64, 93, [0; 6], child_vcore),
                &mut pending,
            );
            match exit_act {
                SyscallAction::ExitThread {
                    vcore_cap,
                    wake_futex_host_va,
                } => {
                    assert_eq!(vcore_cap, vcs[0].cap);
                    assert!(wake_futex_host_va.is_some());
                }
                other => panic!("expected ExitThread, got {other:?}"),
            }
            assert_eq!(gm.read_guest_u32(ctid_va).unwrap(), 0, "CLEARTID must zero *ctid");

            // Main VCore `exit_group(7)` terminates cleanly.
            assert_eq!(
                emu.dispatch(
                    &mut gm,
                    &trap_frame(trap_arch::AARCH64, 94, [7, 0, 0, 0, 0, 0], 0),
                    &mut pending,
                ),
                SyscallAction::Terminate(7)
            );

            gm.cleanup(&mut pending);
        });
    }
}
