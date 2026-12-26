//! Standard POSIX error numbers, flags, and ABI types for Cairn's userspace POSIX shim.

use alloc::string::String;

/// Result type for Level-1 POSIX operations, returning positive POSIX `errno` on failure.
pub type PosixResult<T> = Result<T, i32>;

// Standard POSIX positive error numbers.
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EIO: i32 = 5;
pub const EBADF: i32 = 9;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EEXIST: i32 = 17;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const EMFILE: i32 = 24;
pub const ENOSPC: i32 = 28;
pub const ESPIPE: i32 = 29;
pub const EPIPE: i32 = 32;
pub const ENOSYS: i32 = 38;
pub const ENOTEMPTY: i32 = 39;

/// Convert a negative `cairn_abi::errno::*` code into a positive POSIX `errno`.
#[inline]
pub const fn from_cairn_errno(e: i64) -> i32 {
    match e {
        cairn_abi::errno::OK => 0,
        cairn_abi::errno::ERR_INVAL => EINVAL,
        cairn_abi::errno::ERR_PERM => EPERM,
        cairn_abi::errno::ERR_BADCAP => EBADF,
        cairn_abi::errno::ERR_REVOKED => EACCES,
        cairn_abi::errno::ERR_NOMEM => ENOMEM,
        cairn_abi::errno::ERR_QUOTA => ENOSPC,
        cairn_abi::errno::ERR_AGAIN
        | cairn_abi::errno::ERR_BUSY
        | cairn_abi::errno::ERR_TIMEOUT => EAGAIN,
        cairn_abi::errno::ERR_DEADLOCK => EPERM,
        cairn_abi::errno::ERR_GRANT_EXPIRED => EACCES,
        cairn_abi::errno::ERR_DUP_SLOT => EEXIST,
        cairn_abi::errno::ERR_OVERFLOW => ENOSPC,
        cairn_abi::errno::ERR_NOSYS => ENOSYS,
        _ => EIO,
    }
}

// Open flags.
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_ACCMODE: u32 = 3;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_DIRECTORY: u32 = 0o200000;

/// Special `dirfd` value meaning "resolve relative to the current working directory".
pub const AT_FDCWD: i32 = -100;

// `lseek` whence values.
pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

// `poll` event/revent bitmask constants.
pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

// `mmap` protection and mapping flags.
pub const PROT_NONE: u32 = 0;
pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
pub const MAP_PRIVATE: u32 = 0x02;
pub const MAP_ANONYMOUS: u32 = 0x20;

// `clock_gettime` clock identifiers.
pub const CLOCK_REALTIME: i32 = 0;
pub const CLOCK_MONOTONIC: i32 = 1;

// File type bits in `Stat::st_mode`.
pub const S_IFMT: u32 = 0o170000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

/// File metadata returned by `stat` / `fstat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_size: u64,
}

impl Stat {
    #[inline]
    pub const fn is_file(&self) -> bool {
        (self.st_mode & S_IFMT) == S_IFREG
    }

    #[inline]
    pub const fn is_dir(&self) -> bool {
        (self.st_mode & S_IFMT) == S_IFDIR
    }

    #[inline]
    pub const fn is_fifo(&self) -> bool {
        (self.st_mode & S_IFMT) == S_IFIFO
    }

    #[inline]
    pub const fn is_chr(&self) -> bool {
        (self.st_mode & S_IFMT) == S_IFCHR
    }
}

/// File descriptor readiness entry passed to `poll`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

/// POSIX wall/monotonic timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// Directory entry returned by `readdir` / `PosixMount::list_dir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dirent {
    pub d_ino: u64,
    pub d_name: String,
    pub is_dir: bool,
}
