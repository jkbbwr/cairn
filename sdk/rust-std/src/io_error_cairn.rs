//! Cairn OS negative errno (`-1..-14`) mapping to `std::io::ErrorKind`.

use crate::fmt;
use crate::io;

pub fn errno() -> io::RawOsError {
    -1
}

pub fn is_interrupted(_code: io::RawOsError) -> bool {
    false
}

pub fn decode_error_kind(code: io::RawOsError) -> io::ErrorKind {
    match code {
        -1 => io::ErrorKind::InvalidInput,      // ERR_INVAL
        -2 => io::ErrorKind::PermissionDenied,  // ERR_PERM
        -3 => io::ErrorKind::InvalidInput,      // ERR_BADCAP
        -4 => io::ErrorKind::BrokenPipe,        // ERR_REVOKED
        -5 | -6 => io::ErrorKind::OutOfMemory,  // ERR_NOMEM / ERR_QUOTA
        -7 => io::ErrorKind::WouldBlock,        // ERR_AGAIN
        -8 => io::ErrorKind::ResourceBusy,      // ERR_BUSY
        -9 => io::ErrorKind::Deadlock,          // ERR_DEADLOCK
        -10 => io::ErrorKind::InvalidInput,     // ERR_GRANT_EXPIRED
        -11 => io::ErrorKind::AlreadyExists,    // ERR_DUP_SLOT
        -12 => io::ErrorKind::TimedOut,         // ERR_TIMEOUT
        -13 => io::ErrorKind::WriteZero,        // ERR_OVERFLOW
        -14 => io::ErrorKind::Unsupported,      // ERR_NOSYS
        _ => io::ErrorKind::Uncategorized,
    }
}

pub fn format_error(code: io::RawOsError, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let msg = match code {
        0 => "ok",
        -1 => "invalid argument (CAIRN_ERR_INVAL)",
        -2 => "permission denied (CAIRN_ERR_PERM)",
        -3 => "invalid capability (CAIRN_ERR_BADCAP)",
        -4 => "capability revoked (CAIRN_ERR_REVOKED)",
        -5 => "out of memory (CAIRN_ERR_NOMEM)",
        -6 => "memory quota exceeded (CAIRN_ERR_QUOTA)",
        -7 => "try again (CAIRN_ERR_AGAIN)",
        -8 => "resource busy (CAIRN_ERR_BUSY)",
        -9 => "deadlock detected (CAIRN_ERR_DEADLOCK)",
        -10 => "capability grant expired (CAIRN_ERR_GRANT_EXPIRED)",
        -11 => "duplicate slab slot (CAIRN_ERR_DUP_SLOT)",
        -12 => "timed out (CAIRN_ERR_TIMEOUT)",
        -13 => "buffer overflow (CAIRN_ERR_OVERFLOW)",
        -14 => "not supported (CAIRN_ERR_NOSYS)",
        _ => "unknown cairn error",
    };
    write!(f, "{msg}")
}
