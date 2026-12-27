//! Error, result, exit code, and `Termination` types for Cairn OS userspace programs.

use alloc::string::String;
use core::fmt;

use cairn_abi::errno;
pub use cairn_abi::{ErrorDetail, ErrorKind, ErrorSubsys, format_rights_bits};
pub use cairn_svc::CairnError;

/// Unified error type for `cairn::std` operations and `#[cairn::main]` return values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Negative Cairn kernel or service errno (e.g. `errno::ERR_PERM`, `errno::ERR_NOMEM`).
    Errno(i64),
    /// Structured Cairn diagnostic error carrying subsystem, semantic kind, optional
    /// capability rights diff, subject, actionable hint, and causal chain.
    Detailed(ErrorDetail),
    /// Static human-readable message (e.g. CLI usage or validation failure).
    Message(&'static str),
    /// Owned human-readable error message.
    Owned(String),
    /// Operation requires an initialized runtime or `cairn.proc.v1` supervisor channel.
    NotAvailable(&'static str),
    /// Exit immediately with a specific non-zero status code and optional message.
    Exit {
        code: i32,
        message: Option<String>,
    },
}

/// Convenient `Result` alias defaulting to [`Error`].
pub type Result<T, E = Error> = core::result::Result<T, E>;

impl Error {
    /// Construct a static message error.
    #[inline]
    pub const fn msg(message: &'static str) -> Self {
        Self::Message(message)
    }

    /// Construct an owned message error.
    #[inline]
    pub fn owned(message: impl Into<String>) -> Self {
        Self::Owned(message.into())
    }

    /// Construct an explicit exit-code error with a message.
    #[inline]
    pub fn exit_with(code: i32, message: impl Into<String>) -> Self {
        Self::Exit {
            code,
            message: Some(message.into()),
        }
    }

    /// Construct an explicit silent exit-code error.
    #[inline]
    pub const fn exit_code(code: i32) -> Self {
        Self::Exit {
            code,
            message: None,
        }
    }

    /// Construct a structured diagnostic error from an [`ErrorDetail`].
    #[inline]
    pub const fn detailed(detail: ErrorDetail) -> Self {
        Self::Detailed(detail)
    }

    /// Returns the structured [`ErrorDetail`] if this is [`Error::Detailed`].
    #[inline]
    pub const fn detail(&self) -> Option<&ErrorDetail> {
        match self {
            Self::Detailed(d) => Some(d),
            _ => None,
        }
    }

    /// Returns the underlying negative Cairn errno if this is [`Error::Errno`] or
    /// [`Error::Detailed`].
    #[inline]
    pub const fn errno(&self) -> Option<i64> {
        match self {
            Self::Errno(e) => Some(*e),
            Self::Detailed(d) => Some(d.errno),
            _ => None,
        }
    }

    /// Returns the process exit status code corresponding to this error.
    #[inline]
    pub const fn status_code(&self) -> i64 {
        match self {
            Self::Exit { code, .. } => *code as i64,
            _ => 1,
        }
    }
}

impl From<i64> for Error {
    #[inline]
    fn from(code: i64) -> Self {
        Self::Errno(code)
    }
}

impl From<ErrorDetail> for Error {
    #[inline]
    fn from(detail: ErrorDetail) -> Self {
        Self::Detailed(detail)
    }
}

impl From<CairnError> for Error {
    #[inline]
    fn from(err: CairnError) -> Self {
        Self::Detailed(err.into_detail())
    }
}

impl From<&'static str> for Error {
    #[inline]
    fn from(msg: &'static str) -> Self {
        Self::Message(msg)
    }
}

impl From<String> for Error {
    #[inline]
    fn from(msg: String) -> Self {
        Self::Owned(msg)
    }
}

impl From<fmt::Error> for Error {
    #[inline]
    fn from(_: fmt::Error) -> Self {
        Self::Message("formatting error")
    }
}

/// Human-readable symbolic name for a Cairn errno code.
pub const fn errno_name(code: i64) -> &'static str {
    match code {
        errno::OK => "OK",
        errno::ERR_INVAL => "ERR_INVAL",
        errno::ERR_PERM => "ERR_PERM",
        errno::ERR_BADCAP => "ERR_BADCAP",
        errno::ERR_REVOKED => "ERR_REVOKED",
        errno::ERR_NOMEM => "ERR_NOMEM",
        errno::ERR_QUOTA => "ERR_QUOTA",
        errno::ERR_AGAIN => "ERR_AGAIN",
        errno::ERR_BUSY => "ERR_BUSY",
        errno::ERR_DEADLOCK => "ERR_DEADLOCK",
        errno::ERR_GRANT_EXPIRED => "ERR_GRANT_EXPIRED",
        errno::ERR_DUP_SLOT => "ERR_DUP_SLOT",
        errno::ERR_TIMEOUT => "ERR_TIMEOUT",
        errno::ERR_OVERFLOW => "ERR_OVERFLOW",
        errno::ERR_NOSYS => "ERR_NOSYS",
        _ => "ERR_UNKNOWN",
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Errno(code) => write!(f, "{} ({code})", errno_name(*code)),
            Self::Detailed(detail) => fmt::Display::fmt(detail, f),
            Self::Message(msg) => f.write_str(msg),
            Self::Owned(msg) => f.write_str(msg),
            Self::NotAvailable(what) => write!(f, "{what} not available"),
            Self::Exit {
                message: Some(msg), ..
            } => f.write_str(msg),
            Self::Exit { code, message: None } => write!(f, "exited with code {code}"),
        }
    }
}

/// Process exit status returned from `#[cairn::main]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitCode(pub i64);

impl ExitCode {
    pub const SUCCESS: Self = Self(0);
    pub const FAILURE: Self = Self(1);
}

impl From<u8> for ExitCode {
    #[inline]
    fn from(code: u8) -> Self {
        Self(code as i64)
    }
}

impl From<i32> for ExitCode {
    #[inline]
    fn from(code: i32) -> Self {
        Self(code as i64)
    }
}

/// Conversion from a `#[cairn::main]` return value to a Cairn process exit code.
pub trait Termination {
    /// Convert the return value into an exit status, optionally reporting errors.
    fn report(self) -> ExitCode;
}

impl Termination for () {
    #[inline]
    fn report(self) -> ExitCode {
        ExitCode::SUCCESS
    }
}

impl Termination for ExitCode {
    #[inline]
    fn report(self) -> ExitCode {
        self
    }
}

impl Termination for i32 {
    #[inline]
    fn report(self) -> ExitCode {
        ExitCode(self as i64)
    }
}

impl Termination for u32 {
    #[inline]
    fn report(self) -> ExitCode {
        ExitCode(self as i64)
    }
}

impl Termination for i64 {
    #[inline]
    fn report(self) -> ExitCode {
        ExitCode(self)
    }
}

impl<T: Termination> Termination for core::result::Result<T, Error> {
    fn report(self) -> ExitCode {
        match self {
            Ok(val) => val.report(),
            Err(Error::Exit { code, message }) => {
                if let Some(msg) = message {
                    crate::std::io::write_str(&msg);
                    if !msg.ends_with('\n') {
                        crate::std::io::write_str("\r\n");
                    }
                }
                ExitCode(code as i64)
            }
            Err(err) => {
                let _ = fmt::Write::write_fmt(
                    &mut crate::std::io::stdout(),
                    format_args!("\x1b[1;31merror:\x1b[0m {err}\r\n"),
                );
                ExitCode(err.status_code())
            }
        }
    }
}

impl<T: Termination> Termination for core::result::Result<T, &'static str> {
    fn report(self) -> ExitCode {
        match self {
            Ok(val) => val.report(),
            Err(msg) => {
                let _ = fmt::Write::write_fmt(
                    &mut crate::std::io::stdout(),
                    format_args!("\x1b[1;31merror:\x1b[0m {msg}\r\n"),
                );
                ExitCode::FAILURE
            }
        }
    }
}
