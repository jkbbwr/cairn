use alloc::string::String;
use core::fmt;

/// Error type for all `cairn-git` operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GitError {
    InvalidOid,
    InvalidObject(&'static str),
    CorruptZlib(&'static str),
    CorruptPack(&'static str),
    CorruptIndex(&'static str),
    CorruptSmartHttp(&'static str),
    NotFound(String),
    NotARepo,
    Io(String),
    AlreadyExists(String),
    InvalidRef(String),
    NothingToCommit,
    Unsupported(&'static str),
}

impl fmt::Display for GitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOid => f.write_str("invalid object ID"),
            Self::InvalidObject(msg) => write!(f, "invalid git object: {msg}"),
            Self::CorruptZlib(msg) => write!(f, "corrupt zlib/deflate stream: {msg}"),
            Self::CorruptPack(msg) => write!(f, "corrupt packfile: {msg}"),
            Self::CorruptIndex(msg) => write!(f, "corrupt git index: {msg}"),
            Self::CorruptSmartHttp(msg) => write!(f, "corrupt smart-http payload: {msg}"),
            Self::NotFound(what) => write!(f, "not found: {what}"),
            Self::NotARepo => f.write_str("not a git repository (no .git directory found)"),
            Self::Io(msg) => write!(f, "filesystem error: {msg}"),
            Self::AlreadyExists(what) => write!(f, "already exists: {what}"),
            Self::InvalidRef(r) => write!(f, "invalid reference: {r}"),
            Self::NothingToCommit => f.write_str("nothing to commit, working tree clean"),
            Self::Unsupported(msg) => write!(f, "unsupported: {msg}"),
        }
    }
}

pub type GitResult<T> = core::result::Result<T, GitError>;
