//! Cairn-native structured service error type ([`CairnError`]) wrapping [`ErrorDetail`].
//!
//! Bridges zero-overhead negative `errno::*` fast paths with rich slab-backed diagnostics
//! (`cqe_flags::ERROR_DETAIL`), capability rights diffs, actionable hints, and causal chains.

use alloc::string::String;
use core::fmt;
use core::ops::Deref;

use cairn_abi::{ErrorDetail, ErrorKind, ErrorSubsys};

/// First-class Cairn structured service/RPC error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CairnError {
    detail: ErrorDetail,
}

impl CairnError {
    /// Wraps an [`ErrorDetail`] into a [`CairnError`].
    #[inline]
    pub const fn new(detail: ErrorDetail) -> Self {
        Self { detail }
    }

    /// Synthesizes a clean [`CairnError`] from a subsystem and negative `errno::*` code.
    pub fn from_errno(subsys: ErrorSubsys, code: i64) -> Self {
        Self {
            detail: ErrorDetail::from_errno(subsys, code),
        }
    }

    /// Creates a structured capability-missing-right error with exact bitmasks.
    pub fn missing_right(
        subsys: ErrorSubsys,
        missing_rights: u32,
        held_rights: u32,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            detail: ErrorDetail::new(
                subsys,
                ErrorKind::CapMissingRight,
                cairn_abi::errno::ERR_PERM,
                summary,
            )
            .with_rights(missing_rights, held_rights),
        }
    }

    /// Attaches a subject identifier to this error.
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.detail = self.detail.with_subject(subject);
        self
    }

    /// Attaches an actionable recovery hint to this error.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.detail = self.detail.with_hint(hint);
        self
    }

    /// Attaches a downstream causal [`CairnError`].
    pub fn with_cause(mut self, cause: CairnError) -> Self {
        self.detail = self.detail.with_cause(cause.detail);
        self
    }

    /// Returns the underlying negative `errno::*` code.
    #[inline]
    pub const fn errno(&self) -> i64 {
        self.detail.errno
    }

    /// Returns the semantic [`ErrorKind`].
    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.detail.kind
    }

    /// Returns the originating [`ErrorSubsys`].
    #[inline]
    pub const fn subsys(&self) -> ErrorSubsys {
        self.detail.subsys
    }

    /// Borrows the underlying [`ErrorDetail`].
    #[inline]
    pub const fn detail(&self) -> &ErrorDetail {
        &self.detail
    }

    /// Unwraps the inner [`ErrorDetail`].
    #[inline]
    pub fn into_detail(self) -> ErrorDetail {
        self.detail
    }
}

impl Deref for CairnError {
    type Target = ErrorDetail;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.detail
    }
}

impl From<ErrorDetail> for CairnError {
    #[inline]
    fn from(detail: ErrorDetail) -> Self {
        Self { detail }
    }
}

impl From<CairnError> for ErrorDetail {
    #[inline]
    fn from(err: CairnError) -> Self {
        err.detail
    }
}

impl From<CairnError> for i64 {
    #[inline]
    fn from(err: CairnError) -> Self {
        err.detail.errno
    }
}

impl fmt::Display for CairnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.detail, f)
    }
}
