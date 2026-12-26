#![no_std]
#![forbid(unsafe_code)]
//! Cairn OS bounded rotating userspace log engine over `cairn-store`.
//!
//! Zero external dependencies, `#![no_std]` + `alloc`, stable Rust 2024:
//! - Writes formatted log lines to tag-indexed `#log service=<service> seq=<N>` objects.
//! - Automatically rotates segments on byte threshold and prunes oldest segments to enforce
//!   a strict `<= max_segments * max_segment_bytes` disk usage cap per service.
//! - Drains lock-free kernel log records from [`cairn_abi::kmsg::KernelLogPage`] (`kmsg`).

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod logger;

pub use logger::{
    DEFAULT_MAX_SEGMENT_BYTES, DEFAULT_MAX_SEGMENTS, LogEntry, RotatingLogger, RotationPolicy,
    level_name, subsys_name,
};
