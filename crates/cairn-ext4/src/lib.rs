#![no_std]

//! Zero-dependency `#![no_std]` + `alloc` read/write Linux `ext4` filesystem
//! over [`cairn_fs::BlockDevice`].
//!
//! Features:
//! - Genuine Linux-spec `ext4` on-disk layout (4 KiB blocks, 256-byte inodes,
//!   block group descriptor tables with 32-byte & 64-byte descriptor support).
//! - Ext4 extent trees (`EXT4_EXTENTS_FL`) with contiguous coalescing, depth-0 -> depth-1
//!   promotion, leaf splitting, and classic ext2/3 direct + indirect block read fallback.
//! - Linear directory entries (`ext4_dir_entry_2`) with entry splitting and coalescing.
//! - Inline fast symlinks (`<= 60` bytes) and extent-backed long symlinks.

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod fs;
pub mod layout;

pub use fs::{Ext4DirEntry, Ext4Stat, Ext4Volume};
