#![no_std]
#![forbid(unsafe_code)]
//! Cairn OS native, pathless, Copy-on-Write (CoW) Object / Tag / Snapshot storage engine.
//!
//! Zero external dependencies, `#![no_std]` + `alloc`, stable Rust 2024:
//! - 4 KiB Copy-on-Write blocks over any [`cairn_fs::BlockDevice`].
//! - Dual atomic superblock ring (`txg % 2`) with automatic crash recovery.
//! - End-to-end Castagnoli CRC32C checksums on superblocks, catalogs, snapshot tables, and data extents.
//! - Pathless tag-indexed objects with transactional read-modify-write and immutable sealing.
//! - O(1) Copy-on-Write volume snapshots and O(1) rollback with snapshot-safe block reclamation.

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod crc32c;
pub mod envelope;
pub mod format;
pub mod store;

pub use crc32c::{crc32c, crc32c_update};
pub use envelope::{
    CAIRN_VAULT_ENVELOPE_MAGIC, CAIRN_VAULT_ENVELOPE_VERSION, DEK_LEN, KEK_LEN, KEY_SLOT_WIRE_LEN,
    MAX_KEY_SLOTS, NONCE_LEN, SALT_LEN, TAG_LEN, Dek, Kek, KeySlot, KeySlotKind, VaultEnvelope,
    decrypt_object_payload, encrypt_object_payload,
};
pub use format::{
    BLOCK_SIZE, Extent, FIRST_DATA_BLOCK, FORMAT_VERSION, MIN_VOLUME_BLOCKS, ObjectRecord,
    SECTORS_PER_BLOCK, SUPERBLOCK_MAGIC, SnapshotEntry, Superblock,
};
pub use store::{CairnStore, ObjId, ObjMeta, ObjectHandle, SnapshotInfo, StoreStats, Tag};
