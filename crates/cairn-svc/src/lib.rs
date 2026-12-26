#![no_std]

//! Cairn OS out-of-process zero-copy SPSC service protocols (`cairn-svc`).
//!
//! Defines `#![no_std]` wire protocols, client handles, and trait adapters over
//! Cairn's asymmetric SPSC `RingProducer`/`RingConsumer`, shared `BufferSlab`,
//! `Doorbell`, and `ActiveBitmap` primitives:
//! - [`blk`]: Out-of-process block driver service protocol (`blk-svc`) with
//!   [`BlkServiceClient`] and [`RemoteBlockDevice`] implementing
//!   `cairn_fs::BlockReader` and `cairn_fs::BlockDevice`.

#[cfg(test)]
extern crate std;

/// Universal service self-description opcode reserved across all Cairn userspace
/// SPSC service rings (`0xFFFF`).
///
/// Allows any client, shell, or broker to introspect an unknown service ring
/// capability via a shared `BufferSlab` slice without prior protocol knowledge.
pub const SVC_OP_DESCRIBE: u16 = 0xFFFF;

pub mod blk;

pub use blk::{
    BLK_SVC_SHUTDOWN_MARKER, BlkServiceClient, RemoteBlockDevice, blk_op,
};
