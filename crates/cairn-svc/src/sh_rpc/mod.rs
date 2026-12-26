//! Zero-copy SPSC least-privilege user shell RPC protocol (`cairn.sh.v1`).
//!
//! Connects a standalone `TrustTier::User` shell domain (`userspace/sh`, spawned as
//! `SPAWN_ROLE_IPC_PRODUCER`) to its root supervisor (`init`) over a single direct SPSC
//! `RingProducer`/`RingConsumer` pair, shared `BufferSlab` (slot 0 = request,
//! slot 1 = response), and Dekker `Doorbell`/`ActiveBitmap` wakeup channel.
//!
//! By construction this protocol exposes **only** non-privileged User-tier operations:
//! console I/O, monotonic/wall clocks, system summary, hardware entropy, `initrd` listing,
//! `cairn-store` object/snapshot CRUD, `/ext4` & `/boot` filesystem operations, networking
//! (`info`, `dns`, `ping`, `http`, `https`), and User-tier program execution.
//!
//! There are explicitly **zero** opcodes for capability revocation, privileged `spawn`,
//! CSpace inspection (`caps`), flight-recorder tracing (`trace`), ring tapping (`tap`),
//! PCIe enumeration, raw block I/O, kernel self-tests, or system shutdown.


pub use crate::wire::{WireReader, WireWriter};

mod client;
mod codec;
#[cfg(test)]
mod tests;

pub use client::ShellRpcClient;
pub use codec::{
    DEFAULT_IO_SLAB_OFFSET, SH_EXEC_FLAG_CAPTURE_STDOUT, SH_HTTP_FLAG_TLS, SH_NET_INFO_SIZE,
    SH_REQ_SLOT_IDX, SH_RESP_SLOT_IDX, SH_RPC_PROTOCOL, SH_SYS_INFO_SIZE, ShNetInfo, ShSysInfo,
    decode_exec_response, decode_fs_entry, decode_initrd_entry, decode_snap_entry,
    encode_exec_response, encode_fs_entry, encode_initrd_entry, encode_snap_entry,
    encode_store_obj_record, sh_op,
};
