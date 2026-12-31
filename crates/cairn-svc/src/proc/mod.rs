//! Zero-copy SPSC standalone program launch and I/O protocol (`cairn.proc.v1`).
//!
//! Connects a standalone Cairn ELF program running as `SPAWN_ROLE_IPC_PRODUCER`
//! (`is_producer = 1`) to its supervisor (`init` / `cairn-sh`) over a peer SPSC
//! `RingProducer`/`RingConsumer` pair, 16-slot shared `BufferSlab`,
//! `peer_doorbell_cap`, and `cap_endpoint_cap`.
//!
//! Launch arguments, flags, and pre-staged capability grants are passed by the
//! supervisor in shared `BufferSlab` slot [`LAUNCH_SLAB_SLOT_IDX`] (`15`).

mod client;
mod client_storage;
mod client_sys_net;
mod codec;
mod launch;
pub mod lifecycle;
#[cfg(test)]
mod tests;

pub use client::{ProcClient, ProcStdout};
pub use codec::{
    FS_STAT_WIRE_LEN, FsDirEntrySummary, FsStatSummary, IPC_CHANNEL_DEFAULT_VA,
    PROC_WAIT_FLAG_KILL, PROC_WAIT_FLAG_NONBLOCK, ProcDomainRecord, ProcSpawnIpcReply,
    SakInboxEntrySummary, StoreObjSummary, StoreSnapSummary, decode_fs_dir_entry,
    decode_fs_path_req, decode_fs_stat_resp, decode_proc_spawn_arg, decode_proc_spawn_env_count,
    decode_proc_spawn_env_pair, decode_proc_spawn_header, decode_sak_inbox_entry,
    decode_store_name_req, decode_store_obj_summary, decode_store_query_req,
    decode_store_snap_summary, decode_store_tag_pair, decode_store_tag_req, encode_fs_dir_entry,
    encode_fs_path_req, encode_fs_stat_resp, encode_proc_spawn_req, encode_sak_inbox_entry,
    encode_store_name_req, encode_store_obj_summary, encode_store_query_req,
    encode_store_snap_summary, encode_store_tag_req, proc_op,
};
pub use launch::{
    LAUNCH_FLAG_HAS_PROPS, LAUNCH_FLAG_INTERACTIVE, LAUNCH_MAGIC, LAUNCH_MAX_ARGS,
    LAUNCH_MAX_GRANTS, LAUNCH_PROP_MAGIC, LAUNCH_SLAB_SLOT_IDX, LaunchGrant, LaunchHeader,
    LaunchProp, LaunchPropValue, LaunchView, PROC_DATA_SLOT_IDX, PROC_REQ_SLOT_IDX,
    PropSectionHeader, encode_launch_block, encode_launch_block_with_props, prop_kind,
};
pub use lifecycle::{
    EXIT_INTERRUPTED, LIFECYCLE_MAGIC, LIFECYCLE_MAILBOX_SIZE, LIFECYCLE_MIN_SLOT_LEN,
    LifecycleEvent, LifecycleEventKind, LifecycleMailbox, LifecycleState, lifecycle_flag,
    init_lifecycle_mailbox_in_slab, lifecycle_mailbox_from_slab, lifecycle_mailbox_offset,
};
