#![no_std]

//! Cairn OS out-of-process zero-copy SPSC service protocols (`cairn-svc`).
//!
//! Defines `#![no_std]` wire protocols, client handles, and trait adapters over
//! Cairn's asymmetric SPSC `RingProducer`/`RingConsumer`, shared `BufferSlab`,
//! `Doorbell`, and `ActiveBitmap` primitives:
//! - [`blk`]: Out-of-process block driver service protocol (`blk-svc`) with
//!   [`BlkServiceClient`] and [`RemoteBlockDevice`] implementing
//!   `cairn_fs::BlockReader` and `cairn_fs::BlockDevice`.
//! - [`tty`]: Out-of-process serial console / TTY service protocol (`tty-svc`,
//!   `cairn.tty.v1`) with [`TtyServiceClient`].
//! - [`proc`]: Standalone program launch and supervisor I/O protocol
//!   (`cairn.proc.v1`) with [`LaunchHeader`], [`LaunchGrant`], [`LaunchView`],
//!   [`ProcClient`], and [`ProcStdout`].
//! - [`broker`]: Out-of-process service registry and capability broker protocol
//!   (`brokerd.elf`, `cairn.broker.v1`) with [`BrokerRecord`] and [`BrokerClient`].
//! - [`net`]: Out-of-process VirtIO-Net + TCP/IP/DNS/TLS network service protocol
//!   (`net-svc`, `cairn.net.v1`) with [`NetInfo`], [`TcpAccepted`], [`UdpRecvHeader`],
//!   and [`NetServiceClient`].
//! - [`sh_rpc`]: Least-privilege `TrustTier::User` shell RPC protocol (`cairn.sh.v1`)
//!   with [`ShellRpcClient`], [`ShSysInfo`], [`ShNetInfo`], [`WireWriter`], and
//!   [`WireReader`].

#[cfg(test)]
extern crate std;

/// Universal service self-description opcode reserved across all Cairn userspace
/// SPSC service rings (`0xFFFF`).
///
/// Allows any client, shell, or broker to introspect an unknown service ring
/// capability via a shared `BufferSlab` slice without prior protocol knowledge.
pub const SVC_OP_DESCRIBE: u16 = 0xFFFF;

pub mod blk;
pub mod broker;
pub mod net;
pub mod proc;
pub mod sh_rpc;
pub mod tty;

pub use blk::{
    BLK_SVC_SHUTDOWN_MARKER, BlkServiceClient, RemoteBlockDevice, blk_op,
};
pub use broker::{
    BROKER_NAME_MAX, BROKER_PROTO_MAX, BROKER_RECORD_SIZE, BROKER_SHUTDOWN_MARKER,
    BrokerClient, BrokerRecord, broker_op,
};
pub use net::{
    HTTP_FLAG_TLS, NET_INFO_SIZE, NET_SVC_SHUTDOWN_MARKER, NetInfo, NetServiceClient, TcpAccepted,
    UDP_RECV_HEADER_SIZE, UdpRecvHeader, net_op,
};
pub use proc::{
    LAUNCH_FLAG_HAS_PROPS, LAUNCH_FLAG_INTERACTIVE, LAUNCH_MAGIC, LAUNCH_MAX_ARGS,
    LAUNCH_MAX_GRANTS, LAUNCH_PROP_MAGIC, LAUNCH_SLAB_SLOT_IDX, LaunchGrant, LaunchHeader,
    LaunchProp, LaunchPropValue, LaunchView, PROC_DATA_SLOT_IDX, PROC_REQ_SLOT_IDX, ProcClient,
    ProcStdout, PropSectionHeader, encode_launch_block, encode_launch_block_with_props, proc_op,
    prop_kind,
};
pub use sh_rpc::{
    SH_EXEC_FLAG_CAPTURE_STDOUT, SH_HTTP_FLAG_TLS, SH_NET_INFO_SIZE, SH_REQ_SLOT_IDX,
    SH_RESP_SLOT_IDX, SH_RPC_PROTOCOL, SH_SYS_INFO_SIZE, ShNetInfo, ShSysInfo, ShellRpcClient,
    WireReader, WireWriter, decode_exec_response, decode_fs_entry, decode_initrd_entry,
    decode_snap_entry, encode_exec_response, encode_fs_entry, encode_initrd_entry,
    encode_snap_entry, encode_store_obj_record, sh_op,
};
pub use tty::{TTY_SVC_SHUTDOWN_MARKER, TtyServiceClient, tty_op};
