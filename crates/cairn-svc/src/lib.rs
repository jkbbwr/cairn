#![no_std]

//! Cairn OS out-of-process zero-copy SPSC service protocols (`cairn-svc`).
//!
//! Defines `#![no_std]` wire protocols, client handles, and trait adapters over
//! Cairn's asymmetric SPSC `RingProducer`/`RingConsumer`, shared `BufferSlab`,
//! `Doorbell`, and `ActiveBitmap` primitives:
//! - [`wire`]: Bounds-checked zero-alloc binary and text wire codecs
//!   ([`WireWriter`], [`WireReader`], [`TextWriter`]).
//! - [`rpc`]: Generic `#![no_std]` SPSC RPC client ([`RpcClient`]) and daemon server
//!   ([`RpcServer`], [`ServerAction`]) transport primitives.
//! - [`blk`]: Out-of-process block driver service protocol (`blk-svc`) with
//!   [`BlkServiceClient`] and [`RemoteBlockDevice`] implementing
//!   `cairn_fs::BlockReader` and `cairn_fs::BlockDevice`.
//! - [`tty`]: Out-of-process serial console / TTY service protocol (`tty-svc`,
//!   `cairn.tty.v1`) with [`TtyServiceClient`].
//! - [`proc`]: Standalone program launch and supervisor I/O protocol
//!   (`cairn.proc.v1`) with [`LaunchHeader`], [`LaunchGrant`], [`LaunchView`],
//!   [`ProcClient`], [`ProcStdout`], [`StoreObjSummary`], and [`StoreSnapSummary`].
//! - [`broker`]: Out-of-process service registry and capability broker protocol
//!   (`broker-svc.elf`, `cairn.broker.v1`) with [`BrokerRecord`] and [`BrokerClient`].
//! - [`net`]: Out-of-process VirtIO-Net + TCP/IP/DNS/TLS network service protocol
//!   (`net-svc`, `cairn.net.v1`) with [`NetInfo`], [`TcpAccepted`], [`UdpRecvHeader`],
//!   and [`NetServiceClient`].
//! - [`sh_rpc`]: Least-privilege `TrustTier::User` shell RPC protocol (`cairn.sh.v1`)
//!   with [`ShellRpcClient`], [`ShSysInfo`], [`ShNetInfo`], [`WireWriter`], and
//!   [`WireReader`].

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(test)]
extern crate std;

/// Universal service self-description opcode reserved across all Cairn userspace
/// SPSC service rings (`0xFFFF`).
///
/// Allows any client, shell, or broker to introspect an unknown service ring
/// capability via a shared `BufferSlab` slice without prior protocol knowledge.
pub const SVC_OP_DESCRIBE: u16 = 0xFFFF;

#[cfg(feature = "alloc")]
pub mod audio;
#[cfg(feature = "alloc")]
pub mod blk;
pub mod broker;
#[cfg(feature = "alloc")]
pub mod crash;
#[cfg(feature = "alloc")]
pub mod dev;
#[cfg(feature = "alloc")]
pub mod dns;
#[cfg(feature = "alloc")]
pub mod error;
pub mod fb;
#[cfg(feature = "alloc")]
pub mod fs;
#[cfg(feature = "alloc")]
pub mod log_svc;
pub mod net;
pub mod perm;
pub mod proc;
pub mod pty;
pub mod rpc;
pub mod server;
#[cfg(feature = "alloc")]
pub mod session;
pub mod sh_rpc;
#[cfg(feature = "alloc")]
pub mod spec;
pub mod store_svc;
#[cfg(feature = "alloc")]
pub mod time;
#[cfg(feature = "alloc")]
pub mod trace;
pub mod tty;
pub mod usb;
pub mod vault;
#[cfg(feature = "alloc")]
pub mod wg;
pub mod wire;

#[cfg(feature = "alloc")]
pub use audio::{
    AUDIO_INFO_WIRE_SIZE, AUDIO_REQ_SLOT_IDX, AUDIO_RESP_SLOT_IDX, AUDIO_SVC_PROTOCOL,
    AUDIO_SVC_SHUTDOWN_MARKER, AudioHwStatus, AudioInfo, AudioRouter, AudioServiceClient,
    audio_backend, audio_op, audio_rights, audio_tone_kind,
};
#[cfg(feature = "alloc")]
pub use blk::{
    BLK_SVC_SHUTDOWN_MARKER, BlkServiceClient, RemoteBlockDevice, blk_op,
};
pub use broker::{
    BROKER_NAME_MAX, BROKER_PROTO_MAX, BROKER_RECORD_SIZE, BROKER_SHUTDOWN_MARKER,
    BrokerClient, BrokerRecord, broker_op,
};
#[cfg(feature = "alloc")]
pub use fs::{
    DirCapTable, Ext4Mount, FS_MAX_STAGED_WRITE_BYTES, FS_REQ_SLOT_IDX, FS_RESP_SLOT_IDX,
    FS_STAT_WIRE_SIZE, FS_SVC_PROTOCOL, FS_SVC_SHUTDOWN_MARKER, FS_WRITE_SMALL_MAX, FsDirEntry,
    FsKind, FsRouter, FsServiceClient, FsStat, MOUNTS_STORE_KIND, MOUNTS_STORE_NAME,
    MOUNTS_STORE_OWNER, MOUNTS_STORE_SCHEMA, MountInfo, MountSpec, MountsConfError,
    format_mounts_conf, fs_op, parse_mounts_conf,
};
pub use net::{
    HTTP_FLAG_INSECURE, HTTP_FLAG_TLS, MAX_NET_CLIENTS, NET_CLIENT_CHILD_STRIDE,
    NET_CLIENT_CHILD_VA, NET_CLIENT_SLAB_SLOT_SIZE, NET_CONF_STORE_KIND, NET_CONF_STORE_NAME,
    NET_CONF_STORE_ROLE, NET_CONF_STORE_SCHEMA, NET_CONF_STORE_SPACE, NET_INFO_SIZE, NET_READINESS_MAGIC,
    NET_READINESS_WORDS, NET_SVC_SHUTDOWN_MARKER, NetConfError, NetInfo, NetReadinessPage,
    NetServiceClient, TcpAccepted, UDP_RECV_HEADER_SIZE, UdpRecvHeader, ipv4_prefix_to_mask,
    net_op, parse_ipv4_quad,
};
#[cfg(feature = "alloc")]
pub use net::{NetConfig, format_net_conf, parse_net_conf};
pub use proc::{
    LAUNCH_FLAG_HAS_PROPS, LAUNCH_FLAG_INTERACTIVE, LAUNCH_MAGIC, LAUNCH_MAX_ARGS,
    LAUNCH_MAX_GRANTS, LAUNCH_PROP_MAGIC, LAUNCH_SLAB_SLOT_IDX, LIFECYCLE_MAGIC,
    LIFECYCLE_MAILBOX_SIZE, LIFECYCLE_MIN_SLOT_LEN, LaunchGrant, LaunchHeader, LaunchProp,
    LaunchPropValue, LaunchView, LifecycleEvent, LifecycleEventKind, LifecycleMailbox,
    LifecycleState, PROC_DATA_SLOT_IDX, PROC_REQ_SLOT_IDX, ProcClient, ProcStdout,
    PropSectionHeader, StoreObjSummary, StoreSnapSummary, decode_store_name_req,
    decode_store_obj_summary, decode_store_query_req, decode_store_snap_summary,
    decode_store_tag_pair, decode_store_tag_req, encode_launch_block,
    encode_launch_block_with_props, encode_store_name_req, encode_store_obj_summary,
    encode_store_query_req, encode_store_snap_summary, encode_store_tag_req, lifecycle_flag,
    init_lifecycle_mailbox_in_slab, lifecycle_mailbox_from_slab, lifecycle_mailbox_offset, proc_op, prop_kind,
};
pub use rpc::{
    DEFAULT_CLIENT_DOORBELL_TAG, DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH,
    DEFAULT_SERVER_DOORBELL_TAG, RpcClient, RpcServer, ServerAction, SysRingOps,
};
pub use server::{
    ClientSlot, ClientSlotConfig, ClientSlotTable, DEFAULT_CONSUMER_SLAB_SLOTS,
    attach_bootstrap_or_endpoint, park_with_wait_any, wait_any_ready,
};
pub use sh_rpc::{
    SH_EXEC_FLAG_CAPTURE_STDOUT, SH_HTTP_FLAG_TLS, SH_NET_INFO_SIZE, SH_REQ_SLOT_IDX,
    SH_RESP_SLOT_IDX, SH_RPC_PROTOCOL, SH_SYS_INFO_SIZE, ShNetInfo, ShSysInfo, ShellRpcClient,
    decode_exec_response, decode_fs_entry, decode_initrd_entry, decode_snap_entry,
    encode_exec_response, encode_fs_entry, encode_initrd_entry, encode_snap_entry,
    encode_store_obj_record, sh_op,
};
pub use tty::{TTY_SVC_SHUTDOWN_MARKER, TtyServiceClient, tty_op};
#[cfg(feature = "alloc")]
pub use trace::{
    DEFAULT_MAX_INFLIGHT, HISTOGRAM_BUCKETS, HISTOGRAM_LABELS, LatencyHistogram, LatencyTracker,
    MatchedCqe, OpcodeStat, ServiceProtocol, TraceEvent, TraceEventKind, TraceFilter, TraceStats,
    decode_opcode_name, decode_result_name, format_trace_json, format_trace_line,
};
#[cfg(feature = "alloc")]
pub use wg::{
    WG_BASE64_KEY_LEN, WG_DEFAULT_LISTEN_PORT, WG_GEN_KEY_FLAG_EXPORT_SECRET,
    WG_MAX_ALLOWED_IPS_PER_PEER, WG_REQ_SLOT_IDX, WG_RESP_SLOT_IDX, WG_SVC_PROTOCOL,
    WG_SVC_SHUTDOWN_MARKER, WgGeneratedKey, WgHandshakeInit, WgInterfaceConfig,
    WgInterfaceStatus, WgPeerStatus, WgReceiveResult, WgServiceClient, WgServiceEngine,
    WgTimerEvent, WgTimerKind, clamp_x25519_private_key, wg_base64_decode_32,
    wg_base64_encode_32, wg_base64_encode_string, wg_error_to_errno, wg_op,
};
pub use wire::{TextWriter, WireReader, WireWriter};
#[cfg(feature = "alloc")]
pub use error::CairnError;
pub use cairn_abi::{ErrorKind, ErrorSubsys};
#[cfg(feature = "alloc")]
pub use cairn_abi::{ErrorDetail, format_rights_bits};
