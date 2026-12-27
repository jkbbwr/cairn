#![forbid(unsafe_code)]

//! Capability-native SPSC Ring & Service Protocol Tracer (`cairn-svc::trace`).
//!
//! Provides `#![no_std]` + `alloc` protocol decoding, SQE->CQE latency correlation,
//! event filtering, per-opcode statistics & latency histograms, and `strace`-style /
//! NDJSON formatting for live `OP_RING_TAP_ATTACH` consumers.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use core::fmt::{self, Write as _};
use core::str::FromStr;

use cairn_abi::{Cqe, Sqe, errno};

use crate::SVC_OP_DESCRIBE;
use crate::blk::blk_op;
use crate::broker::broker_op;
use crate::crash::crash_op;
use crate::dev::dev_op;
use crate::dns::dns_op;
use crate::fb::fb_op;
use crate::fs::fs_op;
use crate::log_svc::log_op;
use crate::net::net_op;
use crate::proc::proc_op;
use crate::pty::pty_op;
use crate::session::session_op;
use crate::store_svc::store_svc_op;
use crate::time::time_op;
use crate::tty::tty_op;
use crate::usb::usb_op;
use crate::vault::vault_op;

/// Default maximum number of unmatched in-flight SQEs tracked by [`LatencyTracker`].
pub const DEFAULT_MAX_INFLIGHT: usize = 256;

/// Known Cairn OS out-of-process SPSC service protocols.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ServiceProtocol {
    Broker,
    Fs,
    Store,
    Net,
    Vault,
    Pty,
    Usb,
    Fb,
    Tty,
    Blk,
    Time,
    Log,
    Session,
    Crash,
    Dns,
    Dev,
    Proc,
    #[default]
    Unknown,
}

impl ServiceProtocol {
    /// All 17 well-known Cairn service protocols (excluding [`Self::Unknown`]).
    pub const ALL_KNOWN: [ServiceProtocol; 17] = [
        Self::Broker,
        Self::Fs,
        Self::Store,
        Self::Net,
        Self::Vault,
        Self::Pty,
        Self::Usb,
        Self::Fb,
        Self::Tty,
        Self::Blk,
        Self::Time,
        Self::Log,
        Self::Session,
        Self::Crash,
        Self::Dns,
        Self::Dev,
        Self::Proc,
    ];

    /// Parses a protocol identifier (`"cairn.fs.v1"`), short name (`"fs"`), instance name
    /// (`"fs1"`, `"net1"`), or service binary name (`"fs-svc"`, `"store-svc"`).
    ///
    /// Returns [`Self::Unknown`] if unrecognized.
    pub fn parse(input: &str) -> Self {
        Self::from_name(input).unwrap_or(Self::Unknown)
    }

    /// Strict parser returning `None` for unrecognized protocol/service names
    /// (returns `Some(ServiceProtocol::Unknown)` only for `"unknown"` / `"raw"`).
    pub fn from_name(input: &str) -> Option<Self> {
        let raw = input.trim();
        if raw.is_empty() {
            return None;
        }
        // Normalize full protocol IDs like "cairn.fs.v1" or "cairn.store.v1" -> middle token.
        let lowered = raw.to_ascii_lowercase();
        let token = if let Some(rest) = lowered.strip_prefix("cairn.") {
            rest.split('.').next().unwrap_or(rest)
        } else {
            lowered.as_str()
        };
        // Strip common service suffixes ("-svc", ".elf") and trailing instance digits (e.g. "fs1").
        let token = token.strip_suffix(".elf").unwrap_or(token);
        let token = token.strip_suffix("-svc").unwrap_or(token);
        let token = token.trim_end_matches(|c: char| c.is_ascii_digit());

        match token {
            "broker" => Some(Self::Broker),
            "fs" | "vfs" => Some(Self::Fs),
            "store" => Some(Self::Store),
            "net" => Some(Self::Net),
            "vault" => Some(Self::Vault),
            "pty" => Some(Self::Pty),
            "usb" | "hid" => Some(Self::Usb),
            "fb" | "gpu" | "display" => Some(Self::Fb),
            "tty" | "console" => Some(Self::Tty),
            "blk" | "block" => Some(Self::Blk),
            "time" | "clock" | "ntp" => Some(Self::Time),
            "log" | "audit" => Some(Self::Log),
            "session" | "sess" => Some(Self::Session),
            "crash" => Some(Self::Crash),
            "dns" => Some(Self::Dns),
            "dev" | "device" => Some(Self::Dev),
            "proc" => Some(Self::Proc),
            "unknown" | "raw" => Some(Self::Unknown),
            _ => None,
        }
    }

    /// Canonical Cairn wire protocol identifier (e.g. `"cairn.fs.v1"`).
    #[inline]
    pub const fn protocol_id(self) -> &'static str {
        match self {
            Self::Broker => "cairn.broker.v1",
            Self::Fs => "cairn.fs.v1",
            Self::Store => "cairn.store.v1",
            Self::Net => "cairn.net.v1",
            Self::Vault => "cairn.vault.v1",
            Self::Pty => "cairn.pty.v1",
            Self::Usb => "cairn.usb.v1",
            Self::Fb => "cairn.fb.v1",
            Self::Tty => "cairn.tty.v1",
            Self::Blk => "cairn.blk.v1",
            Self::Time => "cairn.time.v1",
            Self::Log => "cairn.log.v1",
            Self::Session => "cairn.session.v1",
            Self::Crash => "cairn.crash.v1",
            Self::Dns => "cairn.dns.v1",
            Self::Dev => "cairn.dev.v1",
            Self::Proc => "cairn.proc.v1",
            Self::Unknown => "unknown",
        }
    }

    /// Crisp short protocol prefix used in `strace`-style output (e.g. `"fs"`, `"store"`).
    #[inline]
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Broker => "broker",
            Self::Fs => "fs",
            Self::Store => "store",
            Self::Net => "net",
            Self::Vault => "vault",
            Self::Pty => "pty",
            Self::Usb => "usb",
            Self::Fb => "fb",
            Self::Tty => "tty",
            Self::Blk => "blk",
            Self::Time => "time",
            Self::Log => "log",
            Self::Session => "session",
            Self::Crash => "crash",
            Self::Dns => "dns",
            Self::Dev => "dev",
            Self::Proc => "proc",
            Self::Unknown => "svc",
        }
    }

    /// Returns the static table of all known `(opcode, full_name)` entries for this protocol,
    /// including universal [`SVC_OP_DESCRIBE`] (`0xFFFF`).
    pub const fn known_opcodes(self) -> &'static [(u16, &'static str)] {
        match self {
            Self::Broker => BROKER_OPCODES,
            Self::Fs => FS_OPCODES,
            Self::Store => STORE_OPCODES,
            Self::Net => NET_OPCODES,
            Self::Vault => VAULT_OPCODES,
            Self::Pty => PTY_OPCODES,
            Self::Usb => USB_OPCODES,
            Self::Fb => FB_OPCODES,
            Self::Tty => TTY_OPCODES,
            Self::Blk => BLK_OPCODES,
            Self::Time => TIME_OPCODES,
            Self::Log => LOG_OPCODES,
            Self::Session => SESSION_OPCODES,
            Self::Crash => CRASH_OPCODES,
            Self::Dns => DNS_OPCODES,
            Self::Dev => DEV_OPCODES,
            Self::Proc => PROC_OPCODES,
            Self::Unknown => UNKNOWN_OPCODES,
        }
    }
}

impl fmt::Display for ServiceProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short_name())
    }
}

impl FromStr for ServiceProtocol {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_name(s).ok_or(())
    }
}

// ============================================================================
// Exhaustive Per-Service Opcode Tables
// ============================================================================

const BROKER_OPCODES: &[(u16, &str)] = &[
    (broker_op::REGISTER, "broker::REGISTER"),
    (broker_op::LOOKUP, "broker::LOOKUP"),
    (broker_op::LIST, "broker::LIST"),
    (broker_op::UNREGISTER, "broker::UNREGISTER"),
    (broker_op::SHUTDOWN, "broker::SHUTDOWN"),
    (broker_op::GRANT_CONNECT, "broker::GRANT_CONNECT"),
    (broker_op::LIST_COUNT, "broker::LIST_COUNT"),
    (SVC_OP_DESCRIBE, "broker::DESCRIBE"),
];

const FS_OPCODES: &[(u16, &str)] = &[
    (fs_op::LIST_DIR, "fs::LIST_DIR"),
    (fs_op::STAT, "fs::STAT"),
    (fs_op::READ_CHUNK, "fs::READ_CHUNK"),
    (fs_op::WRITE_SMALL, "fs::WRITE_SMALL"),
    (fs_op::WRITE_BEGIN, "fs::WRITE_BEGIN"),
    (fs_op::WRITE_CHUNK, "fs::WRITE_CHUNK"),
    (fs_op::WRITE_COMMIT, "fs::WRITE_COMMIT"),
    (fs_op::MKDIR, "fs::MKDIR"),
    (fs_op::REMOVE, "fs::REMOVE"),
    (fs_op::RENAME, "fs::RENAME"),
    (fs_op::SYNC, "fs::SYNC"),
    (fs_op::MOUNT, "fs::MOUNT"),
    (fs_op::UMOUNT, "fs::UMOUNT"),
    (fs_op::LIST_MOUNTS, "fs::LIST_MOUNTS"),
    (fs_op::LOAD_MOUNTS_CONF, "fs::LOAD_MOUNTS_CONF"),
    (fs_op::MINT_DIR_CAP, "fs::MINT_DIR_CAP"),
    (fs_op::ATTENUATE_DIR_CAP, "fs::ATTENUATE_DIR_CAP"),
    (fs_op::REVOKE_DIR_CAP, "fs::REVOKE_DIR_CAP"),
    (fs_op::SHUTDOWN, "fs::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "fs::DESCRIBE"),
];

const STORE_OPCODES: &[(u16, &str)] = &[
    (store_svc_op::INFO, "store::INFO"),
    (store_svc_op::GET, "store::GET"),
    (store_svc_op::PUT, "store::PUT"),
    (store_svc_op::QUERY, "store::QUERY"),
    (store_svc_op::SEAL, "store::SEAL"),
    (store_svc_op::DELETE, "store::DELETE"),
    (store_svc_op::SNAP_CREATE, "store::SNAP_CREATE"),
    (store_svc_op::SNAP_LIST, "store::SNAP_LIST"),
    (store_svc_op::ROLLBACK, "store::ROLLBACK"),
    (store_svc_op::MAP_SEALED, "store::MAP_SEALED"),
    (store_svc_op::SHUTDOWN, "store::SHUTDOWN"),
    (store_svc_op::APPEND, "store::APPEND"),
    (store_svc_op::TAG_EDIT, "store::TAG_EDIT"),
    (store_svc_op::GET_CHUNK, "store::GET_CHUNK"),
    (store_svc_op::PUT_BEGIN, "store::PUT_BEGIN"),
    (store_svc_op::PUT_CHUNK, "store::PUT_CHUNK"),
    (store_svc_op::PUT_COMMIT, "store::PUT_COMMIT"),
    (store_svc_op::UNSEAL, "store::UNSEAL"),
    (store_svc_op::PUT_SCOPED, "store::PUT_SCOPED"),
    (store_svc_op::GET_SCOPED, "store::GET_SCOPED"),
    (store_svc_op::GET_BY_ID, "store::GET_BY_ID"),
    (store_svc_op::META_BY_ID, "store::META_BY_ID"),
    (store_svc_op::DELETE_BY_ID, "store::DELETE_BY_ID"),
    (store_svc_op::FIND_AMBIGUOUS, "store::FIND_AMBIGUOUS"),
    (SVC_OP_DESCRIBE, "store::DESCRIBE"),
];

const NET_OPCODES: &[(u16, &str)] = &[
    (net_op::INFO, "net::INFO"),
    (net_op::PING, "net::PING"),
    (net_op::DNS_RESOLVE, "net::DNS_RESOLVE"),
    (net_op::HTTP_GET, "net::HTTP_GET"),
    (net_op::TCP_LISTEN, "net::TCP_LISTEN"),
    (net_op::TCP_ACCEPT, "net::TCP_ACCEPT"),
    (net_op::TCP_SEND, "net::TCP_SEND"),
    (net_op::TCP_RECV, "net::TCP_RECV"),
    (net_op::TCP_CLOSE, "net::TCP_CLOSE"),
    (net_op::UDP_SEND, "net::UDP_SEND"),
    (net_op::UDP_RECV, "net::UDP_RECV"),
    (net_op::TCP_CONNECT, "net::TCP_CONNECT"),
    (net_op::SHUTDOWN, "net::SHUTDOWN"),
    (net_op::HTTP_READ_CHUNK, "net::HTTP_READ_CHUNK"),
    (net_op::ATTACH_CLIENT, "net::ATTACH_CLIENT"),
    (net_op::DETACH_CLIENT, "net::DETACH_CLIENT"),
    (net_op::SET_CLIENT_POLICY, "net::SET_CLIENT_POLICY"),
    (net_op::GET_CLIENT_POLICY, "net::GET_CLIENT_POLICY"),
    (net_op::IPV6_INFO, "net::IPV6_INFO"),
    (net_op::DNS_RESOLVE_AAAA, "net::DNS_RESOLVE_AAAA"),
    (net_op::TCP_CONNECT_V6, "net::TCP_CONNECT_V6"),
    (net_op::TCP_LISTEN_V6, "net::TCP_LISTEN_V6"),
    (net_op::UDP_SEND_V6, "net::UDP_SEND_V6"),
    (net_op::UDP_RECV_V6, "net::UDP_RECV_V6"),
    (net_op::PING6, "net::PING6"),
    (net_op::TCP_ACCEPT_V6, "net::TCP_ACCEPT_V6"),
    (SVC_OP_DESCRIBE, "net::DESCRIBE"),
];

const VAULT_OPCODES: &[(u16, &str)] = &[
    (vault_op::STATUS, "vault::STATUS"),
    (vault_op::INIT_PASSPHRASE, "vault::INIT_PASSPHRASE"),
    (vault_op::UNLOCK_PASSPHRASE, "vault::UNLOCK_PASSPHRASE"),
    (vault_op::LOCK, "vault::LOCK"),
    (vault_op::GENERATE_KEY, "vault::GENERATE_KEY"),
    (vault_op::PUBLIC_KEY, "vault::PUBLIC_KEY"),
    (vault_op::SIGN_ED25519, "vault::SIGN_ED25519"),
    (vault_op::ECDH_X25519, "vault::ECDH_X25519"),
    (vault_op::SEAL_SECRET, "vault::SEAL_SECRET"),
    (vault_op::UNSEAL_SECRET, "vault::UNSEAL_SECRET"),
    (vault_op::LIST_KEYS, "vault::LIST_KEYS"),
    (vault_op::REVOKE_KEY, "vault::REVOKE_KEY"),
    (vault_op::EXPORT_ENVELOPE, "vault::EXPORT_ENVELOPE"),
    (vault_op::IMPORT_ENVELOPE, "vault::IMPORT_ENVELOPE"),
    (vault_op::SHUTDOWN, "vault::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "vault::DESCRIBE"),
];

const PTY_OPCODES: &[(u16, &str)] = &[
    (pty_op::OPEN, "pty::OPEN"),
    (pty_op::MASTER_WRITE, "pty::MASTER_WRITE"),
    (pty_op::MASTER_READ, "pty::MASTER_READ"),
    (pty_op::SLAVE_WRITE, "pty::SLAVE_WRITE"),
    (pty_op::SLAVE_READ, "pty::SLAVE_READ"),
    (pty_op::RESIZE, "pty::RESIZE"),
    (pty_op::GET_STATE, "pty::GET_STATE"),
    (pty_op::SET_MODE, "pty::SET_MODE"),
    (pty_op::POST_INTERRUPT, "pty::POST_INTERRUPT"),
    (pty_op::CLOSE, "pty::CLOSE"),
    (pty_op::SHUTDOWN, "pty::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "pty::DESCRIBE"),
];

const USB_OPCODES: &[(u16, &str)] = &[
    (usb_op::ENUM_INTERFACES, "usb::ENUM_INTERFACES"),
    (usb_op::CLAIM_INTERFACE, "usb::CLAIM_INTERFACE"),
    (usb_op::RELEASE_INTERFACE, "usb::RELEASE_INTERFACE"),
    (usb_op::CONTROL_XFER, "usb::CONTROL_XFER"),
    (usb_op::INTR_RECV, "usb::INTR_RECV"),
    (usb_op::BULK_XFER, "usb::BULK_XFER"),
    (usb_op::RESET_PORT, "usb::RESET_PORT"),
    (usb_op::SHUTDOWN, "usb::SHUTDOWN"),
    (usb_op::ATTACH_CLIENT, "usb::ATTACH_CLIENT"),
    (usb_op::DETACH_CLIENT, "usb::DETACH_CLIENT"),
    (SVC_OP_DESCRIBE, "usb::DESCRIBE"),
];

const FB_OPCODES: &[(u16, &str)] = &[
    (fb_op::INFO, "fb::INFO"),
    (fb_op::FLUSH, "fb::FLUSH"),
    (fb_op::SHUTDOWN, "fb::SHUTDOWN"),
    (fb_op::SURFACE_CREATE, "fb::SURFACE_CREATE"),
    (fb_op::SURFACE_ATTACH_MEM, "fb::SURFACE_ATTACH_MEM"),
    (fb_op::SURFACE_PRESENT, "fb::SURFACE_PRESENT"),
    (fb_op::SURFACE_DESTROY, "fb::SURFACE_DESTROY"),
    (fb_op::POLL_INPUT, "fb::POLL_INPUT"),
    (fb_op::SET_FOCUS, "fb::SET_FOCUS"),
    (fb_op::CLIPBOARD_SET, "fb::CLIPBOARD_SET"),
    (fb_op::CLIPBOARD_GET, "fb::CLIPBOARD_GET"),
    (fb_op::SURFACE_RESIZE_INFO, "fb::SURFACE_RESIZE_INFO"),
    (fb_op::TOGGLE_DASHBOARD, "fb::TOGGLE_DASHBOARD"),
    (fb_op::ATTACH_CLIENT, "fb::ATTACH_CLIENT"),
    (fb_op::DETACH_CLIENT, "fb::DETACH_CLIENT"),
    (fb_op::POLL_SPAWN_REQ, "fb::POLL_SPAWN_REQ"),
    (fb_op::SPAWN_APP, "fb::SPAWN_APP"),
    (fb_op::PUBLISH_DOMAINS, "fb::PUBLISH_DOMAINS"),
    (fb_op::QUERY_DOMAINS, "fb::QUERY_DOMAINS"),
    (fb_op::INJECT_INPUT, "fb::INJECT_INPUT"),
    (SVC_OP_DESCRIBE, "fb::DESCRIBE"),
];

const TTY_OPCODES: &[(u16, &str)] = &[
    (tty_op::ATTACH_IRQ, "tty::ATTACH_IRQ"),
    (tty_op::WRITE, "tty::WRITE"),
    (tty_op::READ, "tty::READ"),
    (tty_op::SHUTDOWN, "tty::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "tty::DESCRIBE"),
];

const BLK_OPCODES: &[(u16, &str)] = &[
    (blk_op::ATTACH, "blk::ATTACH"),
    (blk_op::INFO, "blk::INFO"),
    (blk_op::READ_SECTOR, "blk::READ_SECTOR"),
    (blk_op::WRITE_SECTOR, "blk::WRITE_SECTOR"),
    (blk_op::FLUSH, "blk::FLUSH"),
    (blk_op::SHUTDOWN, "blk::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "blk::DESCRIBE"),
];

const TIME_OPCODES: &[(u16, &str)] = &[
    (time_op::NOW, "time::NOW"),
    (time_op::SET_OFFSET, "time::SET_OFFSET"),
    (time_op::SLEW_ADJUST, "time::SLEW_ADJUST"),
    (time_op::SYNC_SAMPLE, "time::SYNC_SAMPLE"),
    (time_op::GET_TZ, "time::GET_TZ"),
    (time_op::SET_TZ, "time::SET_TZ"),
    (time_op::GET_STATUS, "time::GET_STATUS"),
    (time_op::SHUTDOWN, "time::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "time::DESCRIBE"),
];

const LOG_OPCODES: &[(u16, &str)] = &[
    (log_op::APPEND, "log::APPEND"),
    (log_op::APPEND_AUDIT, "log::APPEND_AUDIT"),
    (log_op::QUERY, "log::QUERY"),
    (log_op::VERIFY_AUDIT_CHAIN, "log::VERIFY_AUDIT_CHAIN"),
    (log_op::ROTATE_SEGMENT, "log::ROTATE_SEGMENT"),
    (log_op::STATS, "log::STATS"),
    (log_op::SHUTDOWN, "log::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "log::DESCRIBE"),
];

const SESSION_OPCODES: &[(u16, &str)] = &[
    (session_op::REGISTER_PRINCIPAL, "session::REGISTER_PRINCIPAL"),
    (session_op::REVOKE_PRINCIPAL, "session::REVOKE_PRINCIPAL"),
    (session_op::LIST_PRINCIPALS, "session::LIST_PRINCIPALS"),
    (session_op::OPEN_SESSION, "session::OPEN_SESSION"),
    (session_op::VERIFY_SESSION, "session::VERIFY_SESSION"),
    (session_op::TOUCH_ACTIVITY, "session::TOUCH_ACTIVITY"),
    (session_op::LOCK_SESSION, "session::LOCK_SESSION"),
    (session_op::UNLOCK_SESSION, "session::UNLOCK_SESSION"),
    (session_op::SET_ACTIVE_SPACE, "session::SET_ACTIVE_SPACE"),
    (session_op::ATTENUATE_SESSION, "session::ATTENUATE_SESSION"),
    (session_op::CLOSE_SESSION, "session::CLOSE_SESSION"),
    (session_op::LIST_SESSIONS, "session::LIST_SESSIONS"),
    (session_op::SHUTDOWN, "session::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "session::DESCRIBE"),
];

const CRASH_OPCODES: &[(u16, &str)] = &[
    (crash_op::RECORD_CRASH, "crash::RECORD_CRASH"),
    (crash_op::LIST_CRASHES, "crash::LIST_CRASHES"),
    (crash_op::GET_CRASH, "crash::GET_CRASH"),
    (crash_op::GET_CRASH_TEXT, "crash::GET_CRASH_TEXT"),
    (crash_op::CLEAR_CRASHES, "crash::CLEAR_CRASHES"),
    (crash_op::STATS, "crash::STATS"),
    (crash_op::SHUTDOWN, "crash::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "crash::DESCRIBE"),
];

const DNS_OPCODES: &[(u16, &str)] = &[
    (dns_op::RESOLVE_A, "dns::RESOLVE_A"),
    (dns_op::RESOLVE_AAAA, "dns::RESOLVE_AAAA"),
    (dns_op::RESOLVE_DUAL, "dns::RESOLVE_DUAL"),
    (dns_op::CACHE_INSERT, "dns::CACHE_INSERT"),
    (dns_op::CACHE_FLUSH, "dns::CACHE_FLUSH"),
    (dns_op::CACHE_STATS, "dns::CACHE_STATS"),
    (dns_op::ADD_HOST, "dns::ADD_HOST"),
    (dns_op::REMOVE_HOST, "dns::REMOVE_HOST"),
    (dns_op::LIST_HOSTS, "dns::LIST_HOSTS"),
    (dns_op::SET_UPSTREAM, "dns::SET_UPSTREAM"),
    (dns_op::REGISTER_MDNS, "dns::REGISTER_MDNS"),
    (dns_op::SHUTDOWN, "dns::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "dns::DESCRIBE"),
];

const DEV_OPCODES: &[(u16, &str)] = &[
    (dev_op::REGISTER_DEVICE, "dev::REGISTER_DEVICE"),
    (dev_op::DETACH_DEVICE, "dev::DETACH_DEVICE"),
    (dev_op::BIND_DRIVER, "dev::BIND_DRIVER"),
    (dev_op::UNBIND_DRIVER, "dev::UNBIND_DRIVER"),
    (dev_op::ADD_DRIVER_RULE, "dev::ADD_DRIVER_RULE"),
    (dev_op::MATCH_DEVICE, "dev::MATCH_DEVICE"),
    (dev_op::LIST_DEVICES, "dev::LIST_DEVICES"),
    (dev_op::POLL_EVENTS, "dev::POLL_EVENTS"),
    (dev_op::GET_POWER_STATE, "dev::GET_POWER_STATE"),
    (dev_op::UPDATE_POWER_STATE, "dev::UPDATE_POWER_STATE"),
    (dev_op::SHUTDOWN, "dev::SHUTDOWN"),
    (SVC_OP_DESCRIBE, "dev::DESCRIBE"),
];

const PROC_OPCODES: &[(u16, &str)] = &[
    (proc_op::WRITE_STDOUT, "proc::WRITE_STDOUT"),
    (proc_op::READ_STDIN, "proc::READ_STDIN"),
    (proc_op::STORE_GET, "proc::STORE_GET"),
    (proc_op::STORE_PUT, "proc::STORE_PUT"),
    (proc_op::FS_READ, "proc::FS_READ"),
    (proc_op::FS_WRITE, "proc::FS_WRITE"),
    (proc_op::EXIT, "proc::EXIT"),
    (proc_op::LIST_DOMAINS, "proc::LIST_DOMAINS"),
    (proc_op::REVOKE_DOMAIN, "proc::REVOKE_DOMAIN"),
    (proc_op::NET_DNS_RESOLVE, "proc::NET_DNS_RESOLVE"),
    (proc_op::NET_TCP_CONNECT, "proc::NET_TCP_CONNECT"),
    (proc_op::NET_TCP_LISTEN, "proc::NET_TCP_LISTEN"),
    (proc_op::NET_TCP_ACCEPT, "proc::NET_TCP_ACCEPT"),
    (proc_op::NET_TCP_SEND, "proc::NET_TCP_SEND"),
    (proc_op::NET_TCP_RECV, "proc::NET_TCP_RECV"),
    (proc_op::NET_TCP_CLOSE, "proc::NET_TCP_CLOSE"),
    (proc_op::NET_UDP_SEND, "proc::NET_UDP_SEND"),
    (proc_op::NET_UDP_RECV, "proc::NET_UDP_RECV"),
    (proc_op::STORE_QUERY, "proc::STORE_QUERY"),
    (proc_op::STORE_TAG, "proc::STORE_TAG"),
    (proc_op::STORE_SEAL, "proc::STORE_SEAL"),
    (proc_op::STORE_DELETE, "proc::STORE_DELETE"),
    (proc_op::STORE_SNAP_CREATE, "proc::STORE_SNAP_CREATE"),
    (proc_op::STORE_SNAP_LIST, "proc::STORE_SNAP_LIST"),
    (proc_op::STORE_ROLLBACK, "proc::STORE_ROLLBACK"),
    (proc_op::FS_LIST_DIR, "proc::FS_LIST_DIR"),
    (proc_op::FS_MKDIR, "proc::FS_MKDIR"),
    (proc_op::FS_REMOVE, "proc::FS_REMOVE"),
    (proc_op::FS_STAT, "proc::FS_STAT"),
    (proc_op::PROC_SPAWN, "proc::PROC_SPAWN"),
    (proc_op::NET_OPEN_CHANNEL, "proc::NET_OPEN_CHANNEL"),
    (proc_op::LIFECYCLE_POST, "proc::LIFECYCLE_POST"),
    (SVC_OP_DESCRIBE, "proc::DESCRIBE"),
];

const UNKNOWN_OPCODES: &[(u16, &str)] = &[(SVC_OP_DESCRIBE, "svc::DESCRIBE")];

/// Decodes a Cairn service `(protocol, opcode)` pair into its crisp human-readable name,
/// including universal [`SVC_OP_DESCRIBE`] (`0xFFFF`).
pub const fn decode_opcode_name(proto: ServiceProtocol, opcode: u16) -> &'static str {
    let table = proto.known_opcodes();
    let mut i = 0;
    while i < table.len() {
        if table[i].0 == opcode {
            return table[i].1;
        }
        i += 1;
    }
    match proto {
        ServiceProtocol::Broker => "broker::UNKNOWN",
        ServiceProtocol::Fs => "fs::UNKNOWN",
        ServiceProtocol::Store => "store::UNKNOWN",
        ServiceProtocol::Net => "net::UNKNOWN",
        ServiceProtocol::Vault => "vault::UNKNOWN",
        ServiceProtocol::Pty => "pty::UNKNOWN",
        ServiceProtocol::Usb => "usb::UNKNOWN",
        ServiceProtocol::Fb => "fb::UNKNOWN",
        ServiceProtocol::Tty => "tty::UNKNOWN",
        ServiceProtocol::Blk => "blk::UNKNOWN",
        ServiceProtocol::Time => "time::UNKNOWN",
        ServiceProtocol::Log => "log::UNKNOWN",
        ServiceProtocol::Session => "session::UNKNOWN",
        ServiceProtocol::Crash => "crash::UNKNOWN",
        ServiceProtocol::Dns => "dns::UNKNOWN",
        ServiceProtocol::Dev => "dev::UNKNOWN",
        ServiceProtocol::Proc => "proc::UNKNOWN",
        ServiceProtocol::Unknown => "svc::UNKNOWN",
    }
}

/// Decodes a Cairn CQE `result` into `"OK"` (for `>= 0`) or its symbolic `ERR_*` name.
pub const fn decode_result_name(result: i64) -> &'static str {
    if result >= 0 {
        return "OK";
    }
    match result {
        errno::ERR_INVAL => "ERR_INVAL",
        errno::ERR_PERM => "ERR_PERM",
        errno::ERR_BADCAP => "ERR_BADCAP",
        errno::ERR_REVOKED => "ERR_REVOKED",
        errno::ERR_NOMEM => "ERR_NOMEM",
        errno::ERR_QUOTA => "ERR_QUOTA",
        errno::ERR_AGAIN => "ERR_AGAIN",
        errno::ERR_BUSY => "ERR_BUSY",
        errno::ERR_DEADLOCK => "ERR_DEADLOCK",
        errno::ERR_GRANT_EXPIRED => "ERR_GRANT_EXPIRED",
        errno::ERR_DUP_SLOT => "ERR_DUP_SLOT",
        errno::ERR_TIMEOUT => "ERR_TIMEOUT",
        errno::ERR_OVERFLOW => "ERR_OVERFLOW",
        errno::ERR_NOSYS => "ERR_NOSYS",
        _ => "ERR_UNKNOWN",
    }
}

// ============================================================================
// Tapped Event Representation & Latency Correlator
// ============================================================================

/// Ring direction of a tapped event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceEventKind {
    Sqe,
    Cqe,
}

/// A single timestamped SQE or CQE observed on a live `OP_RING_TAP` attachment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceEvent {
    /// Monotonic capture timestamp in nanoseconds.
    pub mono_ns: u64,
    /// Submission (`Sqe`) or completion (`Cqe`).
    pub kind: TraceEventKind,
    /// Service opcode (directly from `Sqe.opcode`, or recovered via [`LatencyTracker`] for `Cqe`).
    pub opcode: u16,
    /// `true` when `opcode` is populated (always `true` for SQEs; `true` for matched CQEs).
    pub opcode_known: bool,
    /// Correlation cookie (`Sqe.user_data` / `Cqe.user_data`).
    pub user_data: u64,
    /// `Sqe.cap_or_grant` for SQEs; `Cqe.aux32` for CQEs.
    pub cap_or_aux32: u32,
    /// `Sqe.flags as u32` for SQEs; `Cqe.flags` for CQEs.
    pub flags: u32,
    /// `Sqe.len` for SQEs; `0` for CQEs.
    pub len: u32,
    /// `Sqe.args` for SQEs; `[Cqe.aux64, 0, 0, 0]` for CQEs.
    pub args: [u64; 4],
    /// `0` for SQEs; `Cqe.result` for CQEs.
    pub result: i64,
}

impl TraceEvent {
    /// Captures a tapped [`Sqe`] at monotonic timestamp `mono_ns`.
    #[inline]
    pub const fn from_sqe(mono_ns: u64, sqe: &Sqe) -> Self {
        Self {
            mono_ns,
            kind: TraceEventKind::Sqe,
            opcode: sqe.opcode,
            opcode_known: true,
            user_data: sqe.user_data,
            cap_or_aux32: sqe.cap_or_grant,
            flags: sqe.flags as u32,
            len: sqe.len,
            args: sqe.args,
            result: 0,
        }
    }

    /// Captures a tapped [`Cqe`] at monotonic timestamp `mono_ns`, optionally annotated
    /// with the matched request `opcode` from [`LatencyTracker`].
    #[inline]
    pub const fn from_cqe(mono_ns: u64, cqe: &Cqe, matched_opcode: Option<u16>) -> Self {
        let (opcode, opcode_known) = match matched_opcode {
            Some(op) => (op, true),
            None => (0, false),
        };
        Self {
            mono_ns,
            kind: TraceEventKind::Cqe,
            opcode,
            opcode_known,
            user_data: cqe.user_data,
            cap_or_aux32: cqe.aux32,
            flags: cqe.flags,
            len: 0,
            args: [cqe.aux64, 0, 0, 0],
            result: cqe.result,
        }
    }

    /// Returns `true` if this event is a submission (`SQE`).
    #[inline]
    pub const fn is_sqe(&self) -> bool {
        matches!(self.kind, TraceEventKind::Sqe)
    }

    /// Returns `true` if this event is a completion (`CQE`).
    #[inline]
    pub const fn is_cqe(&self) -> bool {
        matches!(self.kind, TraceEventKind::Cqe)
    }

    /// Returns `true` if this event is a completion carrying a negative Cairn errno.
    #[inline]
    pub const fn is_error(&self) -> bool {
        matches!(self.kind, TraceEventKind::Cqe) && self.result < 0
    }
}

/// In-flight SQE metadata stored inside [`LatencyTracker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingSqe {
    mono_ns: u64,
    opcode: u16,
    seq: u64,
}

/// Result returned when [`LatencyTracker::match_cqe`] matches a CQE to an in-flight SQE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchedCqe {
    pub opcode: u16,
    pub latency_ns: u64,
    pub latency_us: u64,
}

/// Bounded correlator matching `(user_data, mono_ns)` from tapped SQEs to their CQEs.
#[derive(Clone, Debug)]
pub struct LatencyTracker {
    inflight: BTreeMap<u64, PendingSqe>,
    order: VecDeque<(u64, u64)>,
    max_inflight: usize,
    next_seq: u64,
    evicted: u64,
}

impl Default for LatencyTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyTracker {
    /// Creates a new tracker with [`DEFAULT_MAX_INFLIGHT`] capacity.
    pub fn new() -> Self {
        Self::with_max_inflight(DEFAULT_MAX_INFLIGHT)
    }

    /// Creates a new tracker bounded to at most `max_inflight` concurrent entries.
    pub fn with_max_inflight(max_inflight: usize) -> Self {
        let cap = max_inflight.max(1);
        Self {
            inflight: BTreeMap::new(),
            order: VecDeque::with_capacity(cap.min(256)),
            max_inflight: cap,
            next_seq: 1,
            evicted: 0,
        }
    }

    /// Records an observed SQE so its matching CQE can be correlated by `user_data`.
    pub fn record_sqe(&mut self, user_data: u64, opcode: u16, mono_ns: u64) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);

        // If `user_data` isn't already present and we are at capacity, evict oldest live entry.
        if !self.inflight.contains_key(&user_data) {
            while self.inflight.len() >= self.max_inflight {
                if let Some((old_ud, old_seq)) = self.order.pop_front() {
                    if self.inflight.get(&old_ud).is_some_and(|p| p.seq == old_seq) {
                        self.inflight.remove(&old_ud);
                        self.evicted = self.evicted.saturating_add(1);
                    }
                } else {
                    break;
                }
            }
        }

        self.inflight.insert(
            user_data,
            PendingSqe {
                mono_ns,
                opcode,
                seq,
            },
        );
        self.order.push_back((user_data, seq));

        // Trim stale order-queue tombstones if the queue grows well past live entries.
        if self.order.len() > self.max_inflight.saturating_mul(4) {
            self.order
                .retain(|&(ud, s)| self.inflight.get(&ud).is_some_and(|p| p.seq == s));
        }
    }

    /// Matches a tapped CQE against its in-flight SQE, returning opcode and round-trip latency.
    pub fn match_cqe(&mut self, user_data: u64, mono_ns: u64) -> Option<MatchedCqe> {
        let pending = self.inflight.remove(&user_data)?;
        let latency_ns = mono_ns.saturating_sub(pending.mono_ns);
        Some(MatchedCqe {
            opcode: pending.opcode,
            latency_ns,
            latency_us: latency_ns / 1_000,
        })
    }

    /// Number of currently unmatched in-flight SQEs.
    #[inline]
    pub fn inflight_count(&self) -> usize {
        self.inflight.len()
    }

    /// Total number of unmatched SQEs evicted due to capacity bounds.
    #[inline]
    pub const fn evicted_count(&self) -> u64 {
        self.evicted
    }

    /// Clears all in-flight tracking state.
    pub fn clear(&mut self) {
        self.inflight.clear();
        self.order.clear();
    }
}

// ============================================================================
// Event Filter & Latency Histogram Statistics
// ============================================================================

/// Predicate filter controlling which tapped events are emitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TraceFilter {
    /// If `Some`, only match events belonging to this [`ServiceProtocol`].
    pub protocol: Option<ServiceProtocol>,
    /// If `Some`, only match events whose known opcode equals this value.
    pub opcode_filter: Option<u16>,
    /// If `true`, only emit completion events whose `result < 0`.
    pub errors_only: bool,
    /// If `> 0`, only emit events with a matched latency `>= min_latency_us`.
    pub min_latency_us: u64,
}

impl TraceFilter {
    /// Returns `true` if `ev` (decoded under `proto` with optional `latency_us`) passes all filters.
    pub fn matches(
        &self,
        ev: &TraceEvent,
        proto: ServiceProtocol,
        latency_us: Option<u64>,
    ) -> bool {
        if let Some(required_proto) = self.protocol
            && required_proto != proto
        {
            return false;
        }
        if let Some(required_op) = self.opcode_filter
            && (!ev.opcode_known || ev.opcode != required_op)
        {
            return false;
        }
        if self.errors_only && !ev.is_error() {
            return false;
        }
        if self.min_latency_us > 0 {
            match latency_us {
                Some(us) if us >= self.min_latency_us => {}
                _ => return false,
            }
        }
        true
    }
}

/// Number of logarithmic latency buckets in [`LatencyHistogram`].
pub const HISTOGRAM_BUCKETS: usize = 8;

/// Human-readable labels for the 8 logarithmic latency buckets.
pub const HISTOGRAM_LABELS: [&str; HISTOGRAM_BUCKETS] = [
    "< 10 us",
    "10-49 us",
    "50-99 us",
    "100-499 us",
    "500-999 us",
    "1-4 ms",
    "5-49 ms",
    ">= 50 ms",
];

/// Compact 8-bucket logarithmic latency histogram in microseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LatencyHistogram {
    pub buckets: [u64; HISTOGRAM_BUCKETS],
}

impl LatencyHistogram {
    /// Maps a latency in microseconds to its bucket index (`0..HISTOGRAM_BUCKETS`).
    #[inline]
    pub const fn bucket_index(latency_us: u64) -> usize {
        if latency_us < 10 {
            0
        } else if latency_us < 50 {
            1
        } else if latency_us < 100 {
            2
        } else if latency_us < 500 {
            3
        } else if latency_us < 1_000 {
            4
        } else if latency_us < 5_000 {
            5
        } else if latency_us < 50_000 {
            6
        } else {
            7
        }
    }

    /// Records one latency sample (in microseconds).
    #[inline]
    pub fn record(&mut self, latency_us: u64) {
        let idx = Self::bucket_index(latency_us);
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
    }

    /// Total number of recorded latency samples across all buckets.
    pub fn total(&self) -> u64 {
        self.buckets.iter().copied().sum()
    }
}

/// Per-opcode counters and latency summary stored inside [`TraceStats`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpcodeStat {
    pub opcode: u16,
    pub sqe_count: u64,
    pub cqe_count: u64,
    pub error_count: u64,
    pub latency_samples: u64,
    pub total_latency_us: u64,
    pub min_latency_us: u64,
    pub max_latency_us: u64,
}

impl OpcodeStat {
    #[inline]
    const fn new(opcode: u16) -> Self {
        Self {
            opcode,
            sqe_count: 0,
            cqe_count: 0,
            error_count: 0,
            latency_samples: 0,
            total_latency_us: 0,
            min_latency_us: u64::MAX,
            max_latency_us: 0,
        }
    }

    /// Minimum observed latency in microseconds (`None` if no latency samples recorded).
    #[inline]
    pub const fn min_latency_us(&self) -> Option<u64> {
        if self.latency_samples == 0 {
            None
        } else {
            Some(self.min_latency_us)
        }
    }

    /// Average observed latency in microseconds (`None` if no latency samples recorded).
    #[inline]
    pub const fn avg_latency_us(&self) -> Option<u64> {
        if self.latency_samples == 0 {
            None
        } else {
            Some(self.total_latency_us / self.latency_samples)
        }
    }

    /// Maximum observed latency in microseconds (`None` if no latency samples recorded).
    #[inline]
    pub const fn max_latency_us(&self) -> Option<u64> {
        if self.latency_samples == 0 {
            None
        } else {
            Some(self.max_latency_us)
        }
    }
}

/// Aggregated trace telemetry, global min/avg/max latency, latency histogram,
/// and per-opcode breakdown.
#[derive(Clone, Debug)]
pub struct TraceStats {
    pub total_events: u64,
    pub sqe_count: u64,
    pub cqe_count: u64,
    pub error_count: u64,
    pub latency_samples: u64,
    pub total_latency_us: u64,
    raw_min_latency_us: u64,
    pub max_latency_us: u64,
    pub histogram: LatencyHistogram,
    pub per_opcode: BTreeMap<u16, OpcodeStat>,
}

impl Default for TraceStats {
    fn default() -> Self {
        Self::new()
    }
}

impl TraceStats {
    /// Creates an empty [`TraceStats`] accumulator.
    pub fn new() -> Self {
        Self {
            total_events: 0,
            sqe_count: 0,
            cqe_count: 0,
            error_count: 0,
            latency_samples: 0,
            total_latency_us: 0,
            raw_min_latency_us: u64::MAX,
            max_latency_us: 0,
            histogram: LatencyHistogram::default(),
            per_opcode: BTreeMap::new(),
        }
    }

    /// Updates global and per-opcode statistics with one observed event and optional latency.
    pub fn record(&mut self, ev: &TraceEvent, latency_us: Option<u64>) {
        self.total_events = self.total_events.saturating_add(1);
        match ev.kind {
            TraceEventKind::Sqe => {
                self.sqe_count = self.sqe_count.saturating_add(1);
            }
            TraceEventKind::Cqe => {
                self.cqe_count = self.cqe_count.saturating_add(1);
                if ev.result < 0 {
                    self.error_count = self.error_count.saturating_add(1);
                }
            }
        }

        if let Some(lat) = latency_us {
            self.latency_samples = self.latency_samples.saturating_add(1);
            self.total_latency_us = self.total_latency_us.saturating_add(lat);
            if lat < self.raw_min_latency_us {
                self.raw_min_latency_us = lat;
            }
            if lat > self.max_latency_us {
                self.max_latency_us = lat;
            }
            self.histogram.record(lat);
        }

        if ev.opcode_known {
            let entry = self
                .per_opcode
                .entry(ev.opcode)
                .or_insert_with(|| OpcodeStat::new(ev.opcode));
            match ev.kind {
                TraceEventKind::Sqe => {
                    entry.sqe_count = entry.sqe_count.saturating_add(1);
                }
                TraceEventKind::Cqe => {
                    entry.cqe_count = entry.cqe_count.saturating_add(1);
                    if ev.result < 0 {
                        entry.error_count = entry.error_count.saturating_add(1);
                    }
                }
            }
            if let Some(lat) = latency_us {
                entry.latency_samples = entry.latency_samples.saturating_add(1);
                entry.total_latency_us = entry.total_latency_us.saturating_add(lat);
                if lat < entry.min_latency_us {
                    entry.min_latency_us = lat;
                }
                if lat > entry.max_latency_us {
                    entry.max_latency_us = lat;
                }
            }
        }
    }

    /// Global minimum latency in microseconds (`None` if no matched CQEs yet).
    #[inline]
    pub const fn min_latency_us(&self) -> Option<u64> {
        if self.latency_samples == 0 {
            None
        } else {
            Some(self.raw_min_latency_us)
        }
    }

    /// Global average latency in microseconds (`None` if no matched CQEs yet).
    #[inline]
    pub const fn avg_latency_us(&self) -> Option<u64> {
        if self.latency_samples == 0 {
            None
        } else {
            Some(self.total_latency_us / self.latency_samples)
        }
    }

    /// Global maximum latency in microseconds (`None` if no matched CQEs yet).
    #[inline]
    pub const fn max_latency_us(&self) -> Option<u64> {
        if self.latency_samples == 0 {
            None
        } else {
            Some(self.max_latency_us)
        }
    }

    /// Renders a human-readable summary report with per-opcode table and ASCII latency histogram.
    pub fn format_summary(&self, proto: ServiceProtocol) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "--- trace summary ({} / {}) ---",
            proto.short_name(),
            proto.protocol_id()
        );
        let _ = writeln!(
            out,
            "events: {} total ({} SQE, {} CQE, {} errors)",
            self.total_events, self.sqe_count, self.cqe_count, self.error_count
        );
        if let (Some(min), Some(avg), Some(max)) = (
            self.min_latency_us(),
            self.avg_latency_us(),
            self.max_latency_us(),
        ) {
            let _ = writeln!(
                out,
                "latency ({} matched RPCs): min={} us  avg={} us  max={} us",
                self.latency_samples, min, avg, max
            );
        } else {
            let _ = writeln!(out, "latency: no matched SQE->CQE pairs");
        }

        if !self.per_opcode.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{:<28} {:>6} {:>6} {:>6} {:>8} {:>8} {:>8}",
                "OPCODE", "SQE", "CQE", "ERR", "MIN(us)", "AVG(us)", "MAX(us)"
            );
            for stat in self.per_opcode.values() {
                let name = decode_opcode_name(proto, stat.opcode);
                let min_s = stat
                    .min_latency_us()
                    .map(|v| format!("{v}"))
                    .unwrap_or_else(|| String::from("-"));
                let avg_s = stat
                    .avg_latency_us()
                    .map(|v| format!("{v}"))
                    .unwrap_or_else(|| String::from("-"));
                let max_s = stat
                    .max_latency_us()
                    .map(|v| format!("{v}"))
                    .unwrap_or_else(|| String::from("-"));
                let _ = writeln!(
                    out,
                    "{:<28} {:>6} {:>6} {:>6} {:>8} {:>8} {:>8}",
                    name, stat.sqe_count, stat.cqe_count, stat.error_count, min_s, avg_s, max_s
                );
            }
        }

        let hist_total = self.histogram.total();
        if hist_total > 0 {
            let peak = self.histogram.buckets.iter().copied().max().unwrap_or(1).max(1);
            let _ = writeln!(out);
            let _ = writeln!(out, "latency histogram:");
            for (idx, &count) in self.histogram.buckets.iter().enumerate() {
                if count == 0 {
                    continue;
                }
                let bar_len = ((count.saturating_mul(24)) / peak).max(1) as usize;
                let _ = write!(out, "  {:>10} | ", HISTOGRAM_LABELS[idx]);
                for _ in 0..bar_len {
                    out.push('#');
                }
                let _ = writeln!(out, " ({count})");
            }
        }

        out
    }
}

// ============================================================================
// `strace`-Style & NDJSON Line Formatters
// ============================================================================

/// Formats a tapped event into a crisp `strace`-style single line:
///
/// - SQE: `[  12.345678] SQE  fs::READ_CHUNK(op=3) ud=0x0042 cap=0 a0=1 a1=0 a2=4096`
/// - CQE: `[  12.345712] CQE  fs::READ_CHUNK(op=3) ud=0x0042 res=4096 (OK)  [34 us]`
/// - ERR: `[  12.346100] CQE  fs::WRITE_SMALL(op=4) ud=0x0043 res=-2 (ERR_PERM)  [12 us]`
pub fn format_trace_line(
    ev: &TraceEvent,
    proto: ServiceProtocol,
    latency_us: Option<u64>,
) -> String {
    let secs = ev.mono_ns / 1_000_000_000;
    let usecs = (ev.mono_ns % 1_000_000_000) / 1_000;
    let mut out = String::with_capacity(96);

    let _ = write!(out, "[{:4}.{:06}] ", secs, usecs);
    match ev.kind {
        TraceEventKind::Sqe => out.push_str("SQE  "),
        TraceEventKind::Cqe => out.push_str("CQE  "),
    }

    if ev.opcode_known {
        let name = decode_opcode_name(proto, ev.opcode);
        let _ = write!(out, "{name}(op={})", ev.opcode);
    } else {
        let _ = write!(out, "{}::?(op=?)", proto.short_name());
    }

    let _ = write!(out, " ud=0x{:04x}", ev.user_data);

    match ev.kind {
        TraceEventKind::Sqe => {
            let _ = write!(
                out,
                " cap={} a0={} a1={} a2={}",
                ev.cap_or_aux32, ev.args[0], ev.args[1], ev.args[2]
            );
            if ev.args[3] != 0 {
                let _ = write!(out, " a3={}", ev.args[3]);
            }
            if ev.len != 0 {
                let _ = write!(out, " len={}", ev.len);
            }
        }
        TraceEventKind::Cqe => {
            let status = decode_result_name(ev.result);
            let _ = write!(out, " res={} ({status})", ev.result);
            if let Some(lat) = latency_us {
                let _ = write!(out, "  [{lat} us]");
            }
        }
    }

    out
}

/// Formats a tapped event as a single NDJSON object line (for `trace --json`).
pub fn format_trace_json(
    ev: &TraceEvent,
    proto: ServiceProtocol,
    latency_us: Option<u64>,
) -> String {
    let mut out = String::with_capacity(140);
    let kind_str = match ev.kind {
        TraceEventKind::Sqe => "sqe",
        TraceEventKind::Cqe => "cqe",
    };
    let op_name = if ev.opcode_known {
        decode_opcode_name(proto, ev.opcode)
    } else {
        "unknown"
    };
    let _ = write!(
        out,
        "{{\"mono_ns\":{},\"kind\":\"{}\",\"proto\":\"{}\",\"op\":",
        ev.mono_ns,
        kind_str,
        proto.short_name()
    );
    if ev.opcode_known {
        let _ = write!(out, "{}", ev.opcode);
    } else {
        out.push_str("null");
    }
    let _ = write!(
        out,
        ",\"op_name\":\"{}\",\"ud\":\"0x{:04x}\"",
        op_name, ev.user_data
    );
    match ev.kind {
        TraceEventKind::Sqe => {
            let _ = write!(
                out,
                ",\"cap\":{},\"flags\":{},\"len\":{},\"args\":[{},{},{},{}]}}",
                ev.cap_or_aux32, ev.flags, ev.len, ev.args[0], ev.args[1], ev.args[2], ev.args[3]
            );
        }
        TraceEventKind::Cqe => {
            let status = decode_result_name(ev.result);
            let _ = write!(
                out,
                ",\"res\":{},\"status\":\"{}\",\"flags\":{},\"aux32\":{},\"aux64\":{},\"latency_us\":",
                ev.result, status, ev.flags, ev.cap_or_aux32, ev.args[0]
            );
            if let Some(lat) = latency_us {
                let _ = write!(out, "{lat}}}");
            } else {
                out.push_str("null}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_parsing_and_canonical_names() {
        assert_eq!(ServiceProtocol::parse("cairn.broker.v1"), ServiceProtocol::Broker);
        assert_eq!(ServiceProtocol::parse("cairn.fs.v1"), ServiceProtocol::Fs);
        assert_eq!(ServiceProtocol::parse("cairn.store.v1"), ServiceProtocol::Store);
        assert_eq!(ServiceProtocol::parse("cairn.net.v1"), ServiceProtocol::Net);
        assert_eq!(ServiceProtocol::parse("cairn.vault.v1"), ServiceProtocol::Vault);
        assert_eq!(ServiceProtocol::parse("cairn.pty.v1"), ServiceProtocol::Pty);
        assert_eq!(ServiceProtocol::parse("cairn.usb.v1"), ServiceProtocol::Usb);
        assert_eq!(ServiceProtocol::parse("cairn.fb.v1"), ServiceProtocol::Fb);
        assert_eq!(ServiceProtocol::parse("cairn.tty.v1"), ServiceProtocol::Tty);
        assert_eq!(ServiceProtocol::parse("cairn.blk.v1"), ServiceProtocol::Blk);
        assert_eq!(ServiceProtocol::parse("cairn.time.v1"), ServiceProtocol::Time);
        assert_eq!(ServiceProtocol::parse("cairn.log.v1"), ServiceProtocol::Log);
        assert_eq!(ServiceProtocol::parse("cairn.session.v1"), ServiceProtocol::Session);
        assert_eq!(ServiceProtocol::parse("cairn.crash.v1"), ServiceProtocol::Crash);
        assert_eq!(ServiceProtocol::parse("cairn.dns.v1"), ServiceProtocol::Dns);
        assert_eq!(ServiceProtocol::parse("cairn.dev.v1"), ServiceProtocol::Dev);
        assert_eq!(ServiceProtocol::parse("cairn.proc.v1"), ServiceProtocol::Proc);

        // Short service names, instance numbers, and `-svc` binary aliases.
        assert_eq!(ServiceProtocol::parse("fs"), ServiceProtocol::Fs);
        assert_eq!(ServiceProtocol::parse("fs1"), ServiceProtocol::Fs);
        assert_eq!(ServiceProtocol::parse("NET"), ServiceProtocol::Net);
        assert_eq!(ServiceProtocol::parse("NET1"), ServiceProtocol::Net);
        assert_eq!(ServiceProtocol::parse("store-svc"), ServiceProtocol::Store);
        assert_eq!(ServiceProtocol::parse("vault"), ServiceProtocol::Vault);
        assert_eq!(ServiceProtocol::parse("broker-svc.elf"), ServiceProtocol::Broker);
        assert_eq!(ServiceProtocol::parse("nonexistent"), ServiceProtocol::Unknown);
        assert_eq!(ServiceProtocol::from_name("nonexistent"), None);
        assert_eq!("dns".parse::<ServiceProtocol>(), Ok(ServiceProtocol::Dns));

        // Round-trip every known protocol through protocol_id() and short_name().
        for proto in ServiceProtocol::ALL_KNOWN {
            assert_eq!(ServiceProtocol::parse(proto.protocol_id()), proto);
            assert_eq!(ServiceProtocol::parse(proto.short_name()), proto);
            assert_eq!(decode_opcode_name(proto, SVC_OP_DESCRIBE), format!("{}::DESCRIBE", proto.short_name()));
        }
    }

    #[test]
    fn decode_opcodes_across_all_17_services() {
        assert_eq!(decode_opcode_name(ServiceProtocol::Broker, broker_op::GRANT_CONNECT), "broker::GRANT_CONNECT");
        assert_eq!(decode_opcode_name(ServiceProtocol::Broker, broker_op::LIST_COUNT), "broker::LIST_COUNT");
        assert_eq!(decode_opcode_name(ServiceProtocol::Fs, fs_op::READ_CHUNK), "fs::READ_CHUNK");
        assert_eq!(decode_opcode_name(ServiceProtocol::Fs, fs_op::ATTENUATE_DIR_CAP), "fs::ATTENUATE_DIR_CAP");
        assert_eq!(decode_opcode_name(ServiceProtocol::Store, store_svc_op::PUT_SCOPED), "store::PUT_SCOPED");
        assert_eq!(decode_opcode_name(ServiceProtocol::Store, store_svc_op::FIND_AMBIGUOUS), "store::FIND_AMBIGUOUS");
        assert_eq!(decode_opcode_name(ServiceProtocol::Net, net_op::TCP_CONNECT_V6), "net::TCP_CONNECT_V6");
        assert_eq!(decode_opcode_name(ServiceProtocol::Net, net_op::TCP_ACCEPT_V6), "net::TCP_ACCEPT_V6");
        assert_eq!(decode_opcode_name(ServiceProtocol::Vault, vault_op::SIGN_ED25519), "vault::SIGN_ED25519");
        assert_eq!(decode_opcode_name(ServiceProtocol::Vault, vault_op::ECDH_X25519), "vault::ECDH_X25519");
        assert_eq!(decode_opcode_name(ServiceProtocol::Pty, pty_op::POST_INTERRUPT), "pty::POST_INTERRUPT");
        assert_eq!(decode_opcode_name(ServiceProtocol::Usb, usb_op::CONTROL_XFER), "usb::CONTROL_XFER");
        assert_eq!(decode_opcode_name(ServiceProtocol::Fb, fb_op::SURFACE_PRESENT), "fb::SURFACE_PRESENT");
        assert_eq!(decode_opcode_name(ServiceProtocol::Tty, tty_op::ATTACH_IRQ), "tty::ATTACH_IRQ");
        assert_eq!(decode_opcode_name(ServiceProtocol::Blk, blk_op::READ_SECTOR), "blk::READ_SECTOR");
        assert_eq!(decode_opcode_name(ServiceProtocol::Time, time_op::SLEW_ADJUST), "time::SLEW_ADJUST");
        assert_eq!(decode_opcode_name(ServiceProtocol::Log, log_op::APPEND_AUDIT), "log::APPEND_AUDIT");
        assert_eq!(decode_opcode_name(ServiceProtocol::Log, log_op::VERIFY_AUDIT_CHAIN), "log::VERIFY_AUDIT_CHAIN");
        assert_eq!(decode_opcode_name(ServiceProtocol::Session, session_op::ATTENUATE_SESSION), "session::ATTENUATE_SESSION");
        assert_eq!(decode_opcode_name(ServiceProtocol::Crash, crash_op::RECORD_CRASH), "crash::RECORD_CRASH");
        assert_eq!(decode_opcode_name(ServiceProtocol::Dns, dns_op::RESOLVE_AAAA), "dns::RESOLVE_AAAA");
        assert_eq!(decode_opcode_name(ServiceProtocol::Dev, dev_op::ADD_DRIVER_RULE), "dev::ADD_DRIVER_RULE");
        assert_eq!(decode_opcode_name(ServiceProtocol::Proc, proc_op::LIFECYCLE_POST), "proc::LIFECYCLE_POST");
        assert_eq!(decode_opcode_name(ServiceProtocol::Unknown, SVC_OP_DESCRIBE), "svc::DESCRIBE");
        assert_eq!(decode_opcode_name(ServiceProtocol::Fs, 9999), "fs::UNKNOWN");
        assert_eq!(decode_opcode_name(ServiceProtocol::Unknown, 42), "svc::UNKNOWN");

        // Ensure every table entry decodes cleanly back to itself and has unique opcodes.
        for proto in ServiceProtocol::ALL_KNOWN {
            let mut seen = alloc::collections::BTreeSet::new();
            for &(op, expected) in proto.known_opcodes() {
                assert!(seen.insert(op), "duplicate opcode {op} in {proto:?}");
                assert_eq!(decode_opcode_name(proto, op), expected);
            }
        }
    }

    #[test]
    fn latency_tracker_matches_sqe_to_cqe_and_enforces_bound() {
        let mut tracker = LatencyTracker::with_max_inflight(2);
        tracker.record_sqe(0x0042, fs_op::READ_CHUNK, 12_345_678_000);
        tracker.record_sqe(0x0043, fs_op::WRITE_SMALL, 12_345_700_000);
        assert_eq!(tracker.inflight_count(), 2);

        // Third unmatched SQE evicts oldest (0x0042).
        tracker.record_sqe(0x0044, fs_op::STAT, 12_345_710_000);
        assert_eq!(tracker.inflight_count(), 2);
        assert_eq!(tracker.evicted_count(), 1);
        assert_eq!(tracker.match_cqe(0x0042, 12_345_720_000), None);

        // Remaining SQEs match with exact microsecond latency.
        let m1 = tracker.match_cqe(0x0043, 12_345_712_500).expect("match 0x43");
        assert_eq!(m1.opcode, fs_op::WRITE_SMALL);
        assert_eq!(m1.latency_ns, 12_500);
        assert_eq!(m1.latency_us, 12);

        let m2 = tracker.match_cqe(0x0044, 12_345_744_000).expect("match 0x44");
        assert_eq!(m2.opcode, fs_op::STAT);
        assert_eq!(m2.latency_us, 34);
        assert_eq!(tracker.inflight_count(), 0);
    }

    #[test]
    fn filter_errors_only_opcode_protocol_and_min_latency() {
        let sqe = Sqe {
            opcode: fs_op::READ_CHUNK,
            user_data: 0x42,
            args: [1, 0, 4096, 0],
            ..Sqe::default()
        };
        let ev_sqe = TraceEvent::from_sqe(1_000_000, &sqe);
        let ev_ok = TraceEvent::from_cqe(1_034_000, &Cqe::simple(0x42, 4096, 0), Some(fs_op::READ_CHUNK));
        let ev_err = TraceEvent::from_cqe(
            1_050_000,
            &Cqe::simple(0x43, errno::ERR_PERM, 0),
            Some(fs_op::WRITE_SMALL),
        );

        let err_filter = TraceFilter {
            errors_only: true,
            ..TraceFilter::default()
        };
        assert!(!err_filter.matches(&ev_sqe, ServiceProtocol::Fs, None));
        assert!(!err_filter.matches(&ev_ok, ServiceProtocol::Fs, Some(34)));
        assert!(err_filter.matches(&ev_err, ServiceProtocol::Fs, Some(12)));

        let lat_filter = TraceFilter {
            protocol: Some(ServiceProtocol::Fs),
            opcode_filter: Some(fs_op::READ_CHUNK),
            errors_only: false,
            min_latency_us: 30,
        };
        assert!(!lat_filter.matches(&ev_sqe, ServiceProtocol::Fs, None));
        assert!(lat_filter.matches(&ev_ok, ServiceProtocol::Fs, Some(34)));
        assert!(!lat_filter.matches(&ev_ok, ServiceProtocol::Fs, Some(29)));
        assert!(!lat_filter.matches(&ev_ok, ServiceProtocol::Net, Some(34)));
        assert!(!lat_filter.matches(&ev_err, ServiceProtocol::Fs, Some(100)));
    }

    #[test]
    fn trace_stats_and_histogram_summary() {
        let mut stats = TraceStats::new();
        let mut tracker = LatencyTracker::new();

        let s1 = Sqe {
            opcode: fs_op::READ_CHUNK,
            user_data: 1,
            ..Sqe::default()
        };
        let s2 = Sqe {
            opcode: fs_op::READ_CHUNK,
            user_data: 2,
            ..Sqe::default()
        };
        let s3 = Sqe {
            opcode: fs_op::WRITE_SMALL,
            user_data: 3,
            ..Sqe::default()
        };

        for (sqe, t0, res, dt_ns) in [
            (s1, 10_000_000u64, 4096i64, 8_000u64),       // 8 us (< 10 us bucket)
            (s2, 20_000_000u64, 4096i64, 120_000u64),     // 120 us (100-499 us bucket)
            (s3, 30_000_000u64, errno::ERR_PERM, 22_000), // 22 us (10-49 us bucket)
        ] {
            tracker.record_sqe(sqe.user_data, sqe.opcode, t0);
            stats.record(&TraceEvent::from_sqe(t0, &sqe), None);
            let t1 = t0 + dt_ns;
            let m = tracker.match_cqe(sqe.user_data, t1).unwrap();
            let cqe = Cqe::simple(sqe.user_data, res, 0);
            stats.record(&TraceEvent::from_cqe(t1, &cqe, Some(m.opcode)), Some(m.latency_us));
        }

        assert_eq!(stats.total_events, 6);
        assert_eq!(stats.sqe_count, 3);
        assert_eq!(stats.cqe_count, 3);
        assert_eq!(stats.error_count, 1);
        assert_eq!(stats.min_latency_us(), Some(8));
        assert_eq!(stats.max_latency_us(), Some(120));
        assert_eq!(stats.avg_latency_us(), Some((8 + 120 + 22) / 3));
        assert_eq!(stats.histogram.buckets[0], 1); // < 10 us
        assert_eq!(stats.histogram.buckets[1], 1); // 10-49 us
        assert_eq!(stats.histogram.buckets[3], 1); // 100-499 us

        let rc_stat = stats.per_opcode.get(&fs_op::READ_CHUNK).unwrap();
        assert_eq!(rc_stat.sqe_count, 2);
        assert_eq!(rc_stat.cqe_count, 2);
        assert_eq!(rc_stat.error_count, 0);
        assert_eq!(rc_stat.min_latency_us(), Some(8));
        assert_eq!(rc_stat.max_latency_us(), Some(120));
        assert_eq!(rc_stat.avg_latency_us(), Some(64));

        let summary = stats.format_summary(ServiceProtocol::Fs);
        assert!(summary.contains("fs::READ_CHUNK"));
        assert!(summary.contains("fs::WRITE_SMALL"));
        assert!(summary.contains("latency histogram:"));
    }

    #[test]
    fn format_trace_line_and_json_match_expected_layout() {
        let sqe = Sqe {
            opcode: fs_op::READ_CHUNK,
            cap_or_grant: 0,
            user_data: 0x0042,
            args: [1, 0, 4096, 0],
            ..Sqe::default()
        };
        let ev_sqe = TraceEvent::from_sqe(12_345_678_000, &sqe);
        assert_eq!(
            format_trace_line(&ev_sqe, ServiceProtocol::Fs, None),
            "[  12.345678] SQE  fs::READ_CHUNK(op=3) ud=0x0042 cap=0 a0=1 a1=0 a2=4096"
        );

        let cqe_ok = Cqe::simple(0x0042, 4096, 0);
        let ev_ok = TraceEvent::from_cqe(12_345_712_000, &cqe_ok, Some(fs_op::READ_CHUNK));
        assert_eq!(
            format_trace_line(&ev_ok, ServiceProtocol::Fs, Some(34)),
            "[  12.345712] CQE  fs::READ_CHUNK(op=3) ud=0x0042 res=4096 (OK)  [34 us]"
        );

        let cqe_err = Cqe::simple(0x0043, errno::ERR_PERM, 0);
        let ev_err = TraceEvent::from_cqe(12_346_100_000, &cqe_err, Some(fs_op::WRITE_SMALL));
        assert_eq!(
            format_trace_line(&ev_err, ServiceProtocol::Fs, Some(12)),
            "[  12.346100] CQE  fs::WRITE_SMALL(op=4) ud=0x0043 res=-2 (ERR_PERM)  [12 us]"
        );

        let json_sqe = format_trace_json(&ev_sqe, ServiceProtocol::Fs, None);
        assert!(json_sqe.contains("\"kind\":\"sqe\""));
        assert!(json_sqe.contains("\"op_name\":\"fs::READ_CHUNK\""));
        assert!(json_sqe.contains("\"ud\":\"0x0042\""));

        let json_err = format_trace_json(&ev_err, ServiceProtocol::Fs, Some(12));
        assert!(json_err.contains("\"kind\":\"cqe\""));
        assert!(json_err.contains("\"res\":-2"));
        assert!(json_err.contains("\"status\":\"ERR_PERM\""));
        assert!(json_err.contains("\"latency_us\":12"));
    }
}
