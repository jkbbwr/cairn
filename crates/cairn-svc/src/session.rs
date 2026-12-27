//! Cairn OS Multi-Principal Capability Session Service protocol (`cairn.session.v1`).
//!
//! Models Cairn's non-Unix capability-based identity and session lifecycle with ZERO Unix
//! `uid`/`gid` numbers:
//! - Principals ([`PrincipalRecord`]) carry a capability ceiling (`max_tier`,
//!   `allowed_proc_caps`), a default pathless `cairn-store` namespace (`default_space`),
//!   and an Ed25519 public key for challenge-response unlock.
//! - Sessions ([`SessionRecord`]) are authenticated by an unguessable 64-bit bearer
//!   token (`session_token`) generated from Ring-0 CSPRNG (`OP_RANDOM`), receive
//!   monotonically attenuated capability masks (`granted_caps <= principal.allowed_proc_caps`),
//!   can only be further narrowed via [`session_op::ATTENUATE_SESSION`], and auto-lock on
//!   idle timeout (`idle_timeout_ns`).
//! - Principal state persistence uses Cairn's pathless `cairn-store` convention under
//!   `(owner:"session", kind:"state", name:"principals")`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, TrustTier, errno};
use cairn_crypto::ed25519_verify;
use cairn_rt::{SlabView, UserBootstrap};
use cairn_store::crc32c;

use crate::rpc::{RpcClient, SysRingOps};
use crate::wire::{TextWriter, WireReader, WireWriter};

/// Wire protocol identifier advertised by `session-svc` in `broker-svc` and `SVC_OP_DESCRIBE`.
pub const SESSION_SVC_PROTOCOL: &str = "cairn.session.v1";

/// Completion marker emitted via `OP_NOP` by `session-svc` after parking cleanly on
/// [`session_op::SHUTDOWN`].
pub const SESSION_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0030;

/// Pathless `cairn-store` owner tag for persisted principal state.
pub const SESSION_STORE_OWNER: &str = "session";

/// Pathless `cairn-store` kind tag for persisted principal state.
pub const SESSION_STORE_KIND: &str = "state";

/// Pathless `cairn-store` object name for persisted principal state (no dotted path names).
pub const SESSION_STORE_NAME: &str = "principals";

/// Schema identifier embedded in persisted principal state metadata.
pub const SESSION_STORE_SCHEMA: &str = "cairn.session.principals.v1";

/// Binary magic header for persisted principal state blobs (`"CSES"`).
pub const SESSION_STATE_MAGIC: [u8; 4] = *b"CSES";

/// Current binary format version for persisted principal state blobs.
pub const SESSION_STATE_VERSION: u32 = 1;

/// Default shared `BufferSlab` slot used for outbound client RPC requests.
pub const SESSION_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot used for inbound server RPC responses.
pub const SESSION_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Maximum number of principals registered in a [`SessionEngine`].
pub const SESSION_MAX_PRINCIPALS: usize = 64;

/// Maximum number of concurrent sessions tracked in a [`SessionEngine`].
pub const SESSION_MAX_SESSIONS: usize = 128;

/// Maximum UTF-8 byte length of a principal name.
pub const SESSION_MAX_NAME_LEN: usize = 64;

/// Maximum UTF-8 byte length of a `cairn-store` `space:<val>` namespace identifier.
pub const SESSION_MAX_SPACE_LEN: usize = 64;

/// Maximum challenge byte length accepted by Ed25519 session unlock.
pub const SESSION_MAX_CHALLENGE_LEN: usize = 128;

/// Default idle auto-lock timeout (15 minutes in nanoseconds; `0` disables auto-lock).
pub const DEFAULT_IDLE_TIMEOUT_NS: u64 = 15 * 60 * 1_000_000_000;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing`.
const SYS_DOORBELL_UD_TAG: u64 = 0x5345_0000_0000_0000;

/// Domain-separation prefix for Ed25519 session unlock challenges.
const UNLOCK_CHALLENGE_DOMAIN: &[u8] = b"CAIRN-SESSION-UNLOCK-V1\0";

/// Process capability bitmask matching `init`'s `ProcCaps` bit-for-bit.
pub mod proc_cap {
    /// Direct `net-svc` ring attachment, `NET_OPEN_CHANNEL`, and `proc_op::NET_*`.
    pub const NET: u32 = 1 << 0;
    /// Filesystem read/query operations (`FS_READ`, `FS_LIST_DIR`, `FS_STAT`).
    pub const FS_READ: u32 = 1 << 1;
    /// Filesystem mutating operations (`FS_WRITE`, `FS_MKDIR`, `FS_REMOVE`).
    pub const FS_WRITE: u32 = 1 << 2;
    /// `cairn-store` read/query operations (`STORE_GET`, `STORE_QUERY`, `STORE_SNAP_LIST`).
    pub const STORE_READ: u32 = 1 << 3;
    /// `cairn-store` mutating operations (`STORE_PUT`, `STORE_TAG`, `STORE_SEAL`,
    /// `STORE_DELETE`, `STORE_SNAP_CREATE`, `STORE_ROLLBACK`).
    pub const STORE_WRITE: u32 = 1 << 4;
    /// Nested child program spawning (`PROC_SPAWN`).
    pub const PROC_SPAWN: u32 = 1 << 5;
    /// Supervisor domain inspection & lifecycle control (`TrustTier::System` required).
    pub const SYS_INSPECT: u32 = 1 << 6;

    /// Full capability mask for standard `TrustTier::User` sessions (excludes `SYS_INSPECT`).
    pub const ALL_USER: u32 = NET | FS_READ | FS_WRITE | STORE_READ | STORE_WRITE | PROC_SPAWN;

    /// Full capability mask for `TrustTier::System` sessions.
    pub const ALL_SYSTEM: u32 = ALL_USER | SYS_INSPECT;
}

/// Wire opcodes for the Cairn Multi-Principal Capability Session Service (`cairn.session.v1`).
pub mod session_op {
    /// Register a new capability principal (Admin-gated).
    /// - Request (`slot_idx = 0`): `[name: str16][max_tier: u8][default_space: str16]
    ///   [allowed_proc_caps: u32][ed25519_pubkey: 32]`
    /// - Response: `Cqe { result: OK, aux32: principal_id, .. }`
    pub const REGISTER_PRINCIPAL: u16 = 1;

    /// Revoke an existing principal and terminate all of its active sessions (Admin-gated).
    /// - Request: `args[0] = principal_id`
    /// - Response: `Cqe { result: OK, aux32: revoked_sessions_count, .. }`
    pub const REVOKE_PRINCIPAL: u16 = 2;

    /// List all registered principals (Admin-gated).
    /// - Request (`slot_idx = 1`): `len = max_resp_bytes`
    /// - Response (`slot_idx = 1`): `[count: u16][PrincipalRecord...]`
    pub const LIST_PRINCIPALS: u16 = 3;

    /// Open a monotonically attenuated capability session for an active principal.
    /// - Request (`slot_idx = 0`): `[principal_id: u32][principal_name: str16][transport: u8]
    ///   [requested_caps: u32][idle_timeout_ns: u64][active_space_override: str16]`
    /// - Response (`slot_idx = 1`): `[session_token: u64][SessionRecord]`
    pub const OPEN_SESSION: u16 = 4;

    /// Validate `(session_id, session_token)`, check idle auto-lock, and return [`SessionRecord`].
    /// - Request (`slot_idx = 1`): `args[0] = session_id`, `args[1] = session_token`, `len = max_resp_bytes`
    /// - Response (`slot_idx = 1`): encoded [`SessionRecord`] (or `ERR_PERM` if locked/revoked/mismatch).
    pub const VERIFY_SESSION: u16 = 5;

    /// Reset the idle timer (`last_activity_mono_ns`) for an unlocked session.
    /// - Request: `args[0] = session_id`, `args[1] = session_token`
    /// - Response: `Cqe::simple(ud, OK, 0)` (or `ERR_PERM` if locked/timed-out/mismatch).
    pub const TOUCH_ACTIVITY: u16 = 6;

    /// Explicitly lock a session (caller supplies valid bearer token or Admin privilege).
    /// - Request: `args[0] = session_id`, `args[1] = session_token`
    /// - Response: `Cqe::simple(ud, OK, 0)`
    pub const LOCK_SESSION: u16 = 7;

    /// Unlock a locked session via SAK/Admin privilege or Ed25519 challenge signature.
    /// - Request (`slot_idx = 0`): `[session_id: u64][session_token: u64][auth_kind: u8]`
    ///   plus if `auth_kind == 1`: `[challenge: bytes16][signature: 64]`
    /// - Response: `Cqe::simple(ud, OK, 0)` (or `ERR_PERM` on auth failure/revoked principal).
    pub const UNLOCK_SESSION: u16 = 8;

    /// Update an unlocked session's active `cairn-store` `space:<val>` namespace.
    /// - Request (`slot_idx = 0`): `[session_id: u64][session_token: u64][space: str16]`
    /// - Response: `Cqe::simple(ud, OK, 0)`
    pub const SET_ACTIVE_SPACE: u16 = 9;

    /// Monotonically narrow `granted_caps` on an unlocked session (`granted_caps &= mask`).
    /// Never widens capabilities!
    /// - Request: `args[0] = session_id`, `args[1] = session_token`, `args[2] = cap_mask`
    /// - Response: `Cqe { result: OK, aux32: new_granted_caps, .. }`
    pub const ATTENUATE_SESSION: u16 = 10;

    /// Close and remove a session (valid bearer token or Admin privilege).
    /// - Request: `args[0] = session_id`, `args[1] = session_token`
    /// - Response: `Cqe::simple(ud, OK, 0)`
    pub const CLOSE_SESSION: u16 = 11;

    /// List active sessions (all sessions for Admin, or matching `(session_id, session_token)`).
    /// - Request (`slot_idx = 1`): `args[0] = session_id`, `args[1] = session_token`, `len = max_resp_bytes`
    /// - Response (`slot_idx = 1`): `[count: u16][SessionRecord...]`
    pub const LIST_SESSIONS: u16 = 12;

    /// Gracefully shut down and park `session-svc`.
    pub const SHUTDOWN: u16 = 13;

    /// Universal service self-description (`0xFFFF`).
    pub const DESCRIBE: u16 = crate::SVC_OP_DESCRIBE;
}

/// Transport channel over which a Cairn capability session was established.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionTransport {
    Console = 1,
    Ssh = 2,
    Gui = 3,
    Service = 4,
}

impl SessionTransport {
    /// Decodes a wire byte into a [`SessionTransport`].
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Console),
            2 => Some(Self::Ssh),
            3 => Some(Self::Gui),
            4 => Some(Self::Service),
            _ => None,
        }
    }

    /// Human-readable transport name.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Console => "console",
            Self::Ssh => "ssh",
            Self::Gui => "gui",
            Self::Service => "service",
        }
    }
}

/// Decodes a wire byte into a [`TrustTier`].
#[inline]
pub const fn trust_tier_from_u8(v: u8) -> Option<TrustTier> {
    match v {
        0 => Some(TrustTier::Kernel),
        1 => Some(TrustTier::System),
        2 => Some(TrustTier::User),
        3 => Some(TrustTier::Untrusted),
        _ => None,
    }
}

/// Capability-based identity principal (ZERO Unix `uid`/`gid`!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalRecord {
    pub principal_id: u32,
    pub name: String,
    pub max_tier: TrustTier,
    pub default_space: String,
    pub allowed_proc_caps: u32,
    pub ed25519_pubkey: [u8; 32],
    pub active: bool,
}

/// Active capability session bound to a principal and bearer token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub session_id: u64,
    pub principal_id: u32,
    pub principal_name: String,
    pub transport: SessionTransport,
    pub active_space: String,
    pub granted_caps: u32,
    pub locked: bool,
    pub created_mono_ns: u64,
    pub last_activity_mono_ns: u64,
    pub idle_timeout_ns: u64,
}

/// Result returned when opening a new session: the secret bearer token plus session metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedSession {
    pub session_token: u64,
    pub record: SessionRecord,
}

/// Authentication mechanism for [`session_op::UNLOCK_SESSION`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnlockAuth<'a> {
    /// Secure Attention Key / supervisor Admin unlock (requires Admin privilege on channel).
    SakAdmin,
    /// Principal-signed Ed25519 challenge-response unlock.
    Ed25519 {
        challenge: &'a [u8],
        signature: [u8; 64],
    },
}

/// Wire discriminant for [`UnlockAuth::SakAdmin`].
pub const UNLOCK_AUTH_SAK_ADMIN: u8 = 0;

/// Wire discriminant for [`UnlockAuth::Ed25519`].
pub const UNLOCK_AUTH_ED25519: u8 = 1;

/// Activates hardware-accelerated crypto dispatch inside `cairn-crypto` from
/// `ClockVdsoPage::hwcap`.
#[inline]
pub fn init_crypto_hwcap(hwcap: u64) {
    cairn_crypto::set_hwcap(hwcap);
}

/// Builds the domain-separated message signed by a principal's Ed25519 key to unlock
/// `session_id` with `challenge`.
pub fn build_unlock_challenge_message(session_id: u64, challenge: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(UNLOCK_CHALLENGE_DOMAIN.len() + 8 + challenge.len());
    msg.extend_from_slice(UNLOCK_CHALLENGE_DOMAIN);
    msg.extend_from_slice(&session_id.to_le_bytes());
    msg.extend_from_slice(challenge);
    msg
}

/// Validates a principal name or `cairn-store` space identifier (non-empty, bounded length,
/// printable ASCII without whitespace or control characters).
fn is_valid_ident(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\')
}

/// Constant-time 64-bit bearer token equality check (rejects `0` unconditionally).
#[inline]
fn ct_token_eq(expected: u64, provided: u64) -> bool {
    if expected == 0 || provided == 0 {
        return false;
    }
    let diff = expected ^ provided;
    core::hint::black_box(diff) == 0
}

/// Encodes a [`PrincipalRecord`] into `w`.
pub fn encode_principal_record(w: &mut WireWriter<'_>, rec: &PrincipalRecord) -> bool {
    let mark = w.checkpoint();
    if !w.write_u32(rec.principal_id)
        || !w.write_str16(&rec.name)
        || !w.write_u8(rec.max_tier as u8)
        || !w.write_str16(&rec.default_space)
        || !w.write_u32(rec.allowed_proc_caps)
        || !write_fixed_bytes(w, &rec.ed25519_pubkey)
        || !w.write_bool(rec.active)
    {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes a [`PrincipalRecord`] from `r`.
pub fn decode_principal_record(r: &mut WireReader<'_>) -> Option<PrincipalRecord> {
    let principal_id = r.read_u32()?;
    let name = String::from(r.read_str16()?);
    let max_tier = trust_tier_from_u8(r.read_u8()?)?;
    let default_space = String::from(r.read_str16()?);
    let allowed_proc_caps = r.read_u32()?;
    let ed25519_pubkey = read_fixed_32(r)?;
    let active = r.read_bool()?;
    Some(PrincipalRecord {
        principal_id,
        name,
        max_tier,
        default_space,
        allowed_proc_caps,
        ed25519_pubkey,
        active,
    })
}

/// Encodes a [`SessionRecord`] into `w`.
pub fn encode_session_record(w: &mut WireWriter<'_>, rec: &SessionRecord) -> bool {
    let mark = w.checkpoint();
    if !w.write_u64(rec.session_id)
        || !w.write_u32(rec.principal_id)
        || !w.write_str16(&rec.principal_name)
        || !w.write_u8(rec.transport as u8)
        || !w.write_str16(&rec.active_space)
        || !w.write_u32(rec.granted_caps)
        || !w.write_bool(rec.locked)
        || !w.write_u64(rec.created_mono_ns)
        || !w.write_u64(rec.last_activity_mono_ns)
        || !w.write_u64(rec.idle_timeout_ns)
    {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes a [`SessionRecord`] from `r`.
pub fn decode_session_record(r: &mut WireReader<'_>) -> Option<SessionRecord> {
    let session_id = r.read_u64()?;
    let principal_id = r.read_u32()?;
    let principal_name = String::from(r.read_str16()?);
    let transport = SessionTransport::from_u8(r.read_u8()?)?;
    let active_space = String::from(r.read_str16()?);
    let granted_caps = r.read_u32()?;
    let locked = r.read_bool()?;
    let created_mono_ns = r.read_u64()?;
    let last_activity_mono_ns = r.read_u64()?;
    let idle_timeout_ns = r.read_u64()?;
    Some(SessionRecord {
        session_id,
        principal_id,
        principal_name,
        transport,
        active_space,
        granted_caps,
        locked,
        created_mono_ns,
        last_activity_mono_ns,
        idle_timeout_ns,
    })
}

#[inline]
fn write_fixed_bytes(w: &mut WireWriter<'_>, bytes: &[u8]) -> bool {
    let mark = w.checkpoint();
    for &b in bytes {
        if !w.write_u8(b) {
            w.rewind(mark);
            return false;
        }
    }
    true
}

#[inline]
fn read_fixed_32(r: &mut WireReader<'_>) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    for b in &mut out {
        *b = r.read_u8()?;
    }
    Some(out)
}

#[inline]
fn read_fixed_64(r: &mut WireReader<'_>) -> Option<[u8; 64]> {
    let mut out = [0u8; 64];
    for b in &mut out {
        *b = r.read_u8()?;
    }
    Some(out)
}

/// Internal session slot pairing the public [`SessionRecord`] with its secret bearer token
/// and replay-protection challenge tracker.
struct SessionEntry {
    token: u64,
    record: SessionRecord,
    last_unlock_challenge: Vec<u8>,
}

/// Pure `#![no_std]` state machine for Cairn's Multi-Principal Capability Session Service.
///
/// Host-testable with zero OS dependencies; wrapped by `userspace/session-svc` for bare-metal
/// PIE execution.
pub struct SessionEngine {
    principals: Vec<PrincipalRecord>,
    sessions: Vec<SessionEntry>,
    next_principal_id: u32,
    next_session_id: u64,
    requests_served: u64,
}

impl SessionEngine {
    /// Creates an empty [`SessionEngine`].
    pub const fn new() -> Self {
        Self {
            principals: Vec::new(),
            sessions: Vec::new(),
            next_principal_id: 1,
            next_session_id: 1,
            requests_served: 0,
        }
    }

    /// Number of registered principals (active + revoked).
    #[inline]
    pub fn principal_count(&self) -> usize {
        self.principals.len()
    }

    /// Number of currently active principals.
    #[inline]
    pub fn active_principal_count(&self) -> usize {
        self.principals.iter().filter(|p| p.active).count()
    }

    /// Number of currently tracked sessions (unlocked + locked).
    #[inline]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Total RPC requests dispatched by this engine.
    #[inline]
    pub const fn requests_served(&self) -> u64 {
        self.requests_served
    }

    /// Returns `true` if `op` acquires a shared `BufferSlab` slot in `prepare_sqe`.
    #[inline]
    pub const fn op_uses_slab(op: u16) -> bool {
        matches!(
            op,
            session_op::REGISTER_PRINCIPAL
                | session_op::LIST_PRINCIPALS
                | session_op::OPEN_SESSION
                | session_op::VERIFY_SESSION
                | session_op::UNLOCK_SESSION
                | session_op::SET_ACTIVE_SPACE
                | session_op::LIST_SESSIONS
        )
    }

    /// Writes the universal `SVC_OP_DESCRIBE` self-description payload into `dst`.
    pub fn write_describe(&self, dst: &mut [u8]) -> usize {
        let mut tw = TextWriter::new(dst);
        tw.write_str("service=session-svc proto=");
        tw.write_str(SESSION_SVC_PROTOCOL);
        tw.write_str(" principals=");
        tw.write_u64(self.active_principal_count() as u64);
        tw.write_str("/");
        tw.write_u64(self.principals.len() as u64);
        tw.write_str(" sessions=");
        tw.write_u64(self.sessions.len() as u64);
        tw.write_str(" store=");
        tw.write_str(SESSION_STORE_OWNER);
        tw.write_str(":");
        tw.write_str(SESSION_STORE_KIND);
        tw.write_str(":");
        tw.write_str(SESSION_STORE_NAME);
        tw.write_str(" reqs=");
        tw.write_u64(self.requests_served);
        tw.written()
    }

    /// Registers a new capability principal (Admin-gated).
    pub fn register_principal(
        &mut self,
        is_admin: bool,
        name: &str,
        max_tier: TrustTier,
        default_space: &str,
        allowed_proc_caps: u32,
        ed25519_pubkey: [u8; 32],
    ) -> Result<u32, i64> {
        if !is_admin {
            return Err(errno::ERR_PERM);
        }
        if !is_valid_ident(name, SESSION_MAX_NAME_LEN)
            || !is_valid_ident(default_space, SESSION_MAX_SPACE_LEN)
        {
            return Err(errno::ERR_INVAL);
        }
        if self.principals.len() >= SESSION_MAX_PRINCIPALS {
            return Err(errno::ERR_NOMEM);
        }
        if self.principals.iter().any(|p| p.name == name) {
            return Err(errno::ERR_BUSY);
        }

        // Enforce tier ceiling on capability bits: User/Untrusted principals never hold SYS_INSPECT.
        let capped_proc_caps = if (max_tier as u8) <= (TrustTier::System as u8) {
            allowed_proc_caps & proc_cap::ALL_SYSTEM
        } else {
            allowed_proc_caps & proc_cap::ALL_USER
        };

        let principal_id = self.next_principal_id;
        self.next_principal_id = self
            .next_principal_id
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;

        self.principals.push(PrincipalRecord {
            principal_id,
            name: String::from(name),
            max_tier,
            default_space: String::from(default_space),
            allowed_proc_caps: capped_proc_caps,
            ed25519_pubkey,
            active: true,
        });
        Ok(principal_id)
    }

    /// Revokes `principal_id` and immediately terminates all sessions belonging to it
    /// (Admin-gated). Returns the number of terminated sessions.
    pub fn revoke_principal(&mut self, is_admin: bool, principal_id: u32) -> Result<u32, i64> {
        if !is_admin {
            return Err(errno::ERR_PERM);
        }
        let Some(p) = self
            .principals
            .iter_mut()
            .find(|p| p.principal_id == principal_id)
        else {
            return Err(errno::ERR_INVAL);
        };
        p.active = false;

        let before = self.sessions.len();
        self.sessions
            .retain(|s| s.record.principal_id != principal_id);
        let removed = before.saturating_sub(self.sessions.len()) as u32;
        Ok(removed)
    }

    /// Lists all registered principals (Admin-gated).
    pub fn list_principals(&self, is_admin: bool) -> Result<&[PrincipalRecord], i64> {
        if !is_admin {
            return Err(errno::ERR_PERM);
        }
        Ok(&self.principals)
    }

    /// Opens a capability session for an active principal with monotonically attenuated
    /// capabilities (`requested_caps & principal.allowed_proc_caps`) and a CSPRNG bearer token.
    #[allow(clippy::too_many_arguments)]
    pub fn open_session(
        &mut self,
        principal_id: u32,
        principal_name: &str,
        transport: SessionTransport,
        requested_caps: u32,
        idle_timeout_ns: u64,
        active_space_override: &str,
        now_mono_ns: u64,
        rng: &mut impl FnMut(&mut [u8]) -> Result<(), i64>,
    ) -> Result<OpenedSession, i64> {
        if self.sessions.len() >= SESSION_MAX_SESSIONS {
            return Err(errno::ERR_NOMEM);
        }
        let principal = if principal_id != 0 {
            self.principals
                .iter()
                .find(|p| p.principal_id == principal_id)
        } else if !principal_name.is_empty() {
            self.principals.iter().find(|p| p.name == principal_name)
        } else {
            None
        }
        .ok_or(errno::ERR_INVAL)?;

        if !principal.active {
            return Err(errno::ERR_PERM);
        }

        let active_space = if active_space_override.is_empty() {
            principal.default_space.clone()
        } else {
            if !is_valid_ident(active_space_override, SESSION_MAX_SPACE_LEN) {
                return Err(errno::ERR_INVAL);
            }
            String::from(active_space_override)
        };

        // Monotonic capability attenuation: granted_caps is strictly a subset of principal's ceiling.
        let granted_caps = requested_caps & principal.allowed_proc_caps;

        // Generate an unguessable non-zero 64-bit bearer token from Ring-0 CSPRNG.
        let mut token = 0u64;
        for _ in 0..8 {
            let mut raw = [0u8; 8];
            rng(&mut raw)?;
            let candidate = u64::from_le_bytes(raw);
            if candidate != 0 {
                token = candidate;
                break;
            }
        }
        if token == 0 {
            return Err(errno::ERR_AGAIN);
        }

        let session_id = self.next_session_id;
        self.next_session_id = self
            .next_session_id
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;

        let record = SessionRecord {
            session_id,
            principal_id: principal.principal_id,
            principal_name: principal.name.clone(),
            transport,
            active_space,
            granted_caps,
            locked: false,
            created_mono_ns: now_mono_ns,
            last_activity_mono_ns: now_mono_ns,
            idle_timeout_ns,
        };

        self.sessions.push(SessionEntry {
            token,
            record: record.clone(),
            last_unlock_challenge: Vec::new(),
        });

        Ok(OpenedSession {
            session_token: token,
            record,
        })
    }

    /// Evaluates idle timeouts across all active sessions, auto-locking expired ones.
    /// Returns the number of sessions newly locked.
    pub fn sweep_idle_locks(&mut self, now_mono_ns: u64) -> usize {
        let mut newly_locked = 0usize;
        for entry in &mut self.sessions {
            if Self::maybe_auto_lock(&mut entry.record, now_mono_ns) {
                newly_locked += 1;
            }
        }
        newly_locked
    }

    #[inline]
    fn maybe_auto_lock(rec: &mut SessionRecord, now_mono_ns: u64) -> bool {
        if !rec.locked
            && rec.idle_timeout_ns > 0
            && now_mono_ns.saturating_sub(rec.last_activity_mono_ns) >= rec.idle_timeout_ns
        {
            rec.locked = true;
            return true;
        }
        false
    }

    fn is_principal_active(&self, principal_id: u32) -> bool {
        self.principals
            .iter()
            .find(|p| p.principal_id == principal_id)
            .is_some_and(|p| p.active)
    }

    /// Validates `(session_id, session_token)`, enforces idle timeout auto-lock, and
    /// returns the current [`SessionRecord`] or `Err(ERR_PERM)` if locked/revoked/invalid.
    pub fn verify_session(
        &mut self,
        session_id: u64,
        session_token: u64,
        now_mono_ns: u64,
    ) -> Result<SessionRecord, i64> {
        let idx = self
            .sessions
            .iter()
            .position(|s| s.record.session_id == session_id)
            .ok_or(errno::ERR_PERM)?;
        if !ct_token_eq(self.sessions[idx].token, session_token) {
            return Err(errno::ERR_PERM);
        }
        let pid = self.sessions[idx].record.principal_id;
        if !self.is_principal_active(pid) {
            return Err(errno::ERR_PERM);
        }
        Self::maybe_auto_lock(&mut self.sessions[idx].record, now_mono_ns);
        if self.sessions[idx].record.locked {
            return Err(errno::ERR_PERM);
        }
        Ok(self.sessions[idx].record.clone())
    }

    /// Resets the idle timer (`last_activity_mono_ns = now_mono_ns`) for an unlocked session.
    pub fn touch_activity(
        &mut self,
        session_id: u64,
        session_token: u64,
        now_mono_ns: u64,
    ) -> Result<(), i64> {
        let idx = self
            .sessions
            .iter()
            .position(|s| s.record.session_id == session_id)
            .ok_or(errno::ERR_PERM)?;
        if !ct_token_eq(self.sessions[idx].token, session_token) {
            return Err(errno::ERR_PERM);
        }
        let pid = self.sessions[idx].record.principal_id;
        if !self.is_principal_active(pid) {
            return Err(errno::ERR_PERM);
        }
        Self::maybe_auto_lock(&mut self.sessions[idx].record, now_mono_ns);
        if self.sessions[idx].record.locked {
            return Err(errno::ERR_PERM);
        }
        if now_mono_ns > self.sessions[idx].record.last_activity_mono_ns {
            self.sessions[idx].record.last_activity_mono_ns = now_mono_ns;
        }
        Ok(())
    }

    /// Explicitly locks a session (valid bearer token or Admin privilege).
    pub fn lock_session(
        &mut self,
        is_admin: bool,
        session_id: u64,
        session_token: u64,
    ) -> Result<(), i64> {
        let entry = self
            .sessions
            .iter_mut()
            .find(|s| s.record.session_id == session_id)
            .ok_or(errno::ERR_PERM)?;
        if !is_admin && !ct_token_eq(entry.token, session_token) {
            return Err(errno::ERR_PERM);
        }
        entry.record.locked = true;
        Ok(())
    }

    /// Unlocks a locked session via SAK/Admin privilege or Ed25519 challenge signature.
    pub fn unlock_session(
        &mut self,
        is_admin: bool,
        session_id: u64,
        session_token: u64,
        auth: UnlockAuth<'_>,
        now_mono_ns: u64,
    ) -> Result<(), i64> {
        let idx = self
            .sessions
            .iter()
            .position(|s| s.record.session_id == session_id)
            .ok_or(errno::ERR_PERM)?;

        let pid = self.sessions[idx].record.principal_id;
        let principal = self
            .principals
            .iter()
            .find(|p| p.principal_id == pid)
            .ok_or(errno::ERR_PERM)?;
        if !principal.active {
            return Err(errno::ERR_PERM);
        }
        let pubkey = principal.ed25519_pubkey;

        match auth {
            UnlockAuth::SakAdmin => {
                if !is_admin {
                    return Err(errno::ERR_PERM);
                }
            }
            UnlockAuth::Ed25519 {
                challenge,
                signature,
            } => {
                if !ct_token_eq(self.sessions[idx].token, session_token) {
                    return Err(errno::ERR_PERM);
                }
                if challenge.is_empty() || challenge.len() > SESSION_MAX_CHALLENGE_LEN {
                    return Err(errno::ERR_INVAL);
                }
                if pubkey == [0u8; 32] {
                    return Err(errno::ERR_PERM);
                }
                if self.sessions[idx].last_unlock_challenge == challenge {
                    // Reject immediate replay of the last accepted unlock challenge.
                    return Err(errno::ERR_PERM);
                }
                let msg = build_unlock_challenge_message(session_id, challenge);
                if !ed25519_verify(&pubkey, &msg, &signature) {
                    return Err(errno::ERR_PERM);
                }
                self.sessions[idx].last_unlock_challenge = challenge.to_vec();
            }
        }

        self.sessions[idx].record.locked = false;
        self.sessions[idx].record.last_activity_mono_ns = now_mono_ns;
        Ok(())
    }

    /// Updates an unlocked session's active `cairn-store` `space:<val>` namespace.
    pub fn set_active_space(
        &mut self,
        session_id: u64,
        session_token: u64,
        space: &str,
        now_mono_ns: u64,
    ) -> Result<(), i64> {
        if !is_valid_ident(space, SESSION_MAX_SPACE_LEN) {
            return Err(errno::ERR_INVAL);
        }
        let idx = self
            .sessions
            .iter()
            .position(|s| s.record.session_id == session_id)
            .ok_or(errno::ERR_PERM)?;
        if !ct_token_eq(self.sessions[idx].token, session_token) {
            return Err(errno::ERR_PERM);
        }
        let pid = self.sessions[idx].record.principal_id;
        if !self.is_principal_active(pid) {
            return Err(errno::ERR_PERM);
        }
        Self::maybe_auto_lock(&mut self.sessions[idx].record, now_mono_ns);
        if self.sessions[idx].record.locked {
            return Err(errno::ERR_PERM);
        }
        self.sessions[idx].record.active_space = String::from(space);
        if now_mono_ns > self.sessions[idx].record.last_activity_mono_ns {
            self.sessions[idx].record.last_activity_mono_ns = now_mono_ns;
        }
        Ok(())
    }

    /// Monotonically narrows `granted_caps` on an unlocked session (`granted_caps &= mask`).
    ///
    /// Guarantees `(new_caps & !old_caps) == 0`: capabilities can NEVER be widened.
    pub fn attenuate_session(
        &mut self,
        session_id: u64,
        session_token: u64,
        new_cap_mask: u32,
        now_mono_ns: u64,
    ) -> Result<u32, i64> {
        let idx = self
            .sessions
            .iter()
            .position(|s| s.record.session_id == session_id)
            .ok_or(errno::ERR_PERM)?;
        if !ct_token_eq(self.sessions[idx].token, session_token) {
            return Err(errno::ERR_PERM);
        }
        let pid = self.sessions[idx].record.principal_id;
        if !self.is_principal_active(pid) {
            return Err(errno::ERR_PERM);
        }
        Self::maybe_auto_lock(&mut self.sessions[idx].record, now_mono_ns);
        if self.sessions[idx].record.locked {
            return Err(errno::ERR_PERM);
        }
        self.sessions[idx].record.granted_caps &= new_cap_mask;
        if now_mono_ns > self.sessions[idx].record.last_activity_mono_ns {
            self.sessions[idx].record.last_activity_mono_ns = now_mono_ns;
        }
        Ok(self.sessions[idx].record.granted_caps)
    }

    /// Closes and removes a session (requires valid bearer token or Admin privilege).
    pub fn close_session(
        &mut self,
        is_admin: bool,
        session_id: u64,
        session_token: u64,
    ) -> Result<(), i64> {
        let idx = self
            .sessions
            .iter()
            .position(|s| s.record.session_id == session_id)
            .ok_or(errno::ERR_PERM)?;
        if !is_admin && !ct_token_eq(self.sessions[idx].token, session_token) {
            return Err(errno::ERR_PERM);
        }
        self.sessions.remove(idx);
        Ok(())
    }

    /// Lists active sessions (sweeping idle timeouts first).
    ///
    /// Admin callers receive all sessions; non-Admin callers must present a valid
    /// `(session_id, session_token)` and receive only that session.
    pub fn list_sessions(
        &mut self,
        is_admin: bool,
        session_id: u64,
        session_token: u64,
        now_mono_ns: u64,
    ) -> Result<Vec<SessionRecord>, i64> {
        self.sweep_idle_locks(now_mono_ns);
        if is_admin {
            return Ok(self.sessions.iter().map(|s| s.record.clone()).collect());
        }
        let entry = self
            .sessions
            .iter()
            .find(|s| s.record.session_id == session_id)
            .ok_or(errno::ERR_PERM)?;
        if !ct_token_eq(entry.token, session_token) {
            return Err(errno::ERR_PERM);
        }
        Ok(vec![entry.record.clone()])
    }

    /// Serializes all registered principals into a checksummed binary blob suitable for
    /// pathless `cairn-store` persistence under
    /// `(owner:"session", kind:"state", name:"principals")`.
    pub fn export_principals_blob(&self) -> Vec<u8> {
        let cap = 20 + self.principals.len() * (4 + 2 + SESSION_MAX_NAME_LEN + 1 + 2 + SESSION_MAX_SPACE_LEN + 4 + 32 + 1);
        let mut buf = vec![0u8; cap];
        let mut w = WireWriter::new(&mut buf);
        let _ = write_fixed_bytes(&mut w, &SESSION_STATE_MAGIC);
        let _ = w.write_u32(SESSION_STATE_VERSION);
        let _ = w.write_u32(self.next_principal_id);
        let _ = w.write_u16(self.principals.len() as u16);
        for p in &self.principals {
            let _ = encode_principal_record(&mut w, p);
        }
        let body_len = w.finish();
        let checksum = crc32c(&buf[..body_len]);
        buf.truncate(body_len);
        buf.extend_from_slice(&checksum.to_le_bytes());
        buf
    }

    /// Imports a checksummed principal state blob previously produced by
    /// [`Self::export_principals_blob`], replacing the principal table and clearing
    /// stale sessions.
    pub fn import_principals_blob(&mut self, blob: &[u8]) -> Result<usize, i64> {
        if blob.len() < 18 {
            return Err(errno::ERR_INVAL);
        }
        let body_len = blob.len() - 4;
        let expected_crc = u32::from_le_bytes([
            blob[body_len],
            blob[body_len + 1],
            blob[body_len + 2],
            blob[body_len + 3],
        ]);
        if crc32c(&blob[..body_len]) != expected_crc {
            return Err(errno::ERR_INVAL);
        }

        let mut r = WireReader::new(&blob[..body_len]);
        let mut magic = [0u8; 4];
        for b in &mut magic {
            *b = r.read_u8().ok_or(errno::ERR_INVAL)?;
        }
        if magic != SESSION_STATE_MAGIC {
            return Err(errno::ERR_INVAL);
        }
        let version = r.read_u32().ok_or(errno::ERR_INVAL)?;
        if version != SESSION_STATE_VERSION {
            return Err(errno::ERR_INVAL);
        }
        let next_pid = r.read_u32().ok_or(errno::ERR_INVAL)?;
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        if count > SESSION_MAX_PRINCIPALS {
            return Err(errno::ERR_NOMEM);
        }

        let mut parsed = Vec::with_capacity(count);
        let mut max_seen_id = 0u32;
        for _ in 0..count {
            let rec = decode_principal_record(&mut r).ok_or(errno::ERR_INVAL)?;
            if !is_valid_ident(&rec.name, SESSION_MAX_NAME_LEN)
                || !is_valid_ident(&rec.default_space, SESSION_MAX_SPACE_LEN)
                || parsed.iter().any(|p: &PrincipalRecord| {
                    p.principal_id == rec.principal_id || p.name == rec.name
                })
            {
                return Err(errno::ERR_INVAL);
            }
            if rec.principal_id > max_seen_id {
                max_seen_id = rec.principal_id;
            }
            parsed.push(rec);
        }
        if r.remaining() != 0 {
            return Err(errno::ERR_INVAL);
        }

        let n = parsed.len();
        self.principals = parsed;
        self.sessions.clear();
        self.next_principal_id = next_pid.max(max_seen_id.saturating_add(1)).max(1);
        Ok(n)
    }

    /// Dispatches one `cairn.session.v1` SQE against `slab`.
    ///
    /// Returns `(cqe, should_shutdown)`.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_sqe(
        &mut self,
        slab: &mut SlabView,
        sqe: &Sqe,
        acquire_err: i64,
        is_admin: bool,
        now_mono_ns: u64,
        rng: &mut impl FnMut(&mut [u8]) -> Result<(), i64>,
    ) -> (Cqe, bool) {
        self.requests_served = self.requests_served.saturating_add(1);
        let slot_size = slab.slot_size() as usize;

        match sqe.opcode {
            session_op::REGISTER_PRINCIPAL => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let Some(req) = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .map(<[u8]>::to_vec)
                else {
                    return (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false);
                };
                let mut r = WireReader::new(&req);
                let parsed = (|| {
                    let name = r.read_str16()?;
                    let tier = trust_tier_from_u8(r.read_u8()?)?;
                    let default_space = r.read_str16()?;
                    let allowed_caps = r.read_u32()?;
                    let pubkey = read_fixed_32(&mut r)?;
                    Some((name, tier, default_space, allowed_caps, pubkey))
                })();
                let cqe = match parsed {
                    Some((name, tier, space, caps, pk)) => {
                        match self.register_principal(is_admin, name, tier, space, caps, pk) {
                            Ok(pid) => Cqe {
                                user_data: sqe.user_data,
                                result: errno::OK,
                                flags: 0,
                                aux32: pid,
                                aux64: pid as u64,
                            },
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }

            session_op::REVOKE_PRINCIPAL => {
                let pid = sqe.args[0] as u32;
                let cqe = match self.revoke_principal(is_admin, pid) {
                    Ok(removed) => Cqe {
                        user_data: sqe.user_data,
                        result: errno::OK,
                        flags: 0,
                        aux32: removed,
                        aux64: 0,
                    },
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            session_op::LIST_PRINCIPALS => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let cqe = match self.list_principals(is_admin) {
                    Ok(list) => {
                        let max_resp = (sqe.len as usize).min(slot_size);
                        let mut out = vec![0u8; max_resp];
                        let mut w = WireWriter::new(&mut out);
                        if !w.write_u16(0) {
                            Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                        } else {
                            let mut written_count = 0u16;
                            for rec in list {
                                if !encode_principal_record(&mut w, rec) {
                                    break;
                                }
                                written_count = written_count.saturating_add(1);
                            }
                            let _ = w.patch_u16(0, written_count);
                            let n = w.finish();
                            if slab.write_from(sqe.slot_idx, sqe.slab_offset, &out[..n]) {
                                Cqe::slab(
                                    sqe.user_data,
                                    n as i64,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    written_count as u32,
                                )
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            session_op::OPEN_SESSION => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let Some(req) = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .map(<[u8]>::to_vec)
                else {
                    return (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false);
                };
                let mut r = WireReader::new(&req);
                let parsed = (|| {
                    let principal_id = r.read_u32()?;
                    let principal_name = r.read_str16()?;
                    let transport = SessionTransport::from_u8(r.read_u8()?)?;
                    let requested_caps = r.read_u32()?;
                    let idle_timeout_ns = r.read_u64()?;
                    let space_override = r.read_str16()?;
                    Some((
                        principal_id,
                        principal_name,
                        transport,
                        requested_caps,
                        idle_timeout_ns,
                        space_override,
                    ))
                })();
                let cqe = match parsed {
                    Some((pid, pname, transport, req_caps, idle_ns, space_ov)) => {
                        match self.open_session(
                            pid,
                            pname,
                            transport,
                            req_caps,
                            idle_ns,
                            space_ov,
                            now_mono_ns,
                            rng,
                        ) {
                            Ok(opened) => {
                                let max_resp = if sqe.args[0] == 0 {
                                    slot_size
                                } else {
                                    (sqe.args[0] as usize).min(slot_size)
                                };
                                let mut out = vec![0u8; max_resp];
                                let mut w = WireWriter::new(&mut out);
                                if w.write_u64(opened.session_token)
                                    && encode_session_record(&mut w, &opened.record)
                                {
                                    let n = w.finish();
                                    if slab.write_from(SESSION_RESP_SLOT_IDX, 0, &out[..n]) {
                                        Cqe::slab(
                                            sqe.user_data,
                                            n as i64,
                                            0,
                                            sqe.slab_slot,
                                            sqe.slab_gen,
                                            SESSION_RESP_SLOT_IDX,
                                            opened.record.session_id as u32,
                                        )
                                    } else {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    }
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }

            session_op::VERIFY_SESSION => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let session_id = sqe.args[0];
                let session_token = sqe.args[1];
                let cqe = match self.verify_session(session_id, session_token, now_mono_ns) {
                    Ok(rec) => {
                        let max_resp = (sqe.len as usize).min(slot_size);
                        let mut out = vec![0u8; max_resp];
                        let mut w = WireWriter::new(&mut out);
                        if encode_session_record(&mut w, &rec) {
                            let n = w.finish();
                            if slab.write_from(sqe.slot_idx, sqe.slab_offset, &out[..n]) {
                                Cqe::slab(
                                    sqe.user_data,
                                    n as i64,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    rec.granted_caps,
                                )
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                        }
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            session_op::TOUCH_ACTIVITY => {
                let cqe = match self.touch_activity(sqe.args[0], sqe.args[1], now_mono_ns) {
                    Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            session_op::LOCK_SESSION => {
                let cqe = match self.lock_session(is_admin, sqe.args[0], sqe.args[1]) {
                    Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            session_op::UNLOCK_SESSION => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let Some(req) = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .map(<[u8]>::to_vec)
                else {
                    return (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false);
                };
                let mut r = WireReader::new(&req);
                let parsed = (|| {
                    let sid = r.read_u64()?;
                    let tok = r.read_u64()?;
                    let kind = r.read_u8()?;
                    match kind {
                        UNLOCK_AUTH_SAK_ADMIN => Some((sid, tok, UnlockAuth::SakAdmin)),
                        UNLOCK_AUTH_ED25519 => {
                            let challenge = r.read_bytes16()?;
                            let sig = read_fixed_64(&mut r)?;
                            Some((
                                sid,
                                tok,
                                UnlockAuth::Ed25519 {
                                    challenge,
                                    signature: sig,
                                },
                            ))
                        }
                        _ => None,
                    }
                })();
                let cqe = match parsed {
                    Some((sid, tok, auth)) => {
                        match self.unlock_session(is_admin, sid, tok, auth, now_mono_ns) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }

            session_op::SET_ACTIVE_SPACE => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let Some(req) = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .map(<[u8]>::to_vec)
                else {
                    return (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false);
                };
                let mut r = WireReader::new(&req);
                let parsed = (|| {
                    let sid = r.read_u64()?;
                    let tok = r.read_u64()?;
                    let space = r.read_str16()?;
                    Some((sid, tok, space))
                })();
                let cqe = match parsed {
                    Some((sid, tok, space)) => {
                        match self.set_active_space(sid, tok, space, now_mono_ns) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }

            session_op::ATTENUATE_SESSION => {
                let sid = sqe.args[0];
                let tok = sqe.args[1];
                let mask = sqe.args[2] as u32;
                let cqe = match self.attenuate_session(sid, tok, mask, now_mono_ns) {
                    Ok(new_caps) => Cqe {
                        user_data: sqe.user_data,
                        result: errno::OK,
                        flags: 0,
                        aux32: new_caps,
                        aux64: new_caps as u64,
                    },
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            session_op::CLOSE_SESSION => {
                let cqe = match self.close_session(is_admin, sqe.args[0], sqe.args[1]) {
                    Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            session_op::LIST_SESSIONS => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let cqe = match self.list_sessions(is_admin, sqe.args[0], sqe.args[1], now_mono_ns)
                {
                    Ok(list) => {
                        let max_resp = (sqe.len as usize).min(slot_size);
                        let mut out = vec![0u8; max_resp];
                        let mut w = WireWriter::new(&mut out);
                        if !w.write_u16(0) {
                            Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                        } else {
                            let mut written_count = 0u16;
                            for rec in &list {
                                if !encode_session_record(&mut w, rec) {
                                    break;
                                }
                                written_count = written_count.saturating_add(1);
                            }
                            let _ = w.patch_u16(0, written_count);
                            let n = w.finish();
                            if slab.write_from(sqe.slot_idx, sqe.slab_offset, &out[..n]) {
                                Cqe::slab(
                                    sqe.user_data,
                                    n as i64,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    written_count as u32,
                                )
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            session_op::SHUTDOWN => (Cqe::simple(sqe.user_data, errno::OK, 0), true),

            _ => (Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0), false),
        }
    }
}

impl Default for SessionEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// `#![no_std]` SPSC RPC client handle for `session-svc` (`cairn.session.v1`).
pub struct SessionServiceClient {
    rpc: RpcClient,
}

impl SessionServiceClient {
    /// Creates a new [`SessionServiceClient`] over an established peer SPSC ring, shared
    /// `BufferSlab`, and peer wakeup `Doorbell`.
    #[inline]
    pub const fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`SessionServiceClient`] from a producer domain's [`UserBootstrap`].
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and slab mappings in `boot`
    /// must be valid and have at least 2 slots.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 2)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self { rpc })
    }

    /// Queries the universal `SVC_OP_DESCRIBE` string from `session-svc`.
    pub fn describe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, SESSION_RESP_SLOT_IDX, out)
    }

    /// Registers a new capability principal (Admin-gated). Returns the assigned `principal_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_principal<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        name: &str,
        max_tier: TrustTier,
        default_space: &str,
        allowed_proc_caps: u32,
        ed25519_pubkey: [u8; 32],
    ) -> Result<u32, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let mut req = vec![0u8; slot_size];
        let mut w = WireWriter::new(&mut req);
        if !w.write_str16(name)
            || !w.write_u8(max_tier as u8)
            || !w.write_str16(default_space)
            || !w.write_u32(allowed_proc_caps)
            || !write_fixed_bytes(&mut w, &ed25519_pubkey)
        {
            return Err(errno::ERR_OVERFLOW);
        }
        let n = w.finish();
        if !self
            .rpc
            .slab_mut()
            .write_from(SESSION_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &req[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            session_op::REGISTER_PRINCIPAL,
            ud,
            SESSION_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            n as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe.aux32)
    }

    /// Revokes `principal_id` and terminates all of its active sessions (Admin-gated).
    /// Returns the number of terminated sessions.
    pub fn revoke_principal<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        principal_id: u32,
    ) -> Result<u32, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: session_op::REVOKE_PRINCIPAL,
            user_data: ud,
            args: [principal_id as u64, 0, 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe.aux32)
    }

    /// Lists all registered principals (Admin-gated).
    pub fn list_principals<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
    ) -> Result<Vec<PrincipalRecord>, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            session_op::LIST_PRINCIPALS,
            ud,
            SESSION_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, SESSION_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_len as usize);
        let mut raw = vec![0u8; len];
        if !self.rpc.slab().read_into(
            SESSION_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            &mut raw,
        ) {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&raw);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(decode_principal_record(&mut r).ok_or(errno::ERR_INVAL)?);
        }
        Ok(out)
    }

    /// Opens a capability session for a principal (identified by `principal_id` if non-zero,
    /// otherwise `principal_name`).
    #[allow(clippy::too_many_arguments)]
    pub fn open_session<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        principal_id: u32,
        principal_name: &str,
        transport: SessionTransport,
        requested_caps: u32,
        idle_timeout_ns: u64,
        active_space_override: &str,
    ) -> Result<OpenedSession, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let mut req = vec![0u8; slot_size];
        let mut w = WireWriter::new(&mut req);
        if !w.write_u32(principal_id)
            || !w.write_str16(principal_name)
            || !w.write_u8(transport as u8)
            || !w.write_u32(requested_caps)
            || !w.write_u64(idle_timeout_ns)
            || !w.write_str16(active_space_override)
        {
            return Err(errno::ERR_OVERFLOW);
        }
        let n = w.finish();
        if !self
            .rpc
            .slab_mut()
            .write_from(SESSION_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &req[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            session_op::OPEN_SESSION,
            ud,
            SESSION_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            n as u32,
            [slot_size as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, SESSION_RESP_SLOT_IDX)?;
        let resp_len = (cqe.result as usize).min(slot_size);
        let mut raw = vec![0u8; resp_len];
        if !self
            .rpc
            .slab()
            .read_into(SESSION_RESP_SLOT_IDX, 0, &mut raw)
        {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&raw);
        let session_token = r.read_u64().ok_or(errno::ERR_INVAL)?;
        let record = decode_session_record(&mut r).ok_or(errno::ERR_INVAL)?;
        Ok(OpenedSession {
            session_token,
            record,
        })
    }

    /// Validates `(session_id, session_token)` and returns the live [`SessionRecord`].
    pub fn verify_session<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        session_id: u64,
        session_token: u64,
    ) -> Result<SessionRecord, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            session_op::VERIFY_SESSION,
            ud,
            SESSION_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [session_id, session_token, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, SESSION_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_len as usize);
        let mut raw = vec![0u8; len];
        if !self.rpc.slab().read_into(
            SESSION_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            &mut raw,
        ) {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&raw);
        decode_session_record(&mut r).ok_or(errno::ERR_INVAL)
    }

    /// Resets the idle timer on an unlocked session.
    pub fn touch_activity<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        session_id: u64,
        session_token: u64,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: session_op::TOUCH_ACTIVITY,
            user_data: ud,
            args: [session_id, session_token, 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Explicitly locks a session.
    pub fn lock_session<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        session_id: u64,
        session_token: u64,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: session_op::LOCK_SESSION,
            user_data: ud,
            args: [session_id, session_token, 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Unlocks a locked session using SAK/Admin privilege.
    pub fn unlock_session_admin<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        session_id: u64,
        session_token: u64,
    ) -> Result<(), i64> {
        self.unlock_session(sys, session_id, session_token, UnlockAuth::SakAdmin)
    }

    /// Unlocks a locked session using a principal's Ed25519 challenge signature.
    pub fn unlock_session_ed25519<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        session_id: u64,
        session_token: u64,
        challenge: &[u8],
        signature: [u8; 64],
    ) -> Result<(), i64> {
        self.unlock_session(
            sys,
            session_id,
            session_token,
            UnlockAuth::Ed25519 {
                challenge,
                signature,
            },
        )
    }

    /// Unlocks a locked session with `auth`.
    pub fn unlock_session<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        session_id: u64,
        session_token: u64,
        auth: UnlockAuth<'_>,
    ) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let mut req = vec![0u8; slot_size];
        let mut w = WireWriter::new(&mut req);
        if !w.write_u64(session_id) || !w.write_u64(session_token) {
            return Err(errno::ERR_OVERFLOW);
        }
        match auth {
            UnlockAuth::SakAdmin => {
                if !w.write_u8(UNLOCK_AUTH_SAK_ADMIN) {
                    return Err(errno::ERR_OVERFLOW);
                }
            }
            UnlockAuth::Ed25519 {
                challenge,
                signature,
            } => {
                if !w.write_u8(UNLOCK_AUTH_ED25519)
                    || !w.write_bytes16(challenge)
                    || !write_fixed_bytes(&mut w, &signature)
                {
                    return Err(errno::ERR_OVERFLOW);
                }
            }
        }
        let n = w.finish();
        if !self
            .rpc
            .slab_mut()
            .write_from(SESSION_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &req[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            session_op::UNLOCK_SESSION,
            ud,
            SESSION_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            n as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Updates an unlocked session's active `cairn-store` `space:<val>` namespace.
    pub fn set_active_space<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        session_id: u64,
        session_token: u64,
        space: &str,
    ) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let mut req = vec![0u8; slot_size];
        let mut w = WireWriter::new(&mut req);
        if !w.write_u64(session_id) || !w.write_u64(session_token) || !w.write_str16(space) {
            return Err(errno::ERR_OVERFLOW);
        }
        let n = w.finish();
        if !self
            .rpc
            .slab_mut()
            .write_from(SESSION_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &req[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            session_op::SET_ACTIVE_SPACE,
            ud,
            SESSION_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            n as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Monotonically narrows `granted_caps` on an unlocked session. Returns the resulting
    /// capability bitmask.
    pub fn attenuate_session<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        session_id: u64,
        session_token: u64,
        new_cap_mask: u32,
    ) -> Result<u32, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: session_op::ATTENUATE_SESSION,
            user_data: ud,
            args: [session_id, session_token, new_cap_mask as u64, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe.aux32)
    }

    /// Closes an active session.
    pub fn close_session<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        session_id: u64,
        session_token: u64,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: session_op::CLOSE_SESSION,
            user_data: ud,
            args: [session_id, session_token, 0, 0],
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Lists active sessions (Admin receives all; non-Admin supplies `(session_id, session_token)`).
    pub fn list_sessions<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        session_id: u64,
        session_token: u64,
    ) -> Result<Vec<SessionRecord>, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            session_op::LIST_SESSIONS,
            ud,
            SESSION_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [session_id, session_token, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, SESSION_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_len as usize);
        let mut raw = vec![0u8; len];
        if !self.rpc.slab().read_into(
            SESSION_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            &mut raw,
        ) {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&raw);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(decode_session_record(&mut r).ok_or(errno::ERR_INVAL)?);
        }
        Ok(out)
    }

    /// Requests clean shutdown of `session-svc`.
    pub fn shutdown<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: session_op::SHUTDOWN,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SVC_OP_DESCRIBE;
    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer};
    use cairn_crypto::{ed25519_public_key, ed25519_sign};
    use std::boxed::Box;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread;

    struct DummySysRing;

    impl SysRingOps for DummySysRing {
        fn drain_cq_discard(&mut self) {}
        fn ring_doorbell(&mut self, _doorbell: CapId, _user_data: u64) {}
        fn yield_vcore(&mut self) {
            thread::yield_now();
        }
        fn wait_any_self(&mut self, _timeout_ns: u64, _user_data: u64) {
            thread::yield_now();
        }
    }

    struct DeterministicRng(u64);

    impl DeterministicRng {
        fn fill(&mut self, dst: &mut [u8]) -> Result<(), i64> {
            for b in dst.iter_mut() {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                *b = (z ^ (z >> 31)) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn principal_registration_revocation_and_persistence() {
        let mut engine = SessionEngine::new();
        let mut rng = DeterministicRng(0x1111_2222_3333_4444);

        let kibb_seed = [0x11u8; 32];
        let kibb_pk = ed25519_public_key(&kibb_seed);

        // Non-admin registration must fail closed with ERR_PERM.
        assert_eq!(
            engine.register_principal(
                false,
                "kibb",
                TrustTier::System,
                "kibb",
                proc_cap::ALL_SYSTEM,
                kibb_pk,
            ),
            Err(errno::ERR_PERM)
        );
        assert_eq!(engine.list_principals(false), Err(errno::ERR_PERM));

        // Admin registration succeeds.
        let pid_kibb = engine
            .register_principal(
                true,
                "kibb",
                TrustTier::System,
                "kibb",
                proc_cap::ALL_SYSTEM,
                kibb_pk,
            )
            .expect("register kibb");
        assert_eq!(pid_kibb, 1);

        // Duplicate name rejected with ERR_BUSY.
        assert_eq!(
            engine.register_principal(
                true,
                "kibb",
                TrustTier::User,
                "kibb",
                proc_cap::ALL_USER,
                [0u8; 32],
            ),
            Err(errno::ERR_BUSY)
        );

        // User-tier principal cannot hold SYS_INSPECT even if requested.
        let pid_guest = engine
            .register_principal(
                true,
                "guest",
                TrustTier::User,
                "guest",
                proc_cap::ALL_SYSTEM,
                [0u8; 32],
            )
            .expect("register guest");
        let list = engine.list_principals(true).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[1].principal_id, pid_guest);
        assert_eq!(list[1].allowed_proc_caps, proc_cap::ALL_USER);
        assert_eq!(list[1].allowed_proc_caps & proc_cap::SYS_INSPECT, 0);

        // Export & import principals blob roundtrip (pathless cairn-store persistence).
        let blob = engine.export_principals_blob();
        let mut restored = SessionEngine::new();
        assert_eq!(restored.import_principals_blob(&blob), Ok(2));
        assert_eq!(restored.list_principals(true).unwrap(), list);

        // Tampered CRC must be rejected.
        let mut bad_blob = blob.clone();
        bad_blob[10] ^= 0xFF;
        assert_eq!(restored.import_principals_blob(&bad_blob), Err(errno::ERR_INVAL));

        // Opening session for guest, then revoking guest invalidates its session immediately.
        let opened = engine
            .open_session(
                pid_guest,
                "",
                SessionTransport::Console,
                proc_cap::FS_READ | proc_cap::STORE_READ,
                DEFAULT_IDLE_TIMEOUT_NS,
                "",
                100,
                &mut |b| rng.fill(b),
            )
            .expect("open guest session");
        assert_eq!(engine.session_count(), 1);
        assert_eq!(engine.revoke_principal(false, pid_guest), Err(errno::ERR_PERM));
        assert_eq!(engine.revoke_principal(true, pid_guest), Ok(1));
        assert_eq!(engine.session_count(), 0);
        assert_eq!(
            engine.verify_session(opened.record.session_id, opened.session_token, 101),
            Err(errno::ERR_PERM)
        );
        // Revoked principal cannot open new sessions.
        assert_eq!(
            engine.open_session(
                pid_guest,
                "",
                SessionTransport::Console,
                proc_cap::FS_READ,
                0,
                "",
                102,
                &mut |b| rng.fill(b),
            ),
            Err(errno::ERR_PERM)
        );
    }

    #[test]
    fn session_attenuation_cannot_widen_caps() {
        let mut engine = SessionEngine::new();
        let mut rng = DeterministicRng(0xAAAA_BBBB_CCCC_DDDD);

        let allowed = proc_cap::FS_READ | proc_cap::STORE_READ | proc_cap::NET;
        let pid = engine
            .register_principal(true, "builder", TrustTier::User, "build", allowed, [0u8; 32])
            .unwrap();

        // Requesting ALL_SYSTEM on open_session is monotonically clamped to principal.allowed_proc_caps.
        let opened = engine
            .open_session(
                pid,
                "",
                SessionTransport::Service,
                proc_cap::ALL_SYSTEM,
                0,
                "",
                1_000,
                &mut |b| rng.fill(b),
            )
            .unwrap();
        assert_eq!(opened.record.granted_caps, allowed);
        assert_eq!(opened.record.granted_caps & !allowed, 0);

        let sid = opened.record.session_id;
        let tok = opened.session_token;

        // Narrow to FS_READ | STORE_READ.
        let narrowed = engine
            .attenuate_session(sid, tok, proc_cap::FS_READ | proc_cap::STORE_READ, 1_100)
            .unwrap();
        assert_eq!(narrowed, proc_cap::FS_READ | proc_cap::STORE_READ);

        // Attempt to widen back to ALL_SYSTEM MUST NOT add any bits!
        let after_widen = engine
            .attenuate_session(sid, tok, proc_cap::ALL_SYSTEM, 1_200)
            .unwrap();
        assert_eq!(after_widen, proc_cap::FS_READ | proc_cap::STORE_READ);
        assert_eq!(after_widen & proc_cap::NET, 0);
        assert_eq!(after_widen & proc_cap::SYS_INSPECT, 0);

        // Narrow further to 0 and verify it stays 0 forever.
        assert_eq!(engine.attenuate_session(sid, tok, 0, 1_300), Ok(0));
        assert_eq!(
            engine.attenuate_session(sid, tok, proc_cap::ALL_SYSTEM, 1_400),
            Ok(0)
        );
        let verified = engine.verify_session(sid, tok, 1_500).unwrap();
        assert_eq!(verified.granted_caps, 0);
    }

    #[test]
    fn idle_auto_lock_touch_unlock_space_and_token_denial() {
        let mut engine = SessionEngine::new();
        let mut rng = DeterministicRng(0x5555_6666_7777_8888);

        let seed = [0x42u8; 32];
        let pk = ed25519_public_key(&seed);
        let pid = engine
            .register_principal(
                true,
                "kibb",
                TrustTier::System,
                "kibb",
                proc_cap::ALL_SYSTEM,
                pk,
            )
            .unwrap();

        let opened = engine
            .open_session(
                pid,
                "",
                SessionTransport::Ssh,
                proc_cap::ALL_USER,
                10_000, // 10 us idle timeout
                "",
                1_000,
                &mut |b| rng.fill(b),
            )
            .unwrap();
        let sid = opened.record.session_id;
        let tok = opened.session_token;
        assert_ne!(tok, 0);
        assert_eq!(opened.record.active_space, "kibb");

        // Wrong token or zero token is denied across all operations.
        assert_eq!(engine.verify_session(sid, tok ^ 1, 2_000), Err(errno::ERR_PERM));
        assert_eq!(engine.verify_session(sid, 0, 2_000), Err(errno::ERR_PERM));
        assert_eq!(engine.touch_activity(sid, tok ^ 1, 2_000), Err(errno::ERR_PERM));
        assert_eq!(
            engine.set_active_space(sid, tok ^ 1, "work", 2_000),
            Err(errno::ERR_PERM)
        );

        // Update active_space while unlocked.
        engine
            .set_active_space(sid, tok, "work", 5_000)
            .expect("set_active_space");
        let rec = engine.verify_session(sid, tok, 6_000).unwrap();
        assert_eq!(rec.active_space, "work");
        assert_eq!(rec.last_activity_mono_ns, 5_000);

        // Touch activity at t=14_000 resets idle timer before 5_000 + 10_000 = 15_000.
        engine.touch_activity(sid, tok, 14_000).expect("touch");
        assert!(engine.verify_session(sid, tok, 23_999).is_ok());

        // At t=24_000 (elapsed 10_000 >= idle_timeout_ns), session auto-locks!
        assert_eq!(engine.verify_session(sid, tok, 24_000), Err(errno::ERR_PERM));
        assert_eq!(engine.touch_activity(sid, tok, 24_001), Err(errno::ERR_PERM));
        assert_eq!(
            engine.set_active_space(sid, tok, "other", 24_002),
            Err(errno::ERR_PERM)
        );

        // Non-admin cannot use SakAdmin unlock.
        assert_eq!(
            engine.unlock_session(false, sid, tok, UnlockAuth::SakAdmin, 25_000),
            Err(errno::ERR_PERM)
        );

        // Invalid Ed25519 signature rejected.
        let ch1 = b"unlock-nonce-001";
        let msg1 = build_unlock_challenge_message(sid, ch1);
        let sig1 = ed25519_sign(&seed, &msg1);
        let mut bad_sig = sig1;
        bad_sig[0] ^= 0x01;
        assert_eq!(
            engine.unlock_session(
                false,
                sid,
                tok,
                UnlockAuth::Ed25519 {
                    challenge: ch1,
                    signature: bad_sig,
                },
                25_000,
            ),
            Err(errno::ERR_PERM)
        );

        // Valid Ed25519 challenge signature unlocks the session!
        engine
            .unlock_session(
                false,
                sid,
                tok,
                UnlockAuth::Ed25519 {
                    challenge: ch1,
                    signature: sig1,
                },
                25_000,
            )
            .expect("ed25519 unlock");
        let rec2 = engine.verify_session(sid, tok, 26_000).unwrap();
        assert!(!rec2.locked);
        assert_eq!(rec2.last_activity_mono_ns, 25_000);

        // Explicit lock + replay of ch1 MUST be rejected; Admin SAK unlock succeeds.
        engine.lock_session(false, sid, tok).expect("lock");
        assert_eq!(
            engine.unlock_session(
                false,
                sid,
                tok,
                UnlockAuth::Ed25519 {
                    challenge: ch1,
                    signature: sig1,
                },
                27_000,
            ),
            Err(errno::ERR_PERM)
        );
        engine
            .unlock_session(true, sid, 0, UnlockAuth::SakAdmin, 28_000)
            .expect("sak admin unlock");
        assert!(engine.verify_session(sid, tok, 29_000).is_ok());
    }

    #[test]
    fn session_client_engine_spsc_loopback() {
        const RING_LEN: u32 = 16;
        const SLOT_SIZE: u32 = 4096;
        const SLOT_COUNT: u32 = 4;
        const SLAB_SLOT: u16 = 7;
        const SLAB_GEN: u16 = 2;

        let prod_ctrl = Box::into_raw(Box::new(ProducerControl::new()));
        let cons_ctrl = Box::into_raw(Box::new(ConsumerControl::new()));
        let sq_mem = Box::into_raw(vec![Sqe::default(); RING_LEN as usize].into_boxed_slice())
            as *mut Sqe;
        let cq_mem = Box::into_raw(vec![Cqe::default(); RING_LEN as usize].into_boxed_slice())
            as *mut Cqe;
        let slab_mem =
            Box::into_raw(vec![0u8; (SLOT_SIZE * SLOT_COUNT) as usize].into_boxed_slice())
                as *mut u8;

        let prod_addr = prod_ctrl as usize;
        let cons_addr = cons_ctrl as usize;
        let sq_addr = sq_mem as usize;
        let cq_addr = cq_mem as usize;
        let slab_addr = slab_mem as usize;

        let peer_prod = unsafe {
            RingProducer::new(
                core::ptr::NonNull::new_unchecked(prod_ctrl),
                core::ptr::NonNull::new_unchecked(cons_ctrl),
                core::ptr::NonNull::new_unchecked(sq_mem),
                RING_LEN,
                core::ptr::NonNull::new_unchecked(cq_mem),
                RING_LEN,
            )
        };
        let client_slab =
            unsafe { SlabView::new(slab_mem, SLAB_SLOT, SLAB_GEN, SLOT_SIZE, SLOT_COUNT) };

        let clock_ns = Arc::new(AtomicU64::new(10_000));
        let clock_srv = Arc::clone(&clock_ns);
        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown_seen);

        let srv = thread::spawn(move || {
            let mut peer_cons = unsafe {
                RingConsumer::new(
                    core::ptr::NonNull::new_unchecked(prod_addr as *mut ProducerControl),
                    core::ptr::NonNull::new_unchecked(cons_addr as *mut ConsumerControl),
                    core::ptr::NonNull::new_unchecked(sq_addr as *mut Sqe),
                    RING_LEN,
                    core::ptr::NonNull::new_unchecked(cq_addr as *mut Cqe),
                    RING_LEN,
                )
            };
            let mut server_slab = unsafe {
                SlabView::new(
                    slab_addr as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLOT_SIZE,
                    SLOT_COUNT,
                )
            };
            let mut engine = SessionEngine::new();
            let mut rng = DeterministicRng(0xCAFE_0001_0002_0003);
            let mut done = false;

            loop {
                let mut handled = false;
                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let (reply, shutdown) = if sqe.opcode == SVC_OP_DESCRIBE {
                        let written = match server_slab.slot_slice_mut(
                            sqe.slot_idx,
                            sqe.slab_offset,
                            sqe.len,
                        ) {
                            Some(dst) => engine.write_describe(dst) as i64,
                            None => errno::ERR_INVAL,
                        };
                        (
                            Cqe::slab(
                                sqe.user_data,
                                written,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            ),
                            false,
                        )
                    } else {
                        let now = clock_srv.load(Ordering::Acquire);
                        engine.handle_sqe(&mut server_slab, &sqe, errno::OK, true, now, &mut |b| {
                            rng.fill(b)
                        })
                    };
                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                    if shutdown {
                        shutdown_srv.store(true, Ordering::Release);
                        done = true;
                        break;
                    }
                }
                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                }
                if done {
                    break;
                }
                thread::yield_now();
            }
        });

        let mut sys = DummySysRing;
        let mut client = SessionServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        let seed = [0x99u8; 32];
        let pk = ed25519_public_key(&seed);

        let pid = client
            .register_principal(
                &mut sys,
                "kibb",
                TrustTier::System,
                "kibb",
                proc_cap::FS_READ | proc_cap::STORE_READ | proc_cap::STORE_WRITE,
                pk,
            )
            .expect("REGISTER_PRINCIPAL");
        assert_eq!(pid, 1);

        let principals = client.list_principals(&mut sys).expect("LIST_PRINCIPALS");
        assert_eq!(principals.len(), 1);
        assert_eq!(principals[0].name, "kibb");

        let opened = client
            .open_session(
                &mut sys,
                0,
                "kibb",
                SessionTransport::Gui,
                proc_cap::ALL_SYSTEM,
                5_000,
                "",
            )
            .expect("OPEN_SESSION");
        let sid = opened.record.session_id;
        let tok = opened.session_token;
        assert_eq!(
            opened.record.granted_caps,
            proc_cap::FS_READ | proc_cap::STORE_READ | proc_cap::STORE_WRITE
        );

        // Attenuate via RPC & verify cannot widen.
        let new_caps = client
            .attenuate_session(&mut sys, sid, tok, proc_cap::STORE_READ)
            .expect("ATTENUATE_SESSION");
        assert_eq!(new_caps, proc_cap::STORE_READ);
        assert_eq!(
            client.attenuate_session(&mut sys, sid, tok, proc_cap::ALL_SYSTEM),
            Ok(proc_cap::STORE_READ)
        );

        // Update active space.
        client
            .set_active_space(&mut sys, sid, tok, "notes")
            .expect("SET_ACTIVE_SPACE");
        let rec = client
            .verify_session(&mut sys, sid, tok)
            .expect("VERIFY_SESSION");
        assert_eq!(rec.active_space, "notes");
        assert_eq!(rec.granted_caps, proc_cap::STORE_READ);

        // Advance clock past idle timeout -> auto-lock -> Ed25519 unlock.
        clock_ns.store(20_000, Ordering::Release);
        assert_eq!(
            client.verify_session(&mut sys, sid, tok),
            Err(errno::ERR_PERM)
        );
        let ch = b"loopback-ed25519-nonce";
        let sig = ed25519_sign(&seed, &build_unlock_challenge_message(sid, ch));
        client
            .unlock_session_ed25519(&mut sys, sid, tok, ch, sig)
            .expect("UNLOCK_SESSION ed25519");
        client
            .touch_activity(&mut sys, sid, tok)
            .expect("TOUCH_ACTIVITY");

        // List sessions, lock, admin unlock, close.
        let sessions = client.list_sessions(&mut sys, 0, 0).expect("LIST_SESSIONS");
        assert_eq!(sessions.len(), 1);
        client.lock_session(&mut sys, sid, tok).expect("LOCK_SESSION");
        client
            .unlock_session_admin(&mut sys, sid, tok)
            .expect("UNLOCK_SESSION admin");

        let mut desc_buf = [0u8; 256];
        let desc_len = client.describe(&mut sys, &mut desc_buf).expect("DESCRIBE");
        let desc = core::str::from_utf8(&desc_buf[..desc_len]).unwrap();
        assert!(desc.contains(SESSION_SVC_PROTOCOL));
        assert!(desc.contains("store=session:state:principals"));

        client
            .close_session(&mut sys, sid, tok)
            .expect("CLOSE_SESSION");
        assert!(client.list_sessions(&mut sys, 0, 0).unwrap().is_empty());

        client.shutdown(&mut sys).expect("SHUTDOWN");
        srv.join().expect("server thread");
        assert!(shutdown_seen.load(Ordering::Acquire));

        unsafe {
            drop(Box::from_raw(prod_ctrl));
            drop(Box::from_raw(cons_ctrl));
            drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                sq_mem,
                RING_LEN as usize,
            )));
            drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                cq_mem,
                RING_LEN as usize,
            )));
            drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                slab_mem,
                (SLOT_SIZE * SLOT_COUNT) as usize,
            )));
        }
    }
}
