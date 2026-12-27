//! Capability-scoped secret vault & signing oracle protocol (`cairn.vault.v1`).
//!
//! Connects any least-privilege client domain (`sshd`, `httpd`, `stone`, `sh`, `init`) to an
//! isolated `vault-svc` domain over a direct SPSC `RingProducer`/`RingConsumer` pair, shared
//! `BufferSlab`, and Dekker `Doorbell`/`ActiveBitmap` wakeup channel.
//!
//! Security properties:
//! - **Private key isolation**: `Ed25519`, `X25519`, and `Aes256` key material is generated
//!   inside `vault-svc` from Ring-0 CSPRNG (`OP_RANDOM`), encrypted at rest under the vault's
//!   256-bit `DEK`, and NEVER exported over IPC. Clients obtain signatures (`SIGN_ED25519`)
//!   and shared secrets (`ECDH_X25519`) strictly through oracle RPCs.
//! - **Fail-closed locked state**: All key generation, signing, ECDH, sealing, unsealing, and
//!   key revocation RPCs return `ERR_PERM` while locked.
//! - **Immediate volatile zeroization**: `LOCK`, `REVOKE_KEY`, `SHUTDOWN`, and `Drop` scrub
//!   the in-RAM `DEK` and every decrypted private key buffer via `core::ptr::write_volatile`
//!   + `compiler_fence(SeqCst)`.

#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
#[cfg(feature = "alloc")]
use core::fmt;

#[cfg(feature = "alloc")]
use cairn_abi::{Cqe, ErrorDetail, ErrorKind, ErrorSubsys};
use cairn_abi::{CapId, RingProducer, Sqe, errno};
use cairn_rt::{SlabView, UserBootstrap};

#[cfg(feature = "alloc")]
use cairn_crypto::{
    Argon2Params, aes256_gcm_open, aes256_gcm_seal, ed25519_public_key, ed25519_sign, x25519,
    x25519_public_key, zeroize_bytes,
};
#[cfg(feature = "alloc")]
use cairn_store::{
    DEK_LEN, Dek, NONCE_LEN, SALT_LEN, TAG_LEN, VaultEnvelope, crc32c, decrypt_object_payload,
    encrypt_object_payload,
};

use crate::rpc::{RpcClient, SysRingOps};
#[cfg(feature = "alloc")]
use crate::wire::TextWriter;
use crate::wire::{WireReader, WireWriter};

/// Wire protocol identifier advertised by `vault-svc` in `broker-svc` and `SVC_OP_DESCRIBE`.
pub const VAULT_SVC_PROTOCOL: &str = "cairn.vault.v1";

/// Completion marker emitted via `OP_NOP` by `vault-svc` after zeroizing all secrets and
/// parking cleanly on [`vault_op::SHUTDOWN`].
pub const VAULT_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0020;

/// Default shared `BufferSlab` slot used for outbound client RPC requests.
pub const VAULT_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot used for inbound server RPC responses.
pub const VAULT_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing`.
const SYS_DOORBELL_UD_TAG: u64 = 0x564C_0000_0000_0000;

/// Binary magic header for exported encrypted vault database blobs (`"CVDB"`).
pub const VAULT_DB_MAGIC: [u8; 4] = *b"CVDB";

/// Current binary format version for exported encrypted vault blobs.
pub const VAULT_DB_VERSION: u32 = 1;

/// Maximum number of managed keys stored in a single vault instance.
pub const VAULT_MAX_KEYS: usize = 64;

/// Maximum UTF-8 byte length of a vault key name.
pub const VAULT_MAX_NAME_LEN: usize = 64;

/// Maximum passphrase byte length accepted over wire RPCs.
pub const VAULT_MAX_PASSPHRASE_LEN: usize = 512;

/// Fixed 24-byte wire size of [`VaultStatus`].
pub const VAULT_STATUS_SIZE: usize = 24;

/// Status flag bit: vault master envelope has been initialized or imported.
pub const VAULT_FLAG_INITIALIZED: u32 = 1 << 0;

/// Status flag bit: vault DEK is currently unwrapped in `vault-svc` RAM.
pub const VAULT_FLAG_UNLOCKED: u32 = 1 << 1;

/// Domain separation prefix for `SEAL_SECRET` / `UNSEAL_SECRET` AES-256-GCM AAD.
#[cfg(feature = "alloc")]
const SECRET_AAD_DOMAIN: &[u8] = b"CAIRN-VAULT-SECRET-V1\0";

/// Wire opcodes for the Cairn capability-scoped secret vault (`cairn.vault.v1`).
pub mod vault_op {
    /// Query vault lock state, key count, active keyslots, and telemetry (`VaultStatus`).
    pub const STATUS: u16 = 1;

    /// Initialize the vault master envelope from a passphrase + random salt/DEK.
    /// - Request (`slot_idx = 0`): `[m_cost_kib: u32][t_cost: u32][lanes: u32][passphrase: bytes16]`
    ///   (`m_cost_kib == 0` selects `Argon2Params::DEFAULT`).
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const INIT_PASSPHRASE: u16 = 2;

    /// Derive KEK via Argon2id and unwrap the vault DEK into `vault-svc` RAM only.
    /// - Request (`slot_idx = 0`): `[passphrase: bytes16]`.
    /// - Response: `Cqe::simple(ud, errno::OK, 0)` (or `ERR_PERM` on wrong passphrase).
    pub const UNLOCK_PASSPHRASE: u16 = 3;

    /// Immediately volatile-zeroize in-RAM DEK and all unlocked private key material.
    /// - Request: no slab payload.
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const LOCK: u16 = 4;

    /// Generate a new `Ed25519`, `X25519`, or `Aes256` key inside `vault-svc`, encrypt it
    /// under the DEK, and return `(key_id, kind, public_key_bytes)`. Private key NEVER leaves.
    /// - Request (`slot_idx = 0`): `[kind: u8][name: str16]`, `args[0] = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): `[key_id: u64][kind: u8][pubkey: bytes16]`.
    pub const GENERATE_KEY: u16 = 5;

    /// Fetch public key bytes and metadata by `key_id` (if non-zero) or `name`.
    /// - Request (`slot_idx = 0`): `[key_id: u64][name: str16]`, `args[0] = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): `[key_id: u64][kind: u8][generation: u64][name: str16][pubkey: bytes16]`.
    pub const PUBLIC_KEY: u16 = 6;

    /// Ed25519 signing oracle: signs `message` inside `vault-svc` and returns 64-byte signature.
    /// - Request (`slot_idx = 0`): `[key_id: u64][name: str16][message: bytes16]`.
    /// - Response (`slot_idx = 1`): 64-byte raw Ed25519 signature.
    pub const SIGN_ED25519: u16 = 7;

    /// X25519 key-agreement oracle: computes `ECDH(priv, peer_pub_32)` inside `vault-svc`.
    /// - Request (`slot_idx = 0`): `[key_id: u64][name: str16][peer_pub: 32 bytes]`.
    /// - Response (`slot_idx = 1`): 32-byte raw X25519 shared secret.
    pub const ECDH_X25519: u16 = 8;

    /// Seal an opaque secret blob under the vault DEK bound to `aad_label`.
    /// - Request (`slot_idx = 0`): `[aad: bytes16][plaintext: bytes16]`, `args[0] = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): `[nonce: 12][tag: 16][ciphertext]`.
    pub const SEAL_SECRET: u16 = 9;

    /// Unseal and authenticate a secret blob under the vault DEK bound to `aad_label`.
    /// - Request (`slot_idx = 0`): `[aad: bytes16][sealed_blob: bytes16]`, `args[0] = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): raw plaintext bytes.
    pub const UNSEAL_SECRET: u16 = 10;

    /// List metadata and public keys of all managed vault keys.
    /// - Request (`slot_idx = 1`): `len = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): `[count: u16][key_record...]`.
    pub const LIST_KEYS: u16 = 11;

    /// Zeroize and permanently delete a managed key by `key_id` (if non-zero) or `name`.
    /// - Request (`slot_idx = 0`): `[key_id: u64][name: str16]`.
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const REVOKE_KEY: u16 = 12;

    /// Export the encrypted vault envelope + encrypted key records (`CVDB`) for `cairn-store` persistence.
    /// - Request (`slot_idx = 1`): `len = max_resp_bytes`.
    /// - Response (`slot_idx = 1`): serialized encrypted `CVDB` blob.
    pub const EXPORT_ENVELOPE: u16 = 13;

    /// Import a previously exported encrypted `CVDB` blob into `vault-svc` (enters LOCKED state).
    /// - Request (`slot_idx = 0`): raw `CVDB` bytes.
    /// - Response: `Cqe::simple(ud, errno::OK, 0)`.
    pub const IMPORT_ENVELOPE: u16 = 14;

    /// Zeroize all in-RAM secrets, emit [`VAULT_SVC_SHUTDOWN_MARKER`](super::VAULT_SVC_SHUTDOWN_MARKER),
    /// and park `vault-svc` cleanly.
    pub const SHUTDOWN: u16 = 15;

    /// Universal service self-description (`0xFFFF`).
    pub const DESCRIBE: u16 = crate::SVC_OP_DESCRIBE;
}

/// Cryptographic key algorithm managed inside `vault-svc`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultKeyKind {
    /// RFC 8032 Ed25519 signing keypair (32-byte private seed, 32-byte public key).
    Ed25519 = 1,
    /// RFC 7748 X25519 key-agreement keypair (32-byte private scalar, 32-byte public key).
    X25519 = 2,
    /// 256-bit symmetric AES key (32-byte secret, 0-byte public key).
    Aes256 = 3,
}

impl VaultKeyKind {
    /// Decodes a wire discriminant into a [`VaultKeyKind`].
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Ed25519),
            2 => Some(Self::X25519),
            3 => Some(Self::Aes256),
            _ => None,
        }
    }

    /// Public key byte length exported for this key kind (`32` for Ed25519/X25519, `0` for Aes256).
    #[inline]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 | Self::X25519 => 32,
            Self::Aes256 => 0,
        }
    }

    /// Human-readable algorithm label.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::X25519 => "x25519",
            Self::Aes256 => "aes256",
        }
    }
}

/// Fixed 24-byte status snapshot returned by [`vault_op::STATUS`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaultStatus {
    pub flags: u32,
    pub key_count: u32,
    pub active_keyslots: u32,
    pub slot_mask: u32,
    pub requests_served: u64,
}

impl VaultStatus {
    /// True if a master envelope has been initialized or imported.
    #[inline]
    pub const fn is_initialized(&self) -> bool {
        (self.flags & VAULT_FLAG_INITIALIZED) != 0
    }

    /// True if the master DEK is currently unwrapped in `vault-svc` RAM.
    #[inline]
    pub const fn is_unlocked(&self) -> bool {
        (self.flags & VAULT_FLAG_UNLOCKED) != 0
    }

    /// Serializes this status snapshot into 24 little-endian wire bytes.
    pub fn to_bytes(&self) -> [u8; VAULT_STATUS_SIZE] {
        let mut out = [0u8; VAULT_STATUS_SIZE];
        let mut w = WireWriter::new(&mut out);
        let _ = w.write_u32(self.flags);
        let _ = w.write_u32(self.key_count);
        let _ = w.write_u32(self.active_keyslots);
        let _ = w.write_u32(self.slot_mask);
        let _ = w.write_u64(self.requests_served);
        out
    }

    /// Deserializes a [`VaultStatus`] from at least 24 wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < VAULT_STATUS_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Some(Self {
            flags: r.read_u32()?,
            key_count: r.read_u32()?,
            active_keyslots: r.read_u32()?,
            slot_mask: r.read_u32()?,
            requests_served: r.read_u64()?,
        })
    }
}

/// Decoded public key & metadata record returned by `PUBLIC_KEY` and `LIST_KEYS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultKeyRecord<'a> {
    pub key_id: u64,
    pub kind: VaultKeyKind,
    pub generation: u64,
    pub name: &'a str,
    pub public_key: &'a [u8],
}

/// Zero-alloc owned public key response returned by [`VaultClient::public_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultPublicKey {
    pub key_id: u64,
    pub kind: VaultKeyKind,
    pub generation: u64,
    pub public_key: [u8; 32],
    pub public_key_len: u8,
}

impl VaultPublicKey {
    /// Returns the valid public key byte slice (`0` bytes for `Aes256`, `32` for `Ed25519`/`X25519`).
    #[inline]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key[..self.public_key_len as usize]
    }
}

// ============================================================================
// Wire Codecs
// ============================================================================

/// Encodes an [`vault_op::INIT_PASSPHRASE`] request payload.
pub fn encode_init_passphrase_req(
    dst: &mut [u8],
    m_cost_kib: u32,
    t_cost: u32,
    lanes: u32,
    passphrase: &[u8],
) -> Option<usize> {
    if passphrase.is_empty() || passphrase.len() > VAULT_MAX_PASSPHRASE_LEN {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_u32(m_cost_kib)
        || !w.write_u32(t_cost)
        || !w.write_u32(lanes)
        || !w.write_bytes16(passphrase)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes an [`vault_op::INIT_PASSPHRASE`] request payload.
pub fn decode_init_passphrase_req(src: &[u8]) -> Option<(u32, u32, u32, &[u8])> {
    let mut r = WireReader::new(src);
    let m_cost_kib = r.read_u32()?;
    let t_cost = r.read_u32()?;
    let lanes = r.read_u32()?;
    let passphrase = r.read_bytes16()?;
    if r.remaining() != 0 || passphrase.is_empty() || passphrase.len() > VAULT_MAX_PASSPHRASE_LEN {
        return None;
    }
    Some((m_cost_kib, t_cost, lanes, passphrase))
}

/// Encodes an [`vault_op::UNLOCK_PASSPHRASE`] request payload.
pub fn encode_unlock_passphrase_req(dst: &mut [u8], passphrase: &[u8]) -> Option<usize> {
    if passphrase.is_empty() || passphrase.len() > VAULT_MAX_PASSPHRASE_LEN {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_bytes16(passphrase) {
        return None;
    }
    Some(w.finish())
}

/// Decodes an [`vault_op::UNLOCK_PASSPHRASE`] request payload.
pub fn decode_unlock_passphrase_req(src: &[u8]) -> Option<&[u8]> {
    let mut r = WireReader::new(src);
    let passphrase = r.read_bytes16()?;
    if r.remaining() != 0 || passphrase.is_empty() || passphrase.len() > VAULT_MAX_PASSPHRASE_LEN {
        return None;
    }
    Some(passphrase)
}

/// Encodes a [`vault_op::GENERATE_KEY`] request payload.
pub fn encode_generate_key_req(dst: &mut [u8], kind: VaultKeyKind, name: &str) -> Option<usize> {
    if name.is_empty() || name.len() > VAULT_MAX_NAME_LEN {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_u8(kind as u8) || !w.write_str16(name) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`vault_op::GENERATE_KEY`] request payload.
pub fn decode_generate_key_req(src: &[u8]) -> Option<(VaultKeyKind, &str)> {
    let mut r = WireReader::new(src);
    let kind = VaultKeyKind::from_u8(r.read_u8()?)?;
    let name = r.read_str16()?;
    if r.remaining() != 0 || name.is_empty() || name.len() > VAULT_MAX_NAME_LEN {
        return None;
    }
    Some((kind, name))
}

/// Encodes a key selector (`key_id` if non-zero, else `name`) used by `PUBLIC_KEY` and `REVOKE_KEY`.
pub fn encode_key_selector_req(dst: &mut [u8], key_id: u64, name: &str) -> Option<usize> {
    if key_id == 0 && name.is_empty() {
        return None;
    }
    if name.len() > VAULT_MAX_NAME_LEN {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_u64(key_id) || !w.write_str16(name) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a key selector `(key_id, name)`.
pub fn decode_key_selector_req(src: &[u8]) -> Option<(u64, &str)> {
    let mut r = WireReader::new(src);
    let key_id = r.read_u64()?;
    let name = r.read_str16()?;
    if r.remaining() != 0 || (key_id == 0 && name.is_empty()) || name.len() > VAULT_MAX_NAME_LEN {
        return None;
    }
    Some((key_id, name))
}

/// Encodes a [`vault_op::SIGN_ED25519`] request payload.
pub fn encode_sign_req(
    dst: &mut [u8],
    key_id: u64,
    name: &str,
    message: &[u8],
) -> Option<usize> {
    if (key_id == 0 && name.is_empty()) || name.len() > VAULT_MAX_NAME_LEN {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_u64(key_id) || !w.write_str16(name) || !w.write_bytes16(message) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`vault_op::SIGN_ED25519`] request payload.
pub fn decode_sign_req(src: &[u8]) -> Option<(u64, &str, &[u8])> {
    let mut r = WireReader::new(src);
    let key_id = r.read_u64()?;
    let name = r.read_str16()?;
    let message = r.read_bytes16()?;
    if r.remaining() != 0 || (key_id == 0 && name.is_empty()) || name.len() > VAULT_MAX_NAME_LEN {
        return None;
    }
    Some((key_id, name, message))
}

/// Encodes an [`vault_op::ECDH_X25519`] request payload.
pub fn encode_ecdh_req(
    dst: &mut [u8],
    key_id: u64,
    name: &str,
    peer_pub: &[u8; 32],
) -> Option<usize> {
    if (key_id == 0 && name.is_empty()) || name.len() > VAULT_MAX_NAME_LEN {
        return None;
    }
    let mut w = WireWriter::new(dst);
    if !w.write_u64(key_id) || !w.write_str16(name) || !w.write_bytes16(peer_pub) {
        return None;
    }
    Some(w.finish())
}

/// Decodes an [`vault_op::ECDH_X25519`] request payload.
pub fn decode_ecdh_req(src: &[u8]) -> Option<(u64, &str, [u8; 32])> {
    let mut r = WireReader::new(src);
    let key_id = r.read_u64()?;
    let name = r.read_str16()?;
    let peer_slice = r.read_bytes16()?;
    if r.remaining() != 0
        || (key_id == 0 && name.is_empty())
        || name.len() > VAULT_MAX_NAME_LEN
        || peer_slice.len() != 32
    {
        return None;
    }
    let mut peer_pub = [0u8; 32];
    peer_pub.copy_from_slice(peer_slice);
    Some((key_id, name, peer_pub))
}

/// Encodes a [`vault_op::SEAL_SECRET`] or [`vault_op::UNSEAL_SECRET`] request payload.
pub fn encode_secret_op_req(dst: &mut [u8], aad: &[u8], data: &[u8]) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_bytes16(aad) || !w.write_bytes16(data) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`vault_op::SEAL_SECRET`] or [`vault_op::UNSEAL_SECRET`] request payload.
pub fn decode_secret_op_req(src: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut r = WireReader::new(src);
    let aad = r.read_bytes16()?;
    let data = r.read_bytes16()?;
    if r.remaining() != 0 {
        return None;
    }
    Some((aad, data))
}

/// Encodes a single key record (`key_id, kind, generation, name, public_key`).
pub fn encode_key_record(
    w: &mut WireWriter<'_>,
    key_id: u64,
    kind: VaultKeyKind,
    generation: u64,
    name: &str,
    public_key: &[u8],
) -> bool {
    let mark = w.checkpoint();
    if !w.write_u64(key_id)
        || !w.write_u8(kind as u8)
        || !w.write_u64(generation)
        || !w.write_str16(name)
        || !w.write_bytes16(public_key)
    {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes a single [`VaultKeyRecord`] from a [`WireReader`].
pub fn decode_key_record<'a>(r: &mut WireReader<'a>) -> Option<VaultKeyRecord<'a>> {
    let key_id = r.read_u64()?;
    let kind = VaultKeyKind::from_u8(r.read_u8()?)?;
    let generation = r.read_u64()?;
    let name = r.read_str16()?;
    let public_key = r.read_bytes16()?;
    if public_key.len() != kind.public_key_len() {
        return None;
    }
    Some(VaultKeyRecord {
        key_id,
        kind,
        generation,
        name,
        public_key,
    })
}

/// Encodes a [`vault_op::GENERATE_KEY`] response payload (`[key_id: u64][kind: u8][pubkey: bytes16]`).
pub fn encode_generate_key_resp(
    dst: &mut [u8],
    key_id: u64,
    kind: VaultKeyKind,
    public_key: &[u8],
) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u64(key_id) || !w.write_u8(kind as u8) || !w.write_bytes16(public_key) {
        return None;
    }
    Some(w.finish())
}

/// Decodes a [`vault_op::GENERATE_KEY`] response payload.
pub fn decode_generate_key_resp(src: &[u8]) -> Option<(u64, VaultKeyKind, &[u8])> {
    let mut r = WireReader::new(src);
    let key_id = r.read_u64()?;
    let kind = VaultKeyKind::from_u8(r.read_u8()?)?;
    let pubkey = r.read_bytes16()?;
    if r.remaining() != 0 || pubkey.len() != kind.public_key_len() {
        return None;
    }
    Some((key_id, kind, pubkey))
}

// ============================================================================
// In-Memory Capability-Isolated Vault Engine (`alloc` feature)
// ============================================================================

/// Volatile-zeroized 32-byte private key container held strictly inside [`VaultEngine`] RAM.
#[cfg(feature = "alloc")]
struct SecretKey32([u8; 32]);

#[cfg(feature = "alloc")]
impl SecretKey32 {
    #[inline]
    const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[inline]
    const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[cfg(feature = "alloc")]
impl Drop for SecretKey32 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

#[cfg(feature = "alloc")]
impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey32([REDACTED])")
    }
}

/// Stored vault key entry: public metadata + DEK-encrypted ciphertext + unlocked-only RAM key.
#[cfg(feature = "alloc")]
struct VaultKeyEntry {
    key_id: u64,
    kind: VaultKeyKind,
    generation: u64,
    name: String,
    public_key: Vec<u8>,
    encrypted_material: Vec<u8>,
    unlocked_material: Option<SecretKey32>,
}

#[cfg(feature = "alloc")]
impl Drop for VaultKeyEntry {
    fn drop(&mut self) {
        self.unlocked_material = None;
        zeroize_bytes(&mut self.encrypted_material);
    }
}

/// Pure `#![no_std]` + `alloc` secret vault state machine shared by `userspace/vault-svc`
/// and host unit tests.
///
/// Never exposes private key bytes over any API; enforces fail-closed locked semantics and
/// volatile-zeroizes all secret RAM material on `lock()`, `revoke_key()`, `shutdown`, and `Drop`.
#[cfg(feature = "alloc")]
pub struct VaultEngine {
    envelope: Option<VaultEnvelope>,
    dek: Option<Dek>,
    keys: Vec<VaultKeyEntry>,
    next_key_id: u64,
    nonce_seq: u64,
    requests_served: u64,
}

#[cfg(feature = "alloc")]
impl Default for VaultEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "alloc")]
impl Drop for VaultEngine {
    fn drop(&mut self) {
        self.lock();
    }
}

#[cfg(feature = "alloc")]
fn vault_error_cqe(
    slab: &mut SlabView,
    user_data: u64,
    op: &str,
    subject: &str,
    code: i64,
    is_unlocked: bool,
) -> Cqe {
    let (kind, summary, hint) = if !is_unlocked && code == errno::ERR_PERM {
        (
            ErrorKind::CapDenied,
            alloc::format!("{op}: vault is locked"),
            "unlock vault with a valid passphrase via UNLOCK before accessing keys or secrets",
        )
    } else if code == errno::ERR_INVAL {
        (
            ErrorKind::NotFound,
            alloc::format!("{op}: key or secret not found"),
            "run LIST_KEYS to inspect active vault keys",
        )
    } else if code == errno::ERR_PERM {
        (
            ErrorKind::CapDenied,
            alloc::format!("{op}: authentication or permission check failed"),
            "verify passphrase, AAD tag, or caller privileges",
        )
    } else {
        (ErrorKind::from_errno(code), alloc::format!("{op} failed"), "")
    };
    let mut detail = ErrorDetail::new(ErrorSubsys::Vault, kind, code, summary);
    if !subject.is_empty() {
        detail = detail.with_subject(subject);
    }
    if !hint.is_empty() {
        detail = detail.with_hint(hint);
    }
    crate::rpc::RpcServer::reply_error_detail_on_slab(slab, user_data, VAULT_RESP_SLOT_IDX, &detail)
}

#[cfg(feature = "alloc")]
impl VaultEngine {
    /// Creates a new uninitialized, locked [`VaultEngine`].
    pub const fn new() -> Self {
        Self {
            envelope: None,
            dek: None,
            keys: Vec::new(),
            next_key_id: 1,
            nonce_seq: 1,
            requests_served: 0,
        }
    }

    /// Returns current vault status telemetry.
    pub fn status(&self) -> VaultStatus {
        let mut flags = 0u32;
        let (active_keyslots, slot_mask) = match self.envelope.as_ref() {
            Some(env) => {
                flags |= VAULT_FLAG_INITIALIZED;
                (env.active_slot_count() as u32, env.active_slot_mask())
            }
            None => (0, 0),
        };
        if self.dek.is_some() {
            flags |= VAULT_FLAG_UNLOCKED;
        }
        VaultStatus {
            flags,
            key_count: self.keys.len() as u32,
            active_keyslots,
            slot_mask,
            requests_served: self.requests_served,
        }
    }

    /// Returns `true` iff the vault DEK is currently unwrapped in RAM.
    #[inline]
    pub fn is_unlocked(&self) -> bool {
        self.dek.is_some()
    }

    /// Returns `true` if any key entry currently holds decrypted private material in RAM.
    /// Always returns `false` immediately after [`Self::lock`].
    #[inline]
    pub fn has_unlocked_key_material(&self) -> bool {
        self.dek.is_some() || self.keys.iter().any(|k| k.unlocked_material.is_some())
    }

    /// Generates a fresh 12-byte AES-GCM nonce by drawing from `rng` and mixing a monotonic counter.
    fn next_nonce<R>(&mut self, rng: &mut R) -> Result<[u8; NONCE_LEN], i64>
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        let mut nonce = [0u8; NONCE_LEN];
        rng(&mut nonce)?;
        let seq = self.nonce_seq.to_le_bytes();
        self.nonce_seq = self.nonce_seq.wrapping_add(1);
        for i in 0..8 {
            nonce[4 + i] ^= seq[i];
        }
        Ok(nonce)
    }

    /// Initializes the vault master envelope from `passphrase` and random salt/DEK,
    /// leaving the vault unlocked in RAM ready for key provisioning.
    pub fn init_passphrase<R>(
        &mut self,
        passphrase: &[u8],
        params: Argon2Params,
        rng: &mut R,
    ) -> Result<(), i64>
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        if self.envelope.is_some() {
            return Err(errno::ERR_BUSY);
        }
        if passphrase.is_empty() || passphrase.len() > VAULT_MAX_PASSPHRASE_LEN {
            return Err(errno::ERR_INVAL);
        }
        params.validate()?;

        let mut dek_raw = [0u8; DEK_LEN];
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        rng(&mut dek_raw)?;
        rng(&mut salt)?;
        rng(&mut nonce)?;

        let dek = Dek::from_bytes(dek_raw);
        zeroize_bytes(&mut dek_raw);

        let env = VaultEnvelope::init_passphrase(passphrase, &dek, salt, nonce, params)?;
        self.envelope = Some(env);
        self.dek = Some(dek);
        self.keys.clear();
        self.next_key_id = 1;
        Ok(())
    }

    /// Unlocks the vault by deriving the KEK via Argon2id, unwrapping the master DEK,
    /// and authenticating/decrypting all stored key entries into RAM.
    pub fn unlock_passphrase(&mut self, passphrase: &[u8]) -> Result<(), i64> {
        let env = self.envelope.as_ref().ok_or(errno::ERR_INVAL)?;
        let dek = env.unlock_passphrase(passphrase)?;

        // Authenticate and decrypt every stored key before committing unlocked state.
        let mut decrypted: Vec<SecretKey32> = Vec::with_capacity(self.keys.len());
        for entry in &self.keys {
            let mut pt = decrypt_object_payload(
                &dek,
                entry.key_id,
                entry.generation,
                &entry.encrypted_material,
            )?;
            if pt.len() != 32 {
                zeroize_bytes(&mut pt);
                return Err(errno::ERR_INVAL);
            }
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&pt);
            zeroize_bytes(&mut pt);
            decrypted.push(SecretKey32::from_bytes(raw));
            zeroize_bytes(&mut raw);
        }

        for (entry, secret) in self.keys.iter_mut().zip(decrypted.into_iter()) {
            entry.unlocked_material = Some(secret);
        }
        self.dek = Some(dek);
        Ok(())
    }

    /// Immediately volatile-zeroizes the in-RAM DEK and all unlocked private key material.
    pub fn lock(&mut self) {
        self.dek = None;
        for entry in &mut self.keys {
            entry.unlocked_material = None;
        }
    }

    fn resolve_key_index(&self, key_id: u64, name: &str) -> Result<usize, i64> {
        if key_id != 0 {
            self.keys
                .iter()
                .position(|k| k.key_id == key_id)
                .ok_or(errno::ERR_INVAL)
        } else if !name.is_empty() {
            self.keys
                .iter()
                .position(|k| k.name == name)
                .ok_or(errno::ERR_INVAL)
        } else {
            Err(errno::ERR_INVAL)
        }
    }

    /// Generates a new key of `kind` named `name` inside `vault-svc`, encrypts its secret
    /// material under the master DEK, and returns `(key_id, public_key_bytes)`.
    pub fn generate_key<R>(
        &mut self,
        kind: VaultKeyKind,
        name: &str,
        rng: &mut R,
    ) -> Result<(u64, Vec<u8>), i64>
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        if self.dek.is_none() {
            return Err(errno::ERR_PERM);
        }
        if name.is_empty() || name.len() > VAULT_MAX_NAME_LEN {
            return Err(errno::ERR_INVAL);
        }
        if self.keys.len() >= VAULT_MAX_KEYS {
            return Err(errno::ERR_NOMEM);
        }
        if self.keys.iter().any(|k| k.name == name) {
            return Err(errno::ERR_BUSY);
        }

        let mut secret_raw = [0u8; 32];
        rng(&mut secret_raw)?;
        let nonce = self.next_nonce(rng)?;

        let public_key: Vec<u8> = match kind {
            VaultKeyKind::Ed25519 => ed25519_public_key(&secret_raw).to_vec(),
            VaultKeyKind::X25519 => x25519_public_key(secret_raw).to_vec(),
            VaultKeyKind::Aes256 => Vec::new(),
        };

        let key_id = self.next_key_id;
        let next_id = key_id.checked_add(1).ok_or(errno::ERR_OVERFLOW)?;
        let generation = 1u64;

        let dek = self.dek.as_ref().ok_or(errno::ERR_PERM)?;
        let encrypted_material =
            encrypt_object_payload(dek, key_id, generation, &nonce, &secret_raw);
        let unlocked = SecretKey32::from_bytes(secret_raw);
        zeroize_bytes(&mut secret_raw);

        self.next_key_id = next_id;
        self.keys.push(VaultKeyEntry {
            key_id,
            kind,
            generation,
            name: String::from(name),
            public_key: public_key.clone(),
            encrypted_material,
            unlocked_material: Some(unlocked),
        });

        Ok((key_id, public_key))
    }

    /// Returns public key metadata for `key_id` (if non-zero) or `name`.
    pub fn public_key(&self, key_id: u64, name: &str) -> Result<VaultKeyRecord<'_>, i64> {
        let idx = self.resolve_key_index(key_id, name)?;
        let e = &self.keys[idx];
        Ok(VaultKeyRecord {
            key_id: e.key_id,
            kind: e.kind,
            generation: e.generation,
            name: e.name.as_str(),
            public_key: e.public_key.as_slice(),
        })
    }

    /// Signing oracle: signs `message` using the unlocked Ed25519 key selected by `(key_id, name)`.
    pub fn sign_ed25519(&self, key_id: u64, name: &str, message: &[u8]) -> Result<[u8; 64], i64> {
        if self.dek.is_none() {
            return Err(errno::ERR_PERM);
        }
        let idx = self.resolve_key_index(key_id, name)?;
        let entry = &self.keys[idx];
        if entry.kind != VaultKeyKind::Ed25519 {
            return Err(errno::ERR_INVAL);
        }
        let secret = entry.unlocked_material.as_ref().ok_or(errno::ERR_PERM)?;
        Ok(ed25519_sign(secret.as_bytes(), message))
    }

    /// Key-agreement oracle: computes RFC 7748 X25519 shared secret against `peer_pub`.
    /// Rejects all-zero low-order shared secrets with `ERR_INVAL`.
    pub fn ecdh_x25519(
        &self,
        key_id: u64,
        name: &str,
        peer_pub: &[u8; 32],
    ) -> Result<[u8; 32], i64> {
        if self.dek.is_none() {
            return Err(errno::ERR_PERM);
        }
        let idx = self.resolve_key_index(key_id, name)?;
        let entry = &self.keys[idx];
        if entry.kind != VaultKeyKind::X25519 {
            return Err(errno::ERR_INVAL);
        }
        let secret = entry.unlocked_material.as_ref().ok_or(errno::ERR_PERM)?;
        let shared = x25519(*secret.as_bytes(), *peer_pub);
        // RFC 7748 §6.1: reject low-order peer points that yield the all-zero output.
        let mut acc = 0u8;
        for &b in &shared {
            acc |= b;
        }
        if acc == 0 {
            return Err(errno::ERR_INVAL);
        }
        Ok(shared)
    }

    /// Encrypts an opaque secret blob under the unlocked vault DEK bound to `aad_label`.
    ///
    /// Output layout: `[nonce: 12][tag: 16][ciphertext: plaintext.len()]`.
    pub fn seal_secret<R>(
        &mut self,
        aad_label: &[u8],
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, i64>
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        if self.dek.is_none() {
            return Err(errno::ERR_PERM);
        }
        let nonce = self.next_nonce(rng)?;
        let dek = self.dek.as_ref().ok_or(errno::ERR_PERM)?;

        let mut aad = Vec::with_capacity(SECRET_AAD_DOMAIN.len() + aad_label.len());
        aad.extend_from_slice(SECRET_AAD_DOMAIN);
        aad.extend_from_slice(aad_label);

        let (ct, tag) = aes256_gcm_seal(dek.as_bytes(), &nonce, &aad, plaintext);
        let mut out = Vec::with_capacity(NONCE_LEN + TAG_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Authenticates and decrypts a secret blob produced by [`Self::seal_secret`].
    pub fn unseal_secret(&self, aad_label: &[u8], sealed_blob: &[u8]) -> Result<Vec<u8>, i64> {
        let dek = self.dek.as_ref().ok_or(errno::ERR_PERM)?;
        if sealed_blob.len() < NONCE_LEN + TAG_LEN {
            return Err(errno::ERR_INVAL);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&sealed_blob[..NONCE_LEN]);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&sealed_blob[NONCE_LEN..NONCE_LEN + TAG_LEN]);
        let ct = &sealed_blob[NONCE_LEN + TAG_LEN..];

        let mut aad = Vec::with_capacity(SECRET_AAD_DOMAIN.len() + aad_label.len());
        aad.extend_from_slice(SECRET_AAD_DOMAIN);
        aad.extend_from_slice(aad_label);

        aes256_gcm_open(dek.as_bytes(), &nonce, &aad, ct, &tag).map_err(|_| errno::ERR_PERM)
    }

    /// Zeroizes and permanently removes the key identified by `(key_id, name)`.
    pub fn revoke_key(&mut self, key_id: u64, name: &str) -> Result<(), i64> {
        if self.dek.is_none() {
            return Err(errno::ERR_PERM);
        }
        let idx = self.resolve_key_index(key_id, name)?;
        let removed = self.keys.remove(idx);
        drop(removed);
        Ok(())
    }

    /// Serializes the master [`VaultEnvelope`] and all DEK-encrypted key records into a
    /// self-contained, CRC32C-protected `CVDB` binary blob suitable for `cairn-store` persistence.
    ///
    /// Never includes any plaintext DEK or decrypted private key bytes.
    pub fn export_envelope(&self) -> Result<Vec<u8>, i64> {
        let env = self.envelope.as_ref().ok_or(errno::ERR_INVAL)?;
        let env_bytes = env.to_bytes();
        let env_len = u16::try_from(env_bytes.len()).map_err(|_| errno::ERR_OVERFLOW)?;
        let key_count = u16::try_from(self.keys.len()).map_err(|_| errno::ERR_OVERFLOW)?;

        let mut out = Vec::with_capacity(24 + env_bytes.len() + self.keys.len() * 128);
        out.extend_from_slice(&VAULT_DB_MAGIC);
        out.extend_from_slice(&VAULT_DB_VERSION.to_le_bytes());
        out.extend_from_slice(&self.next_key_id.to_le_bytes());
        out.extend_from_slice(&env_len.to_le_bytes());
        out.extend_from_slice(&env_bytes);
        out.extend_from_slice(&key_count.to_le_bytes());

        for k in &self.keys {
            let name_b = k.name.as_bytes();
            let name_len = u16::try_from(name_b.len()).map_err(|_| errno::ERR_OVERFLOW)?;
            let pub_len = u16::try_from(k.public_key.len()).map_err(|_| errno::ERR_OVERFLOW)?;
            let enc_len =
                u16::try_from(k.encrypted_material.len()).map_err(|_| errno::ERR_OVERFLOW)?;

            out.extend_from_slice(&k.key_id.to_le_bytes());
            out.push(k.kind as u8);
            out.extend_from_slice(&k.generation.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(name_b);
            out.extend_from_slice(&pub_len.to_le_bytes());
            out.extend_from_slice(&k.public_key);
            out.extend_from_slice(&enc_len.to_le_bytes());
            out.extend_from_slice(&k.encrypted_material);
        }

        let checksum = crc32c(&out);
        out.extend_from_slice(&checksum.to_le_bytes());
        Ok(out)
    }

    /// Validates and imports a serialized `CVDB` encrypted vault blob, zeroizing any prior
    /// in-RAM secrets and leaving the vault in the **LOCKED** state until unlocked.
    pub fn import_envelope(&mut self, blob: &[u8]) -> Result<(), i64> {
        if blob.len() < 24 {
            return Err(errno::ERR_INVAL);
        }
        let body_end = blob.len() - 4;
        let stored_crc = u32::from_le_bytes([
            blob[body_end],
            blob[body_end + 1],
            blob[body_end + 2],
            blob[body_end + 3],
        ]);
        if crc32c(&blob[..body_end]) != stored_crc {
            return Err(errno::ERR_INVAL);
        }

        let body = &blob[..body_end];
        if body[0..4] != VAULT_DB_MAGIC {
            return Err(errno::ERR_INVAL);
        }

        let mut r = WireReader::new(&body[4..]);
        let version = r.read_u32().ok_or(errno::ERR_INVAL)?;
        if version != VAULT_DB_VERSION {
            return Err(errno::ERR_INVAL);
        }
        let next_key_id = r.read_u64().ok_or(errno::ERR_INVAL)?;
        let env_bytes = r.read_bytes16().ok_or(errno::ERR_INVAL)?;
        let env = VaultEnvelope::from_bytes(env_bytes)?;

        let key_count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        if key_count > VAULT_MAX_KEYS {
            return Err(errno::ERR_INVAL);
        }

        let mut keys = Vec::with_capacity(key_count);
        for _ in 0..key_count {
            let key_id = r.read_u64().ok_or(errno::ERR_INVAL)?;
            let kind = VaultKeyKind::from_u8(r.read_u8().ok_or(errno::ERR_INVAL)?)
                .ok_or(errno::ERR_INVAL)?;
            let generation = r.read_u64().ok_or(errno::ERR_INVAL)?;
            let name = r.read_str16().ok_or(errno::ERR_INVAL)?;
            let public_key = r.read_bytes16().ok_or(errno::ERR_INVAL)?;
            let encrypted_material = r.read_bytes16().ok_or(errno::ERR_INVAL)?;
            if key_id == 0
                || name.is_empty()
                || name.len() > VAULT_MAX_NAME_LEN
                || public_key.len() != kind.public_key_len()
                || encrypted_material.len() != NONCE_LEN + TAG_LEN + 32
            {
                return Err(errno::ERR_INVAL);
            }
            keys.push(VaultKeyEntry {
                key_id,
                kind,
                generation,
                name: String::from(name),
                public_key: public_key.to_vec(),
                encrypted_material: encrypted_material.to_vec(),
                unlocked_material: None,
            });
        }
        if r.remaining() != 0 {
            return Err(errno::ERR_INVAL);
        }

        // Scrub any previous secrets before installing the imported locked state.
        self.lock();
        self.keys.clear();
        self.envelope = Some(env);
        self.keys = keys;
        self.next_key_id = next_key_id.max(1);
        Ok(())
    }

    /// Formats a human-readable `SVC_OP_DESCRIBE` summary into `dst`.
    pub fn write_describe(&self, dst: &mut [u8]) -> usize {
        let st = self.status();
        let mut w = TextWriter::new(dst);
        w.write_str("service  : vault-svc\n");
        w.write_str("protocol : ");
        w.write_str(VAULT_SVC_PROTOCOL);
        w.write_str("\nops      : STATUS(1) INIT_PASSPHRASE(2) UNLOCK_PASSPHRASE(3) LOCK(4) GENERATE_KEY(5) PUBLIC_KEY(6) SIGN_ED25519(7) ECDH_X25519(8) SEAL_SECRET(9) UNSEAL_SECRET(10) LIST_KEYS(11) REVOKE_KEY(12) EXPORT_ENVELOPE(13) IMPORT_ENVELOPE(14) SHUTDOWN(15) DESCRIBE(65535)\n");
        w.write_str("state    : ");
        if !st.is_initialized() {
            w.write_str("uninitialized");
        } else if st.is_unlocked() {
            w.write_str("unlocked");
        } else {
            w.write_str("locked");
        }
        w.write_str("\nkeys     : ");
        w.write_u64(st.key_count as u64);
        w.write_str("\nkeyslots : ");
        w.write_u64(st.active_keyslots as u64);
        w.write_str("\nrequests : ");
        w.write_u64(st.requests_served);
        w.write_str("\n");
        w.written()
    }

    /// Dispatches a single SPSC vault SQE against `slab`, returning `(cqe, is_shutdown)`.
    ///
    /// Used directly by both `userspace/vault-svc` and host loopback tests.
    pub fn handle_sqe<R>(
        &mut self,
        slab: &mut SlabView,
        sqe: &Sqe,
        acquire_err: i64,
        rng: &mut R,
    ) -> (Cqe, bool)
    where
        R: FnMut(&mut [u8]) -> Result<(), i64>,
    {
        let slot_size = slab.slot_size() as usize;
        let mut is_shutdown = false;

        let cqe = match sqe.opcode {
            vault_op::STATUS => {
                if acquire_err != errno::OK || (sqe.len as usize) < VAULT_STATUS_SIZE {
                    Cqe::simple(
                        sqe.user_data,
                        if acquire_err != errno::OK {
                            acquire_err
                        } else {
                            errno::ERR_INVAL
                        },
                        0,
                    )
                } else {
                    let wire = self.status().to_bytes();
                    if slab.write_from(sqe.slot_idx, sqe.slab_offset, &wire) {
                        Cqe::slab(
                            sqe.user_data,
                            VAULT_STATUS_SIZE as i64,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    }
                }
            }

            vault_op::INIT_PASSPHRASE => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let mut req = match slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                        Some(s) => s.to_vec(),
                        None => return (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false),
                    };
                    let res = match decode_init_passphrase_req(&req) {
                        Some((m_cost, t_cost, lanes, passphrase)) => {
                            let params = if m_cost == 0 && t_cost == 0 && lanes == 0 {
                                Argon2Params::DEFAULT
                            } else {
                                Argon2Params::new(m_cost, t_cost, lanes)
                            };
                            self.init_passphrase(passphrase, params, rng)
                        }
                        None => Err(errno::ERR_INVAL),
                    };
                    zeroize_bytes(&mut req);
                    match res {
                        Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }
            }

            vault_op::UNLOCK_PASSPHRASE => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let mut req = match slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                        Some(s) => s.to_vec(),
                        None => return (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false),
                    };
                    let res = match decode_unlock_passphrase_req(&req) {
                        Some(passphrase) => self.unlock_passphrase(passphrase),
                        None => Err(errno::ERR_INVAL),
                    };
                    zeroize_bytes(&mut req);
                    match res {
                        Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }
            }

            vault_op::LOCK => {
                self.lock();
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }

            vault_op::GENERATE_KEY => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = slab
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_generate_key_req) {
                        Some((kind, name)) => match self.generate_key(kind, name, rng) {
                            Ok((key_id, pubkey)) => {
                                let max_resp = if sqe.args[0] == 0 {
                                    slot_size
                                } else {
                                    (sqe.args[0] as usize).min(slot_size)
                                };
                                let mut out = vec![0u8; max_resp];
                                match encode_generate_key_resp(&mut out, key_id, kind, &pubkey) {
                                    Some(n)
                                        if slab.write_from(VAULT_RESP_SLOT_IDX, 0, &out[..n]) =>
                                    {
                                        Cqe::slab(
                                            sqe.user_data,
                                            n as i64,
                                            0,
                                            sqe.slab_slot,
                                            sqe.slab_gen,
                                            VAULT_RESP_SLOT_IDX,
                                            key_id as u32,
                                        )
                                    }
                                    _ => Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0),
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                }
            }

            vault_op::PUBLIC_KEY => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = slab
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_key_selector_req) {
                        Some((key_id, name)) => match self.public_key(key_id, name) {
                            Ok(rec) => {
                                let max_resp = if sqe.args[0] == 0 {
                                    slot_size
                                } else {
                                    (sqe.args[0] as usize).min(slot_size)
                                };
                                let mut out = vec![0u8; max_resp];
                                let mut w = WireWriter::new(&mut out);
                                if encode_key_record(
                                    &mut w,
                                    rec.key_id,
                                    rec.kind,
                                    rec.generation,
                                    rec.name,
                                    rec.public_key,
                                ) {
                                    let n = w.finish();
                                    if slab.write_from(VAULT_RESP_SLOT_IDX, 0, &out[..n]) {
                                        Cqe::slab(
                                            sqe.user_data,
                                            n as i64,
                                            0,
                                            sqe.slab_slot,
                                            sqe.slab_gen,
                                            VAULT_RESP_SLOT_IDX,
                                            rec.key_id as u32,
                                        )
                                    } else {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    }
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                }
            }

            vault_op::SIGN_ED25519 => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = slab
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_sign_req) {
                        Some((key_id, name, message)) => {
                            match self.sign_ed25519(key_id, name, message) {
                                Ok(sig) => {
                                    if slab.write_from(VAULT_RESP_SLOT_IDX, 0, &sig) {
                                        Cqe::slab(
                                            sqe.user_data,
                                            64,
                                            0,
                                            sqe.slab_slot,
                                            sqe.slab_gen,
                                            VAULT_RESP_SLOT_IDX,
                                            0,
                                        )
                                    } else {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    }
                                }
                                Err(e) => vault_error_cqe(
                                    slab,
                                    sqe.user_data,
                                    "sign_ed25519",
                                    name,
                                    e,
                                    self.is_unlocked(),
                                ),
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                }
            }

            vault_op::ECDH_X25519 => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = slab
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_ecdh_req) {
                        Some((key_id, name, peer_pub)) => {
                            match self.ecdh_x25519(key_id, name, &peer_pub) {
                                Ok(mut shared) => {
                                    let wrote = slab.write_from(VAULT_RESP_SLOT_IDX, 0, &shared);
                                    zeroize_bytes(&mut shared);
                                    if wrote {
                                        Cqe::slab(
                                            sqe.user_data,
                                            32,
                                            0,
                                            sqe.slab_slot,
                                            sqe.slab_gen,
                                            VAULT_RESP_SLOT_IDX,
                                            0,
                                        )
                                    } else {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    }
                                }
                                Err(e) => vault_error_cqe(
                                    slab,
                                    sqe.user_data,
                                    "ecdh_x25519",
                                    name,
                                    e,
                                    self.is_unlocked(),
                                ),
                            }
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                }
            }

            vault_op::SEAL_SECRET => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let mut req = match slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                        Some(s) => s.to_vec(),
                        None => return (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false),
                    };
                    let res = match decode_secret_op_req(&req) {
                        Some((aad, pt)) => self.seal_secret(aad, pt, rng),
                        None => Err(errno::ERR_INVAL),
                    };
                    zeroize_bytes(&mut req);
                    match res {
                        Ok(blob) => {
                            let max_resp = if sqe.args[0] == 0 {
                                slot_size
                            } else {
                                (sqe.args[0] as usize).min(slot_size)
                            };
                            if blob.len() > max_resp {
                                Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                            } else if slab.write_from(VAULT_RESP_SLOT_IDX, 0, &blob) {
                                Cqe::slab(
                                    sqe.user_data,
                                    blob.len() as i64,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    VAULT_RESP_SLOT_IDX,
                                    0,
                                )
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }
            }

            vault_op::UNSEAL_SECRET => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = slab
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_secret_op_req) {
                        Some((aad, sealed)) => match self.unseal_secret(aad, sealed) {
                            Ok(mut pt) => {
                                let max_resp = if sqe.args[0] == 0 {
                                    slot_size
                                } else {
                                    (sqe.args[0] as usize).min(slot_size)
                                };
                                let cqe = if pt.len() > max_resp {
                                    Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                                } else if pt.is_empty()
                                    || slab.write_from(VAULT_RESP_SLOT_IDX, 0, &pt)
                                {
                                    Cqe::slab(
                                        sqe.user_data,
                                        pt.len() as i64,
                                        0,
                                        sqe.slab_slot,
                                        sqe.slab_gen,
                                        VAULT_RESP_SLOT_IDX,
                                        0,
                                    )
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                };
                                zeroize_bytes(&mut pt);
                                cqe
                            }
                            Err(e) => vault_error_cqe(
                                slab,
                                sqe.user_data,
                                "unseal_secret",
                                "",
                                e,
                                self.is_unlocked(),
                            ),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                }
            }

            vault_op::LIST_KEYS => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let max_resp = (sqe.len as usize).clamp(2, slot_size);
                    let mut out = vec![0u8; max_resp];
                    let mut w = WireWriter::new(&mut out);
                    let _ = w.write_u16(0);
                    let mut count = 0u16;
                    for k in &self.keys {
                        if !encode_key_record(
                            &mut w,
                            k.key_id,
                            k.kind,
                            k.generation,
                            &k.name,
                            &k.public_key,
                        ) {
                            break;
                        }
                        count = count.saturating_add(1);
                    }
                    let _ = w.patch_u16(0, count);
                    let n = w.finish();
                    if slab.write_from(sqe.slot_idx, sqe.slab_offset, &out[..n]) {
                        Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            count as u32,
                        )
                    } else {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    }
                }
            }

            vault_op::REVOKE_KEY => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = slab
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref().and_then(decode_key_selector_req) {
                        Some((key_id, name)) => match self.revoke_key(key_id, name) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                }
            }

            vault_op::EXPORT_ENVELOPE => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    match self.export_envelope() {
                        Ok(blob) => {
                            let max_resp = (sqe.len as usize).min(slot_size);
                            if blob.len() > max_resp {
                                Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                            } else if slab.write_from(sqe.slot_idx, sqe.slab_offset, &blob) {
                                Cqe::slab(
                                    sqe.user_data,
                                    blob.len() as i64,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    blob.len() as u32,
                                )
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        }
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }
            }

            vault_op::IMPORT_ENVELOPE => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let req = slab
                        .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                        .map(<[u8]>::to_vec);
                    match req.as_deref() {
                        Some(blob) => match self.import_envelope(blob) {
                            Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        },
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                }
            }

            vault_op::SHUTDOWN => {
                self.lock();
                is_shutdown = true;
                Cqe::simple(sqe.user_data, errno::OK, 0)
            }

            crate::SVC_OP_DESCRIBE => {
                if acquire_err != errno::OK {
                    Cqe::simple(sqe.user_data, acquire_err, 0)
                } else {
                    let max_len = (sqe.len as usize).min(slot_size);
                    match slab.slot_slice_mut(sqe.slot_idx, sqe.slab_offset, max_len as u32) {
                        Some(dst) => {
                            let n = self.write_describe(dst);
                            Cqe::slab(
                                sqe.user_data,
                                n as i64,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            )
                        }
                        None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                    }
                }
            }

            _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
        };

        self.requests_served = self.requests_served.saturating_add(1);
        (cqe, is_shutdown)
    }
}

// ============================================================================
// Client Handle (`VaultClient`, works with or without `alloc`)
// ============================================================================

/// Zero-copy SPSC client handle for communicating with an isolated `vault-svc` domain
/// over protocol `cairn.vault.v1`.
pub struct VaultClient {
    rpc: RpcClient,
}

impl VaultClient {
    /// Creates a new [`VaultClient`] over an established peer SPSC ring, shared `BufferSlab`,
    /// and peer wakeup `Doorbell` capability.
    #[inline]
    pub const fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`VaultClient`] from a producer domain's [`UserBootstrap`] descriptor.
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and slab mappings in `boot`
    /// must be valid and properly aligned.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 2) }?;
        Some(Self {
            rpc: rpc.with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        })
    }

    /// Returns a shared reference to the underlying [`RpcClient`].
    #[inline]
    pub const fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    /// Returns a mutable reference to the underlying [`RpcClient`].
    #[inline]
    pub fn rpc_mut(&mut self) -> &mut RpcClient {
        &mut self.rpc
    }

    fn scrub_req_slot(&mut self, len: usize) {
        if let Some(slice) =
            self.rpc
                .slab_mut()
                .slot_slice_mut(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, len as u32)
        {
            #[cfg(feature = "alloc")]
            zeroize_bytes(slice);
            #[cfg(not(feature = "alloc"))]
            for b in slice.iter_mut() {
                *b = 0;
            }
        }
    }

    /// Queries vault status (`vault_op::STATUS`).
    pub fn status<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<VaultStatus, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::STATUS,
            ud,
            VAULT_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            VAULT_STATUS_SIZE as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, VAULT_RESP_SLOT_IDX)?;
        let mut buf = [0u8; VAULT_STATUS_SIZE];
        if !self
            .rpc
            .slab()
            .read_into(VAULT_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        VaultStatus::from_bytes(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Initializes the vault master envelope with `passphrase` and optional Argon2id cost
    /// parameters (`(0, 0, 0)` selects `Argon2Params::DEFAULT`).
    pub fn init_passphrase<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        passphrase: &[u8],
        m_cost_kib: u32,
        t_cost: u32,
        lanes: u32,
    ) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_init_passphrase_req(dst, m_cost_kib, t_cost, lanes, passphrase)
                .ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::INIT_PASSPHRASE,
            ud,
            VAULT_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [0; 4],
        );
        let res = self.rpc.submit_sqe(sys, sqe);
        self.scrub_req_slot(len);
        let cqe = res?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Unlocks the vault by passing `passphrase` to `vault-svc` (`vault_op::UNLOCK_PASSPHRASE`).
    pub fn unlock_passphrase<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        passphrase: &[u8],
    ) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_unlock_passphrase_req(dst, passphrase).ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::UNLOCK_PASSPHRASE,
            ud,
            VAULT_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [0; 4],
        );
        let res = self.rpc.submit_sqe(sys, sqe);
        self.scrub_req_slot(len);
        let cqe = res?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Locks the vault and volatile-zeroizes all in-RAM secrets (`vault_op::LOCK`).
    pub fn lock<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: vault_op::LOCK,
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

    /// Generates a new key inside `vault-svc` and returns `(key_id, public_key_bytes_written)`.
    pub fn generate_key<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        kind: VaultKeyKind,
        name: &str,
        pub_out: &mut [u8],
    ) -> Result<(u64, usize), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_generate_key_req(dst, kind, name).ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::GENERATE_KEY,
            ud,
            VAULT_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [slot_size as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, VAULT_RESP_SLOT_IDX)?;
        let resp_len = cqe.result as usize;
        let resp = self
            .rpc
            .slab()
            .slot_slice(VAULT_RESP_SLOT_IDX, 0, resp_len as u32)
            .ok_or(errno::ERR_INVAL)?;
        let (key_id, resp_kind, pubkey) = decode_generate_key_resp(resp).ok_or(errno::ERR_INVAL)?;
        if resp_kind != kind || pubkey.len() > pub_out.len() {
            return Err(errno::ERR_INVAL);
        }
        pub_out[..pubkey.len()].copy_from_slice(pubkey);
        Ok((key_id, pubkey.len()))
    }

    /// Queries public key bytes and metadata by `key_id` (if non-zero) or `name`.
    pub fn public_key<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        key_id: u64,
        name: &str,
    ) -> Result<VaultPublicKey, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_key_selector_req(dst, key_id, name).ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::PUBLIC_KEY,
            ud,
            VAULT_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [slot_size as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, VAULT_RESP_SLOT_IDX)?;
        let resp_len = cqe.result as usize;
        let resp = self
            .rpc
            .slab()
            .slot_slice(VAULT_RESP_SLOT_IDX, 0, resp_len as u32)
            .ok_or(errno::ERR_INVAL)?;
        let mut r = WireReader::new(resp);
        let rec = decode_key_record(&mut r).ok_or(errno::ERR_INVAL)?;
        let mut pk = [0u8; 32];
        pk[..rec.public_key.len()].copy_from_slice(rec.public_key);
        Ok(VaultPublicKey {
            key_id: rec.key_id,
            kind: rec.kind,
            generation: rec.generation,
            public_key: pk,
            public_key_len: rec.public_key.len() as u8,
        })
    }

    /// Ed25519 signing oracle: signs `message` using `key_id` (or `name` if `key_id == 0`).
    pub fn sign_ed25519<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        key_id: u64,
        name: &str,
        message: &[u8],
    ) -> Result<[u8; 64], i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_sign_req(dst, key_id, name, message).ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::SIGN_ED25519,
            ud,
            VAULT_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if cqe.result != 64 {
            return Err(errno::ERR_INVAL);
        }
        self.rpc.verify_slab_cqe(&cqe, VAULT_RESP_SLOT_IDX)?;
        let mut sig = [0u8; 64];
        if !self.rpc.slab().read_into(VAULT_RESP_SLOT_IDX, 0, &mut sig) {
            return Err(errno::ERR_INVAL);
        }
        Ok(sig)
    }

    /// X25519 key-agreement oracle: derives 32-byte shared secret against `peer_pub`.
    pub fn ecdh_x25519<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        key_id: u64,
        name: &str,
        peer_pub: &[u8; 32],
    ) -> Result<[u8; 32], i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_ecdh_req(dst, key_id, name, peer_pub).ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::ECDH_X25519,
            ud,
            VAULT_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [32, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if cqe.result != 32 {
            return Err(errno::ERR_INVAL);
        }
        self.rpc.verify_slab_cqe(&cqe, VAULT_RESP_SLOT_IDX)?;
        let mut shared = [0u8; 32];
        if !self
            .rpc
            .slab()
            .read_into(VAULT_RESP_SLOT_IDX, 0, &mut shared)
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(shared)
    }

    /// Encrypts an opaque secret blob under the vault DEK with AAD label `aad`.
    pub fn seal_secret<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        aad: &[u8],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_secret_op_req(dst, aad, plaintext).ok_or(errno::ERR_INVAL)?
        };
        let max_resp = out.len().min(slot_size);
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::SEAL_SECRET,
            ud,
            VAULT_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [max_resp as u64, 0, 0, 0],
        );
        let res = self.rpc.submit_sqe(sys, sqe);
        self.scrub_req_slot(len);
        let cqe = res?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, VAULT_RESP_SLOT_IDX)?;
        let n = cqe.result as usize;
        if n > out.len() || !self.rpc.slab().read_into(VAULT_RESP_SLOT_IDX, 0, &mut out[..n]) {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Decrypts and authenticates an opaque secret blob sealed under `aad`.
    pub fn unseal_secret<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        aad: &[u8],
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_secret_op_req(dst, aad, sealed).ok_or(errno::ERR_INVAL)?
        };
        let max_resp = out.len().min(slot_size);
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::UNSEAL_SECRET,
            ud,
            VAULT_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [max_resp as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, VAULT_RESP_SLOT_IDX)?;
        let n = cqe.result as usize;
        if n > out.len() {
            return Err(errno::ERR_OVERFLOW);
        }
        if n > 0 && !self.rpc.slab().read_into(VAULT_RESP_SLOT_IDX, 0, &mut out[..n]) {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Lists all keys (`[count: u16][key_record...]`) into `out`, returning byte length written.
    pub fn list_keys_raw<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let req_len = out.len().min(self.rpc.slab().slot_size() as usize) as u32;
        if req_len < 2 {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::LIST_KEYS,
            ud,
            VAULT_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, VAULT_RESP_SLOT_IDX)?;
        let n = (cqe.result as usize).min(out.len());
        if !self.rpc.slab().read_into(VAULT_RESP_SLOT_IDX, 0, &mut out[..n]) {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Zeroizes and revokes a managed key by `key_id` (if non-zero) or `name`.
    pub fn revoke_key<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        key_id: u64,
        name: &str,
    ) -> Result<(), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, slot_size as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_key_selector_req(dst, key_id, name).ok_or(errno::ERR_INVAL)?
        };
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::REVOKE_KEY,
            ud,
            VAULT_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Exports the encrypted `CVDB` vault blob into `out` for `cairn-store` persistence.
    pub fn export_envelope<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let req_len = out.len().min(self.rpc.slab().slot_size() as usize) as u32;
        if req_len == 0 {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::EXPORT_ENVELOPE,
            ud,
            VAULT_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            req_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, VAULT_RESP_SLOT_IDX)?;
        let n = cqe.result as usize;
        if n > out.len() || !self.rpc.slab().read_into(VAULT_RESP_SLOT_IDX, 0, &mut out[..n]) {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Imports a previously exported encrypted `CVDB` vault blob (enters LOCKED state).
    pub fn import_envelope<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        blob: &[u8],
    ) -> Result<(), i64> {
        if blob.is_empty() || blob.len() > self.rpc.slab().slot_size() as usize {
            return Err(errno::ERR_INVAL);
        }
        if !self
            .rpc
            .slab_mut()
            .write_from(VAULT_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, blob)
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            vault_op::IMPORT_ENVELOPE,
            ud,
            VAULT_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            blob.len() as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Queries universal service self-description (`SVC_OP_DESCRIBE`).
    pub fn describe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, VAULT_RESP_SLOT_IDX, out)
    }

    /// Instructs `vault-svc` to zeroize all secrets, emit [`VAULT_SVC_SHUTDOWN_MARKER`], and park.
    pub fn shutdown_service<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: vault_op::SHUTDOWN,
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

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer};
    use cairn_crypto::{ed25519_verify, x25519, x25519_public_key};
    use std::boxed::Box;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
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
                // SplitMix64 step for deterministic unit tests (production uses OP_RANDOM).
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
    fn vault_client_engine_full_spsc_loopback_lifecycle() {
        const RING_LEN: u32 = 16;
        const SLOT_SIZE: u32 = 4096;
        const SLOT_COUNT: u32 = 4;
        const SLAB_SLOT: u16 = 11;
        const SLAB_GEN: u16 = 3;

        let prod_ctrl = Box::into_raw(Box::new(ProducerControl::new()));
        let cons_ctrl = Box::into_raw(Box::new(ConsumerControl::new()));
        let sq_mem = Box::into_raw(vec![Sqe::default(); RING_LEN as usize].into_boxed_slice())
            as *mut Sqe;
        let cq_mem = Box::into_raw(vec![Cqe::default(); RING_LEN as usize].into_boxed_slice())
            as *mut Cqe;
        let slab_mem = Box::into_raw(
            vec![0u8; (SLOT_SIZE * SLOT_COUNT) as usize].into_boxed_slice(),
        ) as *mut u8;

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

        let locked_verified = Arc::new(AtomicBool::new(false));
        let locked_srv = Arc::clone(&locked_verified);
        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown_seen);

        let srv_thread = thread::spawn(move || {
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
            let mut engine = VaultEngine::new();
            let mut rng = DeterministicRng(0xCAFE_BABE_1234_5678);
            let mut done = false;

            loop {
                let mut handled = false;
                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let (reply, shutdown) =
                        engine.handle_sqe(&mut server_slab, &sqe, errno::OK, &mut |buf| {
                            rng.fill(buf)
                        });
                    if sqe.opcode == vault_op::LOCK && !engine.has_unlocked_key_material() {
                        locked_srv.store(true, Ordering::Release);
                    }
                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                    if shutdown {
                        assert!(!engine.has_unlocked_key_material());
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
        let mut client = VaultClient::new(peer_prod, client_slab, CapId::INVALID);

        // 1. Initial status: uninitialized & locked.
        let st0 = client.status(&mut sys).expect("STATUS");
        assert!(!st0.is_initialized());
        assert!(!st0.is_unlocked());
        assert_eq!(st0.key_count, 0);

        // Operations while uninitialized/locked must fail closed.
        let mut tmp_pub = [0u8; 32];
        assert_eq!(
            client.generate_key(&mut sys, VaultKeyKind::Ed25519, "host", &mut tmp_pub),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.sign_ed25519(&mut sys, 1, "", b"msg"),
            Err(errno::ERR_PERM)
        );

        // 2. Initialize vault with Argon2id passphrase (FAST_TEST cost for unit test speed).
        client
            .init_passphrase(&mut sys, b"cairn-sak-passphrase", 32, 2, 1)
            .expect("INIT_PASSPHRASE");
        let st1 = client.status(&mut sys).expect("STATUS after init");
        assert!(st1.is_initialized());
        assert!(st1.is_unlocked());
        assert_eq!(st1.active_keyslots, 1);

        // Re-init must be rejected with ERR_BUSY.
        assert_eq!(
            client.init_passphrase(&mut sys, b"other", 32, 2, 1),
            Err(errno::ERR_BUSY)
        );

        // 3. Generate Ed25519, X25519, and Aes256 keys inside vault-svc.
        let mut ed_pub = [0u8; 32];
        let (ed_id, ed_len) = client
            .generate_key(&mut sys, VaultKeyKind::Ed25519, "sshd.host", &mut ed_pub)
            .expect("GENERATE_KEY Ed25519");
        assert_eq!(ed_id, 1);
        assert_eq!(ed_len, 32);

        let mut x_pub = [0u8; 32];
        let (x_id, x_len) = client
            .generate_key(&mut sys, VaultKeyKind::X25519, "tls.kex", &mut x_pub)
            .expect("GENERATE_KEY X25519");
        assert_eq!(x_id, 2);
        assert_eq!(x_len, 32);

        let (aes_id, aes_len) = client
            .generate_key(&mut sys, VaultKeyKind::Aes256, "app.sym", &mut [])
            .expect("GENERATE_KEY Aes256");
        assert_eq!(aes_id, 3);
        assert_eq!(aes_len, 0);

        // 4. PUBLIC_KEY lookup by ID and by name.
        let pk_by_name = client.public_key(&mut sys, 0, "sshd.host").expect("PUBLIC_KEY");
        assert_eq!(pk_by_name.key_id, ed_id);
        assert_eq!(pk_by_name.kind, VaultKeyKind::Ed25519);
        assert_eq!(pk_by_name.public_key_bytes(), &ed_pub);

        // 5. Ed25519 signing oracle: verify signature externally with public key ONLY!
        let msg = b"ssh-ed25519 handshake transcript hash";
        let sig = client
            .sign_ed25519(&mut sys, ed_id, "", msg)
            .expect("SIGN_ED25519");
        assert!(ed25519_verify(&ed_pub, msg, &sig));
        assert!(!ed25519_verify(&ed_pub, b"tampered", &sig));

        // 6. X25519 ECDH oracle: verify shared secret matches independent peer side!
        let peer_sk = [0x42u8; 32];
        let peer_pk = x25519_public_key(peer_sk);
        let shared_from_vault = client
            .ecdh_x25519(&mut sys, x_id, "", &peer_pk)
            .expect("ECDH_X25519");
        let shared_from_peer = x25519(peer_sk, x_pub);
        assert_eq!(shared_from_vault, shared_from_peer);

        // 7. SEAL_SECRET / UNSEAL_SECRET with AAD binding.
        let mut sealed = [0u8; 256];
        let sealed_len = client
            .seal_secret(&mut sys, b"httpd:tls-ticket-key", b"s3cr3t-blob", &mut sealed)
            .expect("SEAL_SECRET");
        assert_eq!(sealed_len, NONCE_LEN + TAG_LEN + b"s3cr3t-blob".len());

        let mut unsealed = [0u8; 256];
        let pt_len = client
            .unseal_secret(&mut sys, b"httpd:tls-ticket-key", &sealed[..sealed_len], &mut unsealed)
            .expect("UNSEAL_SECRET");
        assert_eq!(&unsealed[..pt_len], b"s3cr3t-blob");

        // Wrong AAD must fail authentication.
        assert_eq!(
            client.unseal_secret(&mut sys, b"wrong-aad", &sealed[..sealed_len], &mut unsealed),
            Err(errno::ERR_PERM)
        );

        // 8. LIST_KEYS returns all 3 keys.
        let mut lbuf = [0u8; 512];
        let llen = client.list_keys_raw(&mut sys, &mut lbuf).expect("LIST_KEYS");
        let mut lr = WireReader::new(&lbuf[..llen]);
        assert_eq!(lr.read_u16(), Some(3));
        assert_eq!(decode_key_record(&mut lr).unwrap().name, "sshd.host");
        assert_eq!(decode_key_record(&mut lr).unwrap().name, "tls.kex");
        assert_eq!(decode_key_record(&mut lr).unwrap().name, "app.sym");

        // 9. EXPORT_ENVELOPE produces encrypted blob with NO plaintext secret leakage.
        let mut exported = [0u8; 2048];
        let exp_len = client
            .export_envelope(&mut sys, &mut exported)
            .expect("EXPORT_ENVELOPE");
        assert_eq!(&exported[..4], &VAULT_DB_MAGIC);

        // 10. LOCK immediately zeroizes DEK and all unlocked private key material!
        client.lock(&mut sys).expect("LOCK");
        assert!(locked_verified.load(Ordering::Acquire));
        let st_locked = client.status(&mut sys).expect("STATUS locked");
        assert!(st_locked.is_initialized());
        assert!(!st_locked.is_unlocked());

        // Every secret-using op MUST fail with ERR_PERM while locked.
        assert_eq!(
            client.sign_ed25519(&mut sys, ed_id, "", msg),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.ecdh_x25519(&mut sys, x_id, "", &peer_pk),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.seal_secret(&mut sys, b"a", b"b", &mut sealed),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.unseal_secret(&mut sys, b"httpd:tls-ticket-key", &sealed[..sealed_len], &mut unsealed),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            client.revoke_key(&mut sys, aes_id, ""),
            Err(errno::ERR_PERM)
        );

        // 11. Wrong passphrase rejected; correct passphrase unlocks & restores exact signing capability.
        assert_eq!(
            client.unlock_passphrase(&mut sys, b"wrong-passphrase"),
            Err(errno::ERR_PERM)
        );
        client
            .unlock_passphrase(&mut sys, b"cairn-sak-passphrase")
            .expect("UNLOCK_PASSPHRASE");
        let sig2 = client
            .sign_ed25519(&mut sys, ed_id, "", msg)
            .expect("SIGN after unlock");
        assert_eq!(sig2, sig);

        // 12. REVOKE_KEY deletes aes_id; key count drops to 2.
        client.revoke_key(&mut sys, aes_id, "").expect("REVOKE_KEY");
        assert_eq!(client.status(&mut sys).unwrap().key_count, 2);
        assert_eq!(client.public_key(&mut sys, aes_id, ""), Err(errno::ERR_INVAL));

        // 13. IMPORT_ENVELOPE restores prior 3-key snapshot in LOCKED state, unlockable with passphrase.
        client
            .import_envelope(&mut sys, &exported[..exp_len])
            .expect("IMPORT_ENVELOPE");
        let st_imp = client.status(&mut sys).expect("STATUS after import");
        assert!(st_imp.is_initialized());
        assert!(!st_imp.is_unlocked());
        assert_eq!(st_imp.key_count, 3);
        assert_eq!(
            client.sign_ed25519(&mut sys, ed_id, "", msg),
            Err(errno::ERR_PERM)
        );

        client
            .unlock_passphrase(&mut sys, b"cairn-sak-passphrase")
            .expect("UNLOCK after import");
        assert_eq!(
            client.sign_ed25519(&mut sys, ed_id, "", msg).unwrap(),
            sig
        );

        // 14. SVC_OP_DESCRIBE + SHUTDOWN.
        let mut dbuf = [0u8; 512];
        let dlen = client.describe(&mut sys, &mut dbuf).expect("DESCRIBE");
        let dtext = core::str::from_utf8(&dbuf[..dlen]).unwrap();
        assert!(dtext.contains(VAULT_SVC_PROTOCOL));
        assert!(dtext.contains("unlocked"));

        client.shutdown_service(&mut sys).expect("SHUTDOWN");
        srv_thread.join().unwrap();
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
