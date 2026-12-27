//! LUKS2-inspired at-rest volume/object envelope encryption for `cairn-store`.
//!
//! Provides:
//! - [`Dek`] (256-bit Data Encryption Key) and [`Kek`] (256-bit Key Encryption Key),
//!   both volatile-zeroized on `Drop` via [`cairn_crypto::zeroize_bytes`]
//!   (`core::ptr::write_volatile` + `compiler_fence(SeqCst)`).
//! - [`VaultEnvelope`] (`CAIRN_VAULT_ENVELOPE_MAGIC = *b"CVLT"`, version `1`) with up to
//!   `4` independent [`KeySlot`]s (`Argon2idPassphrase = 1`, `Tpm2Sealed = 2`,
//!   `RawWrappingKey = 3`) wrapping the random 256-bit DEK under each slot's KEK via
//!   hardware-accelerated `AES-256-GCM`.
//! - Key rotation without re-encrypting volume data (`add_passphrase_slot`,
//!   `change_passphrase`, `revoke_slot`).
//! - Object payload encryption ([`encrypt_object_payload`], [`decrypt_object_payload`])
//!   using `AES-256-GCM` with AAD cryptographically binding `(obj_id, gen)` so ciphertext
//!   from one object or generation can never be replayed into another.

use alloc::vec::Vec;
use core::fmt;

use cairn_abi::errno;
use cairn_crypto::{
    AEAD_TAG_LEN, Argon2Params, aes256_gcm_open, aes256_gcm_seal, argon2id_hash, ct_eq,
    zeroize_bytes,
};

use crate::crc32c::crc32c;
use crate::store::ObjId;

/// 4-byte binary header magic for serialized [`VaultEnvelope`] structures (`"CVLT"`).
pub const CAIRN_VAULT_ENVELOPE_MAGIC: [u8; 4] = *b"CVLT";

/// Current binary format version of [`VaultEnvelope`].
pub const CAIRN_VAULT_ENVELOPE_VERSION: u32 = 1;

/// Maximum number of concurrent keyslots in a [`VaultEnvelope`].
pub const MAX_KEY_SLOTS: usize = 4;

/// 256-bit Data Encryption Key length in bytes.
pub const DEK_LEN: usize = 32;

/// 256-bit Key Encryption Key length in bytes.
pub const KEK_LEN: usize = 32;

/// Argon2id per-slot salt length in bytes.
pub const SALT_LEN: usize = 16;

/// AES-256-GCM nonce length in bytes (96-bit IV).
pub const NONCE_LEN: usize = 12;

/// AES-256-GCM authentication tag length in bytes.
pub const TAG_LEN: usize = AEAD_TAG_LEN;

/// Fixed serialized size of one active [`KeySlot`] record in bytes:
/// `slot_id(1) + kind(1) + pad(2) + salt(16) + m_cost(4) + t_cost(4) + lanes(4) + nonce(12) + wrapped_dek(32) + tag(16) = 92`.
pub const KEY_SLOT_WIRE_LEN: usize = 92;

/// Minimum serialized envelope header size (magic(4) + version(4) + flags(4) + active_count(4) + crc32c(4)).
const ENVELOPE_HEADER_LEN: usize = 16;
const ENVELOPE_TRAILER_LEN: usize = 4;

/// Domain separation prefix for object-payload AAD binding `(obj_id, gen)`.
const OBJECT_AAD_DOMAIN: &[u8; 12] = b"CAIRN-OBJ-V1";

/// Domain separation prefix for keyslot DEK-wrap AAD.
const SLOT_AAD_DOMAIN: &[u8; 12] = b"CAIRN-SLT-V1";

/// Random 256-bit Data Encryption Key (DEK), volatile-zeroized on `Drop`.
#[derive(Clone)]
pub struct Dek([u8; DEK_LEN]);

impl Dek {
    /// Wraps raw 32-byte key material as a [`Dek`].
    #[inline]
    pub const fn from_bytes(bytes: [u8; DEK_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns a shared reference to the raw 32-byte key material.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; DEK_LEN] {
        &self.0
    }

    /// Constant-time equality comparison against another [`Dek`].
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Drop for Dek {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl PartialEq for Dek {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for Dek {}

impl fmt::Debug for Dek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Dek([REDACTED])")
    }
}

/// 256-bit Key Encryption Key (KEK) derived from Argon2id or a raw wrapping key,
/// volatile-zeroized on `Drop`.
#[derive(Clone)]
pub struct Kek([u8; KEK_LEN]);

impl Kek {
    /// Wraps raw 32-byte key material as a [`Kek`].
    #[inline]
    pub const fn from_bytes(bytes: [u8; KEK_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns a shared reference to the raw 32-byte key material.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; KEK_LEN] {
        &self.0
    }

    /// Derives a 256-bit [`Kek`] from `passphrase`, `salt`, and `params` using RFC 9106 Argon2id.
    pub fn derive_argon2id(
        passphrase: &[u8],
        salt: &[u8; SALT_LEN],
        params: Argon2Params,
    ) -> Result<Self, i64> {
        let mut out = [0u8; KEK_LEN];
        argon2id_hash(passphrase, salt, params, &mut out)?;
        Ok(Self(out))
    }

    /// Constant-time equality comparison against another [`Kek`].
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Drop for Kek {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl PartialEq for Kek {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for Kek {}

impl fmt::Debug for Kek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Kek([REDACTED])")
    }
}

/// Key derivation / unsealing mechanism for a [`KeySlot`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySlotKind {
    /// KEK derived from a user passphrase via RFC 9106 Argon2id.
    Argon2idPassphrase = 1,
    /// Reserved structured slot kind for future hardware `tpm-svc` PCR-sealed wrapping keys.
    Tpm2Sealed = 2,
    /// Direct 256-bit wrapping key (keyfiles, recovery keys, deterministic tests).
    RawWrappingKey = 3,
}

impl KeySlotKind {
    /// Parses a wire discriminant into a [`KeySlotKind`].
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Argon2idPassphrase),
            2 => Some(Self::Tpm2Sealed),
            3 => Some(Self::RawWrappingKey),
            _ => None,
        }
    }
}

/// Single active LUKS2-inspired keyslot wrapping the volume's 256-bit [`Dek`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySlot {
    pub slot_id: u8,
    pub kind: KeySlotKind,
    pub salt: [u8; SALT_LEN],
    pub argon2_params: Argon2Params,
    pub nonce: [u8; NONCE_LEN],
    pub wrapped_dek: [u8; DEK_LEN],
    pub tag: [u8; TAG_LEN],
}

impl KeySlot {
    /// Constructs deterministic AAD binding the slot metadata so slots cannot be swapped
    /// or downgraded in-place without invalidating the AES-256-GCM authentication tag.
    fn build_aad(
        version: u32,
        slot_id: u8,
        kind: KeySlotKind,
        salt: &[u8; SALT_LEN],
        params: Argon2Params,
    ) -> [u8; 46] {
        let mut aad = [0u8; 46];
        aad[0..12].copy_from_slice(SLOT_AAD_DOMAIN);
        aad[12..16].copy_from_slice(&version.to_le_bytes());
        aad[16] = slot_id;
        aad[17] = kind as u8;
        aad[18..34].copy_from_slice(salt);
        aad[34..38].copy_from_slice(&params.m_cost_kib.to_le_bytes());
        aad[38..42].copy_from_slice(&params.t_cost.to_le_bytes());
        aad[42..46].copy_from_slice(&params.lanes.to_le_bytes());
        aad
    }

    fn wrap_dek(
        version: u32,
        slot_id: u8,
        kind: KeySlotKind,
        salt: [u8; SALT_LEN],
        params: Argon2Params,
        nonce: [u8; NONCE_LEN],
        kek: &Kek,
        dek: &Dek,
    ) -> Self {
        let aad = Self::build_aad(version, slot_id, kind, &salt, params);
        let (ct, tag) = aes256_gcm_seal(kek.as_bytes(), &nonce, &aad, dek.as_bytes());
        let mut wrapped_dek = [0u8; DEK_LEN];
        wrapped_dek.copy_from_slice(&ct);
        Self {
            slot_id,
            kind,
            salt,
            argon2_params: params,
            nonce,
            wrapped_dek,
            tag,
        }
    }

    fn unwrap_dek(&self, version: u32, kek: &Kek) -> Result<Dek, i64> {
        let aad = Self::build_aad(
            version,
            self.slot_id,
            self.kind,
            &self.salt,
            self.argon2_params,
        );
        let mut pt = aes256_gcm_open(
            kek.as_bytes(),
            &self.nonce,
            &aad,
            &self.wrapped_dek,
            &self.tag,
        )
        .map_err(|_| errno::ERR_PERM)?;
        if pt.len() != DEK_LEN {
            zeroize_bytes(&mut pt);
            return Err(errno::ERR_INVAL);
        }
        let mut raw = [0u8; DEK_LEN];
        raw.copy_from_slice(&pt);
        zeroize_bytes(&mut pt);
        Ok(Dek::from_bytes(raw))
    }

    fn encode_into(&self, dst: &mut Vec<u8>) {
        dst.push(self.slot_id);
        dst.push(self.kind as u8);
        dst.extend_from_slice(&0u16.to_le_bytes());
        dst.extend_from_slice(&self.salt);
        dst.extend_from_slice(&self.argon2_params.m_cost_kib.to_le_bytes());
        dst.extend_from_slice(&self.argon2_params.t_cost.to_le_bytes());
        dst.extend_from_slice(&self.argon2_params.lanes.to_le_bytes());
        dst.extend_from_slice(&self.nonce);
        dst.extend_from_slice(&self.wrapped_dek);
        dst.extend_from_slice(&self.tag);
    }

    fn decode(src: &[u8]) -> Result<Self, i64> {
        if src.len() < KEY_SLOT_WIRE_LEN {
            return Err(errno::ERR_INVAL);
        }
        let slot_id = src[0];
        if slot_id as usize >= MAX_KEY_SLOTS {
            return Err(errno::ERR_INVAL);
        }
        let kind = KeySlotKind::from_u8(src[1]).ok_or(errno::ERR_INVAL)?;
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&src[4..20]);
        let m_cost_kib = u32::from_le_bytes([src[20], src[21], src[22], src[23]]);
        let t_cost = u32::from_le_bytes([src[24], src[25], src[26], src[27]]);
        let lanes = u32::from_le_bytes([src[28], src[29], src[30], src[31]]);
        let argon2_params = Argon2Params::new(m_cost_kib, t_cost, lanes);
        if kind == KeySlotKind::Argon2idPassphrase {
            argon2_params.validate()?;
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&src[32..44]);
        let mut wrapped_dek = [0u8; DEK_LEN];
        wrapped_dek.copy_from_slice(&src[44..76]);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&src[76..92]);

        Ok(Self {
            slot_id,
            kind,
            salt,
            argon2_params,
            nonce,
            wrapped_dek,
            tag,
        })
    }
}

/// Extensible LUKS2-inspired keyslot envelope storing a 256-bit DEK wrapped by up to
/// [`MAX_KEY_SLOTS`] independent KEKs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultEnvelope {
    pub version: u32,
    pub flags: u32,
    pub slots: [Option<KeySlot>; MAX_KEY_SLOTS],
}

impl VaultEnvelope {
    /// Initializes a new [`VaultEnvelope`] wrapping `dek` in slot `0` using an Argon2id KEK
    /// derived from `passphrase`, `salt`, and `params`.
    pub fn init_passphrase(
        passphrase: &[u8],
        dek: &Dek,
        salt: [u8; SALT_LEN],
        nonce: [u8; NONCE_LEN],
        params: Argon2Params,
    ) -> Result<Self, i64> {
        if passphrase.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        params.validate()?;
        let kek = Kek::derive_argon2id(passphrase, &salt, params)?;
        let slot0 = KeySlot::wrap_dek(
            CAIRN_VAULT_ENVELOPE_VERSION,
            0,
            KeySlotKind::Argon2idPassphrase,
            salt,
            params,
            nonce,
            &kek,
            dek,
        );
        Ok(Self {
            version: CAIRN_VAULT_ENVELOPE_VERSION,
            flags: 0,
            slots: [Some(slot0), None, None, None],
        })
    }

    /// Initializes a new [`VaultEnvelope`] wrapping `dek` in slot `0` using a direct 256-bit [`Kek`]
    /// (`KeySlotKind::RawWrappingKey`, for keyfiles and deterministic tests).
    pub fn init_raw_key(kek: &Kek, dek: &Dek, nonce: [u8; NONCE_LEN]) -> Result<Self, i64> {
        let slot0 = KeySlot::wrap_dek(
            CAIRN_VAULT_ENVELOPE_VERSION,
            0,
            KeySlotKind::RawWrappingKey,
            [0u8; SALT_LEN],
            Argon2Params::new(0, 0, 0),
            nonce,
            kek,
            dek,
        );
        Ok(Self {
            version: CAIRN_VAULT_ENVELOPE_VERSION,
            flags: 0,
            slots: [Some(slot0), None, None, None],
        })
    }

    /// Attempts to unwrap the volume [`Dek`] against every active `Argon2idPassphrase` slot.
    ///
    /// Returns `Err(errno::ERR_PERM)` if no slot authenticates with `passphrase`.
    pub fn unlock_passphrase(&self, passphrase: &[u8]) -> Result<Dek, i64> {
        self.unlock_passphrase_with_slot(passphrase)
            .map(|(dek, _)| dek)
    }

    /// Unwraps the volume [`Dek`] and returns `(Dek, matched_slot_id)`.
    pub fn unlock_passphrase_with_slot(&self, passphrase: &[u8]) -> Result<(Dek, u8), i64> {
        if passphrase.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        for slot in self.slots.iter().flatten() {
            if slot.kind != KeySlotKind::Argon2idPassphrase {
                continue;
            }
            let Ok(kek) = Kek::derive_argon2id(passphrase, &slot.salt, slot.argon2_params) else {
                continue;
            };
            if let Ok(dek) = slot.unwrap_dek(self.version, &kek) {
                return Ok((dek, slot.slot_id));
            }
        }
        Err(errno::ERR_PERM)
    }

    /// Attempts to unwrap the volume [`Dek`] against every active `RawWrappingKey` slot.
    pub fn unlock_raw_key(&self, kek: &Kek) -> Result<Dek, i64> {
        for slot in self.slots.iter().flatten() {
            if slot.kind != KeySlotKind::RawWrappingKey {
                continue;
            }
            if let Ok(dek) = slot.unwrap_dek(self.version, kek) {
                return Ok(dek);
            }
        }
        Err(errno::ERR_PERM)
    }

    /// Adds a new Argon2id passphrase slot wrapping the existing `dek` without re-encrypting data.
    ///
    /// Returns the allocated `slot_id` (`0..MAX_KEY_SLOTS`), or `Err(errno::ERR_NOMEM)` if full.
    pub fn add_passphrase_slot(
        &mut self,
        dek: &Dek,
        passphrase: &[u8],
        salt: [u8; SALT_LEN],
        nonce: [u8; NONCE_LEN],
        params: Argon2Params,
    ) -> Result<u8, i64> {
        if passphrase.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        params.validate()?;
        let free_idx = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(errno::ERR_NOMEM)?;
        let slot_id = free_idx as u8;
        let kek = Kek::derive_argon2id(passphrase, &salt, params)?;
        self.slots[free_idx] = Some(KeySlot::wrap_dek(
            self.version,
            slot_id,
            KeySlotKind::Argon2idPassphrase,
            salt,
            params,
            nonce,
            &kek,
            dek,
        ));
        Ok(slot_id)
    }

    /// Adds a new `RawWrappingKey` slot wrapping the existing `dek`.
    pub fn add_raw_key_slot(
        &mut self,
        dek: &Dek,
        kek: &Kek,
        nonce: [u8; NONCE_LEN],
    ) -> Result<u8, i64> {
        let free_idx = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(errno::ERR_NOMEM)?;
        let slot_id = free_idx as u8;
        self.slots[free_idx] = Some(KeySlot::wrap_dek(
            self.version,
            slot_id,
            KeySlotKind::RawWrappingKey,
            [0u8; SALT_LEN],
            Argon2Params::new(0, 0, 0),
            nonce,
            kek,
            dek,
        ));
        Ok(slot_id)
    }

    /// Rotates a passphrase slot's KEK in place without re-encrypting the underlying volume DEK.
    ///
    /// Authenticates `old_passphrase` to recover the DEK, derives a fresh Argon2id KEK from
    /// `new_passphrase` + `new_salt`, and atomically replaces the matched slot.
    pub fn change_passphrase(
        &mut self,
        old_passphrase: &[u8],
        new_passphrase: &[u8],
        new_salt: [u8; SALT_LEN],
        new_nonce: [u8; NONCE_LEN],
        new_params: Argon2Params,
    ) -> Result<u8, i64> {
        if new_passphrase.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        new_params.validate()?;
        let (dek, slot_id) = self.unlock_passphrase_with_slot(old_passphrase)?;
        let new_kek = Kek::derive_argon2id(new_passphrase, &new_salt, new_params)?;
        self.slots[slot_id as usize] = Some(KeySlot::wrap_dek(
            self.version,
            slot_id,
            KeySlotKind::Argon2idPassphrase,
            new_salt,
            new_params,
            new_nonce,
            &new_kek,
            &dek,
        ));
        Ok(slot_id)
    }

    /// Revokes keyslot `slot_id`.
    ///
    /// Refuses to revoke the final remaining active slot (`Err(errno::ERR_PERM)`) to prevent
    /// accidental permanent volume lockout.
    pub fn revoke_slot(&mut self, slot_id: u8) -> Result<(), i64> {
        let idx = slot_id as usize;
        if idx >= MAX_KEY_SLOTS || self.slots[idx].is_none() {
            return Err(errno::ERR_INVAL);
        }
        if self.active_slot_count() <= 1 {
            return Err(errno::ERR_PERM);
        }
        self.slots[idx] = None;
        Ok(())
    }

    /// Returns the number of active keyslots.
    #[inline]
    pub fn active_slot_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns a bitmask of active slot indices (`bit i == 1` iff slot `i` is populated).
    #[inline]
    pub fn active_slot_mask(&self) -> u32 {
        let mut mask = 0u32;
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.is_some() {
                mask |= 1u32 << i;
            }
        }
        mask
    }

    /// Serializes this envelope into its canonical little-endian binary representation
    /// protected by a trailing Castagnoli CRC32C checksum.
    pub fn to_bytes(&self) -> Vec<u8> {
        let active = self.active_slot_count();
        let mut out =
            Vec::with_capacity(ENVELOPE_HEADER_LEN + active * KEY_SLOT_WIRE_LEN + ENVELOPE_TRAILER_LEN);
        out.extend_from_slice(&CAIRN_VAULT_ENVELOPE_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&(active as u32).to_le_bytes());
        for slot in self.slots.iter().flatten() {
            slot.encode_into(&mut out);
        }
        let checksum = crc32c(&out);
        out.extend_from_slice(&checksum.to_le_bytes());
        out
    }

    /// Deserializes and validates a [`VaultEnvelope`] from bytes, checking magic, version,
    /// slot integrity, and trailing CRC32C checksum.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, i64> {
        if bytes.len() < ENVELOPE_HEADER_LEN + ENVELOPE_TRAILER_LEN {
            return Err(errno::ERR_INVAL);
        }
        if bytes[0..4] != CAIRN_VAULT_ENVELOPE_MAGIC {
            return Err(errno::ERR_INVAL);
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != CAIRN_VAULT_ENVELOPE_VERSION {
            return Err(errno::ERR_INVAL);
        }
        let flags = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let active = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        if active == 0 || active > MAX_KEY_SLOTS {
            return Err(errno::ERR_INVAL);
        }

        let expected_len = ENVELOPE_HEADER_LEN + active * KEY_SLOT_WIRE_LEN + ENVELOPE_TRAILER_LEN;
        if bytes.len() != expected_len {
            return Err(errno::ERR_INVAL);
        }

        let body_end = expected_len - ENVELOPE_TRAILER_LEN;
        let stored_crc = u32::from_le_bytes([
            bytes[body_end],
            bytes[body_end + 1],
            bytes[body_end + 2],
            bytes[body_end + 3],
        ]);
        if crc32c(&bytes[..body_end]) != stored_crc {
            return Err(errno::ERR_INVAL);
        }

        let mut slots: [Option<KeySlot>; MAX_KEY_SLOTS] = [None, None, None, None];
        let mut off = ENVELOPE_HEADER_LEN;
        for _ in 0..active {
            let slot = KeySlot::decode(&bytes[off..off + KEY_SLOT_WIRE_LEN])?;
            let idx = slot.slot_id as usize;
            if slots[idx].is_some() {
                return Err(errno::ERR_INVAL);
            }
            slots[idx] = Some(slot);
            off += KEY_SLOT_WIRE_LEN;
        }

        Ok(Self {
            version,
            flags,
            slots,
        })
    }
}

/// Builds the 28-byte AES-256-GCM AAD binding `(obj_id, generation)` for object payload encryption.
#[inline]
fn build_object_aad(obj_id: ObjId, generation: u64) -> [u8; 28] {
    let mut aad = [0u8; 28];
    aad[0..12].copy_from_slice(OBJECT_AAD_DOMAIN);
    aad[12..20].copy_from_slice(&obj_id.to_le_bytes());
    aad[20..28].copy_from_slice(&generation.to_le_bytes());
    aad
}

/// Encrypts `plaintext` for `(obj_id, generation)` under `dek` using `AES-256-GCM` with AAD
/// binding `(obj_id, generation)`.
///
/// Output layout: `[nonce: 12][tag: 16][ciphertext: plaintext.len()]`.
pub fn encrypt_object_payload(
    dek: &Dek,
    obj_id: ObjId,
    generation: u64,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Vec<u8> {
    let aad = build_object_aad(obj_id, generation);
    let (ct, tag) = aes256_gcm_seal(dek.as_bytes(), nonce, &aad, plaintext);
    let mut out = Vec::with_capacity(NONCE_LEN + TAG_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ct);
    out
}

/// Authenticates and decrypts an encrypted object payload produced by
/// [`encrypt_object_payload`], verifying both the GCM tag and the `(obj_id, generation)` AAD.
///
/// Returns `Err(errno::ERR_INVAL)` if `ciphertext` is truncated, or `Err(errno::ERR_PERM)`
/// if authentication fails (wrong DEK, tampered ciphertext/tag, or replayed `obj_id`/`generation`).
pub fn decrypt_object_payload(
    dek: &Dek,
    obj_id: ObjId,
    generation: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, i64> {
    if ciphertext.len() < NONCE_LEN + TAG_LEN {
        return Err(errno::ERR_INVAL);
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&ciphertext[..NONCE_LEN]);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&ciphertext[NONCE_LEN..NONCE_LEN + TAG_LEN]);
    let ct = &ciphertext[NONCE_LEN + TAG_LEN..];

    let aad = build_object_aad(obj_id, generation);
    aes256_gcm_open(dek.as_bytes(), &nonce, &aad, ct, &tag).map_err(|_| errno::ERR_PERM)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::CairnStore;
    use alloc::vec;
    use cairn_fs::{BlockDevice, BlockReader, SECTOR_SIZE};

    struct MemDisk {
        sectors: Vec<[u8; SECTOR_SIZE]>,
    }

    impl MemDisk {
        fn new(blocks: u64) -> Self {
            Self {
                sectors: vec![[0u8; SECTOR_SIZE]; (blocks * 8) as usize],
            }
        }
    }

    impl BlockReader for MemDisk {
        fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
            buf.copy_from_slice(&self.sectors[lba as usize]);
            Ok(())
        }
    }

    impl BlockDevice for MemDisk {
        fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
            self.sectors[lba as usize].copy_from_slice(buf);
            Ok(())
        }

        fn sector_count(&self) -> u64 {
            self.sectors.len() as u64
        }
    }

    #[test]
    fn envelope_init_unlock_rotate_revoke_and_serialize() {
        let dek = Dek::from_bytes([0xA5u8; 32]);
        let salt0 = [0x11u8; 16];
        let nonce0 = [0x22u8; 12];
        let params = Argon2Params::FAST_TEST;

        let mut env =
            VaultEnvelope::init_passphrase(b"initial-passphrase", &dek, salt0, nonce0, params)
                .expect("init_passphrase");
        assert_eq!(env.active_slot_count(), 1);
        assert_eq!(env.active_slot_mask(), 0b0001);

        // Correct passphrase recovers exact DEK.
        let unlocked = env
            .unlock_passphrase(b"initial-passphrase")
            .expect("unlock_passphrase");
        assert!(unlocked.ct_eq(&dek));

        // Wrong passphrase is rejected with ERR_PERM.
        assert_eq!(env.unlock_passphrase(b"wrong-passphrase"), Err(errno::ERR_PERM));

        // Cannot revoke the final active slot.
        assert_eq!(env.revoke_slot(0), Err(errno::ERR_PERM));

        // Add a second passphrase slot + a raw keyfile slot.
        let slot1 = env
            .add_passphrase_slot(&dek, b"backup-passphrase", [0x33u8; 16], [0x44u8; 12], params)
            .expect("add_passphrase_slot");
        assert_eq!(slot1, 1);

        let raw_kek = Kek::from_bytes([0x77u8; 32]);
        let slot2 = env
            .add_raw_key_slot(&dek, &raw_kek, [0x55u8; 12])
            .expect("add_raw_key_slot");
        assert_eq!(slot2, 2);
        assert_eq!(env.active_slot_count(), 3);

        // Rotate slot 0 passphrase without changing the DEK.
        let rotated = env
            .change_passphrase(
                b"initial-passphrase",
                b"rotated-passphrase",
                [0x66u8; 16],
                [0x88u8; 12],
                params,
            )
            .expect("change_passphrase");
        assert_eq!(rotated, 0);

        // Old passphrase no longer works; rotated, backup, and raw key all recover identical DEK.
        assert_eq!(env.unlock_passphrase(b"initial-passphrase"), Err(errno::ERR_PERM));
        assert!(env.unlock_passphrase(b"rotated-passphrase").unwrap().ct_eq(&dek));
        assert!(env.unlock_passphrase(b"backup-passphrase").unwrap().ct_eq(&dek));
        assert!(env.unlock_raw_key(&raw_kek).unwrap().ct_eq(&dek));

        // Revoke backup slot 1 -> backup passphrase rejected, rotated still works.
        env.revoke_slot(1).expect("revoke_slot");
        assert_eq!(env.active_slot_count(), 2);
        assert_eq!(env.unlock_passphrase(b"backup-passphrase"), Err(errno::ERR_PERM));
        assert!(env.unlock_passphrase(b"rotated-passphrase").unwrap().ct_eq(&dek));

        // Roundtrip binary serialization + CRC32C corruption detection.
        let wire = env.to_bytes();
        assert_eq!(&wire[0..4], &CAIRN_VAULT_ENVELOPE_MAGIC);
        let decoded = VaultEnvelope::from_bytes(&wire).expect("from_bytes");
        assert_eq!(decoded, env);
        assert!(decoded.unlock_passphrase(b"rotated-passphrase").unwrap().ct_eq(&dek));

        let mut corrupted = wire.clone();
        corrupted[20] ^= 0x01;
        assert_eq!(VaultEnvelope::from_bytes(&corrupted), Err(errno::ERR_INVAL));
    }

    #[test]
    fn object_payload_aad_prevents_cross_object_and_cross_gen_replay() {
        let dek = Dek::from_bytes([0x3Cu8; 32]);
        let wrong_dek = Dek::from_bytes([0x3Du8; 32]);
        let nonce = [0x99u8; 12];
        let pt = b"confidential Cairn object payload";

        let ct = encrypt_object_payload(&dek, 42, 7, &nonce, pt);
        assert_eq!(ct.len(), NONCE_LEN + TAG_LEN + pt.len());

        // Exact (dek, obj_id, gen) succeeds.
        let dec = decrypt_object_payload(&dek, 42, 7, &ct).expect("decrypt");
        assert_eq!(dec.as_slice(), pt.as_slice());

        // Replay into another obj_id or generation MUST fail authentication.
        assert_eq!(decrypt_object_payload(&dek, 43, 7, &ct), Err(errno::ERR_PERM));
        assert_eq!(decrypt_object_payload(&dek, 42, 8, &ct), Err(errno::ERR_PERM));
        // Wrong DEK fails.
        assert_eq!(decrypt_object_payload(&wrong_dek, 42, 7, &ct), Err(errno::ERR_PERM));
        // Tampered ciphertext bit fails.
        let mut bad_ct = ct.clone();
        *bad_ct.last_mut().unwrap() ^= 0x80;
        assert_eq!(decrypt_object_payload(&dek, 42, 7, &bad_ct), Err(errno::ERR_PERM));
        // Truncated input rejected with ERR_INVAL.
        assert_eq!(decrypt_object_payload(&dek, 42, 7, &ct[..10]), Err(errno::ERR_INVAL));
    }

    #[test]
    fn encrypted_object_stored_and_reopened_in_cairn_store() {
        let dek = Dek::from_bytes([0xC3u8; 32]);
        let mut store = CairnStore::format(MemDisk::new(64)).expect("format");

        let id1 = store
            .put_named_encrypted("secret.cfg", &[("tier", "vault")], &dek, &[1u8; 12], b"top-secret-v1")
            .expect("put_named_encrypted v1");
        assert_eq!(store.read_encrypted(&dek, id1).unwrap(), b"top-secret-v1");

        // Raw on-disk object bytes must NOT contain plaintext.
        let raw_ct_v1 = store.read_all(id1).unwrap();
        assert!(!raw_ct_v1.windows(13).any(|w| w == b"top-secret-v1"));

        // Update bumps generation to 2; old gen-1 ciphertext cannot decrypt under gen 2.
        let id2 = store
            .put_named_encrypted("secret.cfg", &[("tier", "vault")], &dek, &[2u8; 12], b"top-secret-v2")
            .expect("put_named_encrypted v2");
        assert_eq!(id1, id2);
        assert_eq!(store.meta(id2).unwrap().generation, 2);
        assert_eq!(store.read_encrypted(&dek, id2).unwrap(), b"top-secret-v2");
        assert_eq!(decrypt_object_payload(&dek, id2, 2, &raw_ct_v1), Err(errno::ERR_PERM));
    }
}
