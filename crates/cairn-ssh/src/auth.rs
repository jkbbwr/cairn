//! SSH-2 user authentication (`ssh-userauth`, RFC 4252) with `ssh-ed25519` public-key
//! verification and OpenSSH `authorized_keys` parsing.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_crypto::{ct_eq, ed25519_verify};

use crate::wire::{
    SshError, SshReader, SshWriter, base64_decode, base64_encode, decode_ed25519_pubkey_blob,
    decode_ed25519_sig_blob, encode_ed25519_pubkey_blob, msg,
};

/// Single authorized `ssh-ed25519` public key entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedKey {
    pub public_key: [u8; 32],
    pub comment: String,
}

impl AuthorizedKey {
    /// Creates an [`AuthorizedKey`] from raw 32-byte Ed25519 public key material.
    pub fn new(public_key: [u8; 32], comment: impl Into<String>) -> Self {
        Self {
            public_key,
            comment: comment.into(),
        }
    }

    /// Formats this key as an OpenSSH `authorized_keys` line.
    pub fn to_authorized_key_line(&self) -> String {
        let blob = encode_ed25519_pubkey_blob(&self.public_key);
        let b64 = base64_encode(&blob, true);
        if self.comment.is_empty() {
            format!("ssh-ed25519 {b64}")
        } else {
            format!("ssh-ed25519 {b64} {}", self.comment)
        }
    }
}

/// Set of authorized `ssh-ed25519` public keys loaded from an OpenSSH `authorized_keys` file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorizedKeys {
    keys: Vec<AuthorizedKey>,
}

impl AuthorizedKeys {
    /// Creates an empty authorized key set (rejects all login attempts — fail-closed).
    pub const fn new() -> Self {
        Self { keys: Vec::new() }
    }

    /// Creates an [`AuthorizedKeys`] set from an explicit list of keys.
    pub fn from_keys(keys: Vec<AuthorizedKey>) -> Self {
        Self { keys }
    }

    /// Appends a single `ssh-ed25519` key to the set.
    pub fn push(&mut self, key: AuthorizedKey) {
        self.keys.push(key);
    }

    /// Number of authorized keys loaded.
    #[inline]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` when no keys are authorized.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Iterates over all authorized keys.
    #[inline]
    pub fn iter(&self) -> core::slice::Iter<'_, AuthorizedKey> {
        self.keys.iter()
    }

    /// Constant-time check for whether `pk` is present in this authorized key set.
    pub fn contains(&self, pk: &[u8; 32]) -> bool {
        let mut found = false;
        for entry in &self.keys {
            if ct_eq(&entry.public_key, pk) {
                found = true;
            }
        }
        found
    }

    /// Parses OpenSSH `authorized_keys` text, extracting all valid `ssh-ed25519` lines and
    /// skipping blank lines, `#` comments, and unsupported key types.
    pub fn parse(text: &str) -> Self {
        let mut keys = Vec::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(entry) = parse_authorized_key_line(line) {
                keys.push(entry);
            }
        }
        Self { keys }
    }
}

/// Parses a single OpenSSH `authorized_keys` line (`ssh-ed25519 <base64-blob> [comment]`).
pub fn parse_authorized_key_line(line: &str) -> Option<AuthorizedKey> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    // Locate the `ssh-ed25519` key type token (either first token or after optional options).
    let mut parts = trimmed.split_whitespace();
    let first = parts.next()?;
    let b64 = if first == "ssh-ed25519" {
        parts.next()?
    } else {
        // Not an ssh-ed25519 entry (or unsupported options prefix).
        return None;
    };

    let blob = base64_decode(b64).ok()?;
    let pk = decode_ed25519_pubkey_blob(&blob).ok()?;

    // Reconstruct optional trailing comment preserving spaces.
    let after_type = trimmed.strip_prefix("ssh-ed25519")?.trim_start();
    let comment = after_type
        .strip_prefix(b64)
        .map(str::trim)
        .unwrap_or("");

    Some(AuthorizedKey {
        public_key: pk,
        comment: String::from(comment),
    })
}

/// Builds the RFC 4252 §7 payload signed by the client during `publickey` authentication:
///
/// `string(session_id) || byte(50) || string(user) || string(service) || string("publickey")
///  || bool(true) || string(pubkey_alg) || string(pubkey_blob)`.
pub fn build_publickey_sign_payload(
    session_id: &[u8; 32],
    user: &str,
    service: &str,
    pubkey_alg: &str,
    pubkey_blob: &[u8],
) -> Vec<u8> {
    let mut w = SshWriter::with_capacity(
        4 + 32 + 1 + 4 + user.len() + 4 + service.len() + 32 + pubkey_alg.len() + pubkey_blob.len(),
    );
    w.write_bytes(session_id);
    w.write_u8(msg::USERAUTH_REQUEST);
    w.write_str(user);
    w.write_str(service);
    w.write_str("publickey");
    w.write_bool(true);
    w.write_str(pubkey_alg);
    w.write_bytes(pubkey_blob);
    w.into_vec()
}

/// Outcome of processing a single `SSH_MSG_USERAUTH_REQUEST` packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthOutcome {
    /// Client's public-key probe succeeded (`has_sig = false`); reply with `SSH_MSG_USERAUTH_PK_OK`.
    PkOk {
        pubkey_alg: String,
        pubkey_blob: Vec<u8>,
    },
    /// Client successfully authenticated as `user`; reply with `SSH_MSG_USERAUTH_SUCCESS`.
    Success { user: String },
    /// Authentication failed or unsupported method (`none`/`password`); reply with `USERAUTH_FAILURE`.
    Failure,
}

/// Evaluates an `SSH_MSG_USERAUTH_REQUEST` payload against `authorized_keys` and `session_id`.
pub fn handle_userauth_request(
    payload: &[u8],
    session_id: &[u8; 32],
    authorized_keys: &AuthorizedKeys,
) -> Result<AuthOutcome, SshError> {
    let mut r = SshReader::new(payload);
    let msg_type = r.read_u8()?;
    if msg_type != msg::USERAUTH_REQUEST {
        return Err(SshError::ProtocolError("expected SSH_MSG_USERAUTH_REQUEST"));
    }
    let user = r.read_str()?;
    let service = r.read_str()?;
    let method = r.read_str()?;

    if user.is_empty() || service != "ssh-connection" {
        return Ok(AuthOutcome::Failure);
    }

    if method != "publickey" {
        // Secure by default: reject `none`, `password`, `keyboard-interactive`, etc.
        return Ok(AuthOutcome::Failure);
    }

    let has_sig = r.read_bool()?;
    let pubkey_alg = r.read_str()?;
    let pubkey_blob = r.read_bytes()?;

    if pubkey_alg != "ssh-ed25519" {
        return Ok(AuthOutcome::Failure);
    }
    let Ok(pk) = decode_ed25519_pubkey_blob(pubkey_blob) else {
        return Ok(AuthOutcome::Failure);
    };
    if !authorized_keys.contains(&pk) {
        return Ok(AuthOutcome::Failure);
    }

    if !has_sig {
        return Ok(AuthOutcome::PkOk {
            pubkey_alg: String::from(pubkey_alg),
            pubkey_blob: pubkey_blob.to_vec(),
        });
    }

    let sig_blob = r.read_bytes()?;
    let Ok(sig) = decode_ed25519_sig_blob(sig_blob) else {
        return Ok(AuthOutcome::Failure);
    };
    let signed_data =
        build_publickey_sign_payload(session_id, user, service, pubkey_alg, pubkey_blob);

    if ed25519_verify(&pk, &signed_data, &sig) {
        Ok(AuthOutcome::Success {
            user: String::from(user),
        })
    } else {
        Ok(AuthOutcome::Failure)
    }
}

/// Encodes `SSH_MSG_USERAUTH_FAILURE` advertising only `"publickey"` (partial_success = false).
pub fn encode_userauth_failure() -> Vec<u8> {
    let mut w = SshWriter::with_capacity(24);
    w.write_u8(msg::USERAUTH_FAILURE);
    w.write_name_list(&["publickey"]);
    w.write_bool(false);
    w.into_vec()
}

/// Encodes `SSH_MSG_USERAUTH_PK_OK`.
pub fn encode_userauth_pk_ok(pubkey_alg: &str, pubkey_blob: &[u8]) -> Vec<u8> {
    let mut w = SshWriter::with_capacity(1 + 4 + pubkey_alg.len() + 4 + pubkey_blob.len());
    w.write_u8(msg::USERAUTH_PK_OK);
    w.write_str(pubkey_alg);
    w.write_bytes(pubkey_blob);
    w.into_vec()
}

/// Encodes `SSH_MSG_USERAUTH_SUCCESS`.
pub fn encode_userauth_success() -> Vec<u8> {
    alloc::vec![msg::USERAUTH_SUCCESS]
}
