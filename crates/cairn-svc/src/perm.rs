//! SAK Inbox capability requests, ephemeral signed approval receipts, and
//! launch-time Ed25519-signed [`CapAttestation`] records.
//!
//! Security model:
//! - Runtime SAK Inbox approvals are **strictly ephemeral** (`perm_scope::ONCE` or
//!   `perm_scope::THIS_RUN`) — never persisted across domain restarts.
//! - Launch-time capability grants ("Cairn's signed `setcap`") are explicit
//!   [`CapAttestation`] records signed by `vault-svc`'s `cairn-sak-policy` Ed25519 key
//!   over `(binary_sha256, cap_bits, max_tier, allow_from_untrusted, binary_name, extra_spec)`
//!   and stored under `/ext4/etc/caps/<name>.attest` (with optional `store-svc` mirror).
//!   Any modification to the binary or attestation fails closed.

#[cfg(feature = "alloc")]
use alloc::format;
#[cfg(feature = "alloc")]
use alloc::string::{String, ToString};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(feature = "alloc")]
pub use cairn_crypto::{ed25519_public_key, ed25519_sign, ed25519_verify, sha256};

use crate::wire::{WireReader, WireWriter};

/// Name of the Ed25519 policy signing key managed inside `vault-svc`.
pub const SAK_POLICY_KEY_NAME: &str = "cairn-sak-policy";

/// Directory on `/ext4` storing signed launch-time [`CapAttestation`] files.
pub const EXT4_CAPS_DIR: &str = "/ext4/etc/caps";

/// `store-svc` tag value for mirrored launch-time [`CapAttestation`] objects (`kind=cap-attest`).
pub const STORE_CAP_ATTEST_KIND: &str = "cap-attest";

/// Binary magic header for serialized [`CapAttestation`] records (`"CCAP"`).
pub const CAP_ATTEST_MAGIC: [u8; 4] = *b"CCAP";

/// Binary format version for [`CapAttestation`].
pub const CAP_ATTEST_VERSION: u16 = 1;

/// Domain-separation prefix for Ed25519 signatures over [`CapAttestation`].
pub const CAP_ATTEST_SIGN_DOMAIN: &[u8] = b"CAIRN-CAP-ATTEST-V1\0";

/// Binary magic header for serialized [`ApprovalReceipt`] records (`"CREC"`).
pub const RECEIPT_MAGIC: [u8; 4] = *b"CREC";

/// Binary format version for [`ApprovalReceipt`].
pub const RECEIPT_VERSION: u16 = 1;

/// Domain-separation prefix for Ed25519 signatures over [`ApprovalReceipt`].
pub const RECEIPT_SIGN_DOMAIN: &[u8] = b"CAIRN-SAK-RECEIPT-V1\0";

/// Maximum pending SAK Inbox requests retained concurrently in `init`.
pub const MAX_SAK_INBOX_REQUESTS: usize = 16;

/// Typed capability categories accepted by the SAK Inbox.
pub mod perm_cap {
    pub const FS_READ: u16 = 1;
    pub const FS_WRITE: u16 = 2;
    pub const NET_LISTEN: u16 = 3;
    pub const NET_OUTBOUND: u16 = 4;
    pub const STORE_READ: u16 = 5;
    pub const STORE_WRITE: u16 = 6;
    pub const VAULT_SIGN: u16 = 7;
    pub const DEVICE_ACCESS: u16 = 8;
    pub const SYSTEM_OP: u16 = 9;
    /// Request SAK to hash & Ed25519-sign a launch-time `CapAttestation` for an installed binary.
    pub const ATTEST_BINARY: u16 = 10;
}

/// Strictly ephemeral approval scopes for runtime SAK Inbox grants (no `--always`).
pub mod perm_scope {
    /// Consumed after a single use (or short TTL).
    pub const ONCE: u8 = 1;
    /// Valid only for the requesting domain's current run (`dom_id` + generation);
    /// automatically revoked on domain exit and never inherited by child domains.
    pub const THIS_RUN: u8 = 2;
}

/// Lifecycle state of a SAK Inbox permission request.
pub mod perm_state {
    pub const PENDING: u8 = 0;
    pub const APPROVED: u8 = 1;
    pub const DENIED: u8 = 2;
    pub const EXPIRED: u8 = 3;
}

/// Returns a short canonical human-readable name for a [`perm_cap`] code.
pub const fn perm_cap_name(kind: u16) -> &'static str {
    match kind {
        perm_cap::FS_READ => "fs.read",
        perm_cap::FS_WRITE => "fs.write",
        perm_cap::NET_LISTEN => "net.listen",
        perm_cap::NET_OUTBOUND => "net.outbound",
        perm_cap::STORE_READ => "store.read",
        perm_cap::STORE_WRITE => "store.write",
        perm_cap::VAULT_SIGN => "vault.sign",
        perm_cap::DEVICE_ACCESS => "device.access",
        perm_cap::SYSTEM_OP => "system.op",
        perm_cap::ATTEST_BINARY => "attest.binary",
        _ => "unknown",
    }
}

/// Parses a human-readable capability kind name into a [`perm_cap`] discriminant.
pub fn parse_perm_cap(name: &str) -> Option<u16> {
    match name.trim() {
        "fs.read" | "fs:r" | "fs_read" => Some(perm_cap::FS_READ),
        "fs.write" | "fs:w" | "fs_write" => Some(perm_cap::FS_WRITE),
        "net.listen" => Some(perm_cap::NET_LISTEN),
        "net.outbound" | "net" => Some(perm_cap::NET_OUTBOUND),
        "store.read" | "store:r" | "store_read" => Some(perm_cap::STORE_READ),
        "store.write" | "store:w" | "store_write" => Some(perm_cap::STORE_WRITE),
        "vault.sign" => Some(perm_cap::VAULT_SIGN),
        "device.access" | "device" => Some(perm_cap::DEVICE_ACCESS),
        "system.op" | "sys" => Some(perm_cap::SYSTEM_OP),
        "attest.binary" | "attest" => Some(perm_cap::ATTEST_BINARY),
        _ => None,
    }
}

/// Returns the human-readable label for a [`perm_scope`] code.
pub const fn perm_scope_name(scope: u8) -> &'static str {
    match scope {
        perm_scope::ONCE => "once",
        perm_scope::THIS_RUN => "this-run",
        _ => "unknown",
    }
}

/// Returns the human-readable label for a [`perm_state`] code.
pub const fn perm_state_name(state: u8) -> &'static str {
    match state {
        perm_state::PENDING => "pending",
        perm_state::APPROVED => "approved",
        perm_state::DENIED => "denied",
        perm_state::EXPIRED => "expired",
        _ => "unknown",
    }
}

/// Sanitizes a binary path or name into a safe `/ext4/etc/caps/<stem>.attest` filename.
#[cfg(feature = "alloc")]
pub fn attest_filename_for(path_or_name: &str) -> String {
    let base = path_or_name
        .trim()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .strip_suffix(".elf")
        .unwrap_or_else(|| path_or_name.trim().rsplit('/').next().unwrap_or(""));
    let mut clean = String::new();
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            clean.push(ch);
        }
    }
    if clean.is_empty() || clean == "." || clean == ".." {
        clean.clear();
        clean.push_str("unnamed");
    }
    format!("{clean}.attest")
}

/// Returns the full `/ext4/etc/caps/<name>.attest` path for `path_or_name`.
#[cfg(feature = "alloc")]
pub fn attest_ext4_path(path_or_name: &str) -> String {
    format!("{EXT4_CAPS_DIR}/{}", attest_filename_for(path_or_name))
}

/// Formats the first `count` bytes of a SHA-256 digest as lowercase hex.
#[cfg(feature = "alloc")]
pub fn format_hex_prefix(bytes: &[u8], count: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let n = count.min(bytes.len());
    let mut out = String::with_capacity(n * 2);
    for &b in &bytes[..n] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Encodes a `proc_op::PERM_REQUEST` slab payload:
/// `(target: str16, reason: str16, binary_sha256: [u8; 32])`.
pub fn encode_perm_req(
    dst: &mut [u8],
    target: &str,
    reason: &str,
    binary_sha256: &[u8; 32],
) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_str16(target) || !w.write_str16(reason) || !w.write_bytes16(binary_sha256) {
        return None;
    }
    Some(w.finish())
}

/// Decoded `proc_op::PERM_REQUEST` slab payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedPermReq<'a> {
    pub target: &'a str,
    pub reason: &'a str,
    pub binary_sha256: [u8; 32],
}

/// Decodes a `proc_op::PERM_REQUEST` slab payload.
pub fn decode_perm_req(src: &[u8]) -> Option<DecodedPermReq<'_>> {
    let mut r = WireReader::new(src);
    let target = r.read_str16()?;
    let reason = r.read_str16()?;
    let hash_slice = r.read_bytes16()?;
    if hash_slice.len() != 32 {
        return None;
    }
    let mut binary_sha256 = [0u8; 32];
    binary_sha256.copy_from_slice(hash_slice);
    Some(DecodedPermReq {
        target,
        reason,
        binary_sha256,
    })
}

/// Launch-time Ed25519-signed capability attestation bound to a binary's exact SHA-256 digest.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapAttestation {
    pub version: u16,
    pub issued_unix_s: u64,
    pub binary_sha256: [u8; 32],
    /// Granted `ProcCaps` bitmask.
    pub cap_bits: u32,
    /// Maximum allowed `TrustTier` discriminant (`1` = System, `2` = User).
    pub max_tier: u8,
    /// Always `false` by default so `Untrusted`/L2 parents cannot escalate via attested binaries.
    pub allow_from_untrusted: bool,
    /// Canonical binary path or name (e.g. `"/ext4/bin/httpd"` or `"httpd"`).
    pub binary_name: String,
    /// Human-readable capability spec (e.g. `"net,fs:r"`).
    pub caps_spec: String,
    pub signer_pubkey: [u8; 32],
    pub sig_ed25519: [u8; 64],
}

#[cfg(feature = "alloc")]
impl CapAttestation {
    /// Builds the canonical domain-separated byte vector signed by `vault-svc`.
    pub fn signing_message(&self) -> Vec<u8> {
        let cap = CAP_ATTEST_SIGN_DOMAIN.len()
            + 2
            + 8
            + 32
            + 4
            + 1
            + 1
            + 2
            + self.binary_name.len()
            + 2
            + self.caps_spec.len();
        let mut msg = Vec::with_capacity(cap);
        msg.extend_from_slice(CAP_ATTEST_SIGN_DOMAIN);
        msg.extend_from_slice(&self.version.to_le_bytes());
        msg.extend_from_slice(&self.issued_unix_s.to_le_bytes());
        msg.extend_from_slice(&self.binary_sha256);
        msg.extend_from_slice(&self.cap_bits.to_le_bytes());
        msg.push(self.max_tier);
        msg.push(u8::from(self.allow_from_untrusted));
        msg.extend_from_slice(&(self.binary_name.len() as u16).to_le_bytes());
        msg.extend_from_slice(self.binary_name.as_bytes());
        msg.extend_from_slice(&(self.caps_spec.len() as u16).to_le_bytes());
        msg.extend_from_slice(self.caps_spec.as_bytes());
        msg
    }

    /// Serializes this attestation to its binary wire/disk representation (`"CCAP"`).
    pub fn encode(&self) -> Vec<u8> {
        let total = 4
            + 2
            + 8
            + 32
            + 4
            + 1
            + 1
            + 2
            + self.binary_name.len()
            + 2
            + self.caps_spec.len()
            + 32
            + 64;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&CAP_ATTEST_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.issued_unix_s.to_le_bytes());
        out.extend_from_slice(&self.binary_sha256);
        out.extend_from_slice(&self.cap_bits.to_le_bytes());
        out.push(self.max_tier);
        out.push(u8::from(self.allow_from_untrusted));
        out.extend_from_slice(&(self.binary_name.len() as u16).to_le_bytes());
        out.extend_from_slice(self.binary_name.as_bytes());
        out.extend_from_slice(&(self.caps_spec.len() as u16).to_le_bytes());
        out.extend_from_slice(self.caps_spec.as_bytes());
        out.extend_from_slice(&self.signer_pubkey);
        out.extend_from_slice(&self.sig_ed25519);
        out
    }

    /// Decodes a binary [`CapAttestation`] record.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = WireReader::new(bytes);
        let m0 = r.read_u8()?;
        let m1 = r.read_u8()?;
        let m2 = r.read_u8()?;
        let m3 = r.read_u8()?;
        if [m0, m1, m2, m3] != CAP_ATTEST_MAGIC {
            return None;
        }
        let version = r.read_u16()?;
        if version != CAP_ATTEST_VERSION {
            return None;
        }
        let issued_unix_s = r.read_u64()?;
        let mut binary_sha256 = [0u8; 32];
        for b in &mut binary_sha256 {
            *b = r.read_u8()?;
        }
        let cap_bits = r.read_u32()?;
        let max_tier = r.read_u8()?;
        let allow_from_untrusted = r.read_u8()? != 0;
        let binary_name = r.read_str16()?.to_string();
        let caps_spec = r.read_str16()?.to_string();
        let mut signer_pubkey = [0u8; 32];
        for b in &mut signer_pubkey {
            *b = r.read_u8()?;
        }
        let mut sig_ed25519 = [0u8; 64];
        for b in &mut sig_ed25519 {
            *b = r.read_u8()?;
        }
        if r.remaining() != 0 {
            return None;
        }
        Some(Self {
            version,
            issued_unix_s,
            binary_sha256,
            cap_bits,
            max_tier,
            allow_from_untrusted,
            binary_name,
            caps_spec,
            signer_pubkey,
            sig_ed25519,
        })
    }

    /// Verifies the Ed25519 signature against `expected_pubkey` and ensures `binary_sha256`
    /// matches `actual_binary_sha256` (fail-closed).
    pub fn verify(
        &self,
        expected_pubkey: &[u8; 32],
        actual_binary_sha256: &[u8; 32],
    ) -> bool {
        if self.version != CAP_ATTEST_VERSION {
            return false;
        }
        if self.signer_pubkey != *expected_pubkey {
            return false;
        }
        if self.binary_sha256 != *actual_binary_sha256 {
            return false;
        }
        let msg = self.signing_message();
        ed25519_verify(expected_pubkey, &msg, &self.sig_ed25519)
    }

    /// Verifies only the Ed25519 signature against `expected_pubkey` (used by `caplist`).
    pub fn verify_signature(&self, expected_pubkey: &[u8; 32]) -> bool {
        if self.version != CAP_ATTEST_VERSION || self.signer_pubkey != *expected_pubkey {
            return false;
        }
        let msg = self.signing_message();
        ed25519_verify(expected_pubkey, &msg, &self.sig_ed25519)
    }
}

/// Ephemeral Ed25519-signed approval/denial receipt produced by SAK decisions.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalReceipt {
    pub version: u16,
    pub req_id: u64,
    pub issued_unix_s: u64,
    pub scope: u8,
    pub decision: u8,
    pub subject_dom_id: u32,
    pub subject_sha256: [u8; 32],
    pub cap_kind: u16,
    pub target: String,
    pub signer_pubkey: [u8; 32],
    pub sig_ed25519: [u8; 64],
}

#[cfg(feature = "alloc")]
impl ApprovalReceipt {
    /// Builds the canonical domain-separated byte vector signed by `vault-svc`.
    pub fn signing_message(&self) -> Vec<u8> {
        let cap = RECEIPT_SIGN_DOMAIN.len() + 2 + 8 + 8 + 1 + 1 + 4 + 32 + 2 + 2 + self.target.len();
        let mut msg = Vec::with_capacity(cap);
        msg.extend_from_slice(RECEIPT_SIGN_DOMAIN);
        msg.extend_from_slice(&self.version.to_le_bytes());
        msg.extend_from_slice(&self.req_id.to_le_bytes());
        msg.extend_from_slice(&self.issued_unix_s.to_le_bytes());
        msg.push(self.scope);
        msg.push(self.decision);
        msg.extend_from_slice(&self.subject_dom_id.to_le_bytes());
        msg.extend_from_slice(&self.subject_sha256);
        msg.extend_from_slice(&self.cap_kind.to_le_bytes());
        msg.extend_from_slice(&(self.target.len() as u16).to_le_bytes());
        msg.extend_from_slice(self.target.as_bytes());
        msg
    }

    /// Verifies the Ed25519 signature against `expected_pubkey`.
    pub fn verify(&self, expected_pubkey: &[u8; 32]) -> bool {
        if self.version != RECEIPT_VERSION || self.signer_pubkey != *expected_pubkey {
            return false;
        }
        let msg = self.signing_message();
        ed25519_verify(expected_pubkey, &msg, &self.sig_ed25519)
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use cairn_crypto::{ed25519_public_key, ed25519_sign, sha256};

    #[test]
    fn cap_attestation_roundtrip_and_tamper_rejection() {
        let seed = [0x42u8; 32];
        let pubkey = ed25519_public_key(&seed);
        let elf_hash = sha256(b"fake-httpd-elf-bytes");

        let mut att = CapAttestation {
            version: CAP_ATTEST_VERSION,
            issued_unix_s: 1_798_600_000,
            binary_sha256: elf_hash,
            cap_bits: 0x15,
            max_tier: 2,
            allow_from_untrusted: false,
            binary_name: String::from("/ext4/bin/httpd"),
            caps_spec: String::from("net,fs:r"),
            signer_pubkey: pubkey,
            sig_ed25519: [0u8; 64],
        };
        let msg = att.signing_message();
        att.sig_ed25519 = ed25519_sign(&seed, &msg);

        let raw = att.encode();
        let decoded = CapAttestation::decode(&raw).expect("decode attestation");
        assert_eq!(decoded, att);
        assert!(decoded.verify(&pubkey, &elf_hash));

        // 1. Modified binary -> fail closed
        let other_hash = sha256(b"tampered-httpd-elf");
        assert!(!decoded.verify(&pubkey, &other_hash));

        // 2. Modified caps -> signature invalid -> fail closed
        let mut forged = decoded.clone();
        forged.cap_bits |= 0x40;
        assert!(!forged.verify(&pubkey, &elf_hash));

        // 3. Wrong signer key -> fail closed
        let wrong_pub = ed25519_public_key(&[0x99u8; 32]);
        assert!(!decoded.verify(&wrong_pub, &elf_hash));
    }

    #[test]
    fn approval_receipt_verify_and_req_codec() {
        let seed = [0x11u8; 32];
        let pubkey = ed25519_public_key(&seed);
        let mut rec = ApprovalReceipt {
            version: RECEIPT_VERSION,
            req_id: 7,
            issued_unix_s: 1_798_600_123,
            scope: perm_scope::THIS_RUN,
            decision: perm_state::APPROVED,
            subject_dom_id: 24,
            subject_sha256: sha256(b"edit-bin"),
            cap_kind: perm_cap::FS_WRITE,
            target: String::from("/ext4/etc/net.conf"),
            signer_pubkey: pubkey,
            sig_ed25519: [0u8; 64],
        };
        let msg = rec.signing_message();
        rec.sig_ed25519 = ed25519_sign(&seed, &msg);
        assert!(rec.verify(&pubkey));

        let mut tampered = rec.clone();
        tampered.target = String::from("/ext4/etc/caps/evil.attest");
        assert!(!tampered.verify(&pubkey));

        let mut buf = [0u8; 256];
        let n = encode_perm_req(&mut buf, "/ext4/etc/net.conf", "Save config", &rec.subject_sha256)
            .expect("encode");
        let dec = decode_perm_req(&buf[..n]).expect("decode");
        assert_eq!(dec.target, "/ext4/etc/net.conf");
        assert_eq!(dec.reason, "Save config");
        assert_eq!(dec.binary_sha256, rec.subject_sha256);
    }

    #[test]
    fn attest_filename_sanitizes_traversal() {
        assert_eq!(attest_filename_for("/ext4/bin/httpd"), "httpd.attest");
        assert_eq!(attest_filename_for("httpd.elf"), "httpd.attest");
        assert_eq!(attest_filename_for(".."), "unnamed.attest");
        assert_eq!(attest_ext4_path("/ext4/bin/my-srv"), "/ext4/etc/caps/my-srv.attest");
    }
}
