//! TLS 1.3 key schedule and dual SHA-256 / SHA-384 handshake transcript helpers (RFC 8446 §7.1).

use alloc::vec::Vec;

use super::{
    Sha256, Sha384, TLS_AES_256_GCM_SHA384, hkdf_expand, hkdf_expand_sha384, hkdf_extract,
    hkdf_extract_sha384, hmac_sha256, hmac_sha384, sha256, sha384, zeroize_bytes,
};

fn build_hkdf_label(out_len: usize, label: &[u8], context: &[u8]) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);
    hkdf_label
}

/// Computes TLS 1.3 `HKDF-Expand-Label(secret, label, context, out.len())` with SHA-256 (RFC 8446 §7.1).
pub fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let hkdf_label = build_hkdf_label(out.len(), label, context);
    hkdf_expand(secret, &hkdf_label, out);
}

/// Computes TLS 1.3 `Derive-Secret(secret, label, transcript_hash)` with SHA-256 (RFC 8446 §7.1).
pub fn derive_secret(secret: &[u8; 32], label: &[u8], transcript_hash: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf_expand_label(secret, label, transcript_hash, &mut out);
    out
}

/// Computes TLS 1.3 `HKDF-Expand-Label(secret, label, context, out.len())` with SHA-384 (RFC 8446 §7.1).
pub fn hkdf_expand_label_sha384(secret: &[u8; 48], label: &[u8], context: &[u8], out: &mut [u8]) {
    let hkdf_label = build_hkdf_label(out.len(), label, context);
    hkdf_expand_sha384(secret, &hkdf_label, out);
}

/// Computes TLS 1.3 `Derive-Secret(secret, label, transcript_hash)` with SHA-384 (RFC 8446 §7.1).
pub fn derive_secret_sha384(
    secret: &[u8; 48],
    label: &[u8],
    transcript_hash: &[u8; 48],
) -> [u8; 48] {
    let mut out = [0u8; 48];
    hkdf_expand_label_sha384(secret, label, transcript_hash, &mut out);
    out
}

#[derive(Clone)]
pub(super) enum TlsSecret {
    Sha256([u8; 32]),
    Sha384([u8; 48]),
}

impl Drop for TlsSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl TlsSecret {
    pub(super) fn zeroize(&mut self) {
        match self {
            Self::Sha256(b) => zeroize_bytes(b),
            Self::Sha384(b) => zeroize_bytes(b),
        }
    }

    /// Advances an application traffic secret per RFC 8446 §7.2:
    /// `application_traffic_secret_N+1 = HKDF-Expand-Label(secret_N, "traffic upd", "", Hash.length)`.
    pub(super) fn next_traffic_secret(&self) -> Self {
        match self {
            Self::Sha256(s) => {
                let mut next = [0u8; 32];
                hkdf_expand_label(s, b"traffic upd", &[], &mut next);
                Self::Sha256(next)
            }
            Self::Sha384(s) => {
                let mut next = [0u8; 48];
                hkdf_expand_label_sha384(s, b"traffic upd", &[], &mut next);
                Self::Sha384(next)
            }
        }
    }
    pub(super) fn zeros(use_sha384: bool) -> Self {
        if use_sha384 {
            Self::Sha384([0u8; 48])
        } else {
            Self::Sha256([0u8; 32])
        }
    }

    pub(super) fn empty_hash(use_sha384: bool) -> Self {
        if use_sha384 {
            Self::Sha384(sha384(&[]))
        } else {
            Self::Sha256(sha256(&[]))
        }
    }

    pub(super) fn is_sha384(&self) -> bool {
        matches!(self, Self::Sha384(_))
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Sha256(_) => 32,
            Self::Sha384(_) => 48,
        }
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Sha256(b) => b,
            Self::Sha384(b) => b,
        }
    }

    pub(super) fn extract(use_sha384: bool, salt: &[u8], ikm: &[u8]) -> Self {
        if use_sha384 {
            Self::Sha384(hkdf_extract_sha384(salt, ikm))
        } else {
            Self::Sha256(hkdf_extract(salt, ikm))
        }
    }

    pub(super) fn expand_label(&self, label: &[u8], context: &[u8], out: &mut [u8]) {
        match self {
            Self::Sha256(s) => hkdf_expand_label(s, label, context, out),
            Self::Sha384(s) => hkdf_expand_label_sha384(s, label, context, out),
        }
    }

    pub(super) fn derive_secret(&self, label: &[u8], transcript_hash: &Self) -> Self {
        match (self, transcript_hash) {
            (Self::Sha256(s), Self::Sha256(h)) => Self::Sha256(derive_secret(s, label, h)),
            (Self::Sha384(s), Self::Sha384(h)) => Self::Sha384(derive_secret_sha384(s, label, h)),
            _ => unreachable!("mismatched TLS transcript hash algorithm"),
        }
    }

    pub(super) fn hmac(&self, data: &[u8]) -> Self {
        match self {
            Self::Sha256(k) => Self::Sha256(hmac_sha256(k, data)),
            Self::Sha384(k) => Self::Sha384(hmac_sha384(k, data)),
        }
    }
}

/// Dual-hash transcript that hashes with both SHA-256 and SHA-384 during
/// `ClientHello`/`ServerHello` until the negotiated cipher suite selects one.
#[derive(Clone)]
pub(super) enum Transcript {
    Dual(Sha256, Sha384),
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    pub(super) fn new_dual() -> Self {
        Self::Dual(Sha256::new(), Sha384::new())
    }

    #[cfg(test)]
    pub(super) fn new_for_cipher(cipher_suite: u16) -> Self {
        if cipher_suite == TLS_AES_256_GCM_SHA384 {
            Self::Sha384(Sha384::new())
        } else {
            Self::Sha256(Sha256::new())
        }
    }

    pub(super) fn update(&mut self, data: &[u8]) {
        match self {
            Self::Dual(h256, h384) => {
                h256.update(data);
                h384.update(data);
            }
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    pub(super) fn select_cipher(&mut self, cipher_suite: u16) {
        if let Self::Dual(h256, h384) = self {
            *self = if cipher_suite == TLS_AES_256_GCM_SHA384 {
                Self::Sha384(h384.clone())
            } else {
                Self::Sha256(h256.clone())
            };
        }
    }

    pub(super) fn current_hash(&self) -> TlsSecret {
        match self {
            Self::Sha256(h) => TlsSecret::Sha256(h.clone().finalize()),
            Self::Sha384(h) => TlsSecret::Sha384(h.clone().finalize()),
            Self::Dual(h256, _) => TlsSecret::Sha256(h256.clone().finalize()),
        }
    }
}
