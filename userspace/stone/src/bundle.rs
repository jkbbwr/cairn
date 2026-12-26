//! Deterministic, compact `#![no_std]` signed `.stone` package bundle format.
//!
//! Binary layout (all multi-byte integers little-endian):
//! - `0..4`:   Magic `b"STN1"`
//! - `4..8`:   `manifest_len: u32`
//! - `8..12`:  `payload_len: u32`
//! - `12`:     `abi_layer: u8` (`0 = native`, `1 = compat-l1`, `2 = compat-l2`)
//! - `13`:     `flags: u8`
//! - `14..16`: `reserved: u16`
//! - `16..48`: `sha256_digest: [u8; 32]` (`SHA-256(manifest || payload)`)
//! - `48..80`: `publisher_pubkey: [u8; 32]` (Ed25519 public key)
//! - `80..144`: `signature: [u8; 64]` (Ed25519 over `b"cairn-stone-v1\0" || header_fields || sha256_digest`)
//! - `144..144+manifest_len`: UTF-8 `key=value\n` manifest
//! - `144+manifest_len..end`: raw ELF binary or data payload

use alloc::string::String;
use alloc::vec::Vec;

use cairn_crypto::{Sha256, ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify};
use cairn_std::elf::CairnAbiLayer;

/// Fixed 4-byte magic identifying a version-1 Cairn `.stone` bundle.
pub const STONE_MAGIC: [u8; 4] = *b"STN1";

/// Fixed binary header size in bytes (`4 + 12 + 32 + 32 + 64 = 144`).
pub const STONE_HEADER_LEN: usize = 144;

/// Domain-separation prefix for Ed25519 bundle signatures.
pub const STONE_SIG_DOMAIN: &[u8; 15] = b"cairn-stone-v1\0";

/// Length of the fixed signing transcript (`15 + 12 + 32 = 59` bytes).
const SIGNING_MSG_LEN: usize = 15 + 12 + 32;

/// Convert [`CairnAbiLayer`] to the on-wire `abi_layer` byte.
#[inline]
pub const fn abi_layer_to_u8(layer: CairnAbiLayer) -> u8 {
    match layer {
        CairnAbiLayer::Native => 0,
        CairnAbiLayer::CompatL1 => 1,
        CairnAbiLayer::CompatL2 => 2,
    }
}

/// Map an on-wire `abi_layer` byte to its canonical string label.
#[inline]
pub const fn abi_layer_name(code: u8) -> Result<&'static str, &'static str> {
    match code {
        0 => Ok("native"),
        1 => Ok("compat-l1"),
        2 => Ok("compat-l2"),
        _ => Err("unknown ABI layer in bundle header"),
    }
}

/// Parsed UTF-8 `key=value\n` package manifest embedded inside a `.stone` bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoneManifest {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub layer: String,
    pub caps: String,
    pub description: String,
    pub entry: String,
    pub depends: Vec<String>,
}

impl StoneManifest {
    /// Validate and serialize manifest fields in deterministic `key=value\n` order.
    pub fn encode(&self) -> Result<String, &'static str> {
        if self.name.is_empty() || self.version.is_empty() {
            return Err("manifest requires non-empty name and version");
        }
        let fields = [
            ("name", self.name.as_str()),
            ("version", self.version.as_str()),
            ("arch", self.arch.as_str()),
            ("layer", self.layer.as_str()),
            ("caps", self.caps.as_str()),
            ("description", self.description.as_str()),
            ("entry", self.entry.as_str()),
        ];
        let mut out = String::with_capacity(192);
        for (k, v) in fields {
            if v.contains('\n') || v.contains('\r') || v.contains('\0') {
                return Err("manifest value contains invalid control character");
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v);
            out.push('\n');
        }
        if !self.depends.is_empty() {
            out.push_str("depends=");
            for (idx, dep) in self.depends.iter().enumerate() {
                if dep.is_empty()
                    || dep.contains('\n')
                    || dep.contains('\r')
                    || dep.contains('\0')
                    || dep.contains(',')
                    || dep.contains(char::is_whitespace)
                {
                    return Err("manifest depends contains invalid package name");
                }
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(dep);
            }
            out.push('\n');
        }
        Ok(out)
    }

    /// Parse UTF-8 `key=value\n` manifest text.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut manifest = Self {
            name: String::new(),
            version: String::new(),
            arch: String::new(),
            layer: String::new(),
            caps: String::new(),
            description: String::new(),
            entry: String::new(),
            depends: Vec::new(),
        };

        for line in raw.lines() {
            if line.is_empty() {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                return Err("malformed manifest line (expected key=value)");
            };
            match key {
                "name" => manifest.name = String::from(val),
                "version" => manifest.version = String::from(val),
                "arch" => manifest.arch = String::from(val),
                "layer" => manifest.layer = String::from(val),
                "caps" => manifest.caps = String::from(val),
                "description" => manifest.description = String::from(val),
                "entry" => manifest.entry = String::from(val),
                "depends" => {
                    manifest.depends.clear();
                    for part in val.split(',') {
                        let trimmed = part.trim();
                        if !trimmed.is_empty() {
                            manifest.depends.push(String::from(trimmed));
                        }
                    }
                }
                _ => {}
            }
        }

        if manifest.name.is_empty() || manifest.version.is_empty() {
            return Err("manifest missing required name or version");
        }

        Ok(manifest)
    }
}

/// Parsed view of a signed `.stone` package bundle.
#[derive(Clone, Debug)]
pub struct StoneBundle<'a> {
    pub manifest_len: u32,
    pub payload_len: u32,
    pub abi_layer: u8,
    pub flags: u8,
    pub reserved: u16,
    pub sha256_digest: [u8; 32],
    pub publisher_pubkey: [u8; 32],
    pub signature: [u8; 64],
    pub manifest_raw: &'a str,
    pub manifest: StoneManifest,
    pub payload: &'a [u8],
}

impl<'a> StoneBundle<'a> {
    /// Pack and Ed25519-sign a `.stone` bundle from `manifest`, `abi_layer`, `flags`,
    /// `payload`, and a 32-byte Ed25519 private `signing_seed`.
    pub fn pack(
        manifest: &StoneManifest,
        abi_layer: u8,
        flags: u8,
        payload: &[u8],
        signing_seed: &[u8; 32],
    ) -> Result<Vec<u8>, &'static str> {
        let _ = abi_layer_name(abi_layer)?;
        let manifest_text = manifest.encode()?;
        let manifest_bytes = manifest_text.as_bytes();

        let manifest_len =
            u32::try_from(manifest_bytes.len()).map_err(|_| "manifest exceeds u32 length")?;
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| "payload exceeds u32 length")?;
        let reserved: u16 = 0;

        let sha256_digest = compute_content_digest(manifest_bytes, payload);
        let header_fields = encode_header_fields(manifest_len, payload_len, abi_layer, flags, reserved);
        let sig_msg = build_signing_message(&header_fields, &sha256_digest);

        let publisher_pubkey = ed25519_public_key(signing_seed);
        let signature = ed25519_sign(signing_seed, &sig_msg);

        let total_len = STONE_HEADER_LEN
            .checked_add(manifest_bytes.len())
            .and_then(|n| n.checked_add(payload.len()))
            .ok_or("bundle size overflow")?;

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&STONE_MAGIC);
        out.extend_from_slice(&header_fields);
        out.extend_from_slice(&sha256_digest);
        out.extend_from_slice(&publisher_pubkey);
        out.extend_from_slice(&signature);
        out.extend_from_slice(manifest_bytes);
        out.extend_from_slice(payload);
        Ok(out)
    }

    /// Parse a `.stone` bundle from raw bytes, validating magic, lengths, ABI layer, and UTF-8 manifest.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, &'static str> {
        if bytes.len() < STONE_HEADER_LEN {
            return Err("bundle truncated (shorter than 144-byte header)");
        }
        if bytes[0..4] != STONE_MAGIC {
            return Err("invalid bundle magic (expected STN1)");
        }

        let manifest_len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let payload_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let abi_layer = bytes[12];
        let flags = bytes[13];
        let reserved = u16::from_le_bytes([bytes[14], bytes[15]]);
        let _ = abi_layer_name(abi_layer)?;

        let m_len = usize::try_from(manifest_len).map_err(|_| "manifest length overflow")?;
        let p_len = usize::try_from(payload_len).map_err(|_| "payload length overflow")?;
        let manifest_end = STONE_HEADER_LEN
            .checked_add(m_len)
            .ok_or("manifest offset overflow")?;
        let expected_total = manifest_end
            .checked_add(p_len)
            .ok_or("payload offset overflow")?;
        if bytes.len() != expected_total {
            return Err("bundle length mismatch (truncated or trailing bytes)");
        }

        let mut sha256_digest = [0u8; 32];
        sha256_digest.copy_from_slice(&bytes[16..48]);

        let mut publisher_pubkey = [0u8; 32];
        publisher_pubkey.copy_from_slice(&bytes[48..80]);

        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[80..144]);

        let manifest_raw = core::str::from_utf8(&bytes[STONE_HEADER_LEN..manifest_end])
            .map_err(|_| "manifest is not valid UTF-8")?;
        let manifest = StoneManifest::parse(manifest_raw)?;
        let payload = &bytes[manifest_end..expected_total];

        Ok(Self {
            manifest_len,
            payload_len,
            abi_layer,
            flags,
            reserved,
            sha256_digest,
            publisher_pubkey,
            signature,
            manifest_raw,
            manifest,
            payload,
        })
    }

    /// Return the canonical ABI layer string for this bundle's header.
    #[inline]
    pub fn layer_str(&self) -> &'static str {
        abi_layer_name(self.abi_layer).unwrap_or("unknown")
    }

    /// Verify the SHA-256 content digest and Ed25519 signature without checking trust policy.
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        let computed = compute_content_digest(self.manifest_raw.as_bytes(), self.payload);
        if !ct_eq(&computed, &self.sha256_digest) {
            return Err("SHA-256 digest mismatch (corrupted manifest or payload)");
        }

        let header_fields = encode_header_fields(
            self.manifest_len,
            self.payload_len,
            self.abi_layer,
            self.flags,
            self.reserved,
        );
        let sig_msg = build_signing_message(&header_fields, &self.sha256_digest);
        if !ed25519_verify(&self.publisher_pubkey, &sig_msg, &self.signature) {
            return Err("invalid Ed25519 signature");
        }

        if !self.manifest.layer.is_empty() && self.manifest.layer != self.layer_str() {
            return Err("manifest ABI layer disagrees with signed header");
        }

        Ok(())
    }

    /// Verify SHA-256 digest, Ed25519 signature, and that `publisher_pubkey` is in `trusted_pubkeys`.
    pub fn verify(&self, trusted_pubkeys: &[[u8; 32]]) -> Result<(), &'static str> {
        self.verify_integrity()?;
        if !trusted_pubkeys
            .iter()
            .any(|pk| ct_eq(pk, &self.publisher_pubkey))
        {
            return Err("publisher public key is not trusted");
        }
        Ok(())
    }
}

fn compute_content_digest(manifest: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(manifest);
    hasher.update(payload);
    hasher.finalize()
}

fn encode_header_fields(
    manifest_len: u32,
    payload_len: u32,
    abi_layer: u8,
    flags: u8,
    reserved: u16,
) -> [u8; 12] {
    let mut fields = [0u8; 12];
    fields[0..4].copy_from_slice(&manifest_len.to_le_bytes());
    fields[4..8].copy_from_slice(&payload_len.to_le_bytes());
    fields[8] = abi_layer;
    fields[9] = flags;
    fields[10..12].copy_from_slice(&reserved.to_le_bytes());
    fields
}

fn build_signing_message(header_fields: &[u8; 12], sha256_digest: &[u8; 32]) -> [u8; SIGNING_MSG_LEN] {
    let mut msg = [0u8; SIGNING_MSG_LEN];
    msg[0..15].copy_from_slice(STONE_SIG_DOMAIN);
    msg[15..27].copy_from_slice(header_fields);
    msg[27..59].copy_from_slice(sha256_digest);
    msg
}

/// Encode `bytes` as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decode a 64-character hexadecimal string into a 32-byte array.
pub fn hex_decode_32(hex: &str) -> Result<[u8; 32], &'static str> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err("expected 64 hexadecimal characters (32 bytes)");
    }
    let mut out = [0u8; 32];
    for (i, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = match chunk[0] {
            b'0'..=b'9' => chunk[0] - b'0',
            b'a'..=b'f' => chunk[0] - b'a' + 10,
            b'A'..=b'F' => chunk[0] - b'A' + 10,
            _ => return Err("invalid hexadecimal character"),
        };
        let lo = match chunk[1] {
            b'0'..=b'9' => chunk[1] - b'0',
            b'a'..=b'f' => chunk[1] - b'a' + 10,
            b'A'..=b'F' => chunk[1] - b'A' + 10,
            _ => return Err("invalid hexadecimal character"),
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Shorten a string to at most `max_bytes` bytes on a valid UTF-8 boundary for table columns.
pub fn short_hex(hex: &str, max_bytes: usize) -> &str {
    if hex.len() <= max_bytes {
        return hex;
    }
    let mut end = max_bytes;
    while end > 0 && !hex.is_char_boundary(end) {
        end -= 1;
    }
    &hex[..end]
}
