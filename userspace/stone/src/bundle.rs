//! Deterministic, compact `#![no_std]` signed `.stone` package bundle format (`STN1` / `STM1`).
//!
//! Binary layout (all multi-byte integers little-endian):
//! - `0..4`:   Magic `b"STN1"`
//! - `4..8`:   `manifest_len: u32`
//! - `8..12`:  `payload_len: u32`
//! - `12`:     `abi_layer: u8` (`0 = native`, `1 = compat-l1`, `2 = compat-l2`)
//! - `13`:     `flags: u8` (`bit 0 = STONE_FLAG_MULTI_OBJECT`)
//! - `14..16`: `reserved: u16`
//! - `16..48`: `sha256_digest: [u8; 32]` (`SHA-256(manifest || payload)`)
//! - `48..80`: `publisher_pubkey: [u8; 32]` (Ed25519 public key)
//! - `80..144`: `signature: [u8; 64]` (Ed25519 over `b"cairn-stone-v1\0" || header_fields || sha256_digest`)
//! - `144..144+manifest_len`: UTF-8 `key=value\n` manifest
//! - `144+manifest_len..end`: raw ELF binary/data payload (when `flags & 1 == 0`) or `STM1` multi-object container

use alloc::string::String;
use alloc::vec::Vec;

use cairn_crypto::{Sha256, ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify};
use cairn_std::elf::CairnAbiLayer;

/// Fixed 4-byte magic identifying a version-1 Cairn `.stone` bundle.
pub const STONE_MAGIC: [u8; 4] = *b"STN1";

/// Fixed binary header size in bytes (`4 + 12 + 32 + 32 + 64 = 144`).
pub const STONE_HEADER_LEN: usize = 144;

/// Bundle header flag indicating the payload is a multi-object `STM1` container.
pub const STONE_FLAG_MULTI_OBJECT: u8 = 1 << 0;

/// Fixed 4-byte magic identifying a version-1 multi-object `.stone` payload container.
pub const STONE_MULTI_MAGIC: [u8; 4] = *b"STM1";

/// Fixed 4-byte magic identifying a detached `STM1` entry layout trailer stored inside `<pkg>-meta`.
pub const STONE_MULTI_LAYOUT_MAGIC: [u8; 4] = *b"SML1";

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

/// Package kind encoded in a `.stone` manifest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PackageKind {
    #[default]
    Bin,
    Sdk,
    Src,
}

impl PackageKind {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bin => "bin",
            Self::Sdk => "sdk",
            Self::Src => "src",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, &'static str> {
        match s {
            "" | "bin" => Ok(Self::Bin),
            "sdk" => Ok(Self::Sdk),
            "src" => Ok(Self::Src),
            _ => Err("unsupported package kind (expected bin, sdk, or src)"),
        }
    }
}

/// Per-entry payload kind inside a multi-object `STM1` container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MultiEntryKind {
    Bin = 0,
    Asset = 1,
    SdkFile = 2,
    SrcFile = 3,
}

impl MultiEntryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bin => "bin",
            Self::Asset => "asset",
            Self::SdkFile => "sdk",
            Self::SrcFile => "src",
        }
    }

    pub const fn from_u8(v: u8) -> Result<Self, &'static str> {
        match v {
            0 => Ok(Self::Bin),
            1 => Ok(Self::Asset),
            2 => Ok(Self::SdkFile),
            3 => Ok(Self::SrcFile),
            _ => Err("unknown STM1 entry kind"),
        }
    }
}

/// Owned entry used when encoding a multi-object `STM1` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedMultiEntry {
    pub kind: MultiEntryKind,
    pub name: String,
    pub tags: Vec<(String, String)>,
    pub data: Vec<u8>,
}

/// Borrowed entry parsed from a multi-object `STM1` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiEntry<'a> {
    pub kind: MultiEntryKind,
    pub name: &'a str,
    pub tags: Vec<(&'a str, &'a str)>,
    pub data: &'a [u8],
}

/// Metadata-only entry descriptor stored inside a detached `<pkg>-meta` `SML1` trailer so
/// `stone verify` can reconstruct and SHA-256-verify the exact signed `STM1` payload against
/// live installed store objects and `/ext4/sdk` files without duplicating payload data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiEntryLayout {
    pub kind: MultiEntryKind,
    pub name: String,
    pub tags_raw: String,
    pub data_len: u32,
    pub pad_byte: u8,
}

/// Validate a relative entry name/path inside an `STM1` container against traversal attacks.
pub fn is_safe_multi_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return false;
        }
    }
    true
}

/// Encode `entries` into a deterministic `STM1` multi-object payload container.
#[allow(dead_code)]
pub fn encode_multi_payload(entries: &[OwnedMultiEntry]) -> Result<Vec<u8>, &'static str> {
    let count = u32::try_from(entries.len()).map_err(|_| "STM1 entry count exceeds u32")?;
    let mut out = Vec::new();
    out.extend_from_slice(&STONE_MULTI_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());

    for e in entries {
        if !is_safe_multi_path(&e.name) {
            return Err("unsafe STM1 entry name/path");
        }
        let mut tags_str = String::new();
        for (k, v) in &e.tags {
            if k.is_empty()
                || k.contains('=')
                || k.contains('\n')
                || k.contains('\r')
                || k.contains('\0')
                || v.contains('\n')
                || v.contains('\r')
                || v.contains('\0')
            {
                return Err("invalid STM1 entry tag");
            }
            tags_str.push_str(k);
            tags_str.push('=');
            tags_str.push_str(v);
            tags_str.push('\n');
        }
        let name_len =
            u16::try_from(e.name.len()).map_err(|_| "STM1 entry name exceeds u16 length")?;
        let tags_len =
            u16::try_from(tags_str.len()).map_err(|_| "STM1 entry tags exceed u16 length")?;
        let data_len =
            u32::try_from(e.data.len()).map_err(|_| "STM1 entry data exceeds u32 length")?;

        out.push(e.kind as u8);
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&tags_len.to_le_bytes());
        out.push(0u8);
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(e.name.as_bytes());
        out.extend_from_slice(tags_str.as_bytes());
        out.extend_from_slice(&e.data);
    }
    Ok(out)
}

/// Parse an `STM1` multi-object payload container into borrowed entry slices.
pub fn parse_multi_payload(bytes: &[u8]) -> Result<Vec<MultiEntry<'_>>, &'static str> {
    if bytes.len() < 8 {
        return Err("STM1 payload truncated (shorter than 8-byte header)");
    }
    if bytes[0..4] != STONE_MULTI_MAGIC {
        return Err("invalid STM1 payload magic");
    }
    let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let mut pos = 8usize;
    let mut entries = Vec::with_capacity(count.min(4096));

    for _ in 0..count {
        let hdr_end = pos.checked_add(10).ok_or("STM1 header offset overflow")?;
        if hdr_end > bytes.len() {
            return Err("STM1 entry header truncated");
        }
        let kind = MultiEntryKind::from_u8(bytes[pos])?;
        let name_len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        let tags_len = u16::from_le_bytes([bytes[pos + 3], bytes[pos + 4]]) as usize;
        let data_len = u32::from_le_bytes([
            bytes[pos + 6],
            bytes[pos + 7],
            bytes[pos + 8],
            bytes[pos + 9],
        ]) as usize;
        pos = hdr_end;

        let name_end = pos.checked_add(name_len).ok_or("STM1 name offset overflow")?;
        let tags_end = name_end
            .checked_add(tags_len)
            .ok_or("STM1 tags offset overflow")?;
        let data_end = tags_end
            .checked_add(data_len)
            .ok_or("STM1 data offset overflow")?;
        if data_end > bytes.len() {
            return Err("STM1 entry payload truncated");
        }

        let name = core::str::from_utf8(&bytes[pos..name_end])
            .map_err(|_| "STM1 entry name is not valid UTF-8")?;
        if !is_safe_multi_path(name) {
            return Err("STM1 entry contains unsafe path");
        }
        let tags_raw = core::str::from_utf8(&bytes[name_end..tags_end])
            .map_err(|_| "STM1 entry tags are not valid UTF-8")?;
        let mut tags = Vec::new();
        for line in tags_raw.lines() {
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err("malformed STM1 entry tag line");
            };
            if k.is_empty() {
                return Err("empty key in STM1 entry tag");
            }
            tags.push((k, v));
        }

        entries.push(MultiEntry {
            kind,
            name,
            tags,
            data: &bytes[tags_end..data_end],
        });
        pos = data_end;
    }

    if pos != bytes.len() {
        return Err("STM1 payload has unexpected trailing bytes");
    }
    Ok(entries)
}

/// Extract a compact `SML1` entry layout trailer from a verified `STM1` multi-object payload.
///
/// Preserves the exact entry headers, names, raw tag bytes, and data lengths without copying
/// entry payload bytes.
pub fn extract_multi_layout(stm1_bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    if stm1_bytes.len() < 8 {
        return Err("STM1 payload truncated (shorter than 8-byte header)");
    }
    if stm1_bytes[0..4] != STONE_MULTI_MAGIC {
        return Err("invalid STM1 payload magic");
    }
    let count = u32::from_le_bytes([stm1_bytes[4], stm1_bytes[5], stm1_bytes[6], stm1_bytes[7]])
        as usize;
    let mut pos = 8usize;
    let mut out = Vec::new();
    out.extend_from_slice(&STONE_MULTI_LAYOUT_MAGIC);
    out.extend_from_slice(&stm1_bytes[4..8]);

    for _ in 0..count {
        let hdr_end = pos.checked_add(10).ok_or("STM1 header offset overflow")?;
        if hdr_end > stm1_bytes.len() {
            return Err("STM1 entry header truncated");
        }
        let _ = MultiEntryKind::from_u8(stm1_bytes[pos])?;
        let name_len = u16::from_le_bytes([stm1_bytes[pos + 1], stm1_bytes[pos + 2]]) as usize;
        let tags_len = u16::from_le_bytes([stm1_bytes[pos + 3], stm1_bytes[pos + 4]]) as usize;
        let data_len = u32::from_le_bytes([
            stm1_bytes[pos + 6],
            stm1_bytes[pos + 7],
            stm1_bytes[pos + 8],
            stm1_bytes[pos + 9],
        ]) as usize;

        let name_end = hdr_end
            .checked_add(name_len)
            .ok_or("STM1 name offset overflow")?;
        let tags_end = name_end
            .checked_add(tags_len)
            .ok_or("STM1 tags offset overflow")?;
        let data_end = tags_end
            .checked_add(data_len)
            .ok_or("STM1 data offset overflow")?;
        if data_end > stm1_bytes.len() {
            return Err("STM1 entry payload truncated");
        }

        let name = core::str::from_utf8(&stm1_bytes[hdr_end..name_end])
            .map_err(|_| "STM1 entry name is not valid UTF-8")?;
        if !is_safe_multi_path(name) {
            return Err("STM1 entry contains unsafe path");
        }
        let tags_raw = core::str::from_utf8(&stm1_bytes[name_end..tags_end])
            .map_err(|_| "STM1 entry tags are not valid UTF-8")?;
        for line in tags_raw.lines() {
            if line.is_empty() {
                continue;
            }
            let Some((k, _)) = line.split_once('=') else {
                return Err("malformed STM1 entry tag line");
            };
            if k.is_empty() {
                return Err("empty key in STM1 entry tag");
            }
        }

        out.extend_from_slice(&stm1_bytes[pos..tags_end]);
        pos = data_end;
    }

    if pos != stm1_bytes.len() {
        return Err("STM1 payload has unexpected trailing bytes");
    }
    Ok(out)
}

/// Parse an `SML1` entry layout trailer stored inside a detached `<pkg>-meta` receipt.
pub fn parse_multi_layout(bytes: &[u8]) -> Result<Vec<MultiEntryLayout>, &'static str> {
    if bytes.len() < 8 {
        return Err("SML1 layout truncated (shorter than 8-byte header)");
    }
    if bytes[0..4] != STONE_MULTI_LAYOUT_MAGIC {
        return Err("invalid SML1 layout magic");
    }
    let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if count > (bytes.len() - 8) / 10 {
        return Err("SML1 entry count exceeds layout size");
    }

    let mut pos = 8usize;
    let mut entries = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let hdr_end = pos.checked_add(10).ok_or("SML1 header offset overflow")?;
        if hdr_end > bytes.len() {
            return Err("SML1 entry header truncated");
        }
        let kind = MultiEntryKind::from_u8(bytes[pos])?;
        let name_len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        let tags_len = u16::from_le_bytes([bytes[pos + 3], bytes[pos + 4]]) as usize;
        let pad_byte = bytes[pos + 5];
        let data_len = u32::from_le_bytes([
            bytes[pos + 6],
            bytes[pos + 7],
            bytes[pos + 8],
            bytes[pos + 9],
        ]);
        pos = hdr_end;

        let name_end = pos
            .checked_add(name_len)
            .ok_or("SML1 name offset overflow")?;
        let tags_end = name_end
            .checked_add(tags_len)
            .ok_or("SML1 tags offset overflow")?;
        if tags_end > bytes.len() {
            return Err("SML1 entry metadata truncated");
        }

        let name = core::str::from_utf8(&bytes[pos..name_end])
            .map_err(|_| "SML1 entry name is not valid UTF-8")?;
        if !is_safe_multi_path(name) {
            return Err("SML1 entry contains unsafe path");
        }
        let tags_raw = core::str::from_utf8(&bytes[name_end..tags_end])
            .map_err(|_| "SML1 entry tags are not valid UTF-8")?;
        for line in tags_raw.lines() {
            if line.is_empty() {
                continue;
            }
            let Some((k, _)) = line.split_once('=') else {
                return Err("malformed SML1 entry tag line");
            };
            if k.is_empty() {
                return Err("empty key in SML1 entry tag");
            }
        }

        entries.push(MultiEntryLayout {
            kind,
            name: String::from(name),
            tags_raw: String::from(tags_raw),
            data_len,
            pad_byte,
        });
        pos = tags_end;
    }

    if pos != bytes.len() {
        return Err("SML1 layout has unexpected trailing bytes");
    }
    Ok(entries)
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
    pub kind: PackageKind,
    pub makedepends: Vec<String>,
    pub tags: Vec<(String, String)>,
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
        if self.kind != PackageKind::Bin {
            out.push_str("kind=");
            out.push_str(self.kind.as_str());
            out.push('\n');
        }
        if !self.makedepends.is_empty() {
            out.push_str("makedepends=");
            for (idx, dep) in self.makedepends.iter().enumerate() {
                if dep.is_empty()
                    || dep.contains('\n')
                    || dep.contains('\r')
                    || dep.contains('\0')
                    || dep.contains(',')
                    || dep.contains(char::is_whitespace)
                {
                    return Err("manifest makedepends contains invalid package name");
                }
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(dep);
            }
            out.push('\n');
        }
        for (k, v) in &self.tags {
            if k.is_empty()
                || k.contains('=')
                || k.contains('\n')
                || k.contains('\r')
                || k.contains('\0')
                || v.contains('\n')
                || v.contains('\r')
                || v.contains('\0')
            {
                return Err("manifest tag contains invalid key or control character");
            }
            out.push_str("tag=");
            out.push_str(k);
            out.push('=');
            out.push_str(v);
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
            kind: PackageKind::Bin,
            makedepends: Vec::new(),
            tags: Vec::new(),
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
                "kind" => manifest.kind = PackageKind::from_str(val)?,
                "makedepends" => {
                    manifest.makedepends.clear();
                    for part in val.split(',') {
                        let trimmed = part.trim();
                        if !trimmed.is_empty() {
                            manifest.makedepends.push(String::from(trimmed));
                        }
                    }
                }
                "tag" => {
                    let Some((tk, tv)) = val.split_once('=') else {
                        return Err("malformed manifest tag line (expected tag=key=val)");
                    };
                    if tk.is_empty() {
                        return Err("empty tag key in manifest");
                    }
                    manifest.tags.push((String::from(tk), String::from(tv)));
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
        let header_fields =
            encode_header_fields(manifest_len, payload_len, abi_layer, flags, reserved);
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

    /// Return `true` if this bundle uses the multi-object `STM1` payload container.
    #[inline]
    pub const fn is_multi_object(&self) -> bool {
        (self.flags & STONE_FLAG_MULTI_OBJECT) != 0
    }

    /// Parse multi-object `STM1` entries when `is_multi_object()` is true.
    pub fn parse_entries(&self) -> Result<Vec<MultiEntry<'a>>, &'static str> {
        if !self.is_multi_object() {
            return Err("bundle is not a multi-object STM1 bundle");
        }
        parse_multi_payload(self.payload)
    }

    /// Return the canonical ABI layer string for this bundle's header.
    #[inline]
    pub fn layer_str(&self) -> &'static str {
        abi_layer_name(self.abi_layer).unwrap_or("unknown")
    }

    /// Verify the SHA-256 content digest, Ed25519 signature, and `STM1` container structure.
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

        if self.is_multi_object() {
            let _ = parse_multi_payload(self.payload)?;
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

/// Parsed view of a detached signed multi-object bundle receipt (`<pkg>-meta`).
#[derive(Clone, Debug)]
pub struct StoneMetaReceipt {
    pub abi_layer: u8,
    pub sha256_digest: [u8; 32],
    pub publisher_pubkey: [u8; 32],
    pub manifest: StoneManifest,
    pub entries: Vec<MultiEntryLayout>,
}

impl StoneMetaReceipt {
    /// Parse a detached `<pkg>-meta` (`header || manifest || SML1`) receipt, verify its
    /// Ed25519 signature and publisher trust, and verify the signed `SHA-256(manifest || STM1)`
    /// digest against live installed entry bytes returned by `read_entry`.
    pub fn parse_and_verify_with<F, E>(
        bytes: &[u8],
        trusted_pubkeys: &[[u8; 32]],
        mut read_entry: F,
    ) -> Result<Self, &'static str>
    where
        F: FnMut(&StoneManifest, &MultiEntryLayout, bool) -> Result<Vec<u8>, E>,
    {
        if bytes.len() < STONE_HEADER_LEN {
            return Err("metadata receipt truncated");
        }
        if bytes[0..4] != STONE_MAGIC {
            return Err("invalid metadata receipt magic");
        }
        let manifest_len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let payload_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let abi_layer = bytes[12];
        let flags = bytes[13];
        let reserved = u16::from_le_bytes([bytes[14], bytes[15]]);
        let layer_name = abi_layer_name(abi_layer)?;

        if (flags & STONE_FLAG_MULTI_OBJECT) == 0 {
            return Err("metadata receipt is not a signed multi-object bundle");
        }

        let m_len = usize::try_from(manifest_len).map_err(|_| "manifest length overflow")?;
        let manifest_end = STONE_HEADER_LEN
            .checked_add(m_len)
            .ok_or("manifest offset overflow")?;
        if manifest_end > bytes.len() {
            return Err("metadata receipt manifest truncated");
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
        if manifest.kind == PackageKind::Src {
            return Err("source packages are not valid installed metadata receipts");
        }
        if !manifest.layer.is_empty() && manifest.layer != layer_name {
            return Err("manifest ABI layer disagrees with signed header");
        }

        let header_fields =
            encode_header_fields(manifest_len, payload_len, abi_layer, flags, reserved);
        let sig_msg = build_signing_message(&header_fields, &sha256_digest);
        if !ed25519_verify(&publisher_pubkey, &sig_msg, &signature) {
            return Err("invalid Ed25519 signature on metadata receipt");
        }
        if !trusted_pubkeys
            .iter()
            .any(|pk| ct_eq(pk, &publisher_pubkey))
        {
            return Err("publisher public key is not trusted");
        }

        let layout_bytes = &bytes[manifest_end..];
        if layout_bytes.is_empty() {
            return Err("metadata receipt missing SML1 entry layout for SHA-256 verification");
        }
        let entries = parse_multi_layout(layout_bytes)?;
        let entry_count =
            u32::try_from(entries.len()).map_err(|_| "STM1 layout entry count exceeds u32")?;

        let primary_bin_idx = entries
            .iter()
            .position(|e| e.kind == MultiEntryKind::Bin)
            .or_else(|| {
                entries
                    .iter()
                    .position(|e| e.name == manifest.entry || e.name == manifest.name)
            });

        let mut hasher = Sha256::new();
        hasher.update(manifest_raw.as_bytes());
        hasher.update(&STONE_MULTI_MAGIC);
        hasher.update(&entry_count.to_le_bytes());
        let mut reconstructed_payload_len: u64 = 8;

        for (idx, entry) in entries.iter().enumerate() {
            let is_primary_bin = primary_bin_idx == Some(idx);
            let data = read_entry(&manifest, entry, is_primary_bin)
                .map_err(|_| "failed to read installed content for SHA-256 verification")?;
            let expected_len =
                usize::try_from(entry.data_len).map_err(|_| "STM1 entry length overflow")?;
            if data.len() != expected_len {
                return Err("installed entry size mismatch against signed STM1 layout");
            }
            let name_len = u16::try_from(entry.name.len())
                .map_err(|_| "STM1 layout entry name exceeds u16")?;
            let tags_len = u16::try_from(entry.tags_raw.len())
                .map_err(|_| "STM1 layout entry tags exceed u16")?;

            let mut hdr = [0u8; 10];
            hdr[0] = entry.kind as u8;
            hdr[1..3].copy_from_slice(&name_len.to_le_bytes());
            hdr[3..5].copy_from_slice(&tags_len.to_le_bytes());
            hdr[5] = entry.pad_byte;
            hdr[6..10].copy_from_slice(&entry.data_len.to_le_bytes());

            hasher.update(&hdr);
            hasher.update(entry.name.as_bytes());
            hasher.update(entry.tags_raw.as_bytes());
            hasher.update(&data);

            let entry_wire_len = 10u64
                .checked_add(u64::from(name_len))
                .and_then(|n| n.checked_add(u64::from(tags_len)))
                .and_then(|n| n.checked_add(u64::from(entry.data_len)))
                .ok_or("STM1 reconstructed payload size overflow")?;
            reconstructed_payload_len = reconstructed_payload_len
                .checked_add(entry_wire_len)
                .ok_or("STM1 reconstructed payload size overflow")?;
        }

        if reconstructed_payload_len != u64::from(payload_len) {
            return Err("reconstructed STM1 payload length disagrees with signed header");
        }
        let computed = hasher.finalize();
        if !ct_eq(&computed, &sha256_digest) {
            return Err("SHA-256 digest mismatch (tampered manifest or installed content)");
        }

        Ok(Self {
            abi_layer,
            sha256_digest,
            publisher_pubkey,
            manifest,
            entries,
        })
    }

    #[inline]
    pub fn layer_str(&self) -> &'static str {
        abi_layer_name(self.abi_layer).unwrap_or("unknown")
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

fn build_signing_message(
    header_fields: &[u8; 12],
    sha256_digest: &[u8; 32],
) -> [u8; SIGNING_MSG_LEN] {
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn single_binary_manifest_encoding_is_backwards_compatible() {
        let manifest = StoneManifest {
            name: String::from("hello"),
            version: String::from("0.1.0"),
            arch: String::from("aarch64"),
            layer: String::from("native"),
            caps: String::from("stdio,store"),
            description: String::from("Hello app"),
            entry: String::from("hello"),
            depends: Vec::new(),
            kind: PackageKind::Bin,
            makedepends: Vec::new(),
            tags: Vec::new(),
        };
        let encoded = manifest.encode().unwrap();
        assert_eq!(
            encoded,
            "name=hello\nversion=0.1.0\narch=aarch64\nlayer=native\ncaps=stdio,store\ndescription=Hello app\nentry=hello\n"
        );
        let parsed = StoneManifest::parse(&encoded).unwrap();
        assert_eq!(parsed, manifest);
    }

    #[test]
    fn multi_object_bundle_pack_parse_verify_and_reject_tamper() {
        let seed = [0x33u8; 32];
        let pk = ed25519_public_key(&seed);

        let manifest = StoneManifest {
            name: String::from("doom"),
            version: String::from("1.10"),
            arch: String::from("aarch64"),
            layer: String::from("native"),
            caps: String::from("stdio,fs,store,gui,audio"),
            description: String::from("Official id Software DOOM (1993)"),
            entry: String::from("doom"),
            depends: Vec::new(),
            kind: PackageKind::Bin,
            makedepends: Vec::new(),
            tags: vec![
                (String::from("ui"), String::from("gui")),
                (String::from("label"), String::from("DOOM")),
                (
                    String::from("desc"),
                    String::from("Official id Software DOOM (1993)"),
                ),
                (String::from("icon"), String::from("doom")),
                (String::from("audio"), String::from("play")),
            ],
        };

        let entries = vec![
            OwnedMultiEntry {
                kind: MultiEntryKind::Bin,
                name: String::from("doom"),
                tags: Vec::new(),
                data: b"\x7fELF-doom".to_vec(),
            },
            OwnedMultiEntry {
                kind: MultiEntryKind::Asset,
                name: String::from("DOOM.wad"),
                tags: vec![(String::from("app"), String::from("doom"))],
                data: b"IWAD-data".to_vec(),
            },
        ];
        let payload = encode_multi_payload(&entries).unwrap();
        let raw = StoneBundle::pack(&manifest, 0, STONE_FLAG_MULTI_OBJECT, &payload, &seed).unwrap();

        let bundle = StoneBundle::parse(&raw).unwrap();
        assert!(bundle.is_multi_object());
        bundle.verify(&[pk]).unwrap();
        assert_eq!(bundle.manifest.tags.len(), 5);

        let parsed_entries = bundle.parse_entries().unwrap();
        assert_eq!(parsed_entries.len(), 2);
        assert_eq!(parsed_entries[0].kind, MultiEntryKind::Bin);
        assert_eq!(parsed_entries[0].name, "doom");
        assert_eq!(parsed_entries[1].kind, MultiEntryKind::Asset);
        assert_eq!(parsed_entries[1].name, "DOOM.wad");
        assert_eq!(parsed_entries[1].tags, vec![("app", "doom")]);

        // Detached metadata receipt with SML1 layout verifies manifest + every entry's SHA-256.
        let prefix_len = STONE_HEADER_LEN + bundle.manifest_len as usize;
        let layout = extract_multi_layout(bundle.payload).unwrap();
        let mut meta_bytes = Vec::with_capacity(prefix_len + layout.len());
        meta_bytes.extend_from_slice(&raw[..prefix_len]);
        meta_bytes.extend_from_slice(&layout);

        let receipt = StoneMetaReceipt::parse_and_verify_with(
            &meta_bytes,
            &[pk],
            |_manifest, entry, _is_primary| match entry.name.as_str() {
                "doom" => Ok::<Vec<u8>, ()>(b"\x7fELF-doom".to_vec()),
                "DOOM.wad" => Ok(b"IWAD-data".to_vec()),
                _ => Err(()),
            },
        )
        .unwrap();
        assert_eq!(receipt.manifest.name, "doom");
        assert_eq!(receipt.entries.len(), 2);

        // Missing SML1 layout trailer must be rejected (cannot skip content hash verification).
        assert!(
            StoneMetaReceipt::parse_and_verify_with(
                &raw[..prefix_len],
                &[pk],
                |_, _, _| Ok::<Vec<u8>, ()>(Vec::new()),
            )
            .is_err()
        );

        // Same-length tamper inside manifest_raw must be rejected by SHA-256 verification.
        let mut tampered_manifest = meta_bytes.clone();
        let desc_pos = tampered_manifest
            .windows(4)
            .position(|w| w == b"DOOM")
            .unwrap();
        tampered_manifest[desc_pos..desc_pos + 4].copy_from_slice(b"HACK");
        assert!(
            StoneMetaReceipt::parse_and_verify_with(
                &tampered_manifest,
                &[pk],
                |_manifest, entry, _is_primary| match entry.name.as_str() {
                    "doom" => Ok::<Vec<u8>, ()>(b"\x7fELF-doom".to_vec()),
                    "DOOM.wad" => Ok(b"IWAD-data".to_vec()),
                    _ => Err(()),
                },
            )
            .is_err()
        );

        // Tampered asset data must be rejected.
        assert!(
            StoneMetaReceipt::parse_and_verify_with(
                &meta_bytes,
                &[pk],
                |_manifest, entry, _is_primary| match entry.name.as_str() {
                    "doom" => Ok::<Vec<u8>, ()>(b"\x7fELF-doom".to_vec()),
                    "DOOM.wad" => Ok(b"IWAD-evil".to_vec()),
                    _ => Err(()),
                },
            )
            .is_err()
        );

        // Single-object receipt (without STONE_FLAG_MULTI_OBJECT) must be rejected.
        let single_raw = StoneBundle::pack(&manifest, 0, 0, b"\x7fELF-single", &seed).unwrap();
        let single_prefix = STONE_HEADER_LEN + StoneBundle::parse(&single_raw).unwrap().manifest_len as usize;
        assert!(
            StoneMetaReceipt::parse_and_verify_with(
                &single_raw[..single_prefix],
                &[pk],
                |_, _, _| Ok::<Vec<u8>, ()>(Vec::new()),
            )
            .is_err()
        );

        // Unsafe paths are rejected.
        assert!(!is_safe_multi_path("../etc/passwd"));
        assert!(!is_safe_multi_path("/abs"));
        assert!(!is_safe_multi_path("a\\b"));
        assert!(is_safe_multi_path("cairn-libc/include/sys/stat.h"));
    }
}
