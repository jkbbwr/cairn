//! Host-side Cairn OS `stone` CLI for Ed25519 key generation and `.stone` (`STN1`) signed
//! package bundle packing, inspection, and verification.
//!
//! Produces 100% byte-for-byte compatible `STN1` signed bundles matching Cairn's in-OS
//! `userspace/stone/src/bundle.rs` format so bundles packed on the host are directly accepted
//! by Cairn's in-OS `stone add` and `stone verify`.

mod index;

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cairn_crypto::{Sha256, ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify};
use index::{IndexArgs, run_index, run_index_verify};

/// Fixed 4-byte magic identifying a version-1 Cairn `.stone` bundle.
pub const STONE_MAGIC: [u8; 4] = *b"STN1";

/// Fixed binary header size in bytes (`4 + 12 + 32 + 32 + 64 = 144`).
pub const STONE_HEADER_LEN: usize = 144;

/// Domain-separation prefix for Ed25519 bundle signatures.
pub const STONE_SIG_DOMAIN: &[u8; 15] = b"cairn-stone-v1\0";

/// Length of the fixed signing transcript (`15 + 12 + 32 = 59` bytes).
const SIGNING_MSG_LEN: usize = 15 + 12 + 32;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;
const CAIRN_ABI_TAG_PREFIX: &[u8; 10] = b"CAIRN_ABI\0";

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

/// Map a canonical ABI layer label to its on-wire byte.
#[inline]
pub fn abi_layer_from_str(name: &str) -> Result<u8, String> {
    match name {
        "native" => Ok(0),
        "compat-l1" => Ok(1),
        "compat-l2" => Ok(2),
        other => Err(format!(
            "unsupported ABI layer '{other}' (expected native, compat-l1, or compat-l2)"
        )),
    }
}

/// Inspect an ELF64 image's read-only `PT_LOAD` segments for an embedded `.rodata.cairn.abi`
/// tag (`CAIRN_ABI\0N0` / `CAIRN_ABI\0L1` / `CAIRN_ABI\0L2`). Defaults to `0` (`native`).
pub fn detect_elf_abi_layer(bytes: &[u8]) -> u8 {
    if bytes.len() < 64
        || bytes[0..4] != ELF_MAGIC
        || bytes[4] != ELFCLASS64
        || bytes[5] != ELFDATA2LSB
    {
        return 0;
    }
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    if phentsize < 56 {
        return 0;
    }

    for i in 0..phnum {
        let Some(off) = phoff.checked_add(i.saturating_mul(phentsize)) else {
            break;
        };
        let Some(end) = off.checked_add(56) else {
            break;
        };
        if end > bytes.len() {
            break;
        }
        let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let p_flags = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap());
        if p_type != PT_LOAD || (p_flags & (PF_W | PF_X)) != 0 {
            continue;
        }
        let p_offset = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap()) as usize;
        let p_filesz = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().unwrap()) as usize;
        let Some(seg_end) = p_offset.checked_add(p_filesz) else {
            continue;
        };
        if seg_end > bytes.len() {
            continue;
        }
        let data = &bytes[p_offset..seg_end];
        if data.len() < 12 {
            continue;
        }
        for pos in 0..=(data.len() - 12) {
            if &data[pos..pos + 10] == CAIRN_ABI_TAG_PREFIX {
                return match &data[pos + 10..pos + 12] {
                    b"L1" => 1,
                    b"L2" => 2,
                    _ => 0,
                };
            }
        }
    }
    0
}

/// Detect target architecture from ELF64 `e_machine` header if present.
pub fn detect_elf_arch(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 20
        || bytes[0..4] != ELF_MAGIC
        || bytes[4] != ELFCLASS64
        || bytes[5] != ELFDATA2LSB
    {
        return None;
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    match e_machine {
        183 => Some("aarch64"),
        62 => Some("x86_64"),
        243 => Some("riscv64"),
        _ => None,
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
    pub depends: String,
}

impl StoneManifest {
    /// Validate and serialize manifest fields in canonical `userspace/stone/src/bundle.rs` order.
    pub fn encode(&self) -> Result<String, &'static str> {
        if self.name.is_empty() || self.version.is_empty() {
            return Err("manifest requires non-empty name and version");
        }
        let mut fields = vec![
            ("name", self.name.as_str()),
            ("version", self.version.as_str()),
            ("arch", self.arch.as_str()),
            ("layer", self.layer.as_str()),
            ("caps", self.caps.as_str()),
            ("description", self.description.as_str()),
            ("entry", self.entry.as_str()),
        ];
        if !self.depends.is_empty() {
            fields.push(("depends", self.depends.as_str()));
        }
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
            depends: String::new(),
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
                "depends" => manifest.depends = String::from(val),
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
    /// Pack and Ed25519-sign a `.stone` bundle matching `userspace/stone/src/bundle.rs` byte-for-byte.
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

    /// Return the canonical ABI layer string for this bundle's header.
    #[inline]
    pub fn layer_str(&self) -> &'static str {
        abi_layer_name(self.abi_layer).unwrap_or("unknown")
    }

    /// Verify SHA-256 content digest, Ed25519 signature, and manifest/header ABI layer agreement.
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

    /// Verify integrity and optionally check that `publisher_pubkey` matches `expected_pubkey`.
    pub fn verify(&self, expected_pubkey: Option<&[u8; 32]>) -> Result<(), &'static str> {
        self.verify_integrity()?;
        if let Some(pk) = expected_pubkey
            && !ct_eq(pk, &self.publisher_pubkey)
        {
            return Err("publisher public key does not match --pubkey");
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

/// Decode a 64-character hex string (ignoring surrounding whitespace) into 32 raw bytes.
pub fn hex_decode_32(input: &str) -> Result<[u8; 32], String> {
    let s = input.trim();
    if s.len() != 64 {
        return Err(format!("expected 64 hex characters (32 bytes), got {}", s.len()));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex character '{}'", b as char)),
    }
}

/// Read 32 cryptographically strong random bytes from the host OS (`/dev/urandom`).
pub fn os_random_32() -> Result<[u8; 32], String> {
    let mut buf = [0u8; 32];
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("failed to read OS randomness: {e}"))?;
    if buf == [0u8; 32] {
        return Err(String::from("OS RNG returned all-zero key material"));
    }
    Ok(buf)
}

/// Load a 32-byte key (signing seed or public key) from either a file path containing hex
/// or a direct 64-character hex string.
pub fn load_key_32(file_or_hex: &str, label: &str) -> Result<[u8; 32], String> {
    let path = Path::new(file_or_hex);
    if path.is_file() {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {label} file '{}': {e}", path.display()))?;
        return hex_decode_32(&text)
            .map_err(|e| format!("invalid {label} in '{}': {e}", path.display()));
    }
    hex_decode_32(file_or_hex).map_err(|e| {
        format!("'{file_or_hex}' is neither an existing file nor a valid 64-char hex {label}: {e}")
    })
}

/// Execute `stone keygen <name> [--out-dir <dir>]` and return `(sk_path, pk_path, pubkey_hex)`.
pub fn run_keygen(name: &str, out_dir: &Path) -> Result<(PathBuf, PathBuf, String), String> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(format!("invalid key name '{name}'"));
    }
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create output directory '{}': {e}", out_dir.display()))?;

    let seed = os_random_32()?;
    let pubkey = ed25519_public_key(&seed);
    let sk_hex = hex_encode(&seed);
    let pk_hex = hex_encode(&pubkey);

    let sk_path = out_dir.join(format!("{name}.sk"));
    let pk_path = out_dir.join(format!("{name}.pk"));

    fs::write(&sk_path, format!("{sk_hex}\n"))
        .map_err(|e| format!("failed to write '{}': {e}", sk_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o600));
    }

    fs::write(&pk_path, format!("{pk_hex}\n"))
        .map_err(|e| format!("failed to write '{}': {e}", pk_path.display()))?;

    Ok((sk_path, pk_path, pk_hex))
}

#[derive(Clone, Debug)]
pub struct PackArgs {
    pub elf_path: PathBuf,
    pub name: String,
    pub version: String,
    pub key: String,
    pub out_path: PathBuf,
    pub arch: Option<String>,
    pub desc: String,
    pub depends: String,
    pub caps: String,
    pub entry: Option<String>,
    pub layer: Option<String>,
}

/// Execute `stone pack` and return a summary line for display.
pub fn run_pack(args: &PackArgs) -> Result<String, String> {
    let payload = fs::read(&args.elf_path)
        .map_err(|e| format!("failed to read payload '{}': {e}", args.elf_path.display()))?;
    let seed = load_key_32(&args.key, "signing key")?;

    let arch = match args.arch.as_deref() {
        Some(a @ ("aarch64" | "x86_64" | "riscv64")) => String::from(a),
        Some(other) => {
            return Err(format!(
                "unsupported --arch '{other}' (expected aarch64, x86_64, or riscv64)"
            ));
        }
        None => String::from(detect_elf_arch(&payload).unwrap_or("aarch64")),
    };

    let abi_layer = match args.layer.as_deref() {
        Some(l) => abi_layer_from_str(l)?,
        None => detect_elf_abi_layer(&payload),
    };
    let layer_str = abi_layer_name(abi_layer).map_err(String::from)?;

    let entry = args
        .entry
        .clone()
        .unwrap_or_else(|| args.name.clone());

    let manifest = StoneManifest {
        name: args.name.clone(),
        version: args.version.clone(),
        arch: arch.clone(),
        layer: String::from(layer_str),
        caps: args.caps.clone(),
        description: args.desc.clone(),
        entry,
        depends: args.depends.clone(),
    };

    let bundle_bytes = StoneBundle::pack(&manifest, abi_layer, 0, &payload, &seed)
        .map_err(|e| format!("failed to pack bundle: {e}"))?;
    let parsed = StoneBundle::parse(&bundle_bytes)
        .map_err(|e| format!("internal error validating packed bundle: {e}"))?;
    parsed
        .verify_integrity()
        .map_err(|e| format!("internal error verifying packed bundle: {e}"))?;

    if let Some(parent) = args.out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create output directory '{}': {e}", parent.display()))?;
    }
    fs::write(&args.out_path, &bundle_bytes)
        .map_err(|e| format!("failed to write '{}': {e}", args.out_path.display()))?;

    Ok(format!(
        "packed {} v{} ({arch}, {layer_str}) -> {} ({} bytes, payload {} bytes)\n  sha256: {}\n  pubkey: {}",
        manifest.name,
        manifest.version,
        args.out_path.display(),
        bundle_bytes.len(),
        payload.len(),
        hex_encode(&parsed.sha256_digest),
        hex_encode(&parsed.publisher_pubkey),
    ))
}

/// Format detailed human-readable inspection output for a `.stone` file.
pub fn run_inspect(path: &Path) -> Result<String, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let bundle = StoneBundle::parse(&raw)
        .map_err(|e| format!("failed to parse '{}': {e}", path.display()))?;

    let status = match bundle.verify_integrity() {
        Ok(()) => String::from("VALID"),
        Err(e) => format!("INVALID ({e})"),
    };

    let mut out = String::new();
    out.push_str(&format!("File:        {}\n", path.display()));
    out.push_str(&format!("Format:      STN1 (header {} bytes)\n", STONE_HEADER_LEN));
    out.push_str(&format!("Name:        {}\n", bundle.manifest.name));
    out.push_str(&format!("Version:     {}\n", bundle.manifest.version));
    out.push_str(&format!(
        "Arch:        {}\n",
        if bundle.manifest.arch.is_empty() { "-" } else { &bundle.manifest.arch }
    ));
    out.push_str(&format!("ABI Layer:   {}\n", bundle.layer_str()));
    out.push_str(&format!(
        "Entry:       {}\n",
        if bundle.manifest.entry.is_empty() { "-" } else { &bundle.manifest.entry }
    ));
    out.push_str(&format!(
        "Caps:        {}\n",
        if bundle.manifest.caps.is_empty() { "-" } else { &bundle.manifest.caps }
    ));
    if !bundle.manifest.depends.is_empty() {
        out.push_str(&format!("Depends:     {}\n", bundle.manifest.depends));
    }
    if !bundle.manifest.description.is_empty() {
        out.push_str(&format!("Description: {}\n", bundle.manifest.description));
    }
    out.push_str(&format!("Manifest:    {} bytes\n", bundle.manifest_len));
    out.push_str(&format!("Payload:     {} bytes\n", bundle.payload_len));
    out.push_str(&format!("SHA-256:     {}\n", hex_encode(&bundle.sha256_digest)));
    out.push_str(&format!("Pubkey:      {}\n", hex_encode(&bundle.publisher_pubkey)));
    out.push_str(&format!("Signature:   {}\n", hex_encode(&bundle.signature)));
    out.push_str(&format!("Integrity:   {status}\n"));
    Ok(out)
}

/// Verify a `.stone` file's magic, SHA-256 digest, Ed25519 signature, and optional `--pubkey`.
pub fn run_verify(path: &Path, pubkey_arg: Option<&str>) -> Result<String, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let bundle = StoneBundle::parse(&raw)
        .map_err(|e| format!("verification failed for '{}': {e}", path.display()))?;
    let expected_pk = match pubkey_arg {
        Some(arg) => Some(load_key_32(arg, "public key")?),
        None => None,
    };
    bundle
        .verify(expected_pk.as_ref())
        .map_err(|e| format!("verification failed for '{}': {e}", path.display()))?;

    Ok(format!(
        "OK: {} v{} ({}, {}) verified (sha256={}, pubkey={})",
        bundle.manifest.name,
        bundle.manifest.version,
        bundle.manifest.arch,
        bundle.layer_str(),
        hex_encode(&bundle.sha256_digest),
        hex_encode(&bundle.publisher_pubkey),
    ))
}

fn print_usage() {
    eprintln!(
        "\
Cairn OS host-side .stone package CLI (STN1)

Usage:
  stone keygen <name> [--out-dir <dir>]
  stone pack <elf_path> --name <pkg> --version <ver> --key <sk_file_or_hex> --out <out.stone>
             [--arch aarch64|x86_64|riscv64] [--desc \"...\"] [--depends a,b]
             [--caps \"stdio,store\"] [--entry <name>] [--layer native|compat-l1|compat-l2]
  stone inspect <file.stone>
  stone verify <file.stone> [--pubkey <pk_file_or_hex>]
  stone index <repo_dir> --key <sk_file_or_hex> --repo <name> --arch <arch> [-o <index.stone>]
  stone index-verify <index.stone> [--pub <pk_file_or_hex>]"
    );
}

fn dispatch(args: &[String]) -> Result<String, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err(String::from("missing subcommand"));
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(String::new())
        }
        "keygen" => {
            let mut name: Option<String> = None;
            let mut out_dir = PathBuf::from(".");
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--out-dir" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| String::from("keygen: --out-dir requires a value"))?;
                        out_dir = PathBuf::from(val);
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("keygen: unknown flag '{flag}'"));
                    }
                    pos => {
                        if name.is_some() {
                            return Err(format!("keygen: unexpected positional argument '{pos}'"));
                        }
                        name = Some(String::from(pos));
                    }
                }
                i += 1;
            }
            let name = name.ok_or_else(|| String::from("usage: stone keygen <name> [--out-dir <dir>]"))?;
            let (sk_path, pk_path, pk_hex) = run_keygen(&name, &out_dir)?;
            Ok(format!(
                "generated Ed25519 keypair:\n  secret: {}\n  public: {}\n  pubkey: {pk_hex}",
                sk_path.display(),
                pk_path.display(),
            ))
        }
        "pack" => {
            let mut elf_path: Option<PathBuf> = None;
            let mut name: Option<String> = None;
            let mut version: Option<String> = None;
            let mut key: Option<String> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut arch: Option<String> = None;
            let mut desc = String::new();
            let mut depends = String::new();
            let mut caps = String::from("stdio,store");
            let mut entry: Option<String> = None;
            let mut layer: Option<String> = None;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => {
                        i += 1;
                        name = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("pack: --name requires a value"))?
                                .clone(),
                        );
                    }
                    "--version" => {
                        i += 1;
                        version = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("pack: --version requires a value"))?
                                .clone(),
                        );
                    }
                    "--key" => {
                        i += 1;
                        key = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("pack: --key requires a value"))?
                                .clone(),
                        );
                    }
                    "--out" => {
                        i += 1;
                        out_path = Some(PathBuf::from(
                            args.get(i)
                                .ok_or_else(|| String::from("pack: --out requires a value"))?,
                        ));
                    }
                    "--arch" => {
                        i += 1;
                        arch = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("pack: --arch requires a value"))?
                                .clone(),
                        );
                    }
                    "--desc" => {
                        i += 1;
                        desc = args
                            .get(i)
                            .ok_or_else(|| String::from("pack: --desc requires a value"))?
                            .clone();
                    }
                    "--depends" => {
                        i += 1;
                        depends = args
                            .get(i)
                            .ok_or_else(|| String::from("pack: --depends requires a value"))?
                            .clone();
                    }
                    "--caps" => {
                        i += 1;
                        caps = args
                            .get(i)
                            .ok_or_else(|| String::from("pack: --caps requires a value"))?
                            .clone();
                    }
                    "--entry" => {
                        i += 1;
                        entry = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("pack: --entry requires a value"))?
                                .clone(),
                        );
                    }
                    "--layer" => {
                        i += 1;
                        layer = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("pack: --layer requires a value"))?
                                .clone(),
                        );
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("pack: unknown flag '{flag}'"));
                    }
                    pos => {
                        if elf_path.is_some() {
                            return Err(format!("pack: unexpected positional argument '{pos}'"));
                        }
                        elf_path = Some(PathBuf::from(pos));
                    }
                }
                i += 1;
            }

            let pack_args = PackArgs {
                elf_path: elf_path.ok_or_else(|| String::from("pack: missing <elf_path>"))?,
                name: name.ok_or_else(|| String::from("pack: missing required --name <pkg>"))?,
                version: version
                    .ok_or_else(|| String::from("pack: missing required --version <ver>"))?,
                key: key
                    .ok_or_else(|| String::from("pack: missing required --key <sk_file_or_hex>"))?,
                out_path: out_path
                    .ok_or_else(|| String::from("pack: missing required --out <out.stone>"))?,
                arch,
                desc,
                depends,
                caps,
                entry,
                layer,
            };
            run_pack(&pack_args)
        }
        "inspect" => {
            let file = args
                .get(1)
                .ok_or_else(|| String::from("usage: stone inspect <file.stone>"))?;
            if args.len() > 2 {
                return Err(format!("inspect: unexpected argument '{}'", args[2]));
            }
            run_inspect(Path::new(file))
        }
        "verify" => {
            let mut file: Option<PathBuf> = None;
            let mut pubkey: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--pubkey" => {
                        i += 1;
                        pubkey = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("verify: --pubkey requires a value"))?
                                .clone(),
                        );
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("verify: unknown flag '{flag}'"));
                    }
                    pos => {
                        if file.is_some() {
                            return Err(format!("verify: unexpected positional argument '{pos}'"));
                        }
                        file = Some(PathBuf::from(pos));
                    }
                }
                i += 1;
            }
            let file = file.ok_or_else(|| {
                String::from("usage: stone verify <file.stone> [--pubkey <pk_file_or_hex>]")
            })?;
            run_verify(&file, pubkey.as_deref())
        }
        "index" => {
            let mut repo_dir: Option<PathBuf> = None;
            let mut key: Option<String> = None;
            let mut repo: Option<String> = None;
            let mut arch: Option<String> = None;
            let mut out_path: Option<PathBuf> = None;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--key" => {
                        i += 1;
                        key = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("index: --key requires a value"))?
                                .clone(),
                        );
                    }
                    "--repo" => {
                        i += 1;
                        repo = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("index: --repo requires a value"))?
                                .clone(),
                        );
                    }
                    "--arch" => {
                        i += 1;
                        arch = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("index: --arch requires a value"))?
                                .clone(),
                        );
                    }
                    "-o" | "--out" | "--output" => {
                        i += 1;
                        out_path = Some(PathBuf::from(
                            args.get(i)
                                .ok_or_else(|| String::from("index: -o/--out requires a value"))?,
                        ));
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("index: unknown flag '{flag}'"));
                    }
                    pos => {
                        if repo_dir.is_some() {
                            return Err(format!("index: unexpected positional argument '{pos}'"));
                        }
                        repo_dir = Some(PathBuf::from(pos));
                    }
                }
                i += 1;
            }

            let index_args = IndexArgs {
                repo_dir: repo_dir.ok_or_else(|| {
                    String::from(
                        "usage: stone index <repo_dir> --key <priv.key> --repo <name> --arch <arch> [-o <index.stone>]",
                    )
                })?,
                key: key
                    .ok_or_else(|| String::from("index: missing required --key <sk_file_or_hex>"))?,
                repo: repo.ok_or_else(|| String::from("index: missing required --repo <name>"))?,
                arch: arch.ok_or_else(|| {
                    String::from("index: missing required --arch <aarch64|x86_64|riscv64>")
                })?,
                out_path,
            };
            run_index(&index_args)
        }
        "index-verify" => {
            let mut file: Option<PathBuf> = None;
            let mut pubkey: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--pub" | "--pubkey" => {
                        i += 1;
                        pubkey = Some(
                            args.get(i)
                                .ok_or_else(|| {
                                    String::from("index-verify: --pub requires a value")
                                })?
                                .clone(),
                        );
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("index-verify: unknown flag '{flag}'"));
                    }
                    pos => {
                        if file.is_some() {
                            return Err(format!(
                                "index-verify: unexpected positional argument '{pos}'"
                            ));
                        }
                        file = Some(PathBuf::from(pos));
                    }
                }
                i += 1;
            }
            let file = file.ok_or_else(|| {
                String::from("usage: stone index-verify <index.stone> --pub <pub.key>")
            })?;
            run_index_verify(&file, pubkey.as_deref())
        }
        other => Err(format!("unknown subcommand '{other}' (run `stone --help`)")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(msg) => {
            if !msg.is_empty() {
                println!("{msg}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("stone-cli-test-{}-{tag}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// Build a minimal valid ELF64 little-endian header with a single read-only `PT_LOAD`
    /// segment containing an optional `CAIRN_ABI\0..` tag.
    fn make_mock_elf(e_machine: u16, abi_tag: Option<&[u8; 12]>) -> Vec<u8> {
        let mut elf = vec![0u8; 64 + 56 + 32];
        elf[0..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        // Program header at offset 64: PT_LOAD, PF_R (4), offset 120, filesz 32
        elf[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[68..72].copy_from_slice(&4u32.to_le_bytes());
        elf[72..80].copy_from_slice(&120u64.to_le_bytes());
        elf[96..104].copy_from_slice(&32u64.to_le_bytes());
        if let Some(tag) = abi_tag {
            elf[120..132].copy_from_slice(tag);
        }
        elf
    }

    #[test]
    fn keygen_pack_inspect_verify_round_trip_and_tamper_detection() {
        let dir = temp_test_dir("roundtrip");

        // 1. Keygen
        let (sk_path, pk_path, pk_hex) = run_keygen("release", &dir).expect("keygen");
        assert!(sk_path.is_file());
        assert!(pk_path.is_file());
        assert_eq!(pk_hex.len(), 64);

        let pk_file_hex = fs::read_to_string(&pk_path).unwrap();
        assert_eq!(pk_file_hex.trim(), pk_hex);

        // 2. Pack an ELF payload (with L1 compat tag + riscv64 e_machine auto-detection)
        let elf_path = dir.join("demo.elf");
        let elf_bytes = make_mock_elf(243, Some(b"CAIRN_ABI\0L1"));
        fs::write(&elf_path, &elf_bytes).unwrap();

        let bundle_path = dir.join("demo.stone");
        let pack_out = dispatch(&[
            "pack".into(),
            elf_path.to_string_lossy().into_owned(),
            "--name".into(),
            "demo".into(),
            "--version".into(),
            "1.2.3".into(),
            "--key".into(),
            sk_path.to_string_lossy().into_owned(),
            "--out".into(),
            bundle_path.to_string_lossy().into_owned(),
            "--desc".into(),
            "Demo Cairn app".into(),
            "--depends".into(),
            "libc,zlib".into(),
        ])
        .expect("pack");
        assert!(pack_out.contains("demo v1.2.3 (riscv64, compat-l1)"));
        assert!(pack_out.contains(&pk_hex));

        // 3. Inspect
        let inspect_out = dispatch(&[
            "inspect".into(),
            bundle_path.to_string_lossy().into_owned(),
        ])
        .expect("inspect");
        assert!(inspect_out.contains("Name:        demo"));
        assert!(inspect_out.contains("Version:     1.2.3"));
        assert!(inspect_out.contains("Arch:        riscv64"));
        assert!(inspect_out.contains("ABI Layer:   compat-l1"));
        assert!(inspect_out.contains("Depends:     libc,zlib"));
        assert!(inspect_out.contains("Description: Demo Cairn app"));
        assert!(inspect_out.contains("Integrity:   VALID"));
        assert!(inspect_out.contains(&pk_hex));

        // 4. Verify (without --pubkey, with --pubkey file, and with --pubkey inline hex)
        let v1 = dispatch(&[
            "verify".into(),
            bundle_path.to_string_lossy().into_owned(),
        ])
        .expect("verify self-signed");
        assert!(v1.starts_with("OK: demo v1.2.3"));

        dispatch(&[
            "verify".into(),
            bundle_path.to_string_lossy().into_owned(),
            "--pubkey".into(),
            pk_path.to_string_lossy().into_owned(),
        ])
        .expect("verify with pk file");

        dispatch(&[
            "verify".into(),
            bundle_path.to_string_lossy().into_owned(),
            "--pubkey".into(),
            pk_hex.clone(),
        ])
        .expect("verify with inline hex pk");

        // Wrong pubkey must fail.
        let (_, other_pk_path, _) = run_keygen("other", &dir).expect("second keygen");
        let wrong_pk_res = dispatch(&[
            "verify".into(),
            bundle_path.to_string_lossy().into_owned(),
            "--pubkey".into(),
            other_pk_path.to_string_lossy().into_owned(),
        ]);
        assert!(wrong_pk_res.is_err());

        // 5. Tamper detection: flip one byte in payload, manifest, signature, and magic.
        let orig = fs::read(&bundle_path).unwrap();

        // Payload tamper -> SHA-256 mismatch
        let mut bad_payload = orig.clone();
        let last = bad_payload.len() - 1;
        bad_payload[last] ^= 0x01;
        let bad_payload_path = dir.join("bad_payload.stone");
        fs::write(&bad_payload_path, &bad_payload).unwrap();
        let err = run_verify(&bad_payload_path, None).unwrap_err();
        assert!(err.contains("SHA-256 digest mismatch"), "got: {err}");

        // Signature tamper -> Ed25519 signature failure
        let mut bad_sig = orig.clone();
        bad_sig[80] ^= 0x80;
        let bad_sig_path = dir.join("bad_sig.stone");
        fs::write(&bad_sig_path, &bad_sig).unwrap();
        let err = run_verify(&bad_sig_path, None).unwrap_err();
        assert!(err.contains("invalid Ed25519 signature"), "got: {err}");

        // Magic tamper -> invalid bundle magic
        let mut bad_magic = orig.clone();
        bad_magic[3] = b'2';
        let bad_magic_path = dir.join("bad_magic.stone");
        fs::write(&bad_magic_path, &bad_magic).unwrap();
        let err = run_verify(&bad_magic_path, None).unwrap_err();
        assert!(err.contains("invalid bundle magic"), "got: {err}");

        // Trailing bytes tamper -> length mismatch
        let mut bad_trailing = orig.clone();
        bad_trailing.push(0xFF);
        let bad_trailing_path = dir.join("bad_trailing.stone");
        fs::write(&bad_trailing_path, &bad_trailing).unwrap();
        let err = run_verify(&bad_trailing_path, None).unwrap_err();
        assert!(err.contains("bundle length mismatch"), "got: {err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn canonical_stn1_wire_layout_matches_in_os_bundle_spec() {
        // Deterministic seed + manifest with no `depends` must match `userspace/stone/src/bundle.rs`
        // byte-for-byte.
        let seed = [0x42u8; 32];
        let payload = b"\x7fELF-native-test-payload";
        let manifest = StoneManifest {
            name: String::from("hello"),
            version: String::from("0.1.0"),
            arch: String::from("aarch64"),
            layer: String::from("native"),
            caps: String::from("stdio,store"),
            description: String::from("Hello app"),
            entry: String::from("hello"),
            depends: String::new(),
        };

        let expected_manifest_str = "\
name=hello\n\
version=0.1.0\n\
arch=aarch64\n\
layer=native\n\
caps=stdio,store\n\
description=Hello app\n\
entry=hello\n";
        assert_eq!(manifest.encode().unwrap(), expected_manifest_str);

        let raw = StoneBundle::pack(&manifest, 0, 0, payload, &seed).unwrap();
        assert_eq!(&raw[0..4], b"STN1");
        assert_eq!(
            u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize,
            expected_manifest_str.len()
        );
        assert_eq!(
            u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize,
            payload.len()
        );
        assert_eq!(raw[12], 0); // native
        assert_eq!(raw[13], 0); // flags
        assert_eq!(u16::from_le_bytes([raw[14], raw[15]]), 0); // reserved

        let expected_pk = ed25519_public_key(&seed);
        assert_eq!(&raw[48..80], &expected_pk);

        let parsed = StoneBundle::parse(&raw).unwrap();
        parsed.verify(Some(&expected_pk)).unwrap();
        assert_eq!(parsed.manifest_raw, expected_manifest_str);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn pack_accepts_inline_hex_key_and_explicit_arch() {
        let dir = temp_test_dir("inline-hex");
        let seed = [0x11u8; 32];
        let sk_hex = hex_encode(&seed);
        let pk_hex = hex_encode(&ed25519_public_key(&seed));

        let elf_path = dir.join("tool.elf");
        fs::write(&elf_path, make_mock_elf(62, None)).unwrap();
        let out_path = dir.join("tool.stone");

        dispatch(&[
            "pack".into(),
            elf_path.to_string_lossy().into_owned(),
            "--name".into(),
            "tool".into(),
            "--version".into(),
            "2.0.0".into(),
            "--arch".into(),
            "x86_64".into(),
            "--key".into(),
            sk_hex,
            "--out".into(),
            out_path.to_string_lossy().into_owned(),
        ])
        .expect("pack with inline hex key");

        dispatch(&[
            "verify".into(),
            out_path.to_string_lossy().into_owned(),
            "--pubkey".into(),
            pk_hex,
        ])
        .expect("verify with derived pubkey");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_binary_exit_codes_for_valid_and_tampered_bundles() {
        let dir = temp_test_dir("cli-exit");
        let exe = env::current_exe().unwrap();
        // When running unit tests, `stone` binary is built alongside or we can verify via
        // `main`-equivalent `dispatch` AND test the real `stone` binary if built in target/debug.
        let bin = exe
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.join("stone"))
            .filter(|p| p.is_file());

        let (sk_path, pk_path, _) = run_keygen("ci", &dir).unwrap();
        let elf_path = dir.join("app.elf");
        fs::write(&elf_path, make_mock_elf(183, Some(b"CAIRN_ABI\0N0"))).unwrap();
        let out_path = dir.join("app.stone");

        dispatch(&[
            "pack".into(),
            elf_path.to_string_lossy().into_owned(),
            "--name".into(),
            "app".into(),
            "--version".into(),
            "0.2.0".into(),
            "--key".into(),
            sk_path.to_string_lossy().into_owned(),
            "--out".into(),
            out_path.to_string_lossy().into_owned(),
        ])
        .unwrap();

        let mut tampered = fs::read(&out_path).unwrap();
        let mid = tampered.len() - 4;
        tampered[mid] ^= 0xFF;
        let bad_path = dir.join("tampered.stone");
        fs::write(&bad_path, &tampered).unwrap();

        if let Some(stone_bin) = bin {
            let ok_status = std::process::Command::new(&stone_bin)
                .args([
                    "verify",
                    out_path.to_str().unwrap(),
                    "--pubkey",
                    pk_path.to_str().unwrap(),
                ])
                .status()
                .expect("run stone verify");
            assert!(ok_status.success());

            let bad_status = std::process::Command::new(&stone_bin)
                .args(["verify", bad_path.to_str().unwrap()])
                .status()
                .expect("run stone verify on tampered");
            assert!(!bad_status.success());
        } else {
            assert!(run_verify(&out_path, Some(pk_path.to_str().unwrap())).is_ok());
            assert!(run_verify(&bad_path, None).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn repo_index_pack_dependent_bundles_verify_and_detect_tampering() {
        let dir = temp_test_dir("repo-index");
        let keys_dir = dir.join("keys");
        let repo_dir = dir.join("repo");
        fs::create_dir_all(&repo_dir).unwrap();

        let (sk_path, pk_path, pk_hex) = run_keygen("repo", &keys_dir).expect("keygen");
        let (_, wrong_pk_path, _) = run_keygen("wrong", &keys_dir).expect("wrong keygen");

        // Pack 2 dependent bundles: libfoo v1.0.0 and app v1.0.0 (depends=libfoo)
        let libfoo_elf = dir.join("libfoo.elf");
        fs::write(&libfoo_elf, make_mock_elf(183, Some(b"CAIRN_ABI\0N0"))).unwrap();
        let libfoo_bundle = repo_dir.join("libfoo-1.0.0.stone");
        dispatch(&[
            "pack".into(),
            libfoo_elf.to_string_lossy().into_owned(),
            "--name".into(),
            "libfoo".into(),
            "--version".into(),
            "1.0.0".into(),
            "--arch".into(),
            "aarch64".into(),
            "--key".into(),
            sk_path.to_string_lossy().into_owned(),
            "--out".into(),
            libfoo_bundle.to_string_lossy().into_owned(),
            "--desc".into(),
            "Core foo library".into(),
        ])
        .expect("pack libfoo");

        let app_elf = dir.join("app.elf");
        fs::write(&app_elf, make_mock_elf(183, Some(b"CAIRN_ABI\0N0"))).unwrap();
        let app_bundle = repo_dir.join("app-1.0.0.stone");
        dispatch(&[
            "pack".into(),
            app_elf.to_string_lossy().into_owned(),
            "--name".into(),
            "app".into(),
            "--version".into(),
            "1.0.0".into(),
            "--arch".into(),
            "aarch64".into(),
            "--key".into(),
            sk_path.to_string_lossy().into_owned(),
            "--out".into(),
            app_bundle.to_string_lossy().into_owned(),
            "--depends".into(),
            "libfoo".into(),
            "--desc".into(),
            "Demo app depending on libfoo".into(),
        ])
        .expect("pack app");

        // Build signed repository index (default -o writes <repo_dir>/index.stone + repo.pub)
        let idx_out = dispatch(&[
            "index".into(),
            repo_dir.to_string_lossy().into_owned(),
            "--key".into(),
            sk_path.to_string_lossy().into_owned(),
            "--repo".into(),
            "main".into(),
            "--arch".into(),
            "aarch64".into(),
        ])
        .expect("stone index");
        assert!(idx_out.contains("indexed 2 package(s) for repo 'main' (aarch64)"));

        let index_path = repo_dir.join("index.stone");
        let repo_pub_path = repo_dir.join("repo.pub");
        assert!(index_path.is_file());
        assert!(repo_pub_path.is_file());
        assert_eq!(fs::read_to_string(&repo_pub_path).unwrap().trim(), pk_hex);

        // Verify canonical index content & deterministic sort order (app before libfoo)
        let index_text = fs::read_to_string(&index_path).unwrap();
        let parsed = index::StoneRepoIndex::parse(&index_text).expect("parse generated index");
        assert_eq!(parsed.repo, "main");
        assert_eq!(parsed.arch, "aarch64");
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].pkg, "app");
        assert_eq!(parsed.entries[0].depends, vec![String::from("libfoo")]);
        assert_eq!(parsed.entries[0].desc, "Demo app depending on libfoo");
        assert_eq!(parsed.entries[0].file, "app-1.0.0.stone");
        assert_eq!(parsed.entries[1].pkg, "libfoo");
        assert!(parsed.entries[1].depends.is_empty());
        assert_eq!(parsed.entries[1].desc, "Core foo library");
        assert_eq!(parsed.entries[1].file, "libfoo-1.0.0.stone");

        // Verify via CLI with repo.pub, pk file, and inline hex
        let ok_msg = dispatch(&[
            "index-verify".into(),
            index_path.to_string_lossy().into_owned(),
            "--pub".into(),
            repo_pub_path.to_string_lossy().into_owned(),
        ])
        .expect("index-verify with repo.pub");
        assert!(ok_msg.starts_with("OK: repo 'main' (aarch64) index verified (2 package(s)"));

        dispatch(&[
            "index-verify".into(),
            index_path.to_string_lossy().into_owned(),
            "--pub".into(),
            pk_path.to_string_lossy().into_owned(),
        ])
        .expect("index-verify with pk file");

        // Wrong public key must fail
        let wrong_err = dispatch(&[
            "index-verify".into(),
            index_path.to_string_lossy().into_owned(),
            "--pub".into(),
            wrong_pk_path.to_string_lossy().into_owned(),
        ])
        .unwrap_err();
        assert!(wrong_err.contains("does not match --pub"), "got: {wrong_err}");

        // Tamper 1: modify description in an entry line -> Ed25519 signature failure
        let tampered_desc = index_text.replace("Core foo library", "Tampered library");
        let tampered_desc_path = dir.join("tampered_desc.stone");
        fs::write(&tampered_desc_path, &tampered_desc).unwrap();
        let err = run_index_verify(&tampered_desc_path, Some(repo_pub_path.to_str().unwrap()))
            .unwrap_err();
        assert!(err.contains("invalid Ed25519 signature"), "got: {err}");

        // Tamper 2: modify sha256 or depends in an entry -> Ed25519 signature failure
        let tampered_dep = index_text.replace("depends=libfoo", "depends=evil");
        let tampered_dep_path = dir.join("tampered_dep.stone");
        fs::write(&tampered_dep_path, &tampered_dep).unwrap();
        let err = run_index_verify(&tampered_dep_path, Some(repo_pub_path.to_str().unwrap()))
            .unwrap_err();
        assert!(err.contains("invalid Ed25519 signature"), "got: {err}");

        // Tamper 3: modify header repo name -> Ed25519 signature failure
        let tampered_hdr = index_text.replace("repo=main", "repo=evil");
        let tampered_hdr_path = dir.join("tampered_hdr.stone");
        fs::write(&tampered_hdr_path, &tampered_hdr).unwrap();
        let err = run_index_verify(&tampered_hdr_path, Some(repo_pub_path.to_str().unwrap()))
            .unwrap_err();
        assert!(err.contains("invalid Ed25519 signature"), "got: {err}");

        // Tamper 4: drop an entry line -> Ed25519 signature failure
        let truncated: String = index_text
            .lines()
            .filter(|l| !l.starts_with("pkg=libfoo "))
            .map(|l| format!("{l}\n"))
            .collect();
        let truncated_path = dir.join("truncated_index.stone");
        fs::write(&truncated_path, &truncated).unwrap();
        let err = run_index_verify(&truncated_path, Some(repo_pub_path.to_str().unwrap()))
            .unwrap_err();
        assert!(err.contains("invalid Ed25519 signature"), "got: {err}");

        // Re-running `stone index` in the same repo_dir must skip existing `index.stone`
        // cleanly and still index only the 2 `.stone` bundles!
        let custom_out = dir.join("custom-out").join("my-index.stone");
        let reindex_out = dispatch(&[
            "index".into(),
            repo_dir.to_string_lossy().into_owned(),
            "--key".into(),
            sk_path.to_string_lossy().into_owned(),
            "--repo".into(),
            "main".into(),
            "--arch".into(),
            "aarch64".into(),
            "-o".into(),
            custom_out.to_string_lossy().into_owned(),
        ])
        .expect("re-run stone index with custom -o");
        assert!(reindex_out.contains("indexed 2 package(s)"));
        assert!(custom_out.is_file());
        assert!(dir.join("custom-out").join("repo.pub").is_file());
        dispatch(&[
            "index-verify".into(),
            custom_out.to_string_lossy().into_owned(),
            "--pub".into(),
            dir.join("custom-out")
                .join("repo.pub")
                .to_string_lossy()
                .into_owned(),
        ])
        .expect("verify custom -o index");

        // Tamper 5: flip a hex nibble in sig= -> Ed25519 signature failure
        let mut tampered_sig = String::new();
        for line in index_text.lines() {
            if let Some(hex) = line.strip_prefix("sig=") {
                let first = if hex.starts_with('0') { '1' } else { '0' };
                tampered_sig.push_str(&format!("sig={first}{}\n", &hex[1..]));
            } else {
                tampered_sig.push_str(line);
                tampered_sig.push('\n');
            }
        }
        let tampered_sig_path = dir.join("tampered_sig.stone");
        fs::write(&tampered_sig_path, &tampered_sig).unwrap();
        let err = run_index_verify(&tampered_sig_path, Some(repo_pub_path.to_str().unwrap()))
            .unwrap_err();
        assert!(err.contains("invalid Ed25519 signature"), "got: {err}");

        // Corrupt a bundle in repo_dir -> `stone index` must reject it!
        let mut corrupt = fs::read(&libfoo_bundle).unwrap();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x01;
        fs::write(&libfoo_bundle, &corrupt).unwrap();
        let err = dispatch(&[
            "index".into(),
            repo_dir.to_string_lossy().into_owned(),
            "--key".into(),
            sk_path.to_string_lossy().into_owned(),
            "--repo".into(),
            "main".into(),
            "--arch".into(),
            "aarch64".into(),
        ])
        .unwrap_err();
        assert!(err.contains("SHA-256 digest mismatch"), "got: {err}");

        let _ = fs::remove_dir_all(&dir);
    }
}
