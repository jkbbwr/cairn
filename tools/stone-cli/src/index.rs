//! Signed Cairn Stone Repository Index (`STNI` / `index.stone`) builder, parser, and verifier.
//!
//! Deterministic UTF-8 manifest format:
//! ```text
//! # Cairn Stone Repository Index v1
//! repo=<name>
//! arch=<aarch64|x86_64|riscv64>
//! generated_unix=<u64>
//! signer=<64-hex-ed25519-pubkey>
//! sig=<128-hex-ed25519-sig-over-entries>
//! ---
//! pkg=<name> version=<ver> arch=<arch> size=<bytes> sha256=<hex> file=<filename.stone> depends=<comma_list> desc=<short description>
//! ```

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use cairn_crypto::{ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, sha256};

use crate::{StoneBundle, hex_decode_32, hex_encode, load_key_32};

/// First line identifying a version-1 Cairn Stone repository index.
pub const INDEX_HEADER_LINE: &str = "# Cairn Stone Repository Index v1";

/// Domain-separation prefix for Ed25519 repository index signatures (`STNI`).
pub const INDEX_SIG_DOMAIN: &[u8] = b"STNI\0cairn-stone-index-v1\n";

/// A single signed package entry inside `index.stone`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoIndexEntry {
    pub pkg: String,
    pub version: String,
    pub arch: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub file: String,
    pub depends: Vec<String>,
    pub kind: String,
    pub makedepends: Vec<String>,
    pub desc: String,
}

impl RepoIndexEntry {
    /// Format this entry as a single canonical index line (without trailing newline).
    pub fn format_line(&self) -> Result<String, String> {
        for (label, val) in [
            ("pkg", self.pkg.as_str()),
            ("version", self.version.as_str()),
            ("arch", self.arch.as_str()),
            ("file", self.file.as_str()),
        ] {
            if val.is_empty()
                || val.bytes().any(|b| b.is_ascii_whitespace() || b == b'\0')
            {
                return Err(format!("invalid {label} value '{val}' in index entry"));
            }
        }
        if self.file.contains('/') || self.file.contains('\\') || self.file.contains("..") {
            return Err(format!("unsafe filename '{}' in index entry", self.file));
        }
        let clean_desc: String = self
            .desc
            .chars()
            .map(|c| if matches!(c, '\n' | '\r' | '\0') { ' ' } else { c })
            .collect();
        let deps_str = self.depends.join(",");
        if deps_str
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'\0')
        {
            return Err(format!("invalid depends list '{deps_str}' in index entry"));
        }
        let makedeps_str = self.makedepends.join(",");
        if makedeps_str
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'\0')
        {
            return Err(format!(
                "invalid makedepends list '{makedeps_str}' in index entry"
            ));
        }
        let mut line = format!(
            "pkg={} version={} arch={} size={} sha256={} file={} depends={}",
            self.pkg,
            self.version,
            self.arch,
            self.size,
            hex_encode(&self.sha256),
            self.file,
            deps_str,
        );
        if !self.kind.is_empty() && self.kind != "bin" {
            if self
                .kind
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b == b'\0')
            {
                return Err(format!("invalid kind '{}' in index entry", self.kind));
            }
            line.push_str(" kind=");
            line.push_str(&self.kind);
        }
        if !makedeps_str.is_empty() {
            line.push_str(" makedepends=");
            line.push_str(&makedeps_str);
        }
        line.push_str(" desc=");
        line.push_str(&clean_desc);
        Ok(line)
    }

    /// Parse a single canonical entry line.
    pub fn parse_line(line: &str) -> Result<Self, String> {
        let mut pkg: Option<&str> = None;
        let mut version: Option<&str> = None;
        let mut arch: Option<&str> = None;
        let mut size: Option<u64> = None;
        let mut digest: Option<[u8; 32]> = None;
        let mut file: Option<&str> = None;
        let mut depends: Option<Vec<String>> = None;
        let mut kind: Option<&str> = None;
        let mut makedepends: Option<Vec<String>> = None;
        let mut desc: Option<&str> = None;

        let mut rem = line;
        while !rem.is_empty() {
            if let Some(d) = rem.strip_prefix("desc=") {
                if desc.is_some() {
                    return Err(String::from("duplicate desc field in index entry"));
                }
                desc = Some(d);
                break;
            }
            let (token, next) = match rem.find(' ') {
                Some(pos) => (&rem[..pos], &rem[pos + 1..]),
                None => (rem, ""),
            };
            rem = next;
            if token.is_empty() {
                return Err(String::from("unexpected extra space in index entry"));
            }
            let Some((k, v)) = token.split_once('=') else {
                return Err(format!("malformed index entry token '{token}'"));
            };
            match k {
                "pkg" => {
                    if pkg.replace(v).is_some() {
                        return Err(String::from("duplicate pkg field in index entry"));
                    }
                }
                "version" => {
                    if version.replace(v).is_some() {
                        return Err(String::from("duplicate version field in index entry"));
                    }
                }
                "arch" => {
                    if arch.replace(v).is_some() {
                        return Err(String::from("duplicate arch field in index entry"));
                    }
                }
                "size" => {
                    let parsed = v
                        .parse::<u64>()
                        .map_err(|_| format!("invalid size '{v}' in index entry"))?;
                    if size.replace(parsed).is_some() {
                        return Err(String::from("duplicate size field in index entry"));
                    }
                }
                "sha256" => {
                    let parsed = hex_decode_32(v)
                        .map_err(|e| format!("invalid sha256 in index entry: {e}"))?;
                    if digest.replace(parsed).is_some() {
                        return Err(String::from("duplicate sha256 field in index entry"));
                    }
                }
                "file" => {
                    if file.replace(v).is_some() {
                        return Err(String::from("duplicate file field in index entry"));
                    }
                }
                "depends" => {
                    let mut list = Vec::new();
                    if !v.is_empty() {
                        for dep in v.split(',') {
                            if dep.is_empty() {
                                return Err(String::from("empty dependency in index entry"));
                            }
                            list.push(String::from(dep));
                        }
                    }
                    if depends.replace(list).is_some() {
                        return Err(String::from("duplicate depends field in index entry"));
                    }
                }
                "kind" => {
                    if !matches!(v, "bin" | "sdk" | "src") {
                        return Err(format!("invalid kind '{v}' in index entry"));
                    }
                    if kind.replace(v).is_some() {
                        return Err(String::from("duplicate kind field in index entry"));
                    }
                }
                "makedepends" => {
                    let mut list = Vec::new();
                    if !v.is_empty() {
                        for dep in v.split(',') {
                            if dep.is_empty() {
                                return Err(String::from("empty makedepend in index entry"));
                            }
                            list.push(String::from(dep));
                        }
                    }
                    if makedepends.replace(list).is_some() {
                        return Err(String::from("duplicate makedepends field in index entry"));
                    }
                }
                other => return Err(format!("unknown field '{other}' in index entry")),
            }
        }

        let pkg = pkg.filter(|s| !s.is_empty()).ok_or("missing pkg in index entry")?;
        let version = version
            .filter(|s| !s.is_empty())
            .ok_or("missing version in index entry")?;
        let arch = arch
            .filter(|s| !s.is_empty())
            .ok_or("missing arch in index entry")?;
        let size = size.ok_or("missing size in index entry")?;
        let sha256 = digest.ok_or("missing sha256 in index entry")?;
        let file = file
            .filter(|s| !s.is_empty())
            .ok_or("missing file in index entry")?;
        if file.contains('/') || file.contains('\\') || file.contains("..") {
            return Err(format!("unsafe filename '{file}' in index entry"));
        }
        let depends = depends.ok_or("missing depends in index entry")?;
        let desc = desc.ok_or("missing desc in index entry")?;

        Ok(Self {
            pkg: String::from(pkg),
            version: String::from(version),
            arch: String::from(arch),
            size,
            sha256,
            file: String::from(file),
            depends,
            kind: String::from(kind.unwrap_or("bin")),
            makedepends: makedepends.unwrap_or_default(),
            desc: String::from(desc),
        })
    }
}

/// Parsed and verifiable `STNI` signed repository index.
#[derive(Clone, Debug)]
pub struct StoneRepoIndex {
    pub repo: String,
    pub arch: String,
    pub generated_unix: u64,
    pub signer_pubkey: [u8; 32],
    pub signature: [u8; 64],
    pub entries: Vec<RepoIndexEntry>,
    raw_entries_body: String,
}

impl StoneRepoIndex {
    /// Build and Ed25519-sign a deterministic canonical `index.stone` text document.
    pub fn build_signed(
        repo: &str,
        arch: &str,
        generated_unix: u64,
        mut entries: Vec<RepoIndexEntry>,
        signing_seed: &[u8; 32],
    ) -> Result<(String, [u8; 32]), String> {
        validate_repo_name(repo)?;
        validate_arch(arch)?;

        entries.sort_by(|a, b| {
            a.pkg
                .cmp(&b.pkg)
                .then_with(|| a.version.cmp(&b.version))
                .then_with(|| a.file.cmp(&b.file))
        });

        let mut entries_body = String::new();
        for entry in &entries {
            entries_body.push_str(&entry.format_line()?);
            entries_body.push('\n');
        }

        let signer_pubkey = ed25519_public_key(signing_seed);
        let signer_hex = hex_encode(&signer_pubkey);
        let msg = build_signing_message(repo, arch, generated_unix, &signer_hex, &entries_body);
        let sig = ed25519_sign(signing_seed, &msg);
        let sig_hex = hex_encode(&sig);

        let mut out = String::with_capacity(256 + entries_body.len());
        out.push_str(INDEX_HEADER_LINE);
        out.push('\n');
        out.push_str(&format!("repo={repo}\n"));
        out.push_str(&format!("arch={arch}\n"));
        out.push_str(&format!("generated_unix={generated_unix}\n"));
        out.push_str(&format!("signer={signer_hex}\n"));
        out.push_str(&format!("sig={sig_hex}\n"));
        out.push_str("---\n");
        out.push_str(&entries_body);

        Ok((out, signer_pubkey))
    }

    /// Parse an `index.stone` UTF-8 text manifest without checking trust policy yet.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut lines = raw.lines().map(|l| l.strip_suffix('\r').unwrap_or(l));
        let first = lines
            .next()
            .ok_or_else(|| String::from("empty repository index"))?;
        if first != INDEX_HEADER_LINE {
            return Err(format!(
                "invalid index header line (expected '{INDEX_HEADER_LINE}')"
            ));
        }

        let mut repo: Option<String> = None;
        let mut arch: Option<String> = None;
        let mut generated_unix: Option<u64> = None;
        let mut signer_pubkey: Option<[u8; 32]> = None;
        let mut signature: Option<[u8; 64]> = None;
        let mut saw_separator = false;

        for line in lines.by_ref() {
            if line == "---" {
                saw_separator = true;
                break;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(format!("malformed index header line '{line}'"));
            };
            match k {
                "repo" => {
                    validate_repo_name(v)?;
                    if repo.replace(String::from(v)).is_some() {
                        return Err(String::from("duplicate repo header in index"));
                    }
                }
                "arch" => {
                    validate_arch(v)?;
                    if arch.replace(String::from(v)).is_some() {
                        return Err(String::from("duplicate arch header in index"));
                    }
                }
                "generated_unix" => {
                    let ts = v
                        .parse::<u64>()
                        .map_err(|_| format!("invalid generated_unix '{v}'"))?;
                    if generated_unix.replace(ts).is_some() {
                        return Err(String::from("duplicate generated_unix header in index"));
                    }
                }
                "signer" => {
                    let pk = hex_decode_32(v)
                        .map_err(|e| format!("invalid signer pubkey in index: {e}"))?;
                    if signer_pubkey.replace(pk).is_some() {
                        return Err(String::from("duplicate signer header in index"));
                    }
                }
                "sig" => {
                    let s = hex_decode_64(v)
                        .map_err(|e| format!("invalid sig in index: {e}"))?;
                    if signature.replace(s).is_some() {
                        return Err(String::from("duplicate sig header in index"));
                    }
                }
                other => return Err(format!("unknown index header key '{other}'")),
            }
        }

        if !saw_separator {
            return Err(String::from("repository index missing '---' separator"));
        }

        let repo = repo.ok_or_else(|| String::from("index missing repo header"))?;
        let arch = arch.ok_or_else(|| String::from("index missing arch header"))?;
        let generated_unix =
            generated_unix.ok_or_else(|| String::from("index missing generated_unix header"))?;
        let signer_pubkey =
            signer_pubkey.ok_or_else(|| String::from("index missing signer header"))?;
        let signature = signature.ok_or_else(|| String::from("index missing sig header"))?;

        let mut entries = Vec::new();
        let mut raw_entries_body = String::new();
        for line in lines {
            if line.is_empty() {
                return Err(String::from("unexpected empty line in index entries section"));
            }
            let entry = RepoIndexEntry::parse_line(line)?;
            entries.push(entry);
            raw_entries_body.push_str(line);
            raw_entries_body.push('\n');
        }

        Ok(Self {
            repo,
            arch,
            generated_unix,
            signer_pubkey,
            signature,
            entries,
            raw_entries_body,
        })
    }

    /// Verify Ed25519 signature over canonical index header + entries and optionally enforce `--pub`.
    pub fn verify(&self, expected_pubkey: Option<&[u8; 32]>) -> Result<(), String> {
        if let Some(pk) = expected_pubkey
            && !ct_eq(pk, &self.signer_pubkey)
        {
            return Err(String::from(
                "index signer public key does not match --pub",
            ));
        }

        let signer_hex = hex_encode(&self.signer_pubkey);
        let msg = build_signing_message(
            &self.repo,
            &self.arch,
            self.generated_unix,
            &signer_hex,
            &self.raw_entries_body,
        );
        if !ed25519_verify(&self.signer_pubkey, &msg, &self.signature) {
            return Err(String::from(
                "invalid Ed25519 signature on repository index",
            ));
        }
        Ok(())
    }
}

fn build_signing_message(
    repo: &str,
    arch: &str,
    generated_unix: u64,
    signer_hex: &str,
    entries_body: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(INDEX_SIG_DOMAIN.len() + 160 + entries_body.len());
    out.extend_from_slice(INDEX_SIG_DOMAIN);
    out.extend_from_slice(b"repo=");
    out.extend_from_slice(repo.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(b"arch=");
    out.extend_from_slice(arch.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(b"generated_unix=");
    out.extend_from_slice(generated_unix.to_string().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(b"signer=");
    out.extend_from_slice(signer_hex.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(b"---\n");
    out.extend_from_slice(entries_body.as_bytes());
    out
}

pub fn hex_decode_64(input: &str) -> Result<[u8; 64], String> {
    let s = input.trim();
    if s.len() != 128 {
        return Err(format!(
            "expected 128 hex characters (64 bytes), got {}",
            s.len()
        ));
    }
    let hi = hex_decode_32(&s[..64])?;
    let lo = hex_decode_32(&s[64..])?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&hi);
    out[32..].copy_from_slice(&lo);
    Ok(out)
}

fn validate_repo_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid repo name '{name}' (expected [A-Za-z0-9._-]+)"
        ));
    }
    Ok(())
}

fn validate_arch(arch: &str) -> Result<(), String> {
    match arch {
        "aarch64" | "x86_64" | "riscv64" => Ok(()),
        other => Err(format!(
            "unsupported --arch '{other}' (expected aarch64, x86_64, or riscv64)"
        )),
    }
}

#[derive(Clone, Debug)]
pub struct IndexArgs {
    pub repo_dir: PathBuf,
    pub key: String,
    pub repo: String,
    pub arch: String,
    pub out_path: Option<PathBuf>,
}

/// Execute `stone index <repo_dir> --key <priv.key> --repo <name> --arch <arch> [-o <index.stone>]`.
pub fn run_index(args: &IndexArgs) -> Result<String, String> {
    validate_repo_name(&args.repo)?;
    validate_arch(&args.arch)?;
    if !args.repo_dir.is_dir() {
        return Err(format!(
            "repository directory '{}' does not exist or is not a directory",
            args.repo_dir.display()
        ));
    }

    let seed = load_key_32(&args.key, "signing key")?;
    let out_path = args
        .out_path
        .clone()
        .unwrap_or_else(|| args.repo_dir.join("index.stone"));
    let out_canonical = fs::canonicalize(&out_path).ok();

    let mut entries = Vec::new();
    let dir_iter = fs::read_dir(&args.repo_dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", args.repo_dir.display()))?;

    let mut candidate_paths: Vec<PathBuf> = Vec::new();
    for item in dir_iter {
        let entry = item.map_err(|e| format!("failed to read directory entry: {e}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.ends_with(".stone") {
            continue;
        }
        if fname == "index.stone" || path == out_path {
            continue;
        }
        if let Some(ref canon_out) = out_canonical
            && fs::canonicalize(&path).ok().as_ref() == Some(canon_out)
        {
            continue;
        }
        candidate_paths.push(path);
    }
    candidate_paths.sort();

    for path in candidate_paths {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("non-UTF-8 bundle filename '{}'", path.display()))?;
        let raw = fs::read(&path)
            .map_err(|e| format!("failed to read bundle '{}': {e}", path.display()))?;
        let bundle = StoneBundle::parse(&raw)
            .map_err(|e| format!("invalid .stone bundle '{}': {e}", path.display()))?;
        bundle
            .verify_integrity()
            .map_err(|e| format!("bundle verification failed for '{}': {e}", path.display()))?;

        let file_sha256 = sha256(&raw);
        let depends: Vec<String> = bundle
            .manifest
            .depends
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let makedepends: Vec<String> = bundle
            .manifest
            .makedepends
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let entry_arch = if bundle.manifest.arch.is_empty() {
            args.arch.clone()
        } else {
            bundle.manifest.arch.clone()
        };

        entries.push(RepoIndexEntry {
            pkg: bundle.manifest.name.clone(),
            version: bundle.manifest.version.clone(),
            arch: entry_arch,
            size: raw.len() as u64,
            sha256: file_sha256,
            file: String::from(fname),
            depends,
            kind: String::from(bundle.manifest.kind.as_str()),
            makedepends,
            desc: bundle.manifest.description.clone(),
        });
    }

    let generated_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let (index_text, pubkey) =
        StoneRepoIndex::build_signed(&args.repo, &args.arch, generated_unix, entries, &seed)?;

    // Self-verify before writing to disk.
    let parsed = StoneRepoIndex::parse(&index_text)
        .map_err(|e| format!("internal error parsing generated index: {e}"))?;
    parsed
        .verify(Some(&pubkey))
        .map_err(|e| format!("internal error verifying generated index: {e}"))?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create output directory '{}': {e}", parent.display()))?;
    }
    fs::write(&out_path, &index_text)
        .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;

    let pub_dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pub_path = pub_dir.join("repo.pub");
    let pub_hex = hex_encode(&pubkey);
    fs::write(&pub_path, format!("{pub_hex}\n"))
        .map_err(|e| format!("failed to write '{}': {e}", pub_path.display()))?;

    Ok(format!(
        "indexed {} package(s) for repo '{}' ({}) -> {}\n  pubkey: {} ({})",
        parsed.entries.len(),
        parsed.repo,
        parsed.arch,
        out_path.display(),
        pub_path.display(),
        pub_hex,
    ))
}

/// Execute `stone index-verify <index.stone> [--pub <pub.key>]`.
pub fn run_index_verify(index_path: &Path, pub_arg: Option<&str>) -> Result<String, String> {
    let raw = fs::read_to_string(index_path)
        .map_err(|e| format!("failed to read '{}': {e}", index_path.display()))?;
    let index = StoneRepoIndex::parse(&raw)
        .map_err(|e| format!("index verification failed for '{}': {e}", index_path.display()))?;
    let expected_pk = match pub_arg {
        Some(arg) => Some(load_key_32(arg, "public key")?),
        None => None,
    };
    index
        .verify(expected_pk.as_ref())
        .map_err(|e| format!("index verification failed for '{}': {e}", index_path.display()))?;

    Ok(format!(
        "OK: repo '{}' ({}) index verified ({} package(s), signer={})",
        index.repo,
        index.arch,
        index.entries.len(),
        hex_encode(&index.signer_pubkey),
    ))
}
