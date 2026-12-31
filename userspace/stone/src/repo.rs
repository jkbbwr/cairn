//! `#![no_std]` signed repository index (`STNI` / `index.stone`) parser, Ed25519 verifier,
//! repository config codec (`cairn.stone-repos.v1`), version comparator, and topological
//! dependency resolver with cycle detection.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;

use cairn_crypto::{ct_eq, ed25519_verify};

use crate::bundle::{hex_decode_32, hex_encode};

/// First line identifying a version-1 Cairn Stone repository index.
pub const INDEX_HEADER_LINE: &str = "# Cairn Stone Repository Index v1";

/// Domain-separation prefix matching `tools/stone-cli/src/index.rs` byte-for-byte.
pub const INDEX_SIG_DOMAIN: &[u8] = b"STNI\0cairn-stone-index-v1\n";

/// Header line for the `stone-repos` configuration object in `cairn-store`.
pub const REPOS_CONFIG_HEADER: &str = "# cairn.stone-repos.v1";

/// Store object name for repository configuration.
pub const REPOS_CONFIG_OBJ: &str = "stone-repos";

/// Store schema tag for repository configuration.
pub const REPOS_CONFIG_SCHEMA: &str = "cairn.stone-repos.v1";

/// Store schema tag for cached verified repository indexes.
pub const REPO_INDEX_SCHEMA: &str = "cairn.stone-index.v1";

/// Compute the store object name for a cached verified repo index (`repo-index-<repo>`).
#[forbid(unsafe_code)]
pub fn repo_index_obj_name(repo_name: &str) -> String {
    format!("repo-index-{repo_name}")
}

/// Configured package repository stored in `stone-repos`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoConfig {
    pub name: String,
    pub source: String,
    pub pub_key: Option<String>,
}

/// Encode repository list into canonical `cairn.stone-repos.v1` UTF-8 text.
#[forbid(unsafe_code)]
pub fn encode_repo_configs(repos: &[RepoConfig]) -> String {
    let mut out = String::from(REPOS_CONFIG_HEADER);
    out.push('\n');
    for r in repos {
        out.push_str(&r.name);
        out.push('\t');
        out.push_str(&r.source);
        out.push('\t');
        if let Some(ref key) = r.pub_key {
            out.push_str(key);
        } else {
            out.push('-');
        }
        out.push('\n');
    }
    out
}

/// Parse repository list from `cairn.stone-repos.v1` UTF-8 text.
#[forbid(unsafe_code)]
pub fn parse_repo_configs(raw: &str) -> Result<Vec<RepoConfig>, &'static str> {
    let mut repos = Vec::new();
    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split('\t');
        let name = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or("malformed stone-repos entry (missing name)")?;
        let source = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or("malformed stone-repos entry (missing source)")?;
        let pub_field = parts.next().unwrap_or("-");
        let pub_key = if pub_field.is_empty() || pub_field == "-" {
            None
        } else {
            Some(String::from(pub_field))
        };
        repos.push(RepoConfig {
            name: String::from(name),
            source: String::from(source),
            pub_key,
        });
    }
    Ok(repos)
}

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
    /// Parse a single canonical entry line from `index.stone`.
    #[forbid(unsafe_code)]
    pub fn parse_line(line: &str) -> Result<Self, &'static str> {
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
                    return Err("duplicate desc field in index entry");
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
                return Err("unexpected extra space in index entry");
            }
            let Some((k, v)) = token.split_once('=') else {
                return Err("malformed index entry token");
            };
            match k {
                "pkg" => {
                    if pkg.replace(v).is_some() {
                        return Err("duplicate pkg field in index entry");
                    }
                }
                "version" => {
                    if version.replace(v).is_some() {
                        return Err("duplicate version field in index entry");
                    }
                }
                "arch" => {
                    if arch.replace(v).is_some() {
                        return Err("duplicate arch field in index entry");
                    }
                }
                "size" => {
                    let parsed = v
                        .parse::<u64>()
                        .map_err(|_| "invalid size in index entry")?;
                    if size.replace(parsed).is_some() {
                        return Err("duplicate size field in index entry");
                    }
                }
                "sha256" => {
                    let parsed = hex_decode_32(v)?;
                    if digest.replace(parsed).is_some() {
                        return Err("duplicate sha256 field in index entry");
                    }
                }
                "file" => {
                    if file.replace(v).is_some() {
                        return Err("duplicate file field in index entry");
                    }
                }
                "depends" => {
                    let mut list = Vec::new();
                    if !v.is_empty() {
                        for dep in v.split(',') {
                            if dep.is_empty() {
                                return Err("empty dependency in index entry");
                            }
                            list.push(String::from(dep));
                        }
                    }
                    if depends.replace(list).is_some() {
                        return Err("duplicate depends field in index entry");
                    }
                }
                "kind" => {
                    if !matches!(v, "bin" | "sdk" | "src") {
                        return Err("invalid kind in index entry");
                    }
                    if kind.replace(v).is_some() {
                        return Err("duplicate kind field in index entry");
                    }
                }
                "makedepends" => {
                    let mut list = Vec::new();
                    if !v.is_empty() {
                        for dep in v.split(',') {
                            if dep.is_empty() {
                                return Err("empty makedepend in index entry");
                            }
                            list.push(String::from(dep));
                        }
                    }
                    if makedepends.replace(list).is_some() {
                        return Err("duplicate makedepends field in index entry");
                    }
                }
                _ => return Err("unknown field in index entry"),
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
        if !is_safe_rel_filename(file) {
            return Err("unsafe filename in index entry");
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

/// Guard against path traversal in repo-relative bundle filenames.
#[forbid(unsafe_code)]
pub fn is_safe_rel_filename(file: &str) -> bool {
    !file.is_empty()
        && !file.starts_with('/')
        && !file.contains('/')
        && !file.contains('\\')
        && !file.contains("..")
        && !file.bytes().any(|b| b.is_ascii_whitespace() || b == b'\0')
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
    /// Parse an `index.stone` UTF-8 text manifest.
    #[forbid(unsafe_code)]
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut lines = raw.lines().map(|l| l.strip_suffix('\r').unwrap_or(l));
        let first = lines.next().ok_or("empty repository index")?;
        if first != INDEX_HEADER_LINE {
            return Err("invalid index header line");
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
                return Err("malformed index header line");
            };
            match k {
                "repo" => {
                    if v.is_empty() {
                        return Err("empty repo header in index");
                    }
                    if repo.replace(String::from(v)).is_some() {
                        return Err("duplicate repo header in index");
                    }
                }
                "arch" => {
                    if v.is_empty() {
                        return Err("empty arch header in index");
                    }
                    if arch.replace(String::from(v)).is_some() {
                        return Err("duplicate arch header in index");
                    }
                }
                "generated_unix" => {
                    let ts = v
                        .parse::<u64>()
                        .map_err(|_| "invalid generated_unix header in index")?;
                    if generated_unix.replace(ts).is_some() {
                        return Err("duplicate generated_unix header in index");
                    }
                }
                "signer" => {
                    let pk = hex_decode_32(v)?;
                    if signer_pubkey.replace(pk).is_some() {
                        return Err("duplicate signer header in index");
                    }
                }
                "sig" => {
                    let s = hex_decode_64(v)?;
                    if signature.replace(s).is_some() {
                        return Err("duplicate sig header in index");
                    }
                }
                _ => return Err("unknown header field in index"),
            }
        }

        if !saw_separator {
            return Err("repository index missing '---' separator");
        }

        let repo = repo.ok_or("index missing repo header")?;
        let arch = arch.ok_or("index missing arch header")?;
        let generated_unix = generated_unix.ok_or("index missing generated_unix header")?;
        let signer_pubkey = signer_pubkey.ok_or("index missing signer header")?;
        let signature = signature.ok_or("index missing sig header")?;

        let mut entries = Vec::new();
        let mut raw_entries_body = String::new();
        for line in lines {
            if line.is_empty() {
                return Err("unexpected empty line in index entries section");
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

    /// Verify Ed25519 signature over canonical index header + entries.
    #[forbid(unsafe_code)]
    pub fn verify_signature(&self) -> Result<(), &'static str> {
        let signer_hex = hex_encode(&self.signer_pubkey);
        let msg = build_signing_message(
            &self.repo,
            &self.arch,
            self.generated_unix,
            &signer_hex,
            &self.raw_entries_body,
        );
        if !ed25519_verify(&self.signer_pubkey, &msg, &self.signature) {
            return Err("invalid Ed25519 signature on repository index");
        }
        Ok(())
    }

    /// Verify Ed25519 signature and check `signer_pubkey` against `allowed_pubkeys`.
    #[forbid(unsafe_code)]
    pub fn verify(&self, allowed_pubkeys: &[[u8; 32]]) -> Result<(), &'static str> {
        self.verify_signature()?;
        if !allowed_pubkeys
            .iter()
            .any(|pk| ct_eq(pk, &self.signer_pubkey))
        {
            return Err("index signer public key is not trusted");
        }
        Ok(())
    }
}

#[forbid(unsafe_code)]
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

#[forbid(unsafe_code)]
fn hex_decode_64(hex: &str) -> Result<[u8; 64], &'static str> {
    if hex.len() != 128 || !hex.is_ascii() {
        return Err("expected 128 hexadecimal characters (64 bytes)");
    }
    let hi = hex_decode_32(&hex[..64])?;
    let lo = hex_decode_32(&hex[64..])?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&hi);
    out[32..].copy_from_slice(&lo);
    Ok(out)
}

/// Compare two version strings (`0.1 < 0.2`, `1.2.0 < 1.10.0`, `1.0.0-rc1 < 1.0.0`).
#[forbid(unsafe_code)]
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let a = a.strip_prefix('v').or_else(|| a.strip_prefix('V')).unwrap_or(a);
    let b = b.strip_prefix('v').or_else(|| b.strip_prefix('V')).unwrap_or(b);

    let (a_main, a_pre) = match a.split_once('-') {
        Some((m, p)) => (m, Some(p)),
        None => (a, None),
    };
    let (b_main, b_pre) = match b.split_once('-') {
        Some((m, p)) => (m, Some(p)),
        None => (b, None),
    };

    let a_parts: Vec<&str> = a_main.split('.').collect();
    let b_parts: Vec<&str> = b_main.split('.').collect();
    let max_len = a_parts.len().max(b_parts.len());

    for idx in 0..max_len {
        let pa = a_parts.get(idx).copied().unwrap_or("0");
        let pb = b_parts.get(idx).copied().unwrap_or("0");
        let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            _ => pa.cmp(pb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }

    match (a_pre, b_pre) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => pa.cmp(pb),
    }
}

/// Case-insensitive ASCII substring check.
#[forbid(unsafe_code)]
pub fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
    })
}

/// A verified cached index paired with its repository configuration.
#[derive(Clone, Debug)]
pub struct LoadedRepoIndex {
    pub repo: RepoConfig,
    pub index: StoneRepoIndex,
}

/// A selected package candidate from a verified repository.
#[derive(Clone, Debug)]
pub struct RepoCandidate {
    pub repo: RepoConfig,
    pub entry: RepoIndexEntry,
}

/// Build a map of the best arch-compatible candidate for each package name across all verified repos.
#[forbid(unsafe_code)]
pub fn best_candidates(
    loaded: &[LoadedRepoIndex],
    target_arch: &str,
) -> BTreeMap<String, RepoCandidate> {
    let mut best: BTreeMap<String, RepoCandidate> = BTreeMap::new();
    for lr in loaded {
        for entry in &lr.index.entries {
            if !entry.arch.is_empty() && entry.arch != "any" && entry.arch != target_arch {
                continue;
            }
            let replace = match best.get(&entry.pkg) {
                None => true,
                Some(existing) => {
                    compare_versions(&entry.version, &existing.entry.version) == Ordering::Greater
                }
            };
            if replace {
                best.insert(
                    entry.pkg.clone(),
                    RepoCandidate {
                        repo: lr.repo.clone(),
                        entry: entry.clone(),
                    },
                );
            }
        }
    }
    best
}

/// Installed package summary used by dependency resolution & content-addressed upgrades.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledPkg {
    pub version: String,
    /// SHA-256 hex of the installed `.stone` bundle (from `<pkg>-meta`'s `bundle_sha256` tag).
    pub bundle_sha256: Option<String>,
    /// `true` when installed by `stone` (has a `<pkg>-meta` receipt in `cairn-store`).
    pub has_meta: bool,
}

#[cfg(test)]
impl InstalledPkg {
    pub fn from_version(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            bundle_sha256: None,
            has_meta: false,
        }
    }
}

/// Returns `true` when repository candidate `entry` is newer than `installed` OR is a
/// content-addressed rebuild of the same version (changed `.stone` bundle SHA-256).
#[forbid(unsafe_code)]
pub fn candidate_needs_upgrade(entry: &RepoIndexEntry, installed: &InstalledPkg) -> bool {
    match compare_versions(&entry.version, &installed.version) {
        Ordering::Greater => true,
        Ordering::Equal if installed.has_meta => {
            let repo_hex = hex_encode(&entry.sha256);
            installed.bundle_sha256.as_deref() != Some(repo_hex.as_str())
        }
        _ => false,
    }
}

/// One planned package action in topological dependency order.
#[derive(Clone, Debug)]
pub struct PlannedInstall {
    pub candidate: RepoCandidate,
    pub previous_version: Option<String>,
    pub is_dependency: bool,
    pub is_rebuild: bool,
}

/// Resolve topological dependency install order for `roots`, rejecting cycles and missing packages.
///
/// When `reinstall_roots` is `true`, explicitly requested roots are always included even when
/// version and bundle SHA-256 already match.
#[forbid(unsafe_code)]
pub fn resolve_install_plan(
    roots: &[&str],
    candidates: &BTreeMap<String, RepoCandidate>,
    installed: &BTreeMap<String, InstalledPkg>,
    reinstall_roots: bool,
) -> Result<Vec<PlannedInstall>, String> {
    let mut visiting: Vec<String> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut plan: Vec<PlannedInstall> = Vec::new();

    for &root in roots {
        resolve_dfs(
            root,
            true,
            reinstall_roots,
            candidates,
            installed,
            &mut visiting,
            &mut visited,
            &mut plan,
        )?;
    }
    Ok(plan)
}

/// Resolve missing `makedepends` (e.g. `tcc`, `cairn-sdk`) for a source build in topological order.
/// Dependencies already present in `installed` (at any version) are skipped.
#[forbid(unsafe_code)]
pub fn resolve_makedepends_plan(
    makedepends: &[String],
    candidates: &BTreeMap<String, RepoCandidate>,
    installed: &BTreeMap<String, InstalledPkg>,
) -> Result<Vec<PlannedInstall>, String> {
    let missing: Vec<&str> = makedepends
        .iter()
        .map(String::as_str)
        .filter(|dep| !installed.contains_key(*dep))
        .collect();
    if missing.is_empty() {
        return Ok(Vec::new());
    }
    let mut plan = resolve_install_plan(&missing, candidates, installed, false)?;
    for item in &mut plan {
        item.is_dependency = true;
    }
    Ok(plan)
}

#[forbid(unsafe_code)]
#[allow(clippy::too_many_arguments)]
fn resolve_dfs(
    name: &str,
    is_root: bool,
    reinstall_roots: bool,
    candidates: &BTreeMap<String, RepoCandidate>,
    installed: &BTreeMap<String, InstalledPkg>,
    visiting: &mut Vec<String>,
    visited: &mut BTreeSet<String>,
    plan: &mut Vec<PlannedInstall>,
) -> Result<(), String> {
    if let Some(pos) = visiting.iter().position(|n| n == name) {
        let mut cycle = String::new();
        for node in &visiting[pos..] {
            cycle.push_str(node);
            cycle.push_str(" -> ");
        }
        cycle.push_str(name);
        return Err(format!("dependency cycle detected: {cycle}"));
    }

    if visited.contains(name) {
        return Ok(());
    }

    let prev = installed.get(name);
    let prev_ver = prev.map(|p| p.version.clone());

    let Some(candidate) = candidates.get(name) else {
        if !is_root && prev.is_some() {
            visited.insert(String::from(name));
            return Ok(());
        }
        return Err(format!(
            "package '{name}' not found in any synced repository index"
        ));
    };

    let (needs_install, is_rebuild) = match prev {
        None => (true, false),
        Some(cur) => {
            let cmp = compare_versions(&candidate.entry.version, &cur.version);
            if cmp == Ordering::Greater {
                (true, false)
            } else if is_root && reinstall_roots {
                (true, true)
            } else if candidate_needs_upgrade(&candidate.entry, cur) {
                (true, true)
            } else {
                (false, false)
            }
        }
    };

    if !needs_install {
        visited.insert(String::from(name));
        return Ok(());
    }

    visiting.push(String::from(name));
    for dep in &candidate.entry.depends {
        resolve_dfs(
            dep,
            false,
            false,
            candidates,
            installed,
            visiting,
            visited,
            plan,
        )?;
    }
    visiting.pop();

    visited.insert(String::from(name));
    plan.push(PlannedInstall {
        candidate: candidate.clone(),
        previous_version: prev_ver,
        is_dependency: !is_root,
        is_rebuild,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn mock_candidate(pkg: &str, ver: &str, kind: &str, deps: &[&str], makedeps: &[&str]) -> RepoCandidate {
        RepoCandidate {
            repo: RepoConfig {
                name: String::from("cairn-core"),
                source: String::from("/host"),
                pub_key: None,
            },
            entry: RepoIndexEntry {
                pkg: String::from(pkg),
                version: String::from(ver),
                arch: String::from("aarch64"),
                size: 1024,
                sha256: [0u8; 32],
                file: format!("{pkg}.stone"),
                depends: deps.iter().map(|s| String::from(*s)).collect(),
                kind: String::from(kind),
                makedepends: makedeps.iter().map(|s| String::from(*s)).collect(),
                desc: format!("{pkg} description"),
            },
        }
    }

    #[test]
    fn parse_index_entry_supports_legacy_and_extended_kind_makedepends() {
        let hex64 = "00".repeat(32);
        let legacy = format!(
            "pkg=tcc version=0.9.28 arch=aarch64 size=12345 sha256={hex64} file=tcc.stone depends= desc=Tiny C Compiler"
        );
        let e1 = RepoIndexEntry::parse_line(&legacy).unwrap();
        assert_eq!(e1.pkg, "tcc");
        assert_eq!(e1.kind, "bin");
        assert!(e1.makedepends.is_empty());

        let extended = format!(
            "pkg=doom-src version=1.10 arch=aarch64 size=555 sha256={hex64} file=doom-src.stone depends= kind=src makedepends=tcc,cairn-sdk desc=DOOM source package"
        );
        let e2 = RepoIndexEntry::parse_line(&extended).unwrap();
        assert_eq!(e2.pkg, "doom-src");
        assert_eq!(e2.kind, "src");
        assert_eq!(
            e2.makedepends,
            vec![String::from("tcc"), String::from("cairn-sdk")]
        );
        assert_eq!(e2.desc, "DOOM source package");
    }

    #[test]
    fn makedepends_resolution_skips_installed_and_orders_transitive_deps() {
        let mut cands = BTreeMap::new();
        cands.insert(
            String::from("tcc"),
            mock_candidate("tcc", "0.9.28", "bin", &[], &[]),
        );
        cands.insert(
            String::from("cairn-sdk"),
            mock_candidate("cairn-sdk", "0.1.0", "sdk", &["base-headers"], &[]),
        );
        cands.insert(
            String::from("base-headers"),
            mock_candidate("base-headers", "0.1.0", "sdk", &[], &[]),
        );

        let mut installed = BTreeMap::new();
        installed.insert(String::from("tcc"), InstalledPkg::from_version("0.9.28"));

        let plan = resolve_makedepends_plan(
            &[String::from("tcc"), String::from("cairn-sdk")],
            &cands,
            &installed,
        )
        .unwrap();

        // tcc is already installed -> skipped; base-headers installed before cairn-sdk.
        let names: Vec<&str> = plan.iter().map(|p| p.candidate.entry.pkg.as_str()).collect();
        assert_eq!(names, vec!["base-headers", "cairn-sdk"]);
        assert!(plan.iter().all(|p| p.is_dependency));
    }

    #[test]
    fn install_plan_detects_cycles() {
        let mut cands = BTreeMap::new();
        cands.insert(
            String::from("a"),
            mock_candidate("a", "1.0", "bin", &["b"], &[]),
        );
        cands.insert(
            String::from("b"),
            mock_candidate("b", "1.0", "bin", &["a"], &[]),
        );
        let installed = BTreeMap::new();
        let err = resolve_install_plan(&["a"], &cands, &installed, false).unwrap_err();
        assert!(err.contains("dependency cycle"), "got: {err}");
    }

    #[test]
    fn same_version_rebuilt_sha256_and_reinstall_flag_trigger_upgrade() {
        let mut cand = mock_candidate("doom", "1.10", "bin", &[], &[]);
        cand.entry.sha256 = [0xABu8; 32];
        let mut cands = BTreeMap::new();
        cands.insert(String::from("doom"), cand);

        // 1. Installed with matching SHA-256 -> up to date unless reinstall=true.
        let mut installed = BTreeMap::new();
        installed.insert(
            String::from("doom"),
            InstalledPkg {
                version: String::from("1.10"),
                bundle_sha256: Some(hex_encode(&[0xABu8; 32])),
                has_meta: true,
            },
        );
        assert!(resolve_install_plan(&["doom"], &cands, &installed, false).unwrap().is_empty());
        let forced = resolve_install_plan(&["doom"], &cands, &installed, true).unwrap();
        assert_eq!(forced.len(), 1);
        assert!(forced[0].is_rebuild);

        // 2. Installed with different SHA-256 at the same version -> automatic rebuild upgrade.
        installed.get_mut("doom").unwrap().bundle_sha256 = Some(hex_encode(&[0x11u8; 32]));
        let rebuilt = resolve_install_plan(&["doom"], &cands, &installed, false).unwrap();
        assert_eq!(rebuilt.len(), 1);
        assert!(rebuilt[0].is_rebuild);
        assert_eq!(rebuilt[0].previous_version.as_deref(), Some("1.10"));
    }
}
