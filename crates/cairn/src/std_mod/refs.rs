//! Unified object-store and mounted-filesystem reference resolver (`cairn::std::refs`).
//!
//! Provides consistent, context-aware target resolution shared across Cairn CLI utilities
//! (`hexdump`, `play`, etc.) matching `cairn-sh` semantics:
//!
//! 1. Leading `/` → mounted filesystem path (`FsPath`).
//! 2. Leading `store:` → `cairn-store` (`StoreId` if `store:#<digits>`, else `StoreName`).
//! 3. Leading `#<digits>` → `cairn-store` object by numeric ID (`StoreId`).
//! 4. Bare name (no leading `/`):
//!    - Reads `CAIRN_CWD` (defaults to `"store"`).
//!    - When `CAIRN_CWD` starts with `/` (e.g. `"/host"`, `"/ext4"`): checks `<cwd>/<target>`
//!      on the mounted filesystem first, falling back to `cairn-store`.
//!    - When `CAIRN_CWD` is `"store"` (or unset): resolves in `cairn-store` first (checking
//!      `CAIRN_SCOPE` filters if set, then unscoped exact name match), falling back to the
//!      mounted filesystem if not found in the store.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::error::{Error, Result};
use crate::std_mod::store::StoreObjectInfo;
use crate::std_mod::{env, fs, store};

/// Canonical resolved reference to either a mounted-filesystem path or a `cairn-store` object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedRef {
    /// Absolute path on a mounted filesystem (e.g. `"/ext4/song.wav"` or `"/host/doom.stone"`).
    FsPath(String),
    /// Named object in `cairn-store`.
    StoreName(String),
    /// Numeric `cairn-store` object ID (e.g. `#39`).
    StoreId(u64),
}

impl ResolvedRef {
    /// Format this resolved reference as a canonical, scriptable handle.
    pub fn canonical(&self) -> String {
        match self {
            Self::FsPath(path) => path.clone(),
            Self::StoreId(id) => format!("#{id}"),
            Self::StoreName(name) => format!("store:{name}"),
        }
    }
}

/// Readable source opened by [`open_source`].
///
/// Mounted filesystem files remain streaming seekable [`fs::File`] handles so large files
/// (such as multi-megabyte archives or disk images) can be processed in bounded chunks,
/// while `cairn-store` objects are returned as verified byte buffers.
#[derive(Debug)]
pub enum RefSource {
    /// Streaming seekable handle to a mounted-filesystem file.
    File { path: String, file: fs::File },
    /// Verified payload bytes loaded from a `cairn-store` object.
    Bytes { label: String, data: Vec<u8> },
}

/// Parse a `#<digits>` object-ID token (e.g. `"#39"` -> `Some(39)`).
pub fn parse_store_id(token: &str) -> Option<u64> {
    let digits = token.strip_prefix('#')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn normalize_abs_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(p);
        }
        out
    }
}

fn parse_scope_env(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for item in raw.split([',', ' ', '\t']) {
        let tok = item.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some(label) = tok.strip_prefix('#') {
            if !label.is_empty() {
                out.push((String::from("tag"), String::from(label)));
            }
        } else if let Some((k, v)) = tok.split_once('=').or_else(|| tok.split_once(':'))
            && !k.is_empty()
            && !v.is_empty()
        {
            out.push((String::from(k), String::from(v)));
        }
    }
    out
}

fn obj_matches_scope(obj: &StoreObjectInfo, scope: &[(String, String)]) -> bool {
    scope
        .iter()
        .all(|(k, v)| obj.tags.iter().any(|(tk, tv)| tk == k && tv == v))
}

fn format_ambiguity_err(target: &str, matches: &[StoreObjectInfo]) -> Error {
    let mut msg = format!("ambiguous store object '{target}' — matching IDs:");
    for obj in matches {
        let _ = write!(msg, " #{}", obj.id);
        if let Some((_, sp)) = obj.tags.iter().find(|(k, _)| k == "space") {
            let _ = write!(msg, "(space={sp})");
        }
    }
    Error::Owned(msg)
}

fn find_store_object_by_id(id: u64) -> Result<StoreObjectInfo> {
    let objs = store::query(None)?;
    objs.into_iter()
        .find(|o| o.id == id)
        .ok_or_else(|| Error::Owned(format!("store object '#{id}' not found")))
}

fn resolve_store_by_name(
    name: &str,
    scope: &[(String, String)],
) -> Result<Option<StoreObjectInfo>> {
    let all = store::query(None)?;
    let exact: Vec<StoreObjectInfo> = all.into_iter().filter(|o| o.name == name).collect();
    if exact.is_empty() {
        return Ok(None);
    }

    if !scope.is_empty() {
        let scoped: Vec<StoreObjectInfo> = exact
            .iter()
            .filter(|o| obj_matches_scope(o, scope))
            .cloned()
            .collect();
        if scoped.len() == 1 {
            return Ok(scoped.into_iter().next());
        }
        if scoped.len() > 1 {
            return Err(format_ambiguity_err(name, &scoped));
        }
    }

    if exact.len() == 1 {
        return Ok(exact.into_iter().next());
    }
    Err(format_ambiguity_err(name, &exact))
}

/// Resolve a user-supplied target reference into a canonical [`ResolvedRef`].
///
/// Honors `CAIRN_CWD` (defaults to `"store"`) and `CAIRN_SCOPE` (comma-separated `k=v` pairs)
/// when resolving bare names without a leading `/`, `#`, or `store:` prefix.
pub fn resolve(target: &str) -> Result<ResolvedRef> {
    if target.is_empty() {
        return Err(Error::msg("empty target reference"));
    }

    // 1. Explicit absolute mounted-filesystem path.
    if target.starts_with('/') {
        return Ok(ResolvedRef::FsPath(normalize_abs_path(target)));
    }

    // 2. Explicit `store:` prefix (`store:#<id>` or `store:<name>`).
    if let Some(rest) = target.strip_prefix("store:") {
        if rest.is_empty() {
            return Err(Error::msg("empty store object name"));
        }
        if let Some(id) = parse_store_id(rest) {
            return Ok(ResolvedRef::StoreId(id));
        }
        return Ok(ResolvedRef::StoreName(String::from(rest)));
    }

    // 3. Explicit `#<id>` numeric store object handle.
    if let Some(id) = parse_store_id(target) {
        return Ok(ResolvedRef::StoreId(id));
    }

    // 4. Bare name: dispatch according to `CAIRN_CWD` and `CAIRN_SCOPE`.
    let cwd = env::var::<String>("CAIRN_CWD").unwrap_or_else(|| String::from("store"));
    let scope_raw = env::var::<String>("CAIRN_SCOPE").unwrap_or_default();
    let scope = parse_scope_env(&scope_raw);

    if cwd.starts_with('/') {
        let candidate = normalize_abs_path(&format!("{}/{}", cwd.trim_end_matches('/'), target));
        if fs::exists(&candidate) {
            return Ok(ResolvedRef::FsPath(candidate));
        }
        match resolve_store_by_name(target, &scope) {
            Ok(Some(obj)) => return Ok(ResolvedRef::StoreId(obj.id)),
            Ok(None) => {}
            Err(e @ Error::Owned(_)) => return Err(e),
            Err(_) => {}
        }
        return Err(Error::Owned(format!(
            "'{target}' not found in '{cwd}' or cairn-store"
        )));
    }

    // Default `store` context: resolve in `cairn-store` first, falling back to mounted FS.
    match resolve_store_by_name(target, &scope) {
        Ok(Some(obj)) => return Ok(ResolvedRef::StoreId(obj.id)),
        Ok(None) => {}
        Err(e @ Error::Owned(_)) => return Err(e),
        Err(_) => {
            // If `store::query` is unavailable, fall back directly to `store::get` by name
            // unless an explicit FS fallback exists.
            let abs = normalize_abs_path(&format!("/{target}"));
            if fs::exists(&abs) {
                return Ok(ResolvedRef::FsPath(abs));
            }
            return Ok(ResolvedRef::StoreName(String::from(target)));
        }
    }

    let abs = normalize_abs_path(&format!("/{target}"));
    if fs::exists(&abs) {
        return Ok(ResolvedRef::FsPath(abs));
    }

    Err(Error::Owned(format!(
        "'{target}' not found in cairn-store or filesystem"
    )))
}

/// Resolve `target` and read its full byte payload from either `fs` or `cairn-store`.
pub fn read_bytes(target: &str) -> Result<Vec<u8>> {
    match resolve(target)? {
        ResolvedRef::FsPath(path) => fs::read(&path),
        ResolvedRef::StoreName(name) => store::get(&name),
        ResolvedRef::StoreId(id) => {
            let obj = find_store_object_by_id(id)?;
            store::get(&obj.name)
        }
    }
}

/// Resolve `target` and open it as a [`RefSource`] (streaming [`fs::File`] for mounted
/// filesystem paths; verified byte buffer for `cairn-store` objects).
pub fn open_source(target: &str) -> Result<RefSource> {
    match resolve(target)? {
        ResolvedRef::FsPath(path) => {
            let file = fs::File::open(&path)?;
            Ok(RefSource::File { path, file })
        }
        ResolvedRef::StoreName(name) => {
            let data = store::get(&name)?;
            Ok(RefSource::Bytes {
                label: format!("store:{name}"),
                data,
            })
        }
        ResolvedRef::StoreId(id) => {
            let obj = find_store_object_by_id(id)?;
            let data = store::get(&obj.name)?;
            Ok(RefSource::Bytes {
                label: format!("#{} ({})", obj.id, obj.name),
                data,
            })
        }
    }
}

/// Return a concise human-readable description of what `target` resolves to.
pub fn describe(target: &str) -> Result<String> {
    match resolve(target)? {
        ResolvedRef::FsPath(path) => {
            let meta = fs::metadata(&path)?;
            if meta.is_dir {
                Ok(format!("{path} (dir)"))
            } else {
                Ok(format!("{path} (file, {} B)", meta.size))
            }
        }
        ResolvedRef::StoreId(id) => {
            let obj = find_store_object_by_id(id)?;
            Ok(format_store_obj_desc(&obj))
        }
        ResolvedRef::StoreName(name) => {
            let scope_raw = env::var::<String>("CAIRN_SCOPE").unwrap_or_default();
            let scope = parse_scope_env(&scope_raw);
            if let Ok(Some(obj)) = resolve_store_by_name(&name, &scope) {
                Ok(format_store_obj_desc(&obj))
            } else {
                Ok(format!("store:{name}"))
            }
        }
    }
}

fn format_store_obj_desc(obj: &StoreObjectInfo) -> String {
    let mut out = format!("store:#{} (name={}", obj.id, obj.name);
    if let Some((_, sp)) = obj.tags.iter().find(|(k, _)| k == "space") {
        let _ = write!(out, " space={sp}");
    }
    if let Some((_, kind)) = obj.tags.iter().find(|(k, _)| k == "kind") {
        let _ = write!(out, " kind={kind}");
    }
    let _ = write!(out, " {} B", obj.size);
    if obj.sealed {
        out.push_str(" sealed");
    }
    out.push(')');
    out
}

/// Resolve a destination target for commands that write output (e.g. `play --gen-wav <target>`),
/// honoring explicit `/path`, explicit `store:<name>`, or `CAIRN_CWD`.
pub fn resolve_write_target(target: &str) -> Result<ResolvedRef> {
    if target.is_empty() {
        return Err(Error::msg("empty target reference"));
    }
    if target.starts_with('/') {
        return Ok(ResolvedRef::FsPath(normalize_abs_path(target)));
    }
    if let Some(rest) = target.strip_prefix("store:") {
        if rest.is_empty() {
            return Err(Error::msg("empty store object name"));
        }
        return Ok(ResolvedRef::StoreName(rest.to_string()));
    }
    let cwd = env::var::<String>("CAIRN_CWD").unwrap_or_else(|| String::from("store"));
    if cwd.starts_with('/') {
        let joined = normalize_abs_path(&format!("{}/{}", cwd.trim_end_matches('/'), target));
        return Ok(ResolvedRef::FsPath(joined));
    }
    Ok(ResolvedRef::StoreName(target.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockHost, MockStoreObj, with_mock_runtime};

    fn seeded_host() -> MockHost {
        let mut host = MockHost::new()
            .with_file("/ext4/song.wav", b"RIFF-ext4")
            .with_file("/host/doom.stone", b"STONE-host")
            .with_file("/host/net.conf", b"host-net-conf");

        let mut obj1 = MockStoreObj::new(14, b"ELF-hello-linux");
        obj1.tags.insert(String::from("kind"), String::from("bin"));
        obj1.tags
            .insert(String::from("space"), String::from("system"));
        obj1.sealed = true;
        host.store.insert(String::from("hello-linux"), obj1);

        let mut obj2 = MockStoreObj::new(39, b"store-net-conf");
        obj2.tags
            .insert(String::from("kind"), String::from("config"));
        obj2.tags
            .insert(String::from("space"), String::from("net"));
        host.store.insert(String::from("net.conf"), obj2);

        let mut obj3 = MockStoreObj::new(40, b"RIFF-boot-jingle");
        obj3.tags
            .insert(String::from("kind"), String::from("audio"));
        host.store.insert(String::from("cairn-boot-jingle"), obj3);

        host
    }

    #[test]
    fn explicit_prefixes_fs_store_and_numeric_id() {
        with_mock_runtime(seeded_host(), || {
            // Explicit `/path`
            assert_eq!(
                resolve("/host/doom.stone").unwrap(),
                ResolvedRef::FsPath(String::from("/host/doom.stone"))
            );
            assert_eq!(read_bytes("/host/doom.stone").unwrap(), b"STONE-host");
            assert!(matches!(
                open_source("/host/doom.stone").unwrap(),
                RefSource::File { ref path, .. } if path == "/host/doom.stone"
            ));
            assert!(describe("/host/doom.stone").unwrap().contains("file, 10 B"));

            // Explicit `#<id>`
            assert_eq!(resolve("#14").unwrap(), ResolvedRef::StoreId(14));
            assert_eq!(read_bytes("#14").unwrap(), b"ELF-hello-linux");
            assert!(matches!(
                open_source("#14").unwrap(),
                RefSource::Bytes { ref data, .. } if data == b"ELF-hello-linux"
            ));
            let desc = describe("#14").unwrap();
            assert!(desc.contains("store:#14"), "desc={desc}");
            assert!(desc.contains("name=hello-linux"), "desc={desc}");
            assert!(desc.contains("sealed"), "desc={desc}");

            // Explicit `store:#<id>` and `store:<name>`
            assert_eq!(resolve("store:#40").unwrap(), ResolvedRef::StoreId(40));
            assert_eq!(read_bytes("store:#40").unwrap(), b"RIFF-boot-jingle");
            assert_eq!(
                resolve("store:net.conf").unwrap(),
                ResolvedRef::StoreName(String::from("net.conf"))
            );
            assert_eq!(read_bytes("store:net.conf").unwrap(), b"store-net-conf");

            // Missing numeric ID fails cleanly.
            assert!(read_bytes("#999").is_err());
            assert!(resolve("").is_err());
            assert!(resolve("store:").is_err());
        });
    }

    #[test]
    fn bare_name_resolves_store_first_in_default_context() {
        with_mock_runtime(seeded_host(), || {
            // Default (unset `CAIRN_CWD`) resolves bare names in `cairn-store` first.
            assert_eq!(resolve("hello-linux").unwrap(), ResolvedRef::StoreId(14));
            assert_eq!(read_bytes("hello-linux").unwrap(), b"ELF-hello-linux");
            assert_eq!(read_bytes("net.conf").unwrap(), b"store-net-conf");
            assert_eq!(read_bytes("cairn-boot-jingle").unwrap(), b"RIFF-boot-jingle");

            // Explicit `CAIRN_CWD=store` behaves identically.
            env::set_var("CAIRN_CWD", "store");
            assert_eq!(resolve("net.conf").unwrap(), ResolvedRef::StoreId(39));
            assert_eq!(read_bytes("net.conf").unwrap(), b"store-net-conf");

            // Fallback to FS when bare name is not in store (e.g. `ext4/song.wav`).
            assert_eq!(
                resolve("ext4/song.wav").unwrap(),
                ResolvedRef::FsPath(String::from("/ext4/song.wav"))
            );
            assert_eq!(read_bytes("ext4/song.wav").unwrap(), b"RIFF-ext4");

            // Unknown bare name fails cleanly.
            assert!(resolve("does-not-exist").is_err());
        });
    }

    #[test]
    fn bare_name_resolves_fs_first_when_cwd_is_mounted_fs() {
        let host = seeded_host().with_env("CAIRN_CWD", "/host");
        with_mock_runtime(host, || {
            // `net.conf` exists in BOTH `/host` and `cairn-store` -> `/host/net.conf` wins!
            assert_eq!(
                resolve("net.conf").unwrap(),
                ResolvedRef::FsPath(String::from("/host/net.conf"))
            );
            assert_eq!(read_bytes("net.conf").unwrap(), b"host-net-conf");

            // `doom.stone` is on `/host` -> streaming `RefSource::File`.
            match open_source("doom.stone").unwrap() {
                RefSource::File { path, mut file } => {
                    assert_eq!(path, "/host/doom.stone");
                    let mut buf = Vec::new();
                    file.read_to_end(&mut buf).unwrap();
                    assert_eq!(buf, b"STONE-host");
                }
                other => panic!("expected streaming File, got {other:?}"),
            }

            // `hello-linux` is NOT in `/host` -> seamlessly falls back to `cairn-store`!
            assert_eq!(resolve("hello-linux").unwrap(), ResolvedRef::StoreId(14));
            assert_eq!(read_bytes("hello-linux").unwrap(), b"ELF-hello-linux");

            // Explicit `store:net.conf` and `#39` still hit `cairn-store` even inside `/host`.
            assert_eq!(read_bytes("store:net.conf").unwrap(), b"store-net-conf");
            assert_eq!(read_bytes("#39").unwrap(), b"store-net-conf");
        });
    }

    #[test]
    fn scope_env_and_write_target_resolution() {
        let host = seeded_host()
            .with_env("CAIRN_CWD", "store")
            .with_env("CAIRN_SCOPE", "space=net,kind=config");
        with_mock_runtime(host, || {
            // Matching active `CAIRN_SCOPE` resolves directly.
            assert_eq!(resolve("net.conf").unwrap(), ResolvedRef::StoreId(39));
            // Non-matching scope falls back to unscoped exact match.
            assert_eq!(resolve("hello-linux").unwrap(), ResolvedRef::StoreId(14));

            // Write target resolution honors `CAIRN_CWD`, `/`, and `store:`.
            assert_eq!(
                resolve_write_target("out.wav").unwrap(),
                ResolvedRef::StoreName(String::from("out.wav"))
            );
            assert_eq!(
                resolve_write_target("/ext4/out.wav").unwrap(),
                ResolvedRef::FsPath(String::from("/ext4/out.wav"))
            );
            env::set_var("CAIRN_CWD", "/ext4");
            assert_eq!(
                resolve_write_target("out.wav").unwrap(),
                ResolvedRef::FsPath(String::from("/ext4/out.wav"))
            );
            assert_eq!(
                resolve_write_target("store:out.wav").unwrap(),
                ResolvedRef::StoreName(String::from("out.wav"))
            );
        });
    }

    #[test]
    fn canonical_formatting_and_parse_store_id_edge_cases() {
        assert_eq!(parse_store_id("#0"), Some(0));
        assert_eq!(parse_store_id("#42"), Some(42));
        assert_eq!(parse_store_id("#"), None);
        assert_eq!(parse_store_id("#config"), None);
        assert_eq!(parse_store_id("42"), None);

        assert_eq!(
            ResolvedRef::FsPath(String::from("/host/a")).canonical(),
            "/host/a"
        );
        assert_eq!(ResolvedRef::StoreId(39).canonical(), "#39");
        assert_eq!(
            ResolvedRef::StoreName(String::from("net.conf")).canonical(),
            "store:net.conf"
        );
    }
}
