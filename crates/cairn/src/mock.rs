//! Thread-local in-memory mock Cairn OS runtime for host-side (`cargo test`) testing of
//! L0 Cairn applications without booting QEMU.
//!
//! Available only on non-bare-metal targets (`#[cfg(not(target_os = "none"))]`). Each thread
//! maintains its own `RefCell<Option<MockHost>>` slot so parallel `cargo test` runs never
//! interfere with one another. When no [`MockHost`] is installed on the current thread, all
//! `cairn::std::*` APIs preserve their exact default behavior (e.g. returning
//! `Error::NotAvailable` when no Cairn kernel runtime is active).

extern crate std;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use cairn_abi::errno;

use crate::error::{Error, Result};
use crate::std_mod::env::EnvValue;
use crate::std_mod::fs::{DirEntry, Metadata};
use crate::std_mod::store::{StoreObjectInfo, StoreSnapshotInfo};

std::thread_local! {
    static ACTIVE_MOCK: RefCell<Option<MockHost>> = const { RefCell::new(None) };
}

/// One object stored in [`MockHost::store`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockStoreObj {
    pub id: u64,
    pub data: Vec<u8>,
    pub sealed: bool,
    pub tags: BTreeMap<String, String>,
}

impl MockStoreObj {
    /// Construct an unsealed, untagged mock store object with the given `id` and `data`.
    pub fn new(id: u64, data: impl Into<Vec<u8>>) -> Self {
        Self {
            id,
            data: data.into(),
            sealed: false,
            tags: BTreeMap::new(),
        }
    }
}

/// One point-in-time snapshot recorded in [`MockHost::snapshots`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockStoreSnapshot {
    pub id: u64,
    pub name: String,
    pub objects: BTreeMap<String, MockStoreObj>,
}

/// One SAK Inbox permission or launch-attestation request recorded in [`MockHost::perm_requests`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockPermRequest {
    pub req_id: u64,
    pub cap_kind: u16,
    pub scope: u8,
    pub target: String,
    pub reason: String,
    pub binary_sha256: [u8; 32],
    pub state: u8,
    pub granted_scope: u8,
}

/// In-memory Cairn OS host backing `cairn::std::{io, env, fs, store, time, random}` during
/// host-side unit tests via [`with_mock_runtime`].
#[derive(Clone, Debug)]
pub struct MockHost {
    /// Captured stdout bytes (written by `print!`, `println!`, `io::write_*`).
    pub stdout: Vec<u8>,
    /// Queued stdin bytes (consumed by `io::read_stdin` / `io::read_byte`).
    pub stdin: VecDeque<u8>,
    /// Command-line arguments exposed via `cairn::std::env::{args, arg, argc, with_arg}`.
    pub args: Vec<String>,
    /// Launch flags bitmask exposed via `cairn::std::env::{launch_flags, is_interactive}`.
    pub launch_flags: u32,
    /// Domain environment variables exposed via `cairn::std::env::{var, vars, set_var, remove_var}`.
    pub env: BTreeMap<String, String>,
    /// Preserves rich typed `EnvValue` variants (e.g. `EnvValue::Cap`) when set via `env::set_var`.
    typed_env: BTreeMap<String, EnvValue>,
    /// Virtual filesystem file contents keyed by normalized absolute path (e.g. `"/ext4/notes.txt"`).
    pub files: BTreeMap<String, Vec<u8>>,
    /// Explicitly tracked virtual directories (pre-populated with `"/"`, `"/ext4"`, `"/boot"`).
    pub dirs: BTreeSet<String>,
    /// Virtual `cairn-store` objects keyed by object name.
    pub store: BTreeMap<String, MockStoreObj>,
    /// Virtual `cairn-store` snapshots in creation order.
    pub snapshots: Vec<MockStoreSnapshot>,
    /// Recorded `cairn::perm::request` / `request_attestation` submissions.
    pub perm_requests: Vec<MockPermRequest>,
    next_obj_id: u64,
    next_snap_id: u64,
    next_perm_req_id: u64,
    /// Current monotonic clock value in nanoseconds (auto-advances by `mono_step_ns` on each read).
    pub mono_ns: u64,
    /// Step added to `mono_ns` each time `cairn::std::time::now_ns()` is called (default `1_000` ns).
    pub mono_step_ns: u64,
    /// Wall-clock UTC Unix timestamp in seconds returned by `cairn::std::time::wall_clock_unix_secs()`.
    pub wall_unix_secs: u64,
    /// Seed / state for deterministic SHA-256-backed `cairn::std::random::{fill_bytes, next_u64}`.
    pub rng_state: u64,
}

impl Default for MockHost {
    fn default() -> Self {
        Self::new()
    }
}

impl MockHost {
    /// Create a fresh [`MockHost`] with standard virtual mount roots (`"/"`, `"/ext4"`, `"/boot"`),
    /// a non-zero initial monotonic clock (`1_000_000_000` ns, stepping by `1_000` ns), a realistic
    /// UTC wall clock (`1_700_000_000`), and a deterministic RNG seed.
    pub fn new() -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(String::from("/"));
        dirs.insert(String::from("/ext4"));
        dirs.insert(String::from("/boot"));
        Self {
            stdout: Vec::new(),
            stdin: VecDeque::new(),
            args: Vec::new(),
            launch_flags: 0,
            env: BTreeMap::new(),
            typed_env: BTreeMap::new(),
            files: BTreeMap::new(),
            dirs,
            store: BTreeMap::new(),
            snapshots: Vec::new(),
            perm_requests: Vec::new(),
            next_obj_id: 1,
            next_snap_id: 1,
            next_perm_req_id: 1,
            mono_ns: 1_000_000_000,
            mono_step_ns: 1_000,
            wall_unix_secs: 1_700_000_000,
            rng_state: 0x4341_4952_4E5F_524E,
        }
    }

    /// Pre-load bytes into `stdin`.
    pub fn with_stdin(mut self, data: impl AsRef<[u8]>) -> Self {
        self.stdin.extend(data.as_ref().iter().copied());
        self
    }

    /// Set command-line arguments returned by `cairn::std::env::args()`.
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Pre-populate an environment variable in `self.env`.
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let k = key.into();
        let v = value.into();
        self.typed_env.remove(&k);
        self.env.insert(k, v);
        self
    }

    /// Pre-populate a file in `self.files` (path is normalized automatically).
    pub fn with_file(mut self, path: impl AsRef<str>, data: impl AsRef<[u8]>) -> Self {
        let norm = normalize_path(path.as_ref());
        self.ensure_parent_dirs(&norm);
        self.files.insert(norm, data.as_ref().to_vec());
        self
    }

    /// Set the deterministic RNG seed (`rng_state`).
    pub fn with_seed(mut self, seed: u64) -> Self {
        self.rng_state = seed;
        self
    }

    /// Set initial `mono_ns` and `wall_unix_secs` clock values.
    pub fn with_clock(mut self, mono_ns: u64, wall_unix_secs: u64) -> Self {
        self.mono_ns = mono_ns;
        self.wall_unix_secs = wall_unix_secs;
        self
    }

    /// Return captured stdout decoded as UTF-8 (lossy if non-UTF-8 bytes were written).
    pub fn stdout_str(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub(crate) fn perm_request(
        &mut self,
        cap_kind: u16,
        scope: u8,
        target: &str,
        reason: &str,
        binary_sha256: &[u8; 32],
    ) -> Result<(u64, u8)> {
        let req_id = self.next_perm_req_id;
        self.next_perm_req_id = self.next_perm_req_id.saturating_add(1).max(1);
        let state = cairn_svc::perm::perm_state::PENDING;
        self.perm_requests.push(MockPermRequest {
            req_id,
            cap_kind,
            scope,
            target: String::from(target),
            reason: String::from(reason),
            binary_sha256: *binary_sha256,
            state,
            granted_scope: 0,
        });
        Ok((req_id, state))
    }

    pub(crate) fn perm_poll(&self, req_id: u64) -> Result<(u8, u8)> {
        let Some(req) = self.perm_requests.iter().find(|r| r.req_id == req_id) else {
            return Err(Error::Errno(errno::ERR_INVAL));
        };
        Ok((req.state, req.granted_scope))
    }

    // -------------------------------------------------------------------------
    // Console I/O
    // -------------------------------------------------------------------------

    pub(crate) fn write_stdout(&mut self, bytes: &[u8]) {
        self.stdout.extend_from_slice(bytes);
    }

    pub(crate) fn read_stdin(&mut self, dst: &mut [u8]) -> usize {
        let mut n = 0;
        while n < dst.len() {
            let Some(b) = self.stdin.pop_front() else {
                break;
            };
            dst[n] = b;
            n += 1;
        }
        n
    }

    // -------------------------------------------------------------------------
    // Environment
    // -------------------------------------------------------------------------

    pub(crate) fn get_env(&self, key: &str) -> Option<EnvValue> {
        let raw = self.env.get(key)?;
        if let Some(typed) = self.typed_env.get(key)
            && typed.to_string_value() == *raw
        {
            return Some(typed.clone());
        }
        Some(EnvValue::Str(raw.clone()))
    }

    pub(crate) fn all_env(&self) -> Vec<(String, EnvValue)> {
        self.env
            .keys()
            .filter_map(|k| self.get_env(k).map(|v| (k.clone(), v)))
            .collect()
    }

    pub(crate) fn set_env(&mut self, key: &str, value: EnvValue) {
        let k = String::from(key);
        let s = value.to_string_value();
        self.env.insert(k.clone(), s);
        self.typed_env.insert(k, value);
    }

    pub(crate) fn remove_env(&mut self, key: &str) -> bool {
        self.typed_env.remove(key);
        self.env.remove(key).is_some()
    }

    // -------------------------------------------------------------------------
    // Virtual Filesystem (`/ext4/...`, `/boot/...`)
    // -------------------------------------------------------------------------

    fn ensure_parent_dirs(&mut self, norm_path: &str) {
        if norm_path.is_empty() || norm_path == "/" {
            return;
        }
        let mut cur = norm_path;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if parent.is_empty() {
                self.dirs.insert(String::from("/"));
                break;
            }
            self.dirs.insert(String::from(parent));
            cur = parent;
        }
    }

    fn has_file_exact(&self, norm: &str) -> Option<&Vec<u8>> {
        if let Some(v) = self.files.get(norm) {
            return Some(v);
        }
        self.files
            .iter()
            .find(|(k, _)| normalize_path(k) == norm)
            .map(|(_, v)| v)
    }

    fn is_dir_path(&self, norm: &str) -> bool {
        if norm.is_empty() {
            return false;
        }
        if self.has_file_exact(norm).is_some() {
            return false;
        }
        if norm == "/" || self.dirs.iter().any(|d| normalize_path(d) == norm) {
            return true;
        }
        let prefix = format!("{norm}/");
        self.files
            .keys()
            .any(|k| normalize_path(k).starts_with(&prefix))
            || self
                .dirs
                .iter()
                .any(|d| normalize_path(d).starts_with(&prefix))
    }

    pub fn fs_read(&self, path: &str) -> Result<Vec<u8>> {
        let norm = normalize_path(path);
        if norm.is_empty() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        self.has_file_exact(&norm)
            .cloned()
            .ok_or(Error::Errno(errno::ERR_INVAL))
    }

    pub fn fs_read_at(&self, path: &str, offset: u64, dst: &mut [u8]) -> Result<usize> {
        let norm = normalize_path(path);
        let data = self
            .has_file_exact(&norm)
            .ok_or(Error::Errno(errno::ERR_INVAL))?;
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= data.len() || dst.is_empty() {
            return Ok(0);
        }
        let avail = &data[off..];
        let n = avail.len().min(dst.len());
        dst[..n].copy_from_slice(&avail[..n]);
        Ok(n)
    }

    pub fn fs_write(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let norm = normalize_path(path);
        if norm.is_empty() || norm == "/" || self.is_dir_path(&norm) {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        self.ensure_parent_dirs(&norm);
        // Remove any unnormalized alias before inserting canonical normalized key.
        let alias = self
            .files
            .keys()
            .find(|k| k.as_str() != norm.as_str() && normalize_path(k) == norm)
            .cloned();
        if let Some(old_key) = alias {
            self.files.remove(&old_key);
        }
        self.files.insert(norm, data.to_vec());
        Ok(())
    }

    pub fn fs_write_at(&mut self, path: &str, offset: u64, src: &[u8]) -> Result<usize> {
        let norm = normalize_path(path);
        if norm.is_empty() || norm == "/" || self.is_dir_path(&norm) {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        let off = usize::try_from(offset).map_err(|_| Error::Errno(errno::ERR_OVERFLOW))?;
        let end = off
            .checked_add(src.len())
            .ok_or(Error::Errno(errno::ERR_OVERFLOW))?;
        self.ensure_parent_dirs(&norm);
        let buf = self.files.entry(norm).or_default();
        if end > buf.len() {
            buf.resize(end, 0);
        }
        buf[off..end].copy_from_slice(src);
        Ok(src.len())
    }

    pub fn fs_create_dir(&mut self, path: &str) -> Result<()> {
        let norm = normalize_path(path);
        if norm.is_empty() || self.has_file_exact(&norm).is_some() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        self.ensure_parent_dirs(&norm);
        self.dirs.insert(norm);
        Ok(())
    }

    pub fn fs_remove(&mut self, path: &str) -> Result<()> {
        let norm = normalize_path(path);
        if norm.is_empty() || norm == "/" {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        if let Some(key) = self
            .files
            .keys()
            .find(|k| normalize_path(k) == norm)
            .cloned()
        {
            self.files.remove(&key);
            return Ok(());
        }
        if self.is_dir_path(&norm) {
            let prefix = format!("{norm}/");
            let has_children = self
                .files
                .keys()
                .any(|k| normalize_path(k).starts_with(&prefix))
                || self
                    .dirs
                    .iter()
                    .any(|d| normalize_path(d).starts_with(&prefix));
            if has_children {
                return Err(Error::Errno(errno::ERR_BUSY));
            }
            self.dirs.retain(|d| normalize_path(d) != norm);
            return Ok(());
        }
        Err(Error::Errno(errno::ERR_INVAL))
    }

    pub fn fs_metadata(&self, path: &str) -> Result<Metadata> {
        let norm = normalize_path(path);
        if norm.is_empty() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        if let Some(data) = self.has_file_exact(&norm) {
            return Ok(Metadata {
                is_dir: false,
                size: data.len() as u64,
            });
        }
        if self.is_dir_path(&norm) {
            return Ok(Metadata {
                is_dir: true,
                size: 0,
            });
        }
        Err(Error::Errno(errno::ERR_INVAL))
    }

    pub fn fs_read_dir(&self, path: &str) -> Result<Vec<DirEntry>> {
        let norm = normalize_path(path);
        if !self.is_dir_path(&norm) {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        let prefix = if norm == "/" {
            String::from("/")
        } else {
            format!("{norm}/")
        };

        let mut entries: BTreeMap<String, DirEntry> = BTreeMap::new();

        for (file_path, data) in &self.files {
            let nf = normalize_path(file_path);
            let Some(rest) = nf.strip_prefix(&prefix) else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            if let Some((subdir, _)) = rest.split_once('/') {
                entries
                    .entry(String::from(subdir))
                    .or_insert_with(|| DirEntry {
                        name: String::from(subdir),
                        is_dir: true,
                        size: 0,
                    });
            } else {
                entries.insert(
                    String::from(rest),
                    DirEntry {
                        name: String::from(rest),
                        is_dir: false,
                        size: data.len() as u64,
                    },
                );
            }
        }

        for dir_path in &self.dirs {
            let nd = normalize_path(dir_path);
            let Some(rest) = nd.strip_prefix(&prefix) else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            let child = rest.split('/').next().unwrap_or(rest);
            if !child.is_empty() {
                entries
                    .entry(String::from(child))
                    .or_insert_with(|| DirEntry {
                        name: String::from(child),
                        is_dir: true,
                        size: 0,
                    });
            }
        }

        Ok(entries.into_values().collect())
    }

    // -------------------------------------------------------------------------
    // Virtual `cairn-store`
    // -------------------------------------------------------------------------

    fn alloc_obj_id(&mut self) -> u64 {
        let max_existing = self.store.values().map(|o| o.id).max().unwrap_or(0);
        if self.next_obj_id <= max_existing {
            self.next_obj_id = max_existing.saturating_add(1);
        }
        let id = self.next_obj_id;
        self.next_obj_id = self.next_obj_id.saturating_add(1);
        id
    }

    pub fn store_put(&mut self, name: &str, data: &[u8]) -> Result<()> {
        if name.is_empty() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        if let Some(existing) = self.store.get_mut(name) {
            if existing.sealed {
                return Err(Error::Errno(errno::ERR_PERM));
            }
            existing.data = data.to_vec();
            return Ok(());
        }
        let id = self.alloc_obj_id();
        self.store
            .insert(String::from(name), MockStoreObj::new(id, data.to_vec()));
        Ok(())
    }

    pub fn store_get(&self, name: &str) -> Result<Vec<u8>> {
        self.store
            .get(name)
            .map(|o| o.data.clone())
            .ok_or(Error::Errno(errno::ERR_INVAL))
    }

    pub fn store_tag(&mut self, name: &str, key: &str, value: Option<&str>) -> Result<()> {
        if key.is_empty() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        let obj = self
            .store
            .get_mut(name)
            .ok_or(Error::Errno(errno::ERR_INVAL))?;
        if obj.sealed {
            return Err(Error::Errno(errno::ERR_PERM));
        }
        match value {
            Some(v) => {
                obj.tags.insert(String::from(key), String::from(v));
            }
            None => {
                obj.tags.remove(key);
            }
        }
        Ok(())
    }

    pub fn store_seal(&mut self, name: &str) -> Result<()> {
        let obj = self
            .store
            .get_mut(name)
            .ok_or(Error::Errno(errno::ERR_INVAL))?;
        obj.sealed = true;
        Ok(())
    }

    pub fn store_delete(&mut self, name: &str) -> Result<()> {
        let obj = self.store.get(name).ok_or(Error::Errno(errno::ERR_INVAL))?;
        if obj.sealed {
            return Err(Error::Errno(errno::ERR_PERM));
        }
        self.store.remove(name);
        Ok(())
    }

    pub fn store_query(&self, filter: Option<&str>) -> Result<Vec<StoreObjectInfo>> {
        let tokens: Vec<&str> = filter
            .unwrap_or("")
            .split_whitespace()
            .filter(|t| !t.is_empty())
            .collect();
        let mut out = Vec::new();
        for (name, obj) in &self.store {
            let mut matched = true;
            for tok in &tokens {
                if let Some((k, v)) = tok.split_once('=') {
                    if obj.tags.get(k).map(String::as_str) != Some(v) {
                        matched = false;
                        break;
                    }
                } else if !name.contains(*tok) && !obj.tags.contains_key(*tok) {
                    matched = false;
                    break;
                }
            }
            if matched {
                out.push(StoreObjectInfo {
                    id: obj.id,
                    name: name.clone(),
                    size: obj.data.len() as u64,
                    sealed: obj.sealed,
                    tags: obj
                        .tags
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                });
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.name.cmp(&b.name)));
        Ok(out)
    }

    pub fn store_snap_create(&mut self, label: &str) -> Result<u64> {
        if label.is_empty() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }
        if self.snapshots.iter().any(|s| s.name == label) {
            return Err(Error::Errno(errno::ERR_DUP_SLOT));
        }
        let max_id = self.snapshots.iter().map(|s| s.id).max().unwrap_or(0);
        if self.next_snap_id <= max_id {
            self.next_snap_id = max_id.saturating_add(1);
        }
        let id = self.next_snap_id;
        self.next_snap_id = self.next_snap_id.saturating_add(1);
        self.snapshots.push(MockStoreSnapshot {
            id,
            name: String::from(label),
            objects: self.store.clone(),
        });
        Ok(id)
    }

    pub fn store_snap_list(&self) -> Result<Vec<StoreSnapshotInfo>> {
        Ok(self
            .snapshots
            .iter()
            .map(|s| StoreSnapshotInfo {
                id: s.id,
                name: s.name.clone(),
                object_count: s.objects.len() as u64,
            })
            .collect())
    }

    pub fn store_rollback(&mut self, label: &str) -> Result<()> {
        let snap = self
            .snapshots
            .iter()
            .find(|s| s.name == label)
            .cloned()
            .ok_or(Error::Errno(errno::ERR_INVAL))?;
        self.store = snap.objects;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Virtual Clocks & Deterministic CSPRNG
    // -------------------------------------------------------------------------

    pub(crate) fn tick_mono_ns(&mut self) -> u64 {
        let now = self.mono_ns;
        self.mono_ns = self.mono_ns.saturating_add(self.mono_step_ns);
        now
    }

    pub(crate) fn sleep_ns(&mut self, duration_ns: u64) {
        self.mono_ns = self.mono_ns.saturating_add(duration_ns);
    }

    pub(crate) fn fill_random(&mut self, dst: &mut [u8]) {
        let mut offset = 0usize;
        while offset < dst.len() {
            self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.rng_state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            let mixed = z ^ (z >> 31);

            let mut h = cairn_crypto::Sha256::new();
            h.update(b"cairn-mock-rng-v1\0");
            h.update(&self.rng_state.to_le_bytes());
            h.update(&mixed.to_le_bytes());
            let block = h.finalize();

            let take = (dst.len() - offset).min(block.len());
            dst[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
        }
    }
}

fn normalize_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    if parts.is_empty() {
        return String::from("/");
    }
    let mut out = String::with_capacity(path.len() + 1);
    for p in parts {
        out.push('/');
        out.push_str(p);
    }
    out
}

/// Execute `f` if a [`MockHost`] is active on the current thread, returning `None` otherwise.
#[inline]
pub(crate) fn with_active_mock<R>(f: impl FnOnce(&mut MockHost) -> R) -> Option<R> {
    ACTIVE_MOCK.with(|cell| {
        let mut slot = cell.borrow_mut();
        slot.as_mut().map(f)
    })
}

struct MockRuntimeGuard {
    prev: Option<MockHost>,
}

impl MockRuntimeGuard {
    fn install(host: MockHost) -> Self {
        let prev = ACTIVE_MOCK.with(|cell| cell.borrow_mut().replace(host));
        Self { prev }
    }

    fn finish(mut self) -> MockHost {
        let active = ACTIVE_MOCK.with(|cell| {
            let mut slot = cell.borrow_mut();
            let cur = slot.take();
            *slot = self.prev.take();
            cur
        });
        core::mem::forget(self);
        active.expect("MockHost unexpectedly absent at end of with_mock_runtime")
    }
}

impl Drop for MockRuntimeGuard {
    fn drop(&mut self) {
        let _ = ACTIVE_MOCK.try_with(|cell| {
            if let Ok(mut slot) = cell.try_borrow_mut() {
                *slot = self.prev.take();
            }
        });
    }
}

/// Run closure `f` with `host` installed as the active thread-local Cairn mock runtime,
/// returning `(final_host, result)`.
///
/// Safe for parallel `cargo test` execution (strictly thread-local) and unwind-safe (restores
/// the previous thread-local state if `f` panics).
pub fn with_mock_runtime<F, R>(host: MockHost, f: F) -> (MockHost, R)
where
    F: FnOnce() -> R,
{
    let guard = MockRuntimeGuard::install(host);
    let result = f();
    let final_host = guard.finish();
    (final_host, result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::std::{env, fs, io, random, store, time};
    use crate::{print, println};
    use cairn_abi::{CapId, errno};

    #[test]
    fn mock_io_and_env_round_trip() {
        let host = MockHost::new()
            .with_stdin(b"hello\n")
            .with_args(["app", "--verbose"])
            .with_env("THEME", "solarized")
            .with_env("TABSTOP", "8");

        let (host, ()) = with_mock_runtime(host, || {
            println!("greeting: {}", "cairn");
            print!("tail");
            io::flush();

            let mut buf = [0u8; 16];
            let n = io::read_stdin(&mut buf).expect("read_stdin");
            assert_eq!(&buf[..n], b"hello\n");
            assert_eq!(io::read_byte(), None);

            assert_eq!(env::argc(), 2);
            assert_eq!(env::arg(0).as_deref(), Some("app"));
            assert_eq!(env::with_arg(1, |s| s.len()), Some(9));
            assert_eq!(env::args(), alloc::vec!["app", "--verbose"]);

            assert_eq!(env::var::<String>("THEME").as_deref(), Some("solarized"));
            assert_eq!(env::var::<usize>("TABSTOP"), Some(8));
            assert_eq!(env::var_or("MISSING", 42u32), 42);

            env::set_var("THEME", "nord");
            env::set_var("DEBUG", true);
            env::set_var("BROKER", CapId(19));

            assert_eq!(env::var::<String>("THEME").as_deref(), Some("nord"));
            assert_eq!(env::var::<bool>("DEBUG"), Some(true));
            assert_eq!(env::var::<CapId>("BROKER"), Some(CapId(19)));
            assert!(env::remove_var("TABSTOP"));
            assert!(!env::remove_var("TABSTOP"));
            assert_eq!(env::var::<usize>("TABSTOP"), None);
        });

        assert_eq!(host.stdout_str(), "greeting: cairn\r\ntail");
        assert_eq!(host.env.get("THEME").map(String::as_str), Some("nord"));
        assert_eq!(host.env.get("DEBUG").map(String::as_str), Some("true"));
        assert!(!host.env.contains_key("TABSTOP"));
    }

    #[test]
    fn mock_fs_operations_and_file_handle() {
        let host = MockHost::new().with_file("/boot/README.TXT", b"cairn boot");

        let (host, ()) = with_mock_runtime(host, || {
            assert_eq!(fs::read_to_string("/boot/README.TXT").unwrap(), "cairn boot");
            assert!(fs::exists("/boot/README.TXT"));
            assert!(!fs::exists("/ext4/notes.txt"));

            fs::create_dir("/ext4/docs").unwrap();
            assert!(fs::metadata("/ext4/docs").unwrap().is_dir);

            fs::write("/ext4/docs/plan.txt", b"wave 6 mock").unwrap();
            assert_eq!(fs::read("/ext4/docs/plan.txt").unwrap(), b"wave 6 mock");
            let meta = fs::metadata("/ext4/docs/plan.txt").unwrap();
            assert!(!meta.is_dir);
            assert_eq!(meta.size, 11);

            fs::write("/ext4/top.bin", b"1234").unwrap();
            let entries = fs::read_dir("/ext4").unwrap();
            assert_eq!(
                entries,
                alloc::vec![
                    DirEntry {
                        name: String::from("docs"),
                        is_dir: true,
                        size: 0,
                    },
                    DirEntry {
                        name: String::from("top.bin"),
                        is_dir: false,
                        size: 4,
                    },
                ]
            );

            // Seekable File handle test.
            let mut f = fs::File::create("/ext4/stream.dat").unwrap();
            f.write_all(b"abcdef").unwrap();
            assert_eq!(f.seek(fs::SeekFrom::Start(2)).unwrap(), 2);
            f.write_all(b"XY").unwrap();
            f.rewind().unwrap();
            let mut content = Vec::new();
            f.read_to_end(&mut content).unwrap();
            assert_eq!(content, b"abXYef");

            // Read-only File::open rejects writes with ERR_PERM.
            let mut ro = fs::File::open("/ext4/stream.dat").unwrap();
            assert_eq!(ro.write(b"z"), Err(Error::Errno(errno::ERR_PERM)));

            // Non-empty directory removal rejected with ERR_BUSY.
            assert_eq!(fs::remove("/ext4/docs"), Err(Error::Errno(errno::ERR_BUSY)));

            // Remove file then empty directory.
            fs::remove("/ext4/docs/plan.txt").unwrap();
            assert!(!fs::exists("/ext4/docs/plan.txt"));
            fs::remove("/ext4/docs").unwrap();
            assert!(!fs::exists("/ext4/docs"));
        });

        assert!(host.files.contains_key("/ext4/top.bin"));
        assert!(!host.files.contains_key("/ext4/docs/plan.txt"));
    }

    #[test]
    fn mock_store_crud_tags_seal_query_and_snapshots() {
        let (host, ()) = with_mock_runtime(MockHost::new(), || {
            store::put("doc/readme", b"v1 readme").unwrap();
            store::tag("doc/readme", "kind", Some("doc")).unwrap();
            store::tag("doc/readme", "lang", Some("en")).unwrap();
            assert_eq!(store::get_string("doc/readme").unwrap(), "v1 readme");
            assert!(store::exists("doc/readme").unwrap());

            store::put("doc/draft", b"wip").unwrap();
            store::tag("doc/draft", "kind", Some("doc")).unwrap();
            store::tag("doc/draft", "author", Some("alice")).unwrap();
            store::tag("doc/draft", "temp", Some("yes")).unwrap();
            store::tag("doc/draft", "temp", None).unwrap();
            assert!(
                store::Query::new()
                    .has_tag("temp")
                    .run()
                    .unwrap()
                    .is_empty()
            );

            store::put("bin/app", b"\x7fELF").unwrap();
            store::tag("bin/app", "kind", Some("bin")).unwrap();

            // Seal doc/readme -> immutable.
            store::seal("doc/readme").unwrap();
            assert_eq!(
                store::put("doc/readme", b"overwrite"),
                Err(Error::Errno(errno::ERR_PERM))
            );
            assert_eq!(
                store::tag("doc/readme", "lang", Some("fr")),
                Err(Error::Errno(errno::ERR_PERM))
            );
            assert_eq!(
                store::delete("doc/readme"),
                Err(Error::Errno(errno::ERR_PERM))
            );

            // Fluent Query builder.
            let docs = store::Query::new()
                .tag("kind", "doc")
                .name_prefix("doc/")
                .run()
                .unwrap();
            assert_eq!(docs.len(), 2);

            let sealed_docs = store::Query::new()
                .tag("kind", "doc")
                .sealed(true)
                .run()
                .unwrap();
            assert_eq!(sealed_docs.len(), 1);
            assert_eq!(sealed_docs[0].name, "doc/readme");

            let authored = store::Query::new()
                .has_tag("author")
                .limit(1)
                .run()
                .unwrap();
            assert_eq!(authored.len(), 1);
            assert_eq!(authored[0].name, "doc/draft");

            // Take snapshot, mutate & delete, then roll back.
            let snap_id = store::snap_create("clean-v1").unwrap();
            assert!(snap_id >= 1);
            let snaps = store::snap_list().unwrap();
            assert_eq!(snaps.len(), 1);
            assert_eq!(snaps[0].name, "clean-v1");
            assert_eq!(snaps[0].object_count, 3);

            store::put("doc/draft", b"mutated").unwrap();
            store::delete("bin/app").unwrap();
            store::put("tmp/extra", b"temp").unwrap();
            assert!(!store::exists("bin/app").unwrap());
            assert_eq!(store::get("doc/draft").unwrap(), b"mutated");

            store::rollback("clean-v1").unwrap();
            assert_eq!(store::get("doc/draft").unwrap(), b"wip");
            assert_eq!(store::get("bin/app").unwrap(), b"\x7fELF");
            assert!(!store::exists("tmp/extra").unwrap());
        });

        assert_eq!(host.store.len(), 3);
        assert!(host.store["doc/readme"].sealed);
        assert_eq!(host.snapshots.len(), 1);
    }

    #[test]
    fn mock_clock_and_deterministic_random() {
        let host_a = MockHost::new().with_clock(5_000, 1_750_000_000).with_seed(99);
        let host_b = MockHost::new().with_clock(5_000, 1_750_000_000).with_seed(99);

        let (final_a, (t0, t1, t2, wall, bytes_a, u64_a)) = with_mock_runtime(host_a, || {
            let t0 = time::now_ns();
            let t1 = time::now_ns();
            time::sleep_ms(10);
            let t2 = time::now_ns();
            let wall = time::wall_clock_unix_secs();

            let mut buf = [0u8; 40];
            random::fill_bytes(&mut buf);
            let u = random::next_u64();
            (t0, t1, t2, wall, buf, u)
        });

        let (_, (bytes_b, u64_b)) = with_mock_runtime(host_b, || {
            let mut buf = [0u8; 40];
            random::fill_bytes(&mut buf);
            let u = random::next_u64();
            (buf, u)
        });

        assert_eq!(t0, 5_000);
        assert_eq!(t1, 6_000);
        assert_eq!(t2, 10_007_000);
        assert_eq!(wall, 1_750_000_000);
        assert!(final_a.mono_ns > t2);
        assert_ne!(bytes_a, [0u8; 40]);
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(u64_a, u64_b);
    }

    #[test]
    fn mock_runtime_is_isolated_per_thread_and_unwind_safe() {
        let handles: Vec<_> = (0..8u64)
            .map(|tid| {
                std::thread::spawn(move || {
                    let host = MockHost::new()
                        .with_env("TID", format!("{tid}"))
                        .with_seed(1000 + tid);
                    let (final_host, rand_val) = with_mock_runtime(host, || {
                        println!("worker-{tid}");
                        fs::write("/ext4/id.txt", format!("{tid}").as_bytes()).unwrap();
                        assert_eq!(env::var::<u64>("TID"), Some(tid));
                        assert_eq!(fs::read_to_string("/ext4/id.txt").unwrap(), format!("{tid}"));
                        random::next_u64()
                    });
                    assert_eq!(final_host.stdout_str(), format!("worker-{tid}\r\n"));
                    rand_val
                })
            })
            .collect();

        let results: Vec<u64> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for i in 0..results.len() {
            for j in (i + 1)..results.len() {
                assert_ne!(results[i], results[j]);
            }
        }

        // Verify panic inside with_mock_runtime cleans up thread-local slot cleanly.
        let panicked = std::panic::catch_unwind(|| {
            let _ = with_mock_runtime(MockHost::new().with_env("LEAK", "1"), || {
                assert_eq!(env::var::<String>("LEAK").as_deref(), Some("1"));
                panic!("simulated app panic");
            });
        });
        assert!(panicked.is_err());
        assert_eq!(env::var::<String>("LEAK"), None);
    }
}
