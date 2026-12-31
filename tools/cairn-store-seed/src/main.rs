#![forbid(unsafe_code)]
//! Host-side Cairn OS `CairnStore` disk image seeder and inspector (`cairn-store-seed`).
//!
//! Packs Stage-2 PIE ELF executables into a real on-disk `CairnStore` CoW volume (`store.img`)
//! as immutably sealed `(owner:"sys", kind:"bin", name:"<prog>", format:"elf")` objects with
//! authoritative unspoofable automatic KV metadata, and lists/inspects `store.img` volumes
//! directly from the host.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use cairn_fs::{BlockDevice, BlockReader, SECTOR_SIZE};
use cairn_store::{
    AutoMetaContext, BLOCK_SIZE, CairnStore, MIN_VOLUME_BLOCKS, PolicyMode, SECTORS_PER_BLOCK,
};

/// Default disk image size in MiB when creating or formatting a new `store.img` (sparse).
pub const DEFAULT_SIZE_MB: u64 = 512;

const ERR_INVAL: i64 = -1;
const BYTES_PER_MIB: u64 = 1024 * 1024;
const MIN_VOLUME_BYTES: u64 = MIN_VOLUME_BLOCKS * (BLOCK_SIZE as u64);

/// Host file-backed 512-byte sector [`BlockDevice`] over `std::fs::File`.
pub struct FileBlockDevice {
    file: File,
    sectors: u64,
}

impl FileBlockDevice {
    /// Opens an existing disk image file for read/write sector access.
    pub fn open_existing(path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
        let len = file
            .metadata()
            .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?
            .len();
        if len < MIN_VOLUME_BYTES {
            return Err(format!(
                "image '{}' is too small ({len} bytes; minimum {MIN_VOLUME_BYTES} bytes)",
                path.display()
            ));
        }
        let sectors = len / (SECTOR_SIZE as u64);
        Ok(Self { file, sectors })
    }

    /// Creates or zeroes a disk image file sized to `size_bytes` (rounded down to 4 KiB blocks).
    pub fn create_zeroed(path: &Path, size_bytes: u64) -> Result<Self, String> {
        let blocks = size_bytes / (BLOCK_SIZE as u64);
        if blocks < MIN_VOLUME_BLOCKS {
            return Err(format!(
                "requested image size ({size_bytes} bytes) is below minimum ({MIN_VOLUME_BYTES} bytes)"
            ));
        }
        let aligned_bytes = blocks * (BLOCK_SIZE as u64);

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create parent directory '{}': {e}",
                    parent.display()
                )
            })?;
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("failed to create '{}': {e}", path.display()))?;
        file.set_len(aligned_bytes)
            .map_err(|e| format!("failed to size '{}' to {aligned_bytes} bytes: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync '{}': {e}", path.display()))?;

        let sectors = blocks * SECTORS_PER_BLOCK;
        Ok(Self { file, sectors })
    }

    /// Syncs all buffered data and file metadata to stable host storage.
    pub fn sync_all(&self) -> Result<(), String> {
        self.file
            .sync_all()
            .map_err(|e| format!("failed to sync disk image: {e}"))
    }
}

impl BlockReader for FileBlockDevice {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        if lba >= self.sectors {
            return Err(ERR_INVAL);
        }
        let offset = lba
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(ERR_INVAL)?;
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|_| ERR_INVAL)?;
        self.file.read_exact(buf).map_err(|_| ERR_INVAL)
    }
}

impl BlockDevice for FileBlockDevice {
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        if lba >= self.sectors {
            return Err(ERR_INVAL);
        }
        let offset = lba
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(ERR_INVAL)?;
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|_| ERR_INVAL)?;
        self.file.write_all(buf).map_err(|_| ERR_INVAL)
    }

    fn flush(&mut self) -> Result<(), i64> {
        self.file.flush().map_err(|_| ERR_INVAL)
    }

    fn sector_count(&self) -> u64 {
        self.sectors
    }
}

/// Options for `cairn-store-seed pack`.
#[derive(Clone, Debug)]
pub struct PackOptions {
    pub image_path: PathBuf,
    pub size_mb: u64,
    pub force_format: bool,
    pub workspace_root: Option<PathBuf>,
    pub inputs: Vec<PathBuf>,
}

fn unquote_toml_str(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Some(String::from(&s[1..s.len() - 1]));
    }
    None
}

fn strip_toml_inline_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &raw[..idx];
        }
    }
    raw
}

fn parse_toml_value(raw: &str) -> Option<String> {
    let s = strip_toml_inline_comment(raw).trim();
    if let Some(q) = unquote_toml_str(s) {
        return Some(q);
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let mut parts: Vec<String> = Vec::new();
        for item in inner.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(q) = unquote_toml_str(trimmed) {
                parts.push(q);
            } else {
                parts.push(String::from(trimmed));
            }
        }
        return Some(parts.join(","));
    }
    if s.is_empty() {
        None
    } else {
        Some(String::from(s))
    }
}

fn parse_cargo_cairn_metadata(text: &str) -> Option<(String, Vec<(String, String)>)> {
    let mut section = "";
    let mut pkg_name: Option<String> = None;
    let mut bin_name: Option<String> = None;
    let mut tags: Vec<(String, String)> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            section = line;
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let Some(val) = parse_toml_value(v_raw) else {
            continue;
        };
        match section {
            "[package]" if key == "name" => {
                pkg_name = Some(val);
            }
            "[[bin]]" if key == "name" && bin_name.is_none() => {
                bin_name = Some(val);
            }
            "[package.metadata.cairn]" => {
                tags.push((String::from(key), val));
            }
            _ => {}
        }
    }

    if tags.is_empty() {
        return None;
    }
    let name = bin_name.or(pkg_name)?;
    Some((name, tags))
}

fn parse_port_cairn_meta(text: &str) -> Option<(String, Vec<(String, String)>)> {
    let mut name: Option<String> = None;
    let mut tags: Vec<(String, String)> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let Some(val) = parse_toml_value(v_raw) else {
            continue;
        };
        if key == "name" {
            name = Some(val);
        } else {
            tags.push((String::from(key), val));
        }
    }
    let name = name?;
    if tags.is_empty() {
        return None;
    }
    Some((name, tags))
}

/// Scans `userspace/*/Cargo.toml` (`[package.metadata.cairn]`) and `ports/*/cairn-meta.toml`
/// to collect per-binary declarative capability and UI tags with zero hardcoded app lists.
pub fn load_workspace_cairn_metadata(
    root: &Path,
) -> Result<BTreeMap<String, Vec<(String, String)>>, String> {
    let mut map: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();

    let userspace_dir = root.join("userspace");
    if userspace_dir.is_dir() {
        let rd = fs::read_dir(&userspace_dir)
            .map_err(|e| format!("failed to read '{}': {e}", userspace_dir.display()))?;
        for entry in rd.flatten() {
            let cargo_toml = entry.path().join("Cargo.toml");
            if !cargo_toml.is_file() {
                continue;
            }
            let text = fs::read_to_string(&cargo_toml)
                .map_err(|e| format!("failed to read '{}': {e}", cargo_toml.display()))?;
            if let Some((bin, tags)) = parse_cargo_cairn_metadata(&text) {
                map.insert(bin, tags);
            }
        }
    }

    let ports_dir = root.join("ports");
    if ports_dir.is_dir() {
        let rd = fs::read_dir(&ports_dir)
            .map_err(|e| format!("failed to read '{}': {e}", ports_dir.display()))?;
        for entry in rd.flatten() {
            let meta_toml = entry.path().join("cairn-meta.toml");
            if !meta_toml.is_file() {
                continue;
            }
            let text = fs::read_to_string(&meta_toml)
                .map_err(|e| format!("failed to read '{}': {e}", meta_toml.display()))?;
            if let Some((bin, tags)) = parse_port_cairn_meta(&text) {
                map.insert(bin, tags);
            }
        }
    }

    let sdk_dir = root.join("sdk");
    if sdk_dir.is_dir() {
        let rd = fs::read_dir(&sdk_dir)
            .map_err(|e| format!("failed to read '{}': {e}", sdk_dir.display()))?;
        for entry in rd.flatten() {
            let meta_toml = entry.path().join("cairn-meta.toml");
            if !meta_toml.is_file() {
                continue;
            }
            let text = fs::read_to_string(&meta_toml)
                .map_err(|e| format!("failed to read '{}': {e}", meta_toml.display()))?;
            if let Some((bin, tags)) = parse_port_cairn_meta(&text) {
                map.insert(bin, tags);
            }
        }
    }

    Ok(map)
}

/// Emits a deterministic tab-separated `caps.conf` (`<bin>\t<k>=<v>\t...`) from workspace
/// `[package.metadata.cairn]` and `ports/*/cairn-meta.toml` declarations for Stage-1 `initrd.tar`.
pub fn run_emit_caps(workspace_root: &Path, out_path: &Path) -> Result<String, String> {
    let meta = load_workspace_cairn_metadata(workspace_root)?;
    let mut out = String::from("# Auto-generated from [package.metadata.cairn] & ports/*/cairn-meta.toml\n");
    for (name, tags) in &meta {
        out.push_str(name);
        for (k, v) in tags {
            out.push('\t');
            out.push_str(k);
            out.push('=');
            out.push_str(v);
        }
        out.push('\n');
    }
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    fs::write(out_path, out.as_bytes())
        .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;
    Ok(format!(
        "emitted {} program policy entries to {}",
        meta.len(),
        out_path.display()
    ))
}

/// Summary returned by [`run_pack`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackSummary {
    pub packed_count: usize,
    pub total_objects: usize,
    pub payload_bytes: u64,
    pub image_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub formatted: bool,
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(1)
}

fn collect_input_files(inputs: &[PathBuf]) -> Result<Vec<(String, PathBuf)>, String> {
    if inputs.is_empty() {
        return Err(String::from("pack requires at least one file or directory"));
    }

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for input in inputs {
        let meta = fs::metadata(input)
            .map_err(|e| format!("failed to inspect input '{}': {e}", input.display()))?;
        if meta.is_dir() {
            let mut dir_entries: Vec<(String, PathBuf)> = Vec::new();
            let rd = fs::read_dir(input)
                .map_err(|e| format!("failed to read directory '{}': {e}", input.display()))?;
            for entry in rd {
                let entry = entry.map_err(|e| {
                    format!("failed to read directory entry in '{}': {e}", input.display())
                })?;
                let path = entry.path();
                let entry_meta = fs::metadata(&path)
                    .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
                if !entry_meta.is_file() {
                    continue;
                }
                let Some(name_os) = path.file_name() else {
                    continue;
                };
                let name = name_os.to_str().ok_or_else(|| {
                    format!("filename '{}' is not valid UTF-8", path.display())
                })?;
                if name.starts_with('.') {
                    continue;
                }
                dir_entries.push((String::from(name), path));
            }
            dir_entries.sort_by(|a, b| a.0.cmp(&b.0));
            files.extend(dir_entries);
        } else if meta.is_file() {
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("input '{}' has invalid UTF-8 filename", input.display()))?;
            files.push((String::from(name), input.clone()));
        } else {
            return Err(format!(
                "input '{}' is neither a regular file nor a directory",
                input.display()
            ));
        }
    }

    if files.is_empty() {
        return Err(String::from("no regular files found in provided inputs"));
    }
    Ok(files)
}

fn open_or_format_store(
    image_path: &Path,
    size_mb: u64,
    force_format: bool,
) -> Result<(CairnStore<FileBlockDevice>, bool), String> {
    if size_mb == 0 {
        return Err(String::from("--size-mb must be >= 1"));
    }
    let size_bytes = size_mb
        .checked_mul(BYTES_PER_MIB)
        .ok_or_else(|| String::from("--size-mb overflows u64"))?;

    if !force_format
        && image_path.is_file()
        && let Ok(dev) = FileBlockDevice::open_existing(image_path)
        && let Ok(store) = CairnStore::mount(dev)
    {
        return Ok((store, false));
    }

    let dev = FileBlockDevice::create_zeroed(image_path, size_bytes)?;
    let store = CairnStore::format(dev)
        .map_err(|e| format!("failed to format '{}': errno {e}", image_path.display()))?;
    Ok((store, true))
}

/// Executes `cairn-store-seed pack`, returning structured summary telemetry.
pub fn run_pack(opts: &PackOptions) -> Result<PackSummary, String> {
    let files = collect_input_files(&opts.inputs)?;
    let workspace_meta = match opts.workspace_root.as_deref() {
        Some(root) => load_workspace_cairn_metadata(root)?,
        None => BTreeMap::new(),
    };
    let (mut store, formatted) =
        open_or_format_store(&opts.image_path, opts.size_mb, opts.force_format)?;

    let mut payload_bytes: u64 = 0;
    let mut packed_count: usize = 0;

    for (name, path) in &files {
        let data = fs::read(path)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let now_ns = now_unix_ns();

        // If re-packing into an existing volume, unseal any prior sealed `(sys, bin, name)`
        // object so the Stage-2 binary can be atomically refreshed and re-sealed.
        if let Some(existing_id) = store
            .find_scoped("sys", "bin", name)
            .filter(|m| m.sealed)
            .map(|m| m.id)
        {
            store
                .unseal(existing_id)
                .map_err(|e| format!("failed to unseal existing '{name}' (id={existing_id}): errno {e}"))?;
        }

        let ctx = AutoMetaContext {
            owner: "sys",
            now_ns,
            default_tier: "admin",
            default_space: None,
            sealed: false,
        };

        let obj_id = store
            .put_with_context(
                &ctx,
                name,
                &[("kind", "bin"), ("format", "elf")],
                &data,
                PolicyMode::Strict,
            )
            .map_err(|e| format!("failed to write '{name}' into store: errno {e}"))?;

        if let Some(tags) = workspace_meta.get(name) {
            for (k, v) in tags {
                let existing_vals: Vec<String> = store
                    .meta(obj_id)
                    .map(|m| {
                        m.tags
                            .iter()
                            .filter(|t| t.key == *k && t.val != *v)
                            .map(|t| t.val.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                for old_val in existing_vals {
                    let _ = store.remove_tag(obj_id, k, &old_val);
                }
                store.add_tag(obj_id, k, v).map_err(|e| {
                    format!("failed to add metadata tag {k}={v} on '{name}': errno {e}")
                })?;
            }
        }

        store
            .seal(obj_id)
            .map_err(|e| format!("failed to seal '{name}' (id={obj_id}): errno {e}"))?;

        payload_bytes = payload_bytes.saturating_add(data.len() as u64);
        packed_count += 1;
    }

    let stats = store.stats();
    let dev = store.into_inner();
    dev.sync_all()?;

    let image_bytes = stats.total_blocks.saturating_mul(BLOCK_SIZE as u64);
    let used_bytes = stats.used_blocks.saturating_mul(BLOCK_SIZE as u64);
    let free_bytes = image_bytes.saturating_sub(used_bytes);

    Ok(PackSummary {
        packed_count,
        total_objects: stats.object_count,
        payload_bytes,
        image_bytes,
        used_bytes,
        free_bytes,
        formatted,
    })
}

/// Options for `cairn-store-seed put`.
#[derive(Clone, Debug)]
pub struct PutOptions {
    pub image_path: PathBuf,
    pub size_mb: u64,
    pub name: String,
    pub owner: String,
    pub kind: String,
    pub space: Option<String>,
    pub tags: Vec<(String, String)>,
    pub seal: bool,
    pub input_file: PathBuf,
}

/// Options for `cairn-store-seed tag`.
#[derive(Clone, Debug)]
pub struct TagOptions {
    pub image_path: PathBuf,
    pub name: String,
    pub owner: String,
    pub kind: String,
    pub tags: Vec<(String, String)>,
}

/// Executes `cairn-store-seed put`, inserting or updating a single named object with tags.
pub fn run_put(opts: &PutOptions) -> Result<String, String> {
    let data = fs::read(&opts.input_file)
        .map_err(|e| format!("failed to read '{}': {e}", opts.input_file.display()))?;
    let (mut store, _formatted) = open_or_format_store(&opts.image_path, opts.size_mb, false)?;
    let now_ns = now_unix_ns();

    if let Some(existing_id) = store
        .find_scoped_in_space(&opts.owner, opts.space.as_deref(), &opts.kind, &opts.name)
        .filter(|m| m.sealed)
        .map(|m| m.id)
    {
        store.unseal(existing_id).map_err(|e| {
            format!(
                "failed to unseal existing '{}' (id={existing_id}): errno {e}",
                opts.name
            )
        })?;
    }

    let ctx = AutoMetaContext {
        owner: &opts.owner,
        now_ns,
        default_tier: "admin",
        default_space: opts.space.as_deref(),
        sealed: opts.seal,
    };

    let mut tag_pairs: Vec<(&str, &str)> = Vec::with_capacity(opts.tags.len() + 2);
    tag_pairs.push(("kind", &opts.kind));
    if let Some(sp) = opts.space.as_deref() {
        tag_pairs.push(("space", sp));
    }
    for (k, v) in &opts.tags {
        tag_pairs.push((k.as_str(), v.as_str()));
    }

    let obj_id = store
        .put_with_context(&ctx, &opts.name, &tag_pairs, &data, PolicyMode::Strict)
        .map_err(|e| format!("failed to write '{}' into store: errno {e}", opts.name))?;

    if opts.seal {
        store
            .seal(obj_id)
            .map_err(|e| format!("failed to seal '{}' (id={obj_id}): errno {e}", opts.name))?;
    }

    let dev = store.into_inner();
    dev.sync_all()?;
    Ok(format!(
        "seeded '{}' (id={obj_id}, kind={}, {} bytes, sealed={}) into {}",
        opts.name,
        opts.kind,
        data.len(),
        opts.seal,
        opts.image_path.display()
    ))
}

/// Executes `cairn-store-seed tag`, attaching key=value metadata tags to an existing object
/// (unsealing and re-sealing automatically when the target object is sealed).
pub fn run_tag(opts: &TagOptions) -> Result<String, String> {
    let dev = FileBlockDevice::open_existing(&opts.image_path)?;
    let mut store = CairnStore::mount(dev)
        .map_err(|e| format!("failed to mount '{}': errno {e}", opts.image_path.display()))?;

    let (obj_id, was_sealed) = store
        .find_scoped(&opts.owner, &opts.kind, &opts.name)
        .map(|m| (m.id, m.sealed))
        .ok_or_else(|| {
            format!(
                "object ({}/{}/{}) not found in '{}'",
                opts.owner,
                opts.kind,
                opts.name,
                opts.image_path.display()
            )
        })?;

    if was_sealed {
        store
            .unseal(obj_id)
            .map_err(|e| format!("failed to unseal '{}' (id={obj_id}): errno {e}", opts.name))?;
    }

    for (k, v) in &opts.tags {
        // Remove any prior value for the same key before inserting the fresh value.
        let existing_vals: Vec<String> = store
            .meta(obj_id)
            .map(|m| {
                m.tags
                    .iter()
                    .filter(|t| t.key == *k && t.val != *v)
                    .map(|t| t.val.clone())
                    .collect()
            })
            .unwrap_or_default();
        for old_val in existing_vals {
            let _ = store.remove_tag(obj_id, k, &old_val);
        }
        store.add_tag(obj_id, k, v).map_err(|e| {
            format!(
                "failed to add tag {k}={v} on '{}' (id={obj_id}): errno {e}",
                opts.name
            )
        })?;
    }

    if was_sealed {
        store
            .seal(obj_id)
            .map_err(|e| format!("failed to re-seal '{}' (id={obj_id}): errno {e}", opts.name))?;
    }

    let dev = store.into_inner();
    dev.sync_all()?;
    Ok(format!(
        "tagged '{}' (id={obj_id}, {} tag(s), sealed={was_sealed}) in {}",
        opts.name,
        opts.tags.len(),
        opts.image_path.display()
    ))
}

/// Formats [`PackSummary`] as a human-readable summary line.
pub fn format_pack_summary(image_path: &Path, summary: &PackSummary) -> String {
    let action = if summary.formatted {
        "formatted & packed"
    } else {
        "updated"
    };
    format!(
        "{action} {} object(s) (payload {}, {} bytes) into {} | total objects: {} | image: {} | free: {}",
        summary.packed_count,
        format_bytes(summary.payload_bytes),
        summary.payload_bytes,
        image_path.display(),
        summary.total_objects,
        format_bytes(summary.image_bytes),
        format_bytes(summary.free_bytes),
    )
}

/// Executes `cairn-store-seed list <store.img>` and returns the formatted table.
pub fn run_list(image_path: &Path) -> Result<String, String> {
    let dev = FileBlockDevice::open_existing(image_path)?;
    let store = CairnStore::mount(dev)
        .map_err(|e| format!("failed to mount '{}': errno {e}", image_path.display()))?;

    let mut objects = store.query(&[]);
    objects.sort_by_key(|m| m.id);
    let stats = store.stats();

    let mut out = String::new();
    out.push_str(&format!(
        "{:<4} | {:>10} | {:<6} | {:<8} | {:<8} | {:<8} | {:<18} | {}\n",
        "ID", "SIZE", "SEALED", "OWNER", "SPACE", "KIND", "NAME", "SHA256"
    ));
    out.push_str(&format!(
        "{:-<4}-+-{:-<10}-+-{:-<6}-+-{:-<8}-+-{:-<8}-+-{:-<8}-+-{:-<18}-+-{:-<16}\n",
        "", "", "", "", "", "", "", ""
    ));

    let mut total_payload: u64 = 0;
    for meta in &objects {
        total_payload = total_payload.saturating_add(meta.size);
        let sealed = if meta.sealed { "true" } else { "false" };
        let owner = meta.owner().unwrap_or("-");
        let space = meta.space().unwrap_or("-");
        let kind = meta.kind().unwrap_or("-");
        let name = meta.name().unwrap_or("-");
        let sha256 = meta.sha256().unwrap_or("-");
        out.push_str(&format!(
            "{:<4} | {:>10} | {:<6} | {:<8} | {:<8} | {:<8} | {:<18} | {}\n",
            meta.id, meta.size, sealed, owner, space, kind, name, sha256
        ));
    }

    let image_bytes = stats.total_blocks.saturating_mul(BLOCK_SIZE as u64);
    let used_bytes = stats.used_blocks.saturating_mul(BLOCK_SIZE as u64);
    let free_bytes = image_bytes.saturating_sub(used_bytes);
    out.push_str(&format!(
        "Total: {} objects | payload {} ({} bytes) | image {} | used {} | free {} | txg {}\n",
        stats.object_count,
        format_bytes(total_payload),
        total_payload,
        format_bytes(image_bytes),
        format_bytes(used_bytes),
        format_bytes(free_bytes),
        stats.txg,
    ));

    Ok(out)
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= BYTES_PER_MIB {
        format!("{:.2} MiB", (bytes as f64) / (BYTES_PER_MIB as f64))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", (bytes as f64) / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn print_usage() {
    eprintln!(
        "\
Cairn OS host-side CairnStore disk image seeder & inspector

Usage:
  cairn-store-seed pack <store.img> [--size-mb <N>] [--format] [--workspace <dir>] <dir_or_files...>
  cairn-store-seed put  <store.img> --name <name> [--kind <kind>] [--owner <owner>] [--space <space>] [--tag k=v]... [--seal] <file>
  cairn-store-seed tag  <store.img> <name> [--owner <owner>] [--kind <kind>] <k=v>...
  cairn-store-seed emit-caps --workspace <dir> <out_caps.conf>
  cairn-store-seed list <store.img>"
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
        "pack" => {
            let mut image_path: Option<PathBuf> = None;
            let mut size_mb: u64 = DEFAULT_SIZE_MB;
            let mut force_format = false;
            let mut workspace_root: Option<PathBuf> = None;
            let mut inputs: Vec<PathBuf> = Vec::new();

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--format" => {
                        force_format = true;
                    }
                    "--workspace" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| String::from("pack: --workspace requires a path"))?;
                        workspace_root = Some(PathBuf::from(val));
                    }
                    "--size-mb" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| String::from("pack: --size-mb requires a value"))?;
                        size_mb = val.parse::<u64>().map_err(|_| {
                            format!("pack: invalid --size-mb value '{val}' (expected positive integer)")
                        })?;
                    }
                    arg if arg.starts_with("--size-mb=") => {
                        let val = &arg["--size-mb=".len()..];
                        size_mb = val.parse::<u64>().map_err(|_| {
                            format!("pack: invalid --size-mb value '{val}' (expected positive integer)")
                        })?;
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("pack: unknown flag '{flag}'"));
                    }
                    pos => {
                        if image_path.is_none() {
                            image_path = Some(PathBuf::from(pos));
                        } else {
                            inputs.push(PathBuf::from(pos));
                        }
                    }
                }
                i += 1;
            }

            let image_path = image_path.ok_or_else(|| {
                String::from(
                    "usage: cairn-store-seed pack <store.img> [--size-mb <N>] [--format] [--workspace <dir>] <dir_or_files...>",
                )
            })?;
            if inputs.is_empty() {
                return Err(String::from(
                    "pack: at least one input file or directory is required",
                ));
            }

            let opts = PackOptions {
                image_path: image_path.clone(),
                size_mb,
                force_format,
                workspace_root,
                inputs,
            };
            let summary = run_pack(&opts)?;
            Ok(format_pack_summary(&image_path, &summary))
        }
        "emit-caps" => {
            let mut workspace_root: Option<PathBuf> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--workspace" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| String::from("emit-caps: --workspace requires a path"))?;
                        workspace_root = Some(PathBuf::from(val));
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("emit-caps: unknown flag '{flag}'"));
                    }
                    pos => {
                        if out_path.is_none() {
                            out_path = Some(PathBuf::from(pos));
                        } else {
                            return Err(format!("emit-caps: unexpected argument '{pos}'"));
                        }
                    }
                }
                i += 1;
            }
            let root = workspace_root
                .ok_or_else(|| String::from("usage: cairn-store-seed emit-caps --workspace <dir> <out>"))?;
            let out = out_path
                .ok_or_else(|| String::from("usage: cairn-store-seed emit-caps --workspace <dir> <out>"))?;
            run_emit_caps(&root, &out)
        }
        "put" => {
            let mut image_path: Option<PathBuf> = None;
            let mut size_mb: u64 = DEFAULT_SIZE_MB;
            let mut name: Option<String> = None;
            let mut owner = String::from("sys");
            let mut kind = String::from("config");
            let mut space: Option<String> = None;
            let mut tags: Vec<(String, String)> = Vec::new();
            let mut seal = false;
            let mut input_file: Option<PathBuf> = None;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--seal" => seal = true,
                    "--size-mb" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| String::from("put: --size-mb requires a value"))?;
                        size_mb = val.parse::<u64>().map_err(|_| {
                            format!("put: invalid --size-mb value '{val}'")
                        })?;
                    }
                    "--name" => {
                        i += 1;
                        name = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("put: --name requires a value"))?
                                .clone(),
                        );
                    }
                    "--owner" => {
                        i += 1;
                        owner = args
                            .get(i)
                            .ok_or_else(|| String::from("put: --owner requires a value"))?
                            .clone();
                    }
                    "--kind" => {
                        i += 1;
                        kind = args
                            .get(i)
                            .ok_or_else(|| String::from("put: --kind requires a value"))?
                            .clone();
                    }
                    "--space" => {
                        i += 1;
                        space = Some(
                            args.get(i)
                                .ok_or_else(|| String::from("put: --space requires a value"))?
                                .clone(),
                        );
                    }
                    "--tag" => {
                        i += 1;
                        let kv = args
                            .get(i)
                            .ok_or_else(|| String::from("put: --tag requires k=v"))?;
                        let (k, v) = kv
                            .split_once('=')
                            .ok_or_else(|| format!("put: invalid --tag '{kv}' (expected k=v)"))?;
                        tags.push((String::from(k), String::from(v)));
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("put: unknown flag '{flag}'"));
                    }
                    pos => {
                        if image_path.is_none() {
                            image_path = Some(PathBuf::from(pos));
                        } else if input_file.is_none() {
                            input_file = Some(PathBuf::from(pos));
                        } else {
                            return Err(format!("put: unexpected argument '{pos}'"));
                        }
                    }
                }
                i += 1;
            }

            let image_path = image_path.ok_or_else(|| String::from("put: missing <store.img>"))?;
            let input_file = input_file.ok_or_else(|| String::from("put: missing <file>"))?;
            let name = match name {
                Some(n) => n,
                None => input_file
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(String::from)
                    .ok_or_else(|| String::from("put: unable to infer object name"))?,
            };
            run_put(&PutOptions {
                image_path,
                size_mb,
                name,
                owner,
                kind,
                space,
                tags,
                seal,
                input_file,
            })
        }
        "tag" => {
            let mut image_path: Option<PathBuf> = None;
            let mut name: Option<String> = None;
            let mut owner = String::from("sys");
            let mut kind = String::from("bin");
            let mut tags: Vec<(String, String)> = Vec::new();

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--owner" => {
                        i += 1;
                        owner = args
                            .get(i)
                            .ok_or_else(|| String::from("tag: --owner requires a value"))?
                            .clone();
                    }
                    "--kind" => {
                        i += 1;
                        kind = args
                            .get(i)
                            .ok_or_else(|| String::from("tag: --kind requires a value"))?
                            .clone();
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("tag: unknown flag '{flag}'"));
                    }
                    pos => {
                        if image_path.is_none() {
                            image_path = Some(PathBuf::from(pos));
                        } else if name.is_none() {
                            name = Some(String::from(pos));
                        } else {
                            let (k, v) = pos.split_once('=').ok_or_else(|| {
                                format!("tag: expected k=v argument, got '{pos}'")
                            })?;
                            tags.push((String::from(k), String::from(v)));
                        }
                    }
                }
                i += 1;
            }

            let image_path = image_path.ok_or_else(|| String::from("tag: missing <store.img>"))?;
            let name = name.ok_or_else(|| String::from("tag: missing <name>"))?;
            if tags.is_empty() {
                return Err(String::from("tag: at least one k=v tag is required"));
            }
            run_tag(&TagOptions {
                image_path,
                name,
                owner,
                kind,
                tags,
            })
        }
        "list" => {
            if args.len() != 2 {
                return Err(String::from("usage: cairn-store-seed list <store.img>"));
            }
            let image_path = Path::new(&args[1]);
            run_list(image_path)
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(out) => {
            if !out.is_empty() {
                if out.ends_with('\n') {
                    print!("{out}");
                } else {
                    println!("{out}");
                }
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
    use cairn_store::sha256_prefix16;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = env::temp_dir().join(format!("cairn-store-seed-test-{label}-{pid}-{seq}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_mock_elf(tag: &[u8], body_len: usize) -> Vec<u8> {
        let mut buf = vec![0x7F, b'E', b'L', b'F', 2, 1, 1, 0];
        buf.extend_from_slice(tag);
        for i in 0..body_len {
            buf.push(((i * 31 + tag.len()) & 0xFF) as u8);
        }
        buf
    }

    #[test]
    fn pack_list_remount_and_verify_sealed_elfs() {
        let tmp = TempDir::new("pack-list");
        let bin_dir = tmp.path.join("bins");
        fs::create_dir_all(&bin_dir).unwrap();

        let elf_sh = make_mock_elf(b"cairn-sh-stage2", 9123);
        let elf_httpd = make_mock_elf(b"cairn-httpd-stage2", 16400);
        let elf_net = make_mock_elf(b"cairn-net-svc-stage2", 4096);

        fs::write(bin_dir.join("sh"), &elf_sh).unwrap();
        fs::write(bin_dir.join("httpd"), &elf_httpd).unwrap();
        fs::write(bin_dir.join("net-svc"), &elf_net).unwrap();
        // Hidden macOS metadata files in staged directories must be skipped.
        fs::write(bin_dir.join(".DS_Store"), b"ignored").unwrap();

        let img = tmp.path.join("store.img");
        let summary = run_pack(&PackOptions {
            image_path: img.clone(),
            size_mb: 4,
            force_format: false,
            workspace_root: None,
            inputs: vec![bin_dir.clone()],
        })
        .expect("pack should succeed");

        assert!(summary.formatted);
        assert_eq!(summary.packed_count, 3);
        assert_eq!(summary.total_objects, 3);
        assert_eq!(
            summary.payload_bytes,
            (elf_sh.len() + elf_httpd.len() + elf_net.len()) as u64
        );
        assert_eq!(summary.image_bytes, 4 * BYTES_PER_MIB);
        assert!(summary.free_bytes > 0 && summary.free_bytes < summary.image_bytes);

        // Inspect via `list` CLI output.
        let list_out = run_list(&img).expect("list should succeed");
        assert!(list_out.contains("ID"));
        assert!(list_out.contains("SEALED"));
        assert!(list_out.contains("OWNER"));
        assert!(list_out.contains("SHA256"));
        assert!(list_out.contains("httpd"));
        assert!(list_out.contains("net-svc"));
        assert!(list_out.contains("sh"));
        assert!(list_out.contains(&sha256_prefix16(&elf_sh)));
        assert!(list_out.contains(&sha256_prefix16(&elf_httpd)));
        assert!(list_out.contains("Total: 3 objects"));
        assert!(!list_out.contains(".DS_Store"));

        // Re-mount raw image directly with CairnStore and read back exact ELF bytes.
        let dev = FileBlockDevice::open_existing(&img).expect("open existing image");
        let mut store = CairnStore::mount(dev).expect("remount CairnStore");

        for (name, expected_bytes) in [
            ("httpd", &elf_httpd),
            ("net-svc", &elf_net),
            ("sh", &elf_sh),
        ] {
            let meta = store
                .find_scoped("sys", "bin", name)
                .unwrap_or_else(|| panic!("missing scoped object (sys, bin, {name})"))
                .clone();

            assert!(meta.sealed, "{name} must be sealed");
            assert_eq!(meta.owner(), Some("sys"));
            assert_eq!(meta.space(), None);
            assert_eq!(meta.kind(), Some("bin"));
            assert_eq!(meta.format(), Some("elf"));
            assert_eq!(meta.tier(), Some("admin"));
            assert_eq!(meta.tag_value("sealed"), Some("true"));
            assert_eq!(meta.sha256(), Some(sha256_prefix16(expected_bytes).as_str()));
            assert!(meta.created_ns().is_some());
            assert!(meta.updated_ns().is_some());
            assert_eq!(meta.size, expected_bytes.len() as u64);

            // Sealed immutability check: writes, tag edits, and deletes must be rejected.
            assert!(store.write_all(meta.id, b"tamper").is_err());
            assert!(store.add_tag(meta.id, "tag", "tamper").is_err());
            assert!(store.delete(meta.id).is_err());

            let actual = store.read_all(meta.id).expect("read exact ELF bytes");
            assert_eq!(actual, *expected_bytes);
        }
    }

    #[test]
    fn incremental_repack_preserves_user_objects_and_updates_sealed_bins() {
        let tmp = TempDir::new("incremental");
        let img = tmp.path.join("store.img");

        let bin1 = tmp.path.join("curl");
        let elf_v1 = make_mock_elf(b"curl-v1", 2048);
        fs::write(&bin1, &elf_v1).unwrap();

        let s1 = run_pack(&PackOptions {
            image_path: img.clone(),
            size_mb: 2,
            force_format: true,
            workspace_root: None,
            inputs: vec![bin1.clone()],
        })
        .expect("initial pack");
        assert!(s1.formatted);
        assert_eq!(s1.total_objects, 1);

        // Simulate a user creating a personal document in the persistent store.
        {
            let dev = FileBlockDevice::open_existing(&img).unwrap();
            let mut store = CairnStore::mount(dev).unwrap();
            let user_id = store
                .put_scoped("alice", "doc", "notes.txt", &[], b"hello cairn", 1234)
                .expect("put user doc");
            assert!(user_id > 0);
            store.into_inner().sync_all().unwrap();
        }

        // Now update `curl` and add `dig` without `--format`.
        let elf_v2 = make_mock_elf(b"curl-v2-updated", 3072);
        fs::write(&bin1, &elf_v2).unwrap();
        let bin2 = tmp.path.join("dig");
        let elf_dig = make_mock_elf(b"dig-v1", 1500);
        fs::write(&bin2, &elf_dig).unwrap();

        let s2 = run_pack(&PackOptions {
            image_path: img.clone(),
            size_mb: 2,
            force_format: false,
            workspace_root: None,
            inputs: vec![bin1, bin2],
        })
        .expect("incremental pack");

        assert!(!s2.formatted);
        assert_eq!(s2.packed_count, 2);
        assert_eq!(s2.total_objects, 3); // curl + dig + alice's notes.txt

        let dev = FileBlockDevice::open_existing(&img).unwrap();
        let mut store = CairnStore::mount(dev).unwrap();

        // User object survived untouched.
        let note = store.find_scoped("alice", "doc", "notes.txt").unwrap().clone();
        assert_eq!(store.read_all(note.id).unwrap(), b"hello cairn");

        // `curl` was updated to v2 and re-sealed.
        let curl = store.find_scoped("sys", "bin", "curl").unwrap().clone();
        assert!(curl.sealed);
        assert_eq!(store.read_all(curl.id).unwrap(), elf_v2);

        // `dig` was added and sealed.
        let dig = store.find_scoped("sys", "bin", "dig").unwrap().clone();
        assert!(dig.sealed);
        assert_eq!(store.read_all(dig.id).unwrap(), elf_dig);
    }

    #[test]
    fn unformatted_existing_file_and_force_format() {
        let tmp = TempDir::new("unformatted");
        let img = tmp.path.join("store.img");

        // Pre-create a zeroed (unformatted) file.
        let f = File::create(&img).unwrap();
        f.set_len(2 * BYTES_PER_MIB).unwrap();
        drop(f);

        let bin = tmp.path.join("tar");
        let elf = make_mock_elf(b"tar-elf", 1024);
        fs::write(&bin, &elf).unwrap();

        let s1 = run_pack(&PackOptions {
            image_path: img.clone(),
            size_mb: 2,
            force_format: false,
            workspace_root: None,
            inputs: vec![bin.clone()],
        })
        .expect("auto-format unformatted image");
        assert!(s1.formatted);
        assert_eq!(s1.total_objects, 1);

        // `--format` wipes existing contents and produces a clean single-object volume.
        let bin2 = tmp.path.join("nc");
        let elf2 = make_mock_elf(b"nc-elf", 777);
        fs::write(&bin2, &elf2).unwrap();

        let s2 = run_pack(&PackOptions {
            image_path: img.clone(),
            size_mb: 2,
            force_format: true,
            workspace_root: None,
            inputs: vec![bin2],
        })
        .expect("force format image");
        assert!(s2.formatted);
        assert_eq!(s2.total_objects, 1);

        let dev = FileBlockDevice::open_existing(&img).unwrap();
        let store = CairnStore::mount(dev).unwrap();
        assert!(store.find_scoped("sys", "bin", "tar").is_none());
        assert!(store.find_scoped("sys", "bin", "nc").unwrap().sealed);
    }

    #[test]
    fn put_config_and_tag_sealed_binaries() {
        let tmp = TempDir::new("put-and-tag");
        let img = tmp.path.join("store.img");

        let bin = tmp.path.join("tracker");
        let elf = make_mock_elf(b"tracker-elf", 1024);
        fs::write(&bin, &elf).unwrap();

        run_pack(&PackOptions {
            image_path: img.clone(),
            size_mb: 2,
            force_format: true,
            workspace_root: None,
            inputs: vec![bin],
        })
        .expect("pack tracker");

        let conf = tmp.path.join("net.conf");
        fs::write(&conf, b"interface=eth0\nsntp_host=pool.ntp.org\n").unwrap();
        run_put(&PutOptions {
            image_path: img.clone(),
            size_mb: 2,
            name: String::from("net.conf"),
            owner: String::from("sys"),
            kind: String::from("config"),
            space: Some(String::from("system")),
            tags: vec![
                (String::from("role"), String::from("network")),
                (String::from("schema"), String::from("cairn.net.v1")),
            ],
            seal: false,
            input_file: conf,
        })
        .expect("put net.conf");

        run_tag(&TagOptions {
            image_path: img.clone(),
            name: String::from("tracker"),
            owner: String::from("sys"),
            kind: String::from("bin"),
            tags: vec![
                (String::from("ui"), String::from("gui")),
                (String::from("label"), String::from("MIDI Tracker")),
                (String::from("audio"), String::from("play")),
            ],
        })
        .expect("tag tracker");

        let dev = FileBlockDevice::open_existing(&img).unwrap();
        let mut store = CairnStore::mount(dev).unwrap();

        let net_meta = store
            .find_scoped_in_space("sys", Some("system"), "config", "net.conf")
            .unwrap()
            .clone();
        assert!(!net_meta.sealed);
        assert_eq!(net_meta.space(), Some("system"));
        assert_eq!(net_meta.tag_value("role"), Some("network"));
        assert_eq!(
            store.read_all(net_meta.id).unwrap(),
            b"interface=eth0\nsntp_host=pool.ntp.org\n"
        );

        let trk = store.find_scoped("sys", "bin", "tracker").unwrap().clone();
        assert!(trk.sealed);
        assert_eq!(trk.tag_value("ui"), Some("gui"));
        assert_eq!(trk.tag_value("label"), Some("MIDI Tracker"));
        assert_eq!(trk.tag_value("audio"), Some("play"));
    }
}
