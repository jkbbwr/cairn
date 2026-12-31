//! Pure `std::fs` + `std::path` filesystem model, ELF header detection,
//! text/binary classification, hex dump formatting, and directory tree helpers.

use std::cmp::Ordering;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Maximum bytes read into memory when previewing a selected file (64 KiB).
pub const MAX_PREVIEW_BYTES: usize = 64 * 1024;

/// Built-in Cairn OS quick-jump bookmarks shown in the left sidebar.
pub const BOOKMARKS: &[(&str, &str)] = &[
    ("Root", "/"),
    ("Ext4", "/ext4"),
    ("Boot", "/boot"),
    ("Binaries", "/ext4/bin"),
    ("Config", "/ext4/etc"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Dir,
    File,
    Symlink,
    Other,
}

impl EntryKind {
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Dir => "[DIR]",
            Self::File => "[FILE]",
            Self::Symlink => "[LNK]",
            Self::Other => "[DEV]",
        }
    }

    pub const fn sort_rank(self) -> u8 {
        match self {
            Self::Dir => 0,
            Self::Symlink => 1,
            Self::File => 2,
            Self::Other => 3,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DirEntryInfo {
    pub name: String,
    pub path: PathBuf,
    pub kind: EntryKind,
    pub size: u64,
    pub readonly: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    Kind,
    Size,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortOrder {
    Asc,
    Desc,
}

impl SortOrder {
    pub const fn toggle(self) -> Self {
        match self {
            Self::Asc => Self::Desc,
            Self::Desc => Self::Asc,
        }
    }

    pub const fn arrow(self) -> &'static str {
        match self {
            Self::Asc => "^",
            Self::Desc => "v",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfInfo {
    pub class: &'static str,
    pub endian: &'static str,
    pub kind: &'static str,
    pub arch: &'static str,
}

impl ElfInfo {
    pub fn badge_label(&self) -> String {
        format!("{} {} {} {}", self.class, self.arch, self.kind, self.endian)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewMode {
    Text,
    Hex,
}

#[derive(Clone, Debug)]
pub struct FilePreview {
    pub path: PathBuf,
    pub name: String,
    pub total_size: u64,
    pub loaded_bytes: usize,
    pub truncated: bool,
    pub is_text: bool,
    pub readonly: bool,
    pub elf: Option<ElfInfo>,
    pub text_lines: Vec<String>,
    pub hex_lines: Vec<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct TreeNode {
    pub name: String,
    pub path: PathBuf,
    pub depth: usize,
    pub is_active: bool,
    pub is_ancestor: bool,
}

/// Formats a byte count cleanly in `B`, `KiB`, `MiB`, or `GiB`.
pub fn format_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MIB {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else if (bytes as f64) < GIB {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else {
        format!("{:.2} GiB", bytes as f64 / GIB)
    }
}

/// Normalizes a Unix-style path (resolves `.` and `..`, keeps leading `/`).
pub fn normalize_path(path: &Path) -> PathBuf {
    let mut parts: Vec<String> = Vec::new();
    let mut is_abs = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => {
                is_abs = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(os) => {
                parts.push(os.to_string_lossy().into_owned());
            }
            Component::Prefix(p) => {
                parts.push(p.as_os_str().to_string_lossy().into_owned());
            }
        }
    }
    let mut out = if is_abs {
        PathBuf::from("/")
    } else {
        PathBuf::new()
    };
    for part in parts {
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Returns clickable `(label, full_path)` breadcrumb segments for a path.
pub fn path_breadcrumbs(path: &Path) -> Vec<(String, PathBuf)> {
    let norm = normalize_path(path);
    let mut crumbs = Vec::new();
    let mut accum = PathBuf::new();

    for comp in norm.components() {
        match comp {
            Component::RootDir => {
                accum.push("/");
                crumbs.push(("/".to_string(), PathBuf::from("/")));
            }
            Component::Normal(seg) => {
                let label = seg.to_string_lossy().into_owned();
                accum.push(&label);
                crumbs.push((label, accum.clone()));
            }
            _ => {}
        }
    }

    if crumbs.is_empty() {
        crumbs.push(("/".to_string(), PathBuf::from("/")));
    }
    crumbs
}

/// Returns the parent directory of `path`, or `None` if already at `/`.
pub fn parent_dir(path: &Path) -> Option<PathBuf> {
    let norm = normalize_path(path);
    if norm == Path::new("/") {
        None
    } else {
        Some(norm.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/")))
    }
}

/// Reads and collects directory entries via `std::fs::read_dir` + `std::fs::metadata`.
///
/// On diskless initrd-only Cairn boots (`run-app.sh` bench mode, where `fs_list_dir`
/// is not attached but `fs_read` serves initrd files at `/`), falls back to probing
/// real readable initrd files via `std::fs::File::open`.
pub fn read_directory(dir: &Path) -> io::Result<Vec<DirEntryInfo>> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            if dir == Path::new("/") {
                let probed = probe_initrd_root_files();
                if !probed.is_empty() {
                    return Ok(probed);
                }
            }
            return Err(err);
        }
    };
    let mut entries = Vec::new();

    for item in rd {
        let entry = match item {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "." || name == ".." {
            continue;
        }
        let path = entry.path();

        let (kind, size, readonly) = match fs::symlink_metadata(&path).or_else(|_| fs::metadata(&path)) {
            Ok(meta) => {
                let ft = meta.file_type();
                let kind = if ft.is_dir() {
                    EntryKind::Dir
                } else if ft.is_symlink() {
                    // If a symlink targets a directory, follow metadata to check.
                    if fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
                        EntryKind::Dir
                    } else {
                        EntryKind::Symlink
                    }
                } else if ft.is_file() {
                    EntryKind::File
                } else {
                    EntryKind::Other
                };
                (kind, meta.len(), meta.permissions().readonly())
            }
            Err(_) => {
                let kind = match entry.file_type() {
                    Ok(ft) if ft.is_dir() => EntryKind::Dir,
                    Ok(ft) if ft.is_symlink() => EntryKind::Symlink,
                    Ok(ft) if ft.is_file() => EntryKind::File,
                    _ => EntryKind::Other,
                };
                (kind, 0, false)
            }
        };

        entries.push(DirEntryInfo {
            name,
            path,
            kind,
            size,
            readonly,
        });
    }

    Ok(entries)
}

/// Probes real files served directly from Cairn's initrd archive when running in
/// diskless `run-app.sh` mode (no VirtIO-Blk FAT/ext4 mount).
fn probe_initrd_root_files() -> Vec<DirEntryInfo> {
    const CANDIDATES: &[&str] = &["cairn-files", "init.elf", "run.cmd"];
    let mut out = Vec::new();
    for &name in CANDIDATES {
        let path = PathBuf::from("/").join(name);
        if let Ok(file) = File::open(&path) {
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or_else(|_| {
                let mut probe = Vec::new();
                let _ = file.take(MAX_PREVIEW_BYTES as u64).read_to_end(&mut probe);
                probe.len() as u64
            });
            out.push(DirEntryInfo {
                name: name.to_string(),
                path,
                kind: EntryKind::File,
                size,
                readonly: true,
            });
        }
    }
    out
}

/// Sorts directory entries in place according to column and order.
pub fn sort_entries(entries: &mut [DirEntryInfo], col: SortColumn, order: SortOrder) {
    entries.sort_by(|a, b| {
        let ord = match col {
            SortColumn::Name => {
                // Keep directories grouped before files for ergonomic browsing.
                let dir_ord = (a.kind != EntryKind::Dir).cmp(&(b.kind != EntryKind::Dir));
                let name_ord = cmp_ascii_ci(&a.name, &b.name);
                match order {
                    SortOrder::Asc => dir_ord.then(name_ord),
                    SortOrder::Desc => dir_ord.then(name_ord.reverse()),
                }
            }
            SortColumn::Kind => {
                let k = a.kind.sort_rank().cmp(&b.kind.sort_rank());
                let base = k.then_with(|| cmp_ascii_ci(&a.name, &b.name));
                match order {
                    SortOrder::Asc => base,
                    SortOrder::Desc => base.reverse(),
                }
            }
            SortColumn::Size => {
                let s = a.size.cmp(&b.size);
                let base = s.then_with(|| cmp_ascii_ci(&a.name, &b.name));
                match order {
                    SortOrder::Asc => base,
                    SortOrder::Desc => base.reverse(),
                }
            }
        };
        ord
    });
}

fn cmp_ascii_ci(a: &str, b: &str) -> Ordering {
    for (ca, cb) in a.bytes().zip(b.bytes()) {
        let la = ca.to_ascii_lowercase();
        let lb = cb.to_ascii_lowercase();
        if la != lb {
            return la.cmp(&lb);
        }
    }
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Builds a shallow, live directory tree covering `/`, the ancestor chain of
/// `current_dir`, and immediate subdirectories of `current_dir`.
pub fn build_dir_tree(current_dir: &Path) -> Vec<TreeNode> {
    let current = normalize_path(current_dir);
    let mut ancestors: Vec<PathBuf> = Vec::new();
    let mut cursor = Some(current.clone());
    while let Some(p) = cursor {
        ancestors.push(p.clone());
        cursor = parent_dir(&p);
    }
    ancestors.reverse(); // ["/", "/ext4", "/ext4/bin", ...]

    let mut nodes = Vec::new();
    push_tree_level(Path::new("/"), 0, &current, &ancestors, &mut nodes);
    nodes
}

fn push_tree_level(
    dir: &Path,
    depth: usize,
    current: &Path,
    ancestors: &[PathBuf],
    out: &mut Vec<TreeNode>,
) {
    let name = if dir == Path::new("/") {
        "/".to_string()
    } else {
        dir.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| dir.display().to_string())
    };
    let is_active = dir == current;
    let is_ancestor = ancestors.iter().any(|a| a == dir);
    out.push(TreeNode {
        name,
        path: dir.to_path_buf(),
        depth,
        is_active,
        is_ancestor,
    });

    if !is_ancestor || depth >= 5 {
        return;
    }

    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut subdirs: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            if n == "." || n == ".." {
                return None;
            }
            let p = e.path();
            let is_dir = fs::metadata(&p)
                .map(|m| m.is_dir())
                .or_else(|_| e.file_type().map(|t| t.is_dir()))
                .unwrap_or(false);
            if is_dir { Some(p) } else { None }
        })
        .collect();

    subdirs.sort_by(|a, b| {
        let na = a.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let nb = b.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        cmp_ascii_ci(&na, &nb)
    });

    // Cap displayed siblings so a huge directory never floods the sidebar.
    for sub in subdirs.into_iter().take(24) {
        push_tree_level(&sub, depth + 1, current, ancestors, out);
    }
}

/// Parses an ELF magic header (`7f 45 4c 46`) to identify class, endianness, type, and ISA.
pub fn parse_elf_header(bytes: &[u8]) -> Option<ElfInfo> {
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }
    let class = match bytes[4] {
        1 => "ELF32",
        2 => "ELF64",
        _ => "ELF?",
    };
    let le = match bytes[5] {
        1 => true,
        2 => false,
        _ => true,
    };
    let endian = if le { "LE" } else { "BE" };
    let read_u16 = |off: usize| -> u16 {
        if le {
            u16::from_le_bytes([bytes[off], bytes[off + 1]])
        } else {
            u16::from_be_bytes([bytes[off], bytes[off + 1]])
        }
    };
    let e_type = read_u16(16);
    let e_machine = read_u16(18);

    let kind = match e_type {
        1 => "REL",
        2 => "EXEC",
        3 => "DYN",
        4 => "CORE",
        _ => "OBJ",
    };
    let arch = match e_machine {
        3 => "x86",
        40 => "ARM",
        62 => "x86_64",
        183 => "AArch64",
        243 => "RISC-V",
        _ => "Unknown-ISA",
    };

    Some(ElfInfo {
        class,
        endian,
        kind,
        arch,
    })
}

/// Heuristically determines whether `bytes` represent human-readable UTF-8 text.
pub fn is_utf8_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut ctrl = 0usize;
    let sample_len = s.len().min(4096);
    for &b in &bytes[..sample_len] {
        if b == 0 {
            return false;
        }
        if b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t' && b != 0x0c {
            ctrl += 1;
        }
    }
    ctrl * 20 <= sample_len
}

/// Formats bytes into canonical 16-byte hex + ASCII rows (`00000000  7f 45 ...  |.ELF...|`).
pub fn format_hex_lines(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return vec![String::from("(empty file — 0 bytes)")];
    }
    let mut lines = Vec::with_capacity((bytes.len() + 15) / 16);
    let mut row = String::with_capacity(80);

    for (chunk_idx, chunk) in bytes.chunks(16).enumerate() {
        row.clear();
        let offset = chunk_idx * 16;
        let _ = write!(row, "{offset:08x}  ");
        for i in 0..16 {
            if i == 8 {
                row.push(' ');
            }
            if i < chunk.len() {
                let _ = write!(row, "{:02x} ", chunk[i]);
            } else {
                row.push_str("   ");
            }
        }
        row.push(' ');
        row.push('|');
        for &b in chunk {
            row.push(if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            });
        }
        row.push('|');
        lines.push(row.clone());
    }
    lines
}

/// Formats bytes into numbered text lines for fast virtualized scrolling.
pub fn format_text_lines(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return vec![String::from("(empty file)")];
    }
    let text = String::from_utf8_lossy(bytes);
    let mut lines: Vec<String> = text
        .split('\n')
        .enumerate()
        .map(|(idx, raw)| {
            let clean = raw.trim_end_matches('\r');
            // Replace non-printable control chars so glyphs render cleanly.
            let mut sanitized = String::with_capacity(clean.len() + 8);
            let _ = write!(sanitized, "{:>4} | ", idx + 1);
            for ch in clean.chars() {
                if ch == '\t' {
                    sanitized.push_str("    ");
                } else if ch.is_control() {
                    sanitized.push('.');
                } else {
                    sanitized.push(ch);
                }
            }
            sanitized
        })
        .collect();
    if lines.is_empty() {
        lines.push(String::from("(empty file)"));
    }
    lines
}

/// Loads up to `MAX_PREVIEW_BYTES` (64 KiB) from `path` for inspection.
pub fn load_preview(path: &Path) -> FilePreview {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());

    let meta = fs::metadata(path).ok();
    let meta_size = meta.as_ref().map(|m| m.len());
    let readonly = meta.as_ref().is_some_and(|m| m.permissions().readonly());

    let read_res: io::Result<(Vec<u8>, bool)> = (|| {
        if let Some(sz) = meta_size
            && sz <= MAX_PREVIEW_BYTES as u64
        {
            let data = fs::read(path)?;
            return Ok((data, false));
        }
        let file = File::open(path)?;
        let mut buf = Vec::with_capacity(
            meta_size
                .map(|s| (s as usize).min(MAX_PREVIEW_BYTES))
                .unwrap_or(4096),
        );
        let mut take = file.take((MAX_PREVIEW_BYTES + 1) as u64);
        take.read_to_end(&mut buf)?;
        let truncated = if buf.len() > MAX_PREVIEW_BYTES {
            buf.truncate(MAX_PREVIEW_BYTES);
            true
        } else {
            meta_size.is_some_and(|s| s > MAX_PREVIEW_BYTES as u64)
        };
        Ok((buf, truncated))
    })();

    match read_res {
        Ok((bytes, truncated)) => {
            let total_size = meta_size.unwrap_or(bytes.len() as u64).max(bytes.len() as u64);
            let elf = parse_elf_header(&bytes);
            let is_text = elf.is_none() && is_utf8_text(&bytes);
            let hex_lines = format_hex_lines(&bytes);
            let text_lines = format_text_lines(&bytes);
            FilePreview {
                path: path.to_path_buf(),
                name,
                total_size,
                loaded_bytes: bytes.len(),
                truncated,
                is_text,
                readonly,
                elf,
                text_lines,
                hex_lines,
                error: None,
            }
        }
        Err(err) => FilePreview {
            path: path.to_path_buf(),
            name,
            total_size: meta_size.unwrap_or(0),
            loaded_bytes: 0,
            truncated: false,
            is_text: false,
            readonly,
            elf: None,
            text_lines: Vec::new(),
            hex_lines: Vec::new(),
            error: Some(format!("Cannot read file: {err}")),
        },
    }
}

/// Validates a new file name and writes `content` inside `dir`.
pub fn create_new_file(dir: &Path, raw_name: &str, content: &str) -> Result<PathBuf, String> {
    let name = raw_name.trim();
    if name.is_empty() {
        return Err("File name cannot be empty".to_string());
    }
    if name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err("File name must not contain '/' or be '.' / '..'".to_string());
    }
    let full = dir.join(name);
    if full.exists() {
        return Err(format!("'{}' already exists", name));
    }
    fs::write(&full, content.as_bytes())
        .map_err(|e| format!("Failed to create '{}': {e}", full.display()))?;
    Ok(full)
}

/// Deletes a regular file at `path`.
pub fn delete_file(path: &Path) -> Result<(), String> {
    fs::remove_file(path).map_err(|e| format!("Failed to delete '{}': {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_formatting_units() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(1024), "1.0 KiB");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(2 * 1024 * 1024), "2.0 MiB");
    }

    #[test]
    fn elf_header_detection_all_three_arches() {
        let mut hdr = [0u8; 64];
        hdr[0..4].copy_from_slice(b"\x7fELF");
        hdr[4] = 2; // ELF64
        hdr[5] = 1; // LE
        hdr[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN

        hdr[18..20].copy_from_slice(&183u16.to_le_bytes());
        assert_eq!(parse_elf_header(&hdr).unwrap().arch, "AArch64");

        hdr[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert_eq!(parse_elf_header(&hdr).unwrap().arch, "x86_64");

        hdr[18..20].copy_from_slice(&243u16.to_le_bytes());
        assert_eq!(parse_elf_header(&hdr).unwrap().arch, "RISC-V");
    }

    #[test]
    fn text_vs_binary_detection() {
        assert!(is_utf8_text(b"Hello Cairn OS!\nLine 2\tOK\n"));
        assert!(!is_utf8_text(b"\x7fELF\x02\x01\x01\x00"));
        assert!(!is_utf8_text(&[0xff, 0xfe, 0x00, 0x01]));
    }

    #[test]
    fn breadcrumbs_and_parent() {
        let crumbs = path_breadcrumbs(Path::new("/ext4/bin"));
        assert_eq!(crumbs.len(), 3);
        assert_eq!(crumbs[0].0, "/");
        assert_eq!(crumbs[1].0, "ext4");
        assert_eq!(crumbs[2].1, PathBuf::from("/ext4/bin"));
        assert_eq!(parent_dir(Path::new("/ext4/bin")), Some(PathBuf::from("/ext4")));
        assert_eq!(parent_dir(Path::new("/")), None);
    }

    #[test]
    fn hex_dump_canonical_row() {
        let lines = format_hex_lines(b"\x7fELFhello");
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("00000000  7f 45 4c 46 68 65 6c 6c  6f"));
        assert!(lines[0].ends_with("|.ELFhello|"));
    }
}
