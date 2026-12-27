#![no_std]
#![no_main]

//! Cairn OS pure `#![no_std]` POSIX ustar archiver (`tar.elf`).
//!
//! Supports listing (`-t`), extracting (`-x`), and creating (`-c`) POSIX ustar archives
//! stored on `/ext4/...`, `/tmp/...`, `/boot/...`, or in Cairn's object store (`store:<name>`),
//! with strict `..` / absolute-path traversal rejection during extraction.

use cairn::prelude::*;
use cairn::std::{env, fs, io, store, time};

const RESET: &str = "\x1b[0m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_RED: &str = "\x1b[1;31m";
const YELLOW: &str = "\x1b[33m";
const DIM_GRAY: &str = "\x1b[90m";

const BLOCK_SIZE: usize = 512;
const MAX_USTAR_PATH_LEN: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    List,
    Extract,
    Create,
}

fn print_help() {
    println!("{BOLD_CYAN}tar{RESET} — Cairn OS POSIX ustar archiver");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  tar -t -f <archive> [-v]");
    println!("  tar -x -f <archive> [-C <dir>] [-v]");
    println!("  tar -c -f <archive> [-C <dir>] [-v] <paths...>");
    println!();
    println!("{BOLD_WHITE}OPTIONS:{RESET}");
    println!("  -t, --list               List entries in archive (type, size, path)");
    println!("  -x, --extract            Extract entries from archive (rejects '..' traversal)");
    println!("  -c, --create             Create a POSIX ustar archive from files/dirs");
    println!("  -f, --file <ARCHIVE>     Archive path (/ext4/..., /tmp/..., or store:<name>)");
    println!("  -C, --directory <DIR>    Base directory for extract/create (default: $PWD or /tmp)");
    println!("  -v, --verbose            Print detailed entry information");
    println!("  -h, --help               Show this help message");
    println!();
    println!("{DIM_GRAY}Bundled short flags such as -tvf, -xvf, and -cvf are supported.{RESET}");
}

fn is_zero_block(block: &[u8]) -> bool {
    block.iter().all(|&b| b == 0)
}

fn parse_octal_field(field: &[u8]) -> Option<u64> {
    let mut start = 0;
    while start < field.len() && (field[start] == b' ' || field[start] == 0) {
        start += 1;
    }
    let mut end = start;
    while end < field.len() && field[end] != 0 && field[end] != b' ' {
        end += 1;
    }
    if start == end {
        return Some(0);
    }
    let mut acc = 0u64;
    for &b in &field[start..end] {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        acc = acc.checked_mul(8)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

fn write_octal_field(dst: &mut [u8], val: u64) {
    let digits = dst.len().saturating_sub(1);
    let mut v = val;
    for i in (0..digits).rev() {
        dst[i] = b'0' + (v & 7) as u8;
        v >>= 3;
    }
    if let Some(last) = dst.last_mut() {
        *last = 0;
    }
}

fn header_checksums(block: &[u8; BLOCK_SIZE]) -> (u64, i64) {
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (idx, &b) in block.iter().enumerate() {
        let byte = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += byte as u64;
        signed_sum += (byte as i8) as i64;
    }
    (unsigned_sum, signed_sum)
}

fn read_cstr(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    core::str::from_utf8(&field[..end]).unwrap_or("")
}

#[derive(Debug)]
struct TarHeader {
    path: String,
    mode: u64,
    size: u64,
    mtime: u64,
    typeflag: u8,
    linkname: String,
}

fn parse_header(block: &[u8; BLOCK_SIZE]) -> Result<TarHeader> {
    let stored = parse_octal_field(&block[148..156]).ok_or_else(|| {
        Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} invalid octal checksum in header"))
    })?;
    let (unsigned_sum, signed_sum) = header_checksums(block);
    if stored != unsigned_sum && (signed_sum < 0 || stored != signed_sum as u64) {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}tar:{RESET} corrupt ustar header checksum (expected {stored:#o}, got {unsigned_sum:#o})"
            ),
        ));
    }

    let mode = parse_octal_field(&block[100..108]).ok_or_else(|| {
        Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} invalid mode field in header"))
    })?;
    let size = parse_octal_field(&block[124..136]).ok_or_else(|| {
        Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} invalid size field in header"))
    })?;
    let mtime = parse_octal_field(&block[136..148]).unwrap_or(0);
    let typeflag = if block[156] == 0 { b'0' } else { block[156] };

    let name = read_cstr(&block[0..100]);
    let magic = &block[257..263];
    let is_ustar = magic == b"ustar\0" || magic == b"ustar ";
    let prefix = if is_ustar {
        read_cstr(&block[345..500])
    } else {
        ""
    };

    let path = if prefix.is_empty() {
        String::from(name)
    } else {
        format!("{prefix}/{name}")
    };
    let linkname = String::from(read_cstr(&block[157..257]));

    Ok(TarHeader {
        path,
        mode,
        size,
        mtime,
        typeflag,
        linkname,
    })
}

fn build_ustar_header(
    archive_path: &str,
    mode: u64,
    size: u64,
    mtime: u64,
    typeflag: u8,
) -> Result<[u8; BLOCK_SIZE]> {
    if archive_path.is_empty() || archive_path.len() > MAX_USTAR_PATH_LEN {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}tar:{RESET} path too long for POSIX ustar: '{archive_path}'"),
        ));
    }

    let (prefix, name) = if archive_path.len() <= 100 {
        ("", archive_path)
    } else {
        // Split on a '/' boundary such that prefix <= 155 and name <= 100.
        let mut split_at = None;
        for (idx, b) in archive_path.bytes().enumerate() {
            if b == b'/' && idx > 0 && idx <= 155 {
                let rem = archive_path.len() - idx - 1;
                if rem > 0 && rem <= 100 {
                    split_at = Some(idx);
                }
            }
        }
        let idx = split_at.ok_or_else(|| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}tar:{RESET} cannot split path into ustar prefix/name: '{archive_path}'"
                ),
            )
        })?;
        (&archive_path[..idx], &archive_path[idx + 1..])
    };

    let mut hdr = [0u8; BLOCK_SIZE];
    hdr[0..name.len()].copy_from_slice(name.as_bytes());
    write_octal_field(&mut hdr[100..108], mode);
    write_octal_field(&mut hdr[108..116], 0);
    write_octal_field(&mut hdr[116..124], 0);
    write_octal_field(&mut hdr[124..136], size);
    write_octal_field(&mut hdr[136..148], mtime);
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    hdr[265..270].copy_from_slice(b"cairn");
    hdr[297..302].copy_from_slice(b"cairn");
    write_octal_field(&mut hdr[329..337], 0);
    write_octal_field(&mut hdr[337..345], 0);
    if !prefix.is_empty() {
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }

    let (sum, _) = header_checksums(&hdr);
    // Standard ustar checksum: 6 octal digits + NUL + space.
    let mut chk = [b'0'; 8];
    let mut v = sum;
    for i in (0..6).rev() {
        chk[i] = b'0' + (v & 7) as u8;
        v >>= 3;
    }
    chk[6] = 0;
    chk[7] = b' ';
    hdr[148..156].copy_from_slice(&chk);

    Ok(hdr)
}

/// Strictly validate and normalize an archive member path before extraction.
///
/// Rejects absolute paths (`/...`), backslashes (`\`), NUL bytes, and any `..` component
/// (including `../x`, `a/../b`, `./../x`, or `..`).
fn sanitize_extract_path(raw: &str) -> Result<Option<String>> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}tar:{RESET} rejecting unsafe archive path '{raw}'"),
        ));
    }
    if raw.starts_with('/') {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}tar:{RESET} rejecting absolute archive path '{raw}'"),
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}tar:{RESET} rejecting path traversal entry '{raw}'"),
            ));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Ok(None);
    }
    Ok(Some(parts.join("/")))
}

fn format_mode_string(typeflag: u8, mode: u64) -> String {
    let mut s = String::with_capacity(10);
    let kind = match typeflag {
        b'5' => 'd',
        b'2' => 'l',
        b'1' => 'h',
        b'3' => 'c',
        b'4' => 'b',
        b'6' => 'p',
        _ => '-',
    };
    s.push(kind);
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    for (mask, ch) in bits {
        s.push(if (mode & mask) != 0 { ch } else { '-' });
    }
    s
}

fn entry_type_label(typeflag: u8) -> &'static str {
    match typeflag {
        b'0' | 0 => "file",
        b'5' => "dir ",
        b'2' => "link",
        b'1' => "hard",
        _ => "misc",
    }
}

fn read_archive_bytes(spec: &str) -> Result<Vec<u8>> {
    if let Some(name) = spec.strip_prefix("store:") {
        if name.is_empty() {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}tar:{RESET} empty store object name"),
            ));
        }
        store::get(name).map_err(|e| {
            Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} cannot read store:{name}: {e}"))
        })
    } else {
        fs::read(spec).map_err(|e| {
            Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} cannot read '{spec}': {e}"))
        })
    }
}

fn write_archive_bytes(spec: &str, data: &[u8]) -> Result<()> {
    if let Some(name) = spec.strip_prefix("store:") {
        if name.is_empty() {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}tar:{RESET} empty store object name"),
            ));
        }
        store::put(name, data).map_err(|e| {
            Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} cannot write store:{name}: {e}"))
        })
    } else {
        fs::write(spec, data).map_err(|e| {
            Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} cannot write '{spec}': {e}"))
        })
    }
}

fn join_fs_path(base: &str, rel: &str) -> String {
    let base_trimmed = base.trim_end_matches('/');
    let rel_trimmed = rel.trim_start_matches('/');
    if base_trimmed.is_empty() {
        format!("/{rel_trimmed}")
    } else if rel_trimmed.is_empty() {
        String::from(base_trimmed)
    } else {
        format!("{base_trimmed}/{rel_trimmed}")
    }
}

fn ensure_dir_all(path: &str) -> Result<()> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return Ok(());
    }
    if fs::exists(trimmed) {
        return Ok(());
    }
    let mut cur = String::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        cur.push('/');
        cur.push_str(seg);
        if !fs::exists(&cur) {
            fs::create_dir(&cur).map_err(|e| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}tar:{RESET} mkdir '{cur}' failed: {e}"),
                )
            })?;
        }
    }
    Ok(())
}

fn for_each_entry(
    archive: &[u8],
    mut f: impl FnMut(&TarHeader, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut offset = 0usize;
    let mut zero_blocks = 0usize;

    while offset + BLOCK_SIZE <= archive.len() {
        let mut block = [0u8; BLOCK_SIZE];
        block.copy_from_slice(&archive[offset..offset + BLOCK_SIZE]);
        offset += BLOCK_SIZE;

        if is_zero_block(&block) {
            zero_blocks += 1;
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        zero_blocks = 0;

        let hdr = parse_header(&block)?;
        let size = usize::try_from(hdr.size).map_err(|_| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}tar:{RESET} entry '{}' size overflows memory", hdr.path),
            )
        })?;
        let data_end = offset.checked_add(size).ok_or_else(|| {
            Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} archive offset overflow"))
        })?;
        if data_end > archive.len() {
            return Err(Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}tar:{RESET} truncated archive while reading '{}' ({size} bytes)",
                    hdr.path
                ),
            ));
        }

        let payload = &archive[offset..data_end];
        f(&hdr, payload)?;

        let padded = (size + (BLOCK_SIZE - 1)) & !(BLOCK_SIZE - 1);
        offset = offset.checked_add(padded).ok_or_else(|| {
            Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} archive offset overflow"))
        })?;
    }

    Ok(())
}

fn cmd_list(archive_path: &str, verbose: bool) -> Result<()> {
    let data = read_archive_bytes(archive_path)?;
    let mut count = 0usize;
    for_each_entry(&data, |hdr, _payload| {
        count += 1;
        if verbose {
            let perms = format_mode_string(hdr.typeflag, hdr.mode);
            if (hdr.typeflag == b'2' || hdr.typeflag == b'1') && !hdr.linkname.is_empty() {
                println!(
                    "{perms} {:>10} {:>10} {} -> {}",
                    hdr.size, hdr.mtime, hdr.path, hdr.linkname
                );
            } else {
                println!("{perms} {:>10} {:>10} {}", hdr.size, hdr.mtime, hdr.path);
            }
        } else {
            let kind = entry_type_label(hdr.typeflag);
            println!("{kind} {:>10} {}", hdr.size, hdr.path);
        }
        Ok(())
    })?;
    if count == 0 {
        println!("{DIM_GRAY}(empty archive){RESET}");
    }
    io::flush();
    Ok(())
}

fn cmd_extract(archive_path: &str, base_dir: &str, verbose: bool) -> Result<()> {
    let data = read_archive_bytes(archive_path)?;
    ensure_dir_all(base_dir)?;

    let mut extracted = 0usize;
    for_each_entry(&data, |hdr, payload| {
        let Some(safe_rel) = sanitize_extract_path(&hdr.path)? else {
            return Ok(());
        };
        let dst_path = join_fs_path(base_dir, &safe_rel);

        match hdr.typeflag {
            b'5' => {
                ensure_dir_all(&dst_path)?;
                if verbose {
                    println!("x {safe_rel}/");
                }
                extracted += 1;
            }
            b'0' | 0 => {
                if let Some((parent, _)) = dst_path.rsplit_once('/')
                    && !parent.is_empty()
                {
                    ensure_dir_all(parent)?;
                }
                fs::write(&dst_path, payload).map_err(|e| {
                    Error::exit_with(
                        1,
                        format!("{BOLD_RED}tar:{RESET} failed to write '{dst_path}': {e}"),
                    )
                })?;
                if verbose {
                    println!("x {safe_rel} ({} bytes)", payload.len());
                }
                extracted += 1;
            }
            other => {
                if verbose {
                    eprintln!(
                        "{YELLOW}tar:{RESET} skipping unsupported entry '{}' (type='{}')",
                        hdr.path, other as char
                    );
                }
            }
        }
        Ok(())
    })?;

    if verbose {
        println!("{DIM_GRAY}extracted {extracted} entry(ies) into {base_dir}{RESET}");
    }
    io::flush();
    Ok(())
}

fn normalize_archive_member_name(raw: &str, is_dir: bool) -> Result<String> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}tar:{RESET} refusing '..' component in source path '{raw}'"),
            ));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}tar:{RESET} empty archive member name for '{raw}'"),
        ));
    }
    let mut out = parts.join("/");
    if is_dir && !out.ends_with('/') {
        out.push('/');
    }
    Ok(out)
}

fn append_tar_entry(
    out: &mut Vec<u8>,
    archive_name: &str,
    mode: u64,
    mtime: u64,
    typeflag: u8,
    payload: &[u8],
) -> Result<()> {
    let hdr = build_ustar_header(archive_name, mode, payload.len() as u64, mtime, typeflag)?;
    out.extend_from_slice(&hdr);
    if !payload.is_empty() {
        out.extend_from_slice(payload);
        let rem = payload.len() % BLOCK_SIZE;
        if rem != 0 {
            let pad = BLOCK_SIZE - rem;
            out.resize(out.len() + pad, 0);
        }
    }
    Ok(())
}

fn pack_fs_path(
    out: &mut Vec<u8>,
    fs_path: &str,
    archive_rel: &str,
    mtime: u64,
    verbose: bool,
    depth: usize,
) -> Result<()> {
    if depth > 64 {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}tar:{RESET} maximum directory nesting exceeded at '{fs_path}'"),
        ));
    }
    let meta = fs::metadata(fs_path).map_err(|e| {
        Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} cannot stat '{fs_path}': {e}"))
    })?;

    if meta.is_dir {
        let dir_name = normalize_archive_member_name(archive_rel, true)?;
        append_tar_entry(out, &dir_name, 0o755, mtime, b'5', &[])?;
        if verbose {
            println!("a {dir_name}");
        }
        let mut entries = fs::read_dir(fs_path).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}tar:{RESET} cannot read dir '{fs_path}': {e}"),
            )
        })?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            let child_fs = join_fs_path(fs_path, &entry.name);
            let child_rel = format!("{}{}", dir_name, entry.name);
            pack_fs_path(out, &child_fs, &child_rel, mtime, verbose, depth + 1)?;
        }
    } else {
        let file_name = normalize_archive_member_name(archive_rel, false)?;
        let bytes = fs::read(fs_path).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}tar:{RESET} cannot read '{fs_path}': {e}"),
            )
        })?;
        append_tar_entry(out, &file_name, 0o644, mtime, b'0', &bytes)?;
        if verbose {
            println!("a {file_name} ({} bytes)", bytes.len());
        }
    }
    Ok(())
}

fn cmd_create(
    archive_path: &str,
    base_dir: Option<&str>,
    inputs: &[String],
    verbose: bool,
) -> Result<()> {
    if inputs.is_empty() {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}tar:{RESET} -c requires at least one input path"),
        ));
    }

    let mtime = time::wall_clock_unix_secs();
    let mut out = Vec::new();

    for raw in inputs {
        if let Some(obj_name) = raw.strip_prefix("store:") {
            let bytes = store::get(obj_name).map_err(|e| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}tar:{RESET} cannot read store:{obj_name}: {e}"),
                )
            })?;
            let member = normalize_archive_member_name(obj_name, false)?;
            append_tar_entry(&mut out, &member, 0o644, mtime, b'0', &bytes)?;
            if verbose {
                println!("a {member} ({} bytes)", bytes.len());
            }
            continue;
        }

        let (fs_path, archive_rel) = if raw.starts_with('/') {
            let rel = raw.trim_start_matches('/');
            (raw.clone(), String::from(rel))
        } else if let Some(dir) = base_dir {
            (join_fs_path(dir, raw), raw.clone())
        } else {
            let fallback = env::var::<String>("PWD").unwrap_or_else(|| String::from("/tmp"));
            (join_fs_path(&fallback, raw), raw.clone())
        };

        pack_fs_path(&mut out, &fs_path, &archive_rel, mtime, verbose, 0)?;
    }

    // Standard POSIX ustar end-of-archive marker: two 512-byte zero blocks.
    out.resize(out.len() + BLOCK_SIZE * 2, 0);
    write_archive_bytes(archive_path, &out)?;
    if verbose {
        println!(
            "{DIM_GRAY}wrote {} bytes to {archive_path}{RESET}",
            out.len()
        );
    }
    io::flush();
    Ok(())
}

#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    if args.is_empty() {
        print_help();
        return Ok(());
    }

    let mut mode: Option<Mode> = None;
    let mut archive: Option<String> = None;
    let mut dir: Option<String> = None;
    let mut verbose = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            print_help();
            return Ok(());
        } else if arg == "--list" {
            mode = Some(Mode::List);
        } else if arg == "--extract" {
            mode = Some(Mode::Extract);
        } else if arg == "--create" {
            mode = Some(Mode::Create);
        } else if arg == "--verbose" {
            verbose = true;
        } else if arg == "--file" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} --file requires an archive path"))
            })?;
            archive = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--file=") {
            archive = Some(String::from(val));
        } else if arg == "--directory" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                Error::exit_with(1, format!("{BOLD_RED}tar:{RESET} --directory requires a path"))
            })?;
            dir = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--directory=") {
            dir = Some(String::from(val));
        } else if arg.starts_with('-') && arg.len() > 1 && !arg.starts_with("--") {
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                match chars[j] {
                    't' => mode = Some(Mode::List),
                    'x' => mode = Some(Mode::Extract),
                    'c' => mode = Some(Mode::Create),
                    'v' => verbose = true,
                    'f' => {
                        if j + 1 < chars.len() {
                            let rest: String = chars[j + 1..].iter().collect();
                            archive = Some(rest);
                            break;
                        }
                        i += 1;
                        let val = args.get(i).ok_or_else(|| {
                            Error::exit_with(
                                1,
                                format!("{BOLD_RED}tar:{RESET} -f requires an archive path"),
                            )
                        })?;
                        archive = Some(val.clone());
                    }
                    'C' => {
                        if j + 1 < chars.len() {
                            let rest: String = chars[j + 1..].iter().collect();
                            dir = Some(rest);
                            break;
                        }
                        i += 1;
                        let val = args.get(i).ok_or_else(|| {
                            Error::exit_with(
                                1,
                                format!("{BOLD_RED}tar:{RESET} -C requires a directory path"),
                            )
                        })?;
                        dir = Some(val.clone());
                    }
                    other => {
                        return Err(Error::exit_with(
                            1,
                            format!("{BOLD_RED}tar:{RESET} unknown flag '-{other}' (run 'tar --help')"),
                        ));
                    }
                }
                j += 1;
            }
        } else if arg.starts_with("--") {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}tar:{RESET} unknown option '{arg}' (run 'tar --help')"),
            ));
        } else {
            positional.push(String::from(arg));
        }
        i += 1;
    }

    let mode = mode.ok_or_else(|| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}tar:{RESET} specify one of -t (list), -x (extract), or -c (create)"),
        )
    })?;
    let archive = archive.ok_or_else(|| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}tar:{RESET} -f <archive> is required"),
        )
    })?;

    match mode {
        Mode::List => cmd_list(&archive, verbose),
        Mode::Extract => {
            let base = dir
                .or_else(|| env::var::<String>("PWD"))
                .unwrap_or_else(|| String::from("/tmp"));
            cmd_extract(&archive, &base, verbose)
        }
        Mode::Create => cmd_create(&archive, dir.as_deref(), &positional, verbose),
    }
}
