//! Filesystem (`/ext4` and FAT) and raw block device inspection commands.

use alloc::format;
use alloc::string::String;
use core::fmt::Write;

use crate::highlight::{BOLD_CYAN, BOLD_GREEN, BOLD_RED, BOLD_WHITE, DIM_GRAY, RESET};
use crate::{ShellHost, errno_name, iommu_kind_name};

use super::util_cmds::{is_fs_target, resolve_path};
use super::{
    MAX_CAT_BYTES, ShellState, format_hex_dump, format_human_size, parse_human_size,
    parse_u64_auto, store_cmds,
};

/// Default bytes dumped by `hexdump`.
const DEFAULT_HEXDUMP_BYTES: usize = 512;

pub(super) fn cmd_blk<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    match args.first().map(String::as_str) {
        Some("info") => match host.blk_info() {
            Ok((sectors, iommu, summary)) => {
                let total_bytes = sectors.saturating_mul(512);
                let mut out = String::new();
                let _ = writeln!(out, "{BOLD_WHITE}Block Device Information{RESET}");
                let _ = writeln!(
                    out,
                    "  {BOLD_CYAN}Capacity:{RESET}   {} sectors ({})",
                    sectors,
                    format_human_size(total_bytes)
                );
                let _ = writeln!(
                    out,
                    "  {BOLD_CYAN}IOMMU:{RESET}      {BOLD_GREEN}{}{RESET} (kind={})",
                    iommu_kind_name(iommu),
                    iommu
                );
                let _ = writeln!(out, "  {BOLD_CYAN}Filesystem:{RESET} {}", summary);
                host.write_str(&out);
                0
            }
            Err(e) => {
                host.write_err(&format!(
                    "{BOLD_RED}blk info:{RESET} error {} ({e})\n",
                    errno_name(e)
                ));
                1
            }
        },
        Some("read") => {
            let Some(lba_str) = args.get(1) else {
                host.write_err("usage: blk read <lba>\n");
                return 1;
            };
            let Ok(lba) = parse_u64_auto(lba_str) else {
                host.write_err(&format!("{BOLD_RED}blk read:{RESET} invalid LBA '{lba_str}'\n"));
                return 1;
            };
            match host.blk_read_sector(lba) {
                Ok(sector) => {
                    let mut out = String::new();
                    let _ = writeln!(
                        out,
                        "{BOLD_WHITE}Sector LBA {lba} (byte offset {:#x}, 512 bytes):{RESET}",
                        lba.saturating_mul(512)
                    );
                    format_hex_dump(&sector, lba.saturating_mul(512), &mut out);
                    host.write_str(&out);
                    0
                }
                Err(e) => {
                    host.write_err(&format!(
                        "{BOLD_RED}blk read:{RESET} LBA {lba} failed: {} ({e})\n",
                        errno_name(e)
                    ));
                    1
                }
            }
        }
        _ => {
            host.write_err("usage: blk info | blk read <lba>\n");
            1
        }
    }
}

pub(super) fn cmd_fs_ls<H: ShellHost>(host: &mut H, path: &str) -> i64 {
    match host.fs_list(path) {
        Ok(entries) => {
            let mut out = String::new();
            let _ = writeln!(out, "{BOLD_WHITE}Directory {BOLD_CYAN}{path}{RESET}:");
            if entries.is_empty() {
                let _ = writeln!(out, "  {DIM_GRAY}(empty){RESET}");
            } else {
                for e in &entries {
                    if e.is_dir {
                        let _ = writeln!(
                            out,
                            "  {DIM_GRAY}<DIR>{RESET}  {:>9}  {BOLD_CYAN}{}/{RESET}",
                            "-", e.name
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "  {DIM_GRAY}FILE {RESET}  {:>9}  {}",
                            e.size, e.name
                        );
                    }
                }
            }
            host.write_str(&out);
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}ls:{RESET} '{path}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

/// Backwards-compatible `fs_ls [path]` command alias (defaults to `cwd` or `/`).
pub(super) fn cmd_fs_ls_alias<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    let path = match args.first().map(String::as_str) {
        Some(p) => resolve_path(state, p),
        None if !state.cwd.is_empty() => state.cwd.clone(),
        None => String::from("/"),
    };
    cmd_fs_ls(host, &path)
}

pub(super) fn cmd_cat<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    if args.is_empty() {
        if let Some(piped) = stdin {
            host.write_str(piped);
            return 0;
        }
        host.write_err("usage: cat <name|/path> [...]\n");
        return 1;
    }

    let mut code = 0i64;
    for raw in args {
        if raw == "-"
            && let Some(piped) = stdin
        {
            host.write_str(piped);
            continue;
        }
        let target = resolve_path(state, raw);
        if is_fs_target(&target) {
            match host.fs_cat(&target, MAX_CAT_BYTES) {
                Ok(bytes) => {
                    let mut out = String::with_capacity(bytes.len() + 1);
                    if let Ok(s) = core::str::from_utf8(&bytes) {
                        for c in s.chars() {
                            if !c.is_control() || matches!(c, '\n' | '\r' | '\t') {
                                out.push(c);
                            } else {
                                out.push('.');
                            }
                        }
                    } else {
                        for &b in &bytes {
                            if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b)
                            {
                                out.push(b as char);
                            } else {
                                out.push('.');
                            }
                        }
                    }
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                    host.write_str(&out);
                }
                Err(e) => {
                    host.write_err(&format!(
                        "{BOLD_RED}cat:{RESET} '{target}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                    code = 1;
                }
            }
        } else if store_cmds::cmd_store_cat(host, &target) != 0 {
            code = 1;
        }
    }
    code
}

pub(super) fn cmd_ext4_rm<H: ShellHost>(host: &mut H, target: &str) -> i64 {
    match host.ext4_rm(target) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}removed{RESET} {BOLD_CYAN}{target}{RESET}\n"
            ));
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}rm:{RESET} '{target}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

/// Backwards-compatible `ext4_rm </ext4/...>` command alias.
pub(super) fn cmd_ext4_rm_alias<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    let Some(raw) = args.first().map(String::as_str) else {
        host.write_err("usage: ext4_rm </ext4/...>\n");
        return 1;
    };
    let target = resolve_path(state, raw);
    if !target.starts_with("/ext4") {
        host.write_err(&format!(
            "{BOLD_RED}ext4_rm:{RESET} path must be under /ext4 (got '{target}')\n"
        ));
        return 1;
    }
    cmd_ext4_rm(host, &target)
}

pub(super) fn cmd_mkdir<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    let Some(raw) = args.first().map(String::as_str) else {
        host.write_err("usage: mkdir </ext4/...>\n");
        return 1;
    };
    let path = resolve_path(state, raw);
    if !path.starts_with("/ext4") {
        host.write_err(&format!(
            "{BOLD_RED}mkdir:{RESET} path must be under /ext4 (got '{path}')\n"
        ));
        return 1;
    }
    match host.ext4_mkdir(&path) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}created{RESET} directory {BOLD_CYAN}{path}{RESET}\n"
            ));
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}mkdir:{RESET} '{path}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_write<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    if args.len() < 2 {
        host.write_err("usage: write </ext4/...> <text>\n");
        return 1;
    }
    let path = resolve_path(state, &args[0]);
    if !path.starts_with("/ext4") {
        host.write_err(&format!(
            "{BOLD_RED}write:{RESET} path must be under /ext4 (got '{path}')\n"
        ));
        return 1;
    }
    let payload = args[1..].join(" ");
    match host.ext4_write(&path, payload.as_bytes()) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}wrote{RESET} {} bytes to {BOLD_CYAN}{path}{RESET}\n",
                payload.len()
            ));
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}write:{RESET} '{path}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_hexdump<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    let Some(raw) = args.first().map(String::as_str) else {
        host.write_err("usage: hexdump <path> [max_bytes]\n");
        return 1;
    };
    let path = resolve_path(state, raw);
    let max_bytes = match args.get(1) {
        None => DEFAULT_HEXDUMP_BYTES,
        Some(s) => match parse_human_size(s) {
            Ok(v) if v > 0 => (v as usize).min(MAX_CAT_BYTES),
            _ => {
                host.write_err(&format!(
                    "{BOLD_RED}hexdump:{RESET} invalid byte limit '{s}'\n"
                ));
                return 1;
            }
        },
    };

    let res = if is_fs_target(&path) {
        host.fs_cat(&path, max_bytes)
    } else {
        host.store_get(&path)
            .map(|mut v| {
                v.truncate(max_bytes);
                v
            })
    };

    match res {
        Ok(bytes) => {
            let mut out = String::new();
            let _ = writeln!(out, "{BOLD_WHITE}{path} ({} bytes):{RESET}", bytes.len());
            format_hex_dump(&bytes, 0, &mut out);
            host.write_str(&out);
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}hexdump:{RESET} '{path}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}
