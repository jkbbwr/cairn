//! Filesystem (`/ext4` and FAT) and raw block device inspection commands.

use alloc::format;
use alloc::string::String;
use core::fmt::Write;

use crate::highlight::{BOLD_CYAN, BOLD_GREEN, BOLD_RED, BOLD_WHITE, DIM_GRAY, RESET};
use crate::{ShellHost, errno_name, iommu_kind_name};

use super::{
    MAX_CAT_BYTES, format_hex_dump, format_human_size, parse_human_size, parse_u64_auto,
    store_cmds,
};

/// Default bytes dumped by `hexdump`.
const DEFAULT_HEXDUMP_BYTES: usize = 512;

pub(super) fn cmd_blk<H: ShellHost>(host: &mut H, args: &[String]) {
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
            }
            Err(e) => {
                host.write_str(&format!(
                    "{BOLD_RED}blk info:{RESET} error {} ({e})\n",
                    errno_name(e)
                ));
            }
        },
        Some("read") => {
            let Some(lba_str) = args.get(1) else {
                host.write_str("usage: blk read <lba>\n");
                return;
            };
            let Ok(lba) = parse_u64_auto(lba_str) else {
                host.write_str(&format!("{BOLD_RED}blk read:{RESET} invalid LBA '{lba_str}'\n"));
                return;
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
                }
                Err(e) => {
                    host.write_str(&format!(
                        "{BOLD_RED}blk read:{RESET} LBA {lba} failed: {} ({e})\n",
                        errno_name(e)
                    ));
                }
            }
        }
        _ => {
            host.write_str("usage: blk info | blk read <lba>\n");
        }
    }
}

pub(super) fn cmd_fs_ls<H: ShellHost>(host: &mut H, path: &str) {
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
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}ls:{RESET} '{path}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

/// Backwards-compatible `fs_ls [path]` command alias (defaults to `/`).
pub(super) fn cmd_fs_ls_alias<H: ShellHost>(host: &mut H, args: &[String]) {
    let path = args.first().map(String::as_str).unwrap_or("/");
    cmd_fs_ls(host, path);
}

pub(super) fn cmd_cat<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str("usage: cat <name|/path>\n");
        return;
    };
    if target.starts_with('/') {
        match host.fs_cat(target, MAX_CAT_BYTES) {
            Ok(bytes) => {
                let mut out = String::with_capacity(bytes.len() + 1);
                for &b in &bytes {
                    if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b) {
                        out.push(b as char);
                    } else {
                        out.push('.');
                    }
                }
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                host.write_str(&out);
            }
            Err(e) => {
                host.write_str(&format!(
                    "{BOLD_RED}cat:{RESET} '{target}' failed: {} ({e})\n",
                    errno_name(e)
                ));
            }
        }
        return;
    }

    store_cmds::cmd_store_cat(host, target);
}

pub(super) fn cmd_ext4_rm<H: ShellHost>(host: &mut H, target: &str) {
    match host.ext4_rm(target) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}removed{RESET} {BOLD_CYAN}{target}{RESET}\n"
            ));
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}rm:{RESET} '{target}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

/// Backwards-compatible `ext4_rm </ext4/...>` command alias.
pub(super) fn cmd_ext4_rm_alias<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str("usage: ext4_rm </ext4/...>\n");
        return;
    };
    if !target.starts_with("/ext4") {
        host.write_str(&format!(
            "{BOLD_RED}ext4_rm:{RESET} path must be under /ext4 (got '{target}')\n"
        ));
        return;
    }
    cmd_ext4_rm(host, target);
}

pub(super) fn cmd_mkdir<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(path) = args.first().map(String::as_str) else {
        host.write_str("usage: mkdir </ext4/...>\n");
        return;
    };
    if !path.starts_with("/ext4") {
        host.write_str(&format!(
            "{BOLD_RED}mkdir:{RESET} path must be under /ext4 (got '{path}')\n"
        ));
        return;
    }
    match host.ext4_mkdir(path) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}created{RESET} directory {BOLD_CYAN}{path}{RESET}\n"
            ));
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}mkdir:{RESET} '{path}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

pub(super) fn cmd_write<H: ShellHost>(host: &mut H, args: &[String]) {
    if args.len() < 2 {
        host.write_str("usage: write </ext4/...> <text>\n");
        return;
    }
    let path = args[0].as_str();
    if !path.starts_with("/ext4") {
        host.write_str(&format!(
            "{BOLD_RED}write:{RESET} path must be under /ext4 (got '{path}')\n"
        ));
        return;
    }
    let payload = args[1..].join(" ");
    match host.ext4_write(path, payload.as_bytes()) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}wrote{RESET} {} bytes to {BOLD_CYAN}{path}{RESET}\n",
                payload.len()
            ));
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}write:{RESET} '{path}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

pub(super) fn cmd_hexdump<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(path) = args.first().map(String::as_str) else {
        host.write_str("usage: hexdump <path> [max_bytes]\n");
        return;
    };
    let max_bytes = match args.get(1) {
        None => DEFAULT_HEXDUMP_BYTES,
        Some(s) => match parse_human_size(s) {
            Ok(v) if v > 0 => (v as usize).min(MAX_CAT_BYTES),
            _ => {
                host.write_str(&format!(
                    "{BOLD_RED}hexdump:{RESET} invalid byte limit '{s}'\n"
                ));
                return;
            }
        },
    };

    match host.fs_cat(path, max_bytes) {
        Ok(bytes) => {
            let mut out = String::new();
            let _ = writeln!(out, "{BOLD_WHITE}{path} ({} bytes):{RESET}", bytes.len());
            format_hex_dump(&bytes, 0, &mut out);
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}hexdump:{RESET} '{path}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}
