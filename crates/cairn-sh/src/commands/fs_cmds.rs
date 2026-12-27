//! Filesystem (`/ext4` and FAT) and raw block device inspection commands.

use alloc::format;
use alloc::string::String;
use core::fmt::Write;

use cairn_abi::errno;

use crate::highlight::{BOLD_CYAN, BOLD_GREEN, BOLD_RED, BOLD_WHITE, DIM_GRAY, RESET};
use crate::{ShellHost, ShellPrivilege, errno_name, format_shell_error, iommu_kind_name};

use super::store_cmds::{TargetSpec, classify_target, read_store_target_bytes};
use super::util_cmds::resolve_path;
use super::{
    MAX_CAT_BYTES, ShellState, format_hex_dump, format_human_size, parse_human_size,
    parse_u64_auto, store_cmds, write_admin_required,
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
            let msg = format_shell_error(host, e);
            host.write_err(&format!("{BOLD_RED}ls:{RESET} '{path}' failed: {msg}\n"));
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
        host.write_err("usage: cat <name|#id|store:name|/path> [...]\n");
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
        match classify_target(state, raw) {
            TargetSpec::FsPath(target) => match host.fs_cat(&target, MAX_CAT_BYTES) {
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
            },
            TargetSpec::StoreId(_) | TargetSpec::StoreName { .. } => {
                if store_cmds::cmd_store_cat(host, state, raw) != 0 {
                    code = 1;
                }
            }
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
        host.write_err("usage: hexdump <name|#id|store:name|/path> [max_bytes]\n");
        return 1;
    };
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

    let spec = classify_target(state, raw);
    let (label, res): (String, Result<alloc::vec::Vec<u8>, String>) = match &spec {
        TargetSpec::FsPath(path) => (
            path.clone(),
            host.fs_cat(path, max_bytes)
                .map_err(|e| format!("{} ({e})", errno_name(e))),
        ),
        TargetSpec::StoreId(_) | TargetSpec::StoreName { .. } => (
            String::from(raw),
            read_store_target_bytes(host, state, raw, &spec).map(|mut v| {
                v.truncate(max_bytes);
                v
            }),
        ),
    };

    match res {
        Ok(bytes) => {
            let mut out = String::new();
            let _ = writeln!(out, "{BOLD_WHITE}{label} ({} bytes):{RESET}", bytes.len());
            format_hex_dump(&bytes, 0, &mut out);
            host.write_str(&out);
            0
        }
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}hexdump:{RESET} '{label}' failed: {msg}\n"));
            1
        }
    }
}

// --- Declarative Mount Management (`mounts`, `mount`, `umount`) ---

pub(super) fn cmd_mounts<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}mounts{RESET} — list active declarative filesystem mounts served by `fs-svc`\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}  mounts");
        let _ = writeln!(
            out,
            "  {BOLD_CYAN}Notes:{RESET}  Use 'mount <target> <source> [fs] [rights]' to attach and 'umount <target>' to detach."
        );
        host.write_str(&out);
        return 0;
    }
    if !args.is_empty() {
        host.write_err("usage: mounts [--help]\n");
        return 1;
    }

    match host.fs_list_mounts() {
        Ok(mut text) => {
            if text.is_empty() {
                host.write_str(&format!("{DIM_GRAY}(no active mounts){RESET}\n"));
            } else {
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                host.write_str(&text);
            }
            0
        }
        Err(e) if e == errno::ERR_PERM => {
            write_admin_required(host, "mounts");
            1
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}mounts:{RESET} failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_mount<H: ShellHost>(
    host: &mut H,
    privilege: ShellPrivilege,
    args: &[String],
) -> i64 {
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}mount{RESET} — attach a declarative filesystem mount via `fs-svc`\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
        let _ = writeln!(out, "    mount                                List active mounts (same as 'mounts')");
        let _ = writeln!(out, "    mount <target> <source> [fs] [rights]");
        let _ = writeln!(
            out,
            "  {BOLD_CYAN}Defaults:{RESET} fs=auto (ext4|fat32|9p|tmpfs), rights=rw (ro|rw)"
        );
        let _ = writeln!(
            out,
            "  {BOLD_CYAN}Examples:{RESET} mount /mnt/data virtio-blk0 ext4 rw | mount /tmp none tmpfs rw | mount /host share0 9p ro"
        );
        let _ = writeln!(
            out,
            "  {BOLD_CYAN}Notes:{RESET}    Mutating mounts requires Trusted Admin Console (press Ctrl+])."
        );
        host.write_str(&out);
        return 0;
    }

    if args.is_empty() {
        return cmd_mounts(host, &[]);
    }

    if args.len() < 2 || args.len() > 4 {
        host.write_err("usage: mount <target> <source> [fs] [rights]\n");
        return 1;
    }

    let target = args[0].as_str();
    let source = args[1].as_str();
    let fs_kind = args.get(2).map(String::as_str).unwrap_or("auto");
    let rights = args.get(3).map(String::as_str).unwrap_or("rw");

    if !target.starts_with('/') {
        host.write_err(&format!(
            "{BOLD_RED}mount:{RESET} target '{target}' must be an absolute path starting with '/'\n"
        ));
        return 1;
    }
    if source.is_empty() {
        host.write_err(&format!("{BOLD_RED}mount:{RESET} source must be non-empty\n"));
        return 1;
    }
    if fs_kind.is_empty()
        || !fs_kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        host.write_err(&format!(
            "{BOLD_RED}mount:{RESET} invalid filesystem kind '{fs_kind}' (expected ext4, fat32, 9p, tmpfs, or auto)\n"
        ));
        return 1;
    }
    if !matches!(rights, "ro" | "rw" | "r" | "rx" | "rwx") {
        host.write_err(&format!(
            "{BOLD_RED}mount:{RESET} invalid rights '{rights}' (expected ro or rw)\n"
        ));
        return 1;
    }

    if privilege == ShellPrivilege::User {
        write_admin_required(host, "mount");
        return 1;
    }

    match host.fs_mount(target, source, fs_kind, rights) {
        Ok(mut msg) => {
            if msg.is_empty() {
                host.write_str(&format!(
                    "{BOLD_GREEN}mounted{RESET} {BOLD_CYAN}{target}{RESET} from '{source}' ({fs_kind}, {rights})\n"
                ));
            } else {
                if !msg.ends_with('\n') {
                    msg.push('\n');
                }
                host.write_str(&msg);
            }
            0
        }
        Err(e) if e == errno::ERR_PERM => {
            write_admin_required(host, "mount");
            1
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}mount:{RESET} '{target}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_umount<H: ShellHost>(
    host: &mut H,
    privilege: ShellPrivilege,
    args: &[String],
) -> i64 {
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}umount{RESET} — detach a mounted filesystem via `fs-svc`\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}  umount <target>");
        let _ = writeln!(
            out,
            "  {BOLD_CYAN}Notes:{RESET}  Detaching mounts requires Trusted Admin Console (press Ctrl+])."
        );
        host.write_str(&out);
        return 0;
    }

    if args.len() != 1 {
        host.write_err("usage: umount <target>\n");
        return 1;
    }
    let target = args[0].as_str();
    if !target.starts_with('/') {
        host.write_err(&format!(
            "{BOLD_RED}umount:{RESET} target '{target}' must be an absolute path starting with '/'\n"
        ));
        return 1;
    }

    if privilege == ShellPrivilege::User {
        write_admin_required(host, "umount");
        return 1;
    }

    match host.fs_umount(target) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}unmounted{RESET} {BOLD_CYAN}{target}{RESET}\n"
            ));
            0
        }
        Err(e) if e == errno::ERR_PERM => {
            write_admin_required(host, "umount");
            1
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}umount:{RESET} '{target}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}
