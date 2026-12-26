//! Pathless `cairn-store` object, tag, scope, and O(1) CoW snapshot commands.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_MAGENTA, BOLD_RED, BOLD_WHITE, CYAN, DIM_GRAY, MAGENTA, RESET,
    YELLOW, split_kv_token,
};
use crate::{ShellHost, errno_name};

use super::util_cmds::resolve_path;
use super::{ShellState, as_printable_utf8, format_hex_dump, format_human_size, fs_cmds};

pub(super) fn cmd_ls<H: ShellHost>(host: &mut H, state: &ShellState, args: &[String]) -> i64 {
    // Path-dispatched listing: any `/...` argument routes directly to filesystem listing.
    if let Some(path) = args.iter().map(String::as_str).find(|a| a.starts_with('/')) {
        let norm = resolve_path(state, path);
        return fs_cmds::cmd_fs_ls(host, &norm);
    }

    // When cd'd into a filesystem directory (`/ext4/...` or `/boot/...`), bare `ls` / `ls -a`
    // or `ls <subdir>` lists that directory unless explicit store tags (`#tag` / `k=v` / `--tags`) are passed.
    if !state.cwd.is_empty() {
        let has_store_selector = args.iter().any(|a| {
            matches!(a.as_str(), "-t" | "--tags") || parse_tag_token(a).is_some()
        });
        if !has_store_selector {
            let rel_target = args
                .iter()
                .map(String::as_str)
                .find(|a| !a.starts_with('-'));
            let dir = match rel_target {
                Some(sub) => resolve_path(state, sub),
                None => state.cwd.clone(),
            };
            return fs_cmds::cmd_fs_ls(host, &dir);
        }
    }

    let mut show_all = false;
    let mut show_tags_only = false;
    let mut arg_filters = Vec::with_capacity(args.len());
    for arg in args {
        match arg.as_str() {
            "-a" | "--all" => show_all = true,
            "-t" | "--tags" => show_tags_only = true,
            _ => match parse_tag_token(arg) {
                Some(pair) => arg_filters.push(pair),
                None => {
                    host.write_err(&format!(
                        "{BOLD_RED}ls:{RESET} invalid filter '{arg}' (use -a, --tags, /path, #label, or key=val)\n"
                    ));
                    return 1;
                }
            },
        }
    }

    let merged = merge_tags(&state.scope, &arg_filters);
    let filter_refs: Vec<(&str, &str)> = merged
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let explicit_log_filter = merged.iter().any(|(k, v)| k == "tag" && v == "log");

    match host.store_query(&filter_refs) {
        Ok(all_objs) => {
            // Build compact tag summary counts across matching objects.
            let mut tag_counts: Vec<(String, usize)> = Vec::new();
            for obj in &all_objs {
                for (k, v) in &obj.tags {
                    if k == "name" || k == "created_at" || k == "seq" {
                        continue;
                    }
                    let label = format_tag_pair(k, v);
                    if let Some((_, cnt)) = tag_counts.iter_mut().find(|(t, _)| *t == label) {
                        *cnt += 1;
                    } else {
                        tag_counts.push((label, 1));
                    }
                }
            }
            tag_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

            if show_tags_only {
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "{BOLD_WHITE}cairn-store Tag Index ({} objects):{RESET}",
                    all_objs.len()
                );
                if tag_counts.is_empty() {
                    let _ = writeln!(
                        out,
                        "  {DIM_GRAY}(no tags yet — use 'put <name> <text> #label'){RESET}"
                    );
                } else {
                    for (tag, count) in &tag_counts {
                        let _ = writeln!(
                            out,
                            "  {BOLD_MAGENTA}{:<24}{RESET} {:>4} object(s)",
                            tag, count
                        );
                    }
                }
                host.write_str(&out);
                return 0;
            }

            // Hide internal `#log` segments by default unless `-a` or explicit `#log` filter.
            let mut hidden_logs = 0usize;
            let mut visible: Vec<&crate::ShellStoreObj> = Vec::with_capacity(all_objs.len());
            for obj in &all_objs {
                let is_log = obj.tags.iter().any(|(k, v)| k == "tag" && v == "log");
                if is_log && !show_all && !explicit_log_filter {
                    hidden_logs += 1;
                    continue;
                }
                visible.push(obj);
            }

            const DEFAULT_LS_LIMIT: usize = 25;
            let truncated = if !show_all && visible.len() > DEFAULT_LS_LIMIT {
                let extra = visible.len() - DEFAULT_LS_LIMIT;
                let start = visible.len() - DEFAULT_LS_LIMIT;
                visible.drain(..start);
                extra
            } else {
                0
            };

            let mut out = String::new();
            let _ = writeln!(
                out,
                "{BOLD_WHITE}{:<20} {:>8} {:>5}  {:<7} {}{RESET}",
                "NAME", "SIZE", "GEN", "FLAGS", "TAGS"
            );
            if visible.is_empty() {
                if hidden_logs > 0 {
                    let _ = writeln!(
                        out,
                        "  {DIM_GRAY}(no user objects; {hidden_logs} #log segment(s) hidden — try 'ls #log' or 'ls -a'){RESET}"
                    );
                } else {
                    let _ = writeln!(out, "  {DIM_GRAY}(no matching objects){RESET}");
                }
            } else {
                for obj in &visible {
                    let size_str = format_human_size(obj.size);
                    let flags_col = if obj.sealed {
                        format!("{YELLOW}{:<7}{RESET}", "SEALED")
                    } else {
                        format!("{DIM_GRAY}{:<7}{RESET}", "-")
                    };
                    let tags_col = format_tags_colored(&obj.tags);
                    let _ = writeln!(
                        out,
                        "{BOLD_CYAN}{:<20}{RESET} {:>8} {:>5}  {} {}",
                        obj.name, size_str, obj.generation, flags_col, tags_col
                    );
                }
                if truncated > 0 {
                    let _ = writeln!(
                        out,
                        "{DIM_GRAY}... {truncated} older object(s) omitted — narrow with 'ls #tag', 'use #tag', or 'ls -a'{RESET}"
                    );
                }
            }
            if merged.is_empty() && (!tag_counts.is_empty() || hidden_logs > 0) {
                let _ = write!(out, "{DIM_GRAY}Tags:{RESET}");
                for (tag, cnt) in tag_counts.iter().take(6) {
                    let _ = write!(out, " {MAGENTA}{tag}{RESET}{DIM_GRAY}({cnt}){RESET}");
                }
                if hidden_logs > 0 {
                    let _ = write!(
                        out,
                        "  {DIM_GRAY}[{hidden_logs} #log hidden — 'ls -a' or 'ls --tags']{RESET}"
                    );
                }
                out.push('\n');
            }
            host.write_str(&out);
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}ls:{RESET} store query failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_store_cat<H: ShellHost>(host: &mut H, target: &str) -> i64 {
    match host.store_get(target) {
        Ok(bytes) => {
            if let Some(text) = as_printable_utf8(&bytes) {
                let mut out = String::with_capacity(text.len() + 1);
                out.push_str(text);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                host.write_str(&out);
            } else {
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "{DIM_GRAY}{target} ({} binary bytes):{RESET}",
                    bytes.len()
                );
                format_hex_dump(&bytes, 0, &mut out);
                host.write_str(&out);
            }
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}cat:{RESET} '{target}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_use<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) -> i64 {
    if args.is_empty()
        || (args.len() == 1 && matches!(args[0].as_str(), "/" | "clear" | "none"))
    {
        state.scope.clear();
        host.write_str(&format!("{DIM_GRAY}scope cleared{RESET}\n"));
        return 0;
    }

    let mut next_scope = Vec::with_capacity(args.len());
    for arg in args {
        match parse_tag_token(arg) {
            Some(pair) => next_scope.push(pair),
            None => {
                host.write_err(&format!(
                    "{BOLD_RED}use:{RESET} invalid tag '{arg}' (expected #label or key=val)\n"
                ));
                return 1;
            }
        }
    }
    state.scope = merge_tags(&[], &next_scope);
    host.write_str(&format!(
        "{BOLD_GREEN}scope:{RESET} {}\n",
        format_tags_colored(&state.scope)
    ));
    0
}

pub(super) fn cmd_put<H: ShellHost>(host: &mut H, state: &ShellState, args: &[String]) -> i64 {
    if args.len() < 2 {
        host.write_err("usage: put <name> <text> [#label|key=val ...]\n");
        return 1;
    }
    let name = args[0].as_str();
    if name.starts_with('/') {
        host.write_err(&format!(
            "{BOLD_RED}put:{RESET} '{name}' looks like a filesystem path (use 'write /ext4/...' for ext4 files)\n"
        ));
        return 1;
    }
    let text = args[1].as_str();

    let mut inline_tags = Vec::with_capacity(args.len().saturating_sub(2));
    for arg in &args[2..] {
        match parse_tag_token(arg) {
            Some(pair) => inline_tags.push(pair),
            None => {
                host.write_err(&format!(
                    "{BOLD_RED}put:{RESET} invalid tag '{arg}' (expected #label or key=val)\n"
                ));
                return 1;
            }
        }
    }

    let merged = merge_tags(&state.scope, &inline_tags);
    let tag_refs: Vec<(&str, &str)> = merged
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    match host.store_put(name, &tag_refs, text.as_bytes()) {
        Ok(id) => {
            if merged.is_empty() {
                host.write_str(&format!(
                    "{BOLD_GREEN}saved{RESET} {BOLD_CYAN}{name}{RESET} (id=#{id}, {} bytes)\n",
                    text.len()
                ));
            } else {
                host.write_str(&format!(
                    "{BOLD_GREEN}saved{RESET} {BOLD_CYAN}{name}{RESET} (id=#{id}, {} bytes, {})\n",
                    text.len(),
                    format_tags_colored(&merged)
                ));
            }
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}put:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_append<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    if args.len() < 2 {
        host.write_err("usage: append <name> <text>\n");
        return 1;
    }
    let name = args[0].as_str();
    let payload = args[1..].join(" ");
    match host.store_append(name, payload.as_bytes()) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}appended{RESET} {} bytes to {BOLD_CYAN}{name}{RESET}\n",
                payload.len()
            ));
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}append:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_tag<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    let Some(name) = args.first().map(String::as_str) else {
        host.write_err("usage: tag <name> [+#label|+key=val|-#label|-key=val|-key ...]\n");
        return 1;
    };

    if args.len() == 1 {
        return match host.store_query(&[]) {
            Ok(objs) => match objs.into_iter().find(|o| o.name == name) {
                Some(obj) => {
                    if obj.tags.is_empty() {
                        host.write_str(&format!(
                            "{BOLD_CYAN}{name}{RESET}: {DIM_GRAY}(no tags){RESET}\n"
                        ));
                    } else {
                        host.write_str(&format!(
                            "{BOLD_CYAN}{name}{RESET}: {}\n",
                            format_tags_colored(&obj.tags)
                        ));
                    }
                    0
                }
                None => {
                    host.write_err(&format!("{BOLD_RED}tag:{RESET} object '{name}' not found\n"));
                    1
                }
            },
            Err(e) => {
                host.write_err(&format!(
                    "{BOLD_RED}tag:{RESET} '{name}' failed: {} ({e})\n",
                    errno_name(e)
                ));
                1
            }
        };
    }

    let mut add_owned: Vec<(String, String)> = Vec::new();
    let mut rem_owned: Vec<(String, String)> = Vec::new();
    for arg in &args[1..] {
        match parse_tag_edit_token(arg) {
            Ok(TagEdit::Add(k, v)) => add_owned.push((k, v)),
            Ok(TagEdit::RemoveExact(k, v)) => rem_owned.push((k, v)),
            Ok(TagEdit::RemoveKeyOrLabel(key)) => {
                rem_owned.push(("tag".to_string(), key.clone()));
                rem_owned.push((key, String::new()));
            }
            Err(msg) => {
                host.write_err(&format!("{BOLD_RED}tag:{RESET} {msg}\n"));
                return 1;
            }
        }
    }

    let add_refs: Vec<(&str, &str)> = add_owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let rem_refs: Vec<(&str, &str)> = rem_owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    match host.store_tag_edit(name, &add_refs, &rem_refs) {
        Ok(updated) => {
            if updated.is_empty() {
                host.write_str(&format!(
                    "{BOLD_GREEN}tagged{RESET} {BOLD_CYAN}{name}{RESET}: {DIM_GRAY}(no tags){RESET}\n"
                ));
            } else {
                host.write_str(&format!(
                    "{BOLD_GREEN}tagged{RESET} {BOLD_CYAN}{name}{RESET}: {}\n",
                    format_tags_colored(&updated)
                ));
            }
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}tag:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_seal<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    let Some(name) = args.first().map(String::as_str) else {
        host.write_err("usage: seal <name>\n");
        return 1;
    };
    match host.store_seal(name) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}sealed{RESET} {BOLD_CYAN}{name}{RESET} {YELLOW}[IMMUTABLE]{RESET}\n"
            ));
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}seal:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_unseal<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    let Some(name) = args.first().map(String::as_str) else {
        host.write_err("usage: unseal <name>\n");
        return 1;
    };
    if host.shell_privilege() != crate::ShellPrivilege::Admin {
        host.write_err(&format!(
            "{BOLD_RED}unseal:{RESET} denied in User shell (requires Trusted Admin Console — press Ctrl+] to escalate)\n"
        ));
        return 1;
    }
    match host.store_unseal(name) {
        Ok(()) => {
            host.write_str(&format!(
                "{YELLOW}unsealed{RESET} {BOLD_CYAN}{name}{RESET} [MUTABLE; MAP_SEALED caps revoked]\n"
            ));
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}unseal:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_rm<H: ShellHost>(host: &mut H, state: &ShellState, args: &[String]) -> i64 {
    if args.is_empty() {
        host.write_err("usage: rm <name|/ext4/...> [...]\n");
        return 1;
    }
    let mut code = 0i64;
    for raw in args.iter().map(String::as_str) {
        let target = resolve_path(state, raw);
        if target.starts_with("/ext4") {
            if fs_cmds::cmd_ext4_rm(host, &target) != 0 {
                code = 1;
            }
            continue;
        }
        if target.starts_with('/') {
            host.write_err(&format!(
                "{BOLD_RED}rm:{RESET} '{target}' is not under /ext4 (only /ext4 paths and cairn-store objects can be removed)\n"
            ));
            code = 1;
            continue;
        }

        match host.store_delete(&target) {
            Ok(()) => {
                host.write_str(&format!(
                    "{BOLD_GREEN}deleted{RESET} {BOLD_CYAN}{target}{RESET}\n"
                ));
            }
            Err(e) => {
                host.write_err(&format!(
                    "{BOLD_RED}rm:{RESET} '{target}' failed: {} ({e})\n",
                    errno_name(e)
                ));
                code = 1;
            }
        }
    }
    code
}

pub(super) fn cmd_snap<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    match args.first().map(String::as_str) {
        None | Some("ls") => match host.store_snap_list() {
            Ok(snaps) => {
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "{BOLD_WHITE}{:<20} {:>6} {:>9}{RESET}",
                    "NAME", "TXG", "OBJECTS"
                );
                if snaps.is_empty() {
                    let _ = writeln!(out, "  {DIM_GRAY}(no snapshots){RESET}");
                } else {
                    for s in &snaps {
                        let _ = writeln!(
                            out,
                            "{BOLD_CYAN}{:<20}{RESET} {:>6} {:>9}",
                            s.name, s.txg, s.object_count
                        );
                    }
                }
                host.write_str(&out);
                0
            }
            Err(e) => {
                host.write_err(&format!(
                    "{BOLD_RED}snap:{RESET} list failed: {} ({e})\n",
                    errno_name(e)
                ));
                1
            }
        },
        Some("create") => {
            let Some(name) = args.get(1).map(String::as_str) else {
                host.write_err("usage: snap [ls|<name>|create <name>]\n");
                return 1;
            };
            create_snapshot(host, name)
        }
        Some(name) => create_snapshot(host, name),
    }
}

fn create_snapshot<H: ShellHost>(host: &mut H, name: &str) -> i64 {
    match host.store_snap_create(name) {
        Ok(txg) => {
            host.write_str(&format!(
                "{BOLD_GREEN}snapshot{RESET} {BOLD_CYAN}{name}{RESET} created (txg={txg})\n"
            ));
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}snap:{RESET} create '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_rollback<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    let Some(name) = args.first().map(String::as_str) else {
        host.write_err("usage: rollback <snapshot>\n");
        return 1;
    };
    match host.store_rollback(name) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}rolled back{RESET} store to snapshot {BOLD_CYAN}{name}{RESET}\n"
            ));
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}rollback:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

// --- Tag Parsing & Formatting Helpers ---

/// Parse an inline tag token:
/// - `#foo` -> `Some(("tag", "foo"))`
/// - `key=val` or `key:val` (non-empty key & val, not starting with `/`, `-`, `+`, `#`) -> `Some((key, val))`
pub fn parse_tag_token(tok: &str) -> Option<(String, String)> {
    if let Some(label) = tok.strip_prefix('#') {
        if !label.is_empty() {
            return Some(("tag".to_string(), label.to_string()));
        }
        return None;
    }
    split_kv_token(tok).map(|(k, _, v)| (k.to_string(), v.to_string()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TagEdit {
    Add(String, String),
    RemoveExact(String, String),
    RemoveKeyOrLabel(String),
}

pub(super) fn parse_tag_edit_token(tok: &str) -> Result<TagEdit, String> {
    if let Some(rest) = tok.strip_prefix('+') {
        if rest.is_empty() {
            return Err("empty '+' tag modifier".to_string());
        }
        if let Some(label) = rest.strip_prefix('#') {
            if label.is_empty() {
                return Err(format!("invalid tag modifier '{tok}'"));
            }
            return Ok(TagEdit::Add("tag".to_string(), label.to_string()));
        }
        if let Some((k, _, v)) = split_kv_token(rest) {
            return Ok(TagEdit::Add(k.to_string(), v.to_string()));
        }
        if !rest.contains('=') && !rest.contains(':') {
            return Ok(TagEdit::Add("tag".to_string(), rest.to_string()));
        }
        return Err(format!(
            "invalid tag modifier '{tok}' (expected +#label or +key=val)"
        ));
    }

    if let Some(rest) = tok.strip_prefix('-') {
        if rest.is_empty() {
            return Err("empty '-' tag modifier".to_string());
        }
        if let Some(label) = rest.strip_prefix('#') {
            if label.is_empty() {
                return Err(format!("invalid tag modifier '{tok}'"));
            }
            return Ok(TagEdit::RemoveExact("tag".to_string(), label.to_string()));
        }
        if let Some((k, _, v)) = split_kv_token(rest) {
            return Ok(TagEdit::RemoveExact(k.to_string(), v.to_string()));
        }
        if !rest.contains('=') && !rest.contains(':') {
            return Ok(TagEdit::RemoveKeyOrLabel(rest.to_string()));
        }
        return Err(format!(
            "invalid tag modifier '{tok}' (expected -#label, -key=val, or -key)"
        ));
    }

    Err(format!(
        "invalid tag modifier '{tok}' (must start with '+' or '-')"
    ))
}

/// Merge base tags (e.g. active working scope) with overlay tags (e.g. inline args).
/// Deduplicates bare `#label` tags and lets overlay `key=val` override matching `key`.
fn merge_tags(base: &[(String, String)], overlay: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(base.len() + overlay.len());
    for (k, v) in base.iter().chain(overlay.iter()) {
        if k == "tag" {
            if !out.iter().any(|(ek, ev)| ek == "tag" && ev == v) {
                out.push((k.clone(), v.clone()));
            }
        } else if let Some(slot) = out.iter_mut().find(|(ek, _)| ek == k) {
            slot.1 = v.clone();
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}

/// Format a single `(key, val)` tag pair cleanly (`#foo` for `tag=foo`, `key=val` otherwise).
pub fn format_tag_pair(key: &str, val: &str) -> String {
    if key == "tag" {
        format!("#{val}")
    } else {
        format!("{key}={val}")
    }
}

/// Format a slice of tags as plain space-separated inline tokens (`#config app=httpd`).
pub fn format_tags_inline(tags: &[(String, String)]) -> String {
    let mut out = String::new();
    for (i, (k, v)) in tags.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if k == "tag" {
            out.push('#');
            out.push_str(v);
        } else {
            out.push_str(k);
            out.push('=');
            out.push_str(v);
        }
    }
    out
}

fn format_tags_colored(tags: &[(String, String)]) -> String {
    let mut out = String::new();
    for (i, (k, v)) in tags.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if k == "tag" {
            let _ = write!(out, "{BOLD_MAGENTA}#{v}{RESET}");
        } else {
            let _ = write!(out, "{CYAN}{k}{RESET}{DIM_GRAY}={RESET}{v}");
        }
    }
    out
}
