//! Pathless `cairn-store` object, tag, scope, and O(1) CoW snapshot commands.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::errno;

use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_MAGENTA, BOLD_RED, BOLD_WHITE, CYAN, DIM_GRAY, MAGENTA, RESET,
    YELLOW, split_kv_token,
};
use crate::{ShellHost, ShellPrivilege, ShellStoreObj, errno_name};

use super::util_cmds::resolve_path;
use super::{
    ShellState, as_printable_utf8, format_hex_dump, format_human_size, fs_cmds,
    write_admin_required,
};

const MAX_IDENT_LEN: usize = 64;

/// Validates an open `kind` tag value: lowercase ASCII `[a-z][a-z0-9_-]*` (`1..=64` bytes).
pub(super) fn is_valid_kind(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IDENT_LEN {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Validates a `space` (or `owner`) identifier: `[a-z0-9][a-z0-9_.-]*` (`1..=64` bytes),
/// rejecting slashes, backslashes, whitespace, control characters, and `.`/`..`.
pub(super) fn is_valid_space(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IDENT_LEN || s == "." || s == ".." {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes[1..].iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' || b == b'.'
    })
}

fn validate_scope_tag(key: &str, val: &str) -> Result<(), &'static str> {
    if key.is_empty()
        || val.is_empty()
        || key.len() > MAX_IDENT_LEN
        || val.len() > MAX_IDENT_LEN
    {
        return Err("tag key and value must be 1..=64 bytes");
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\')
    {
        return Err("tag key must not contain whitespace, control chars, or slashes");
    }
    match key {
        "space" => {
            if !is_valid_space(val) {
                return Err(
                    "invalid space identifier (expected [a-z0-9][a-z0-9_.-]*, 1..=64 bytes)",
                );
            }
        }
        "kind" => {
            if !is_valid_kind(val) {
                return Err(
                    "invalid kind identifier (expected [a-z][a-z0-9_-]*, 1..=64 bytes)",
                );
            }
        }
        "owner" => {
            if !is_valid_space(val) {
                return Err(
                    "invalid owner identifier (expected [a-z0-9][a-z0-9_.-]*, 1..=64 bytes)",
                );
            }
        }
        _ => {
            if !val
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\')
            {
                return Err("tag value must not contain whitespace, control chars, or slashes");
            }
        }
    }
    Ok(())
}

pub(super) fn cmd_store<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    privilege: ShellPrivilege,
    args: &[String],
) -> i64 {
    let Some(sub) = args.first().map(String::as_str) else {
        write_store_help(host);
        return 0;
    };
    let rest = &args[1..];
    match sub {
        "--help" | "-h" | "help" => {
            write_store_help(host);
            0
        }
        "find" => cmd_store_query_inner(host, state, rest, true, "store find"),
        "ls" => cmd_store_query_inner(host, state, rest, false, "store ls"),
        "put" => cmd_put(host, state, rest),
        "get" => cmd_store_get(host, state, rest),
        "append" => cmd_append(host, rest),
        "tag" => cmd_tag(host, rest),
        "seal" => cmd_seal(host, rest),
        "unseal" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "store unseal");
                1
            } else {
                cmd_unseal(host, rest)
            }
        }
        "rm" => cmd_rm(host, state, rest),
        "snap" => cmd_snap(host, rest),
        "rollback" => cmd_rollback(host, rest),
        other => {
            host.write_err(&format!(
                "{BOLD_RED}store:{RESET} unknown subcommand '{other}' (try 'store --help')\n"
            ));
            1
        }
    }
}

fn write_store_help<H: ShellHost>(host: &mut H) {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{BOLD_WHITE}store{RESET} — pathless tag-indexed `cairn-store` object & snapshot operations\n"
    );
    let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
    let _ = writeln!(out, "    store find [--global|--raw] [tags...]          Query objects (auto-applies active `use` scope)");
    let _ = writeln!(out, "    store ls   [--global|--raw] [-a|--tags] [tags] List objects in active scope");
    let _ = writeln!(out, "    store put  [--global|--raw] <name> <val> [tags] Save object (auto-stamps active scope)");
    let _ = writeln!(out, "    store get  [--global|--raw] <name> [tags...]   Read object (disambiguates by active scope)");
    let _ = writeln!(out, "    store append <name> <text>                     Append text to object");
    let _ = writeln!(out, "    store tag <name> [+...|-...]                   Show or edit object tags");
    let _ = writeln!(out, "    store seal|unseal <name>                       Seal or admin-unseal object");
    let _ = writeln!(out, "    store rm <name...>                             Delete object(s)");
    let _ = writeln!(out, "    store snap [ls|<name>] / store rollback <name> Manage O(1) CoW snapshots");
    host.write_str(&out);
}

pub(super) fn cmd_ls<H: ShellHost>(host: &mut H, state: &ShellState, args: &[String]) -> i64 {
    // Path-dispatched listing: any `/...` argument routes directly to filesystem listing.
    if let Some(path) = args.iter().map(String::as_str).find(|a| a.starts_with('/')) {
        let norm = resolve_path(state, path);
        return fs_cmds::cmd_fs_ls(host, &norm);
    }

    // When cd'd into a filesystem directory (`/ext4/...` or `/boot/...`), bare `ls` / `ls -a`
    // or `ls <subdir>` lists that directory unless explicit store tags (`#tag` / `k=v` / `--tags` / `--global`) are passed.
    if !state.cwd.is_empty() {
        let has_store_selector = args.iter().any(|a| {
            matches!(a.as_str(), "-t" | "--tags" | "--global" | "--raw")
                || parse_tag_token(a).is_some()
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

    cmd_store_query_inner(host, state, args, false, "ls")
}

fn cmd_store_query_inner<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    show_all_default: bool,
    verb: &str,
) -> i64 {
    let mut show_all = show_all_default;
    let mut show_tags_only = false;
    let mut ignore_scope = false;
    let mut arg_filters = Vec::with_capacity(args.len());
    for arg in args {
        match arg.as_str() {
            "-a" | "--all" => show_all = true,
            "-t" | "--tags" => show_tags_only = true,
            "--global" | "--raw" => ignore_scope = true,
            _ => match parse_tag_token(arg) {
                Some(pair) => arg_filters.push(pair),
                None => {
                    host.write_err(&format!(
                        "{BOLD_RED}{verb}:{RESET} invalid filter '{arg}' (use -a, --tags, --global, /path, #label, or key=val)\n"
                    ));
                    return 1;
                }
            },
        }
    }

    let base_scope: &[(String, String)] = if ignore_scope { &[] } else { &state.scope };
    let merged = merge_tags(base_scope, &arg_filters);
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
            let mut visible: Vec<&ShellStoreObj> = Vec::with_capacity(all_objs.len());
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
                "{BOLD_RED}{verb}:{RESET} store query failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

fn tag_val_or<'a>(tags: &'a [(String, String)], key: &str, default: &'a str) -> &'a str {
    tags.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or(default)
}

fn write_ambiguity_listing<H: ShellHost>(
    host: &mut H,
    verb: &str,
    target: &str,
    matches: &[ShellStoreObj],
) {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{BOLD_RED}{verb}:{RESET} ambiguous object '{target}' — {} matching objects:",
        matches.len()
    );
    let _ = writeln!(
        out,
        "  {BOLD_WHITE}{:<6} {:<12} {:<10} {:<14} {}{RESET}",
        "ID", "OWNER", "KIND", "SPACE", "NAME"
    );
    for obj in matches {
        let id_col = format!("#{}", obj.id);
        let owner = tag_val_or(&obj.tags, "owner", "-");
        let kind = tag_val_or(&obj.tags, "kind", "-");
        let space = tag_val_or(&obj.tags, "space", "-");
        let _ = writeln!(
            out,
            "  {BOLD_CYAN}{:<6}{RESET} {:<12} {:<10} {:<14} {}",
            id_col, owner, kind, space, obj.name
        );
    }
    let _ = writeln!(
        out,
        "  {DIM_GRAY}Hint: narrow with 'use space=<name> kind=<kind>' or pass explicit tags.{RESET}"
    );
    host.write_err(&out);
}

fn write_store_payload<H: ShellHost>(host: &mut H, target: &str, bytes: &[u8]) {
    if let Some(text) = as_printable_utf8(bytes) {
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
        format_hex_dump(bytes, 0, &mut out);
        host.write_str(&out);
    }
}

fn fetch_scoped_store_object<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    verb: &str,
    target: &str,
    extra_tags: &[(String, String)],
    ignore_scope: bool,
) -> i64 {
    let base_scope: &[(String, String)] = if ignore_scope { &[] } else { &state.scope };
    let merged = merge_tags(base_scope, extra_tags);
    let filter_refs: Vec<(&str, &str)> = merged
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    if let Ok(objs) = host.store_query(&filter_refs) {
        let matches: Vec<ShellStoreObj> =
            objs.into_iter().filter(|o| o.name == target).collect();
        if matches.len() > 1 {
            write_ambiguity_listing(host, verb, target, &matches);
            return 1;
        }
        if let Some(obj) = matches.first() {
            let bytes_res = match host.store_get_by_id(obj.id) {
                Err(e) if e == errno::ERR_NOSYS => host.store_get(&obj.name),
                other => other,
            };
            return match bytes_res {
                Ok(bytes) => {
                    write_store_payload(host, target, &bytes);
                    0
                }
                Err(e) => {
                    host.write_err(&format!(
                        "{BOLD_RED}{verb}:{RESET} '{target}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                    1
                }
            };
        }
        if !merged.is_empty() {
            host.write_err(&format!(
                "{BOLD_RED}{verb}:{RESET} '{target}' not found in scope [{}]\n",
                format_scope_label(&merged)
            ));
            return 1;
        }
    }

    match host.store_get(target) {
        Ok(bytes) => {
            write_store_payload(host, target, &bytes);
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}{verb}:{RESET} '{target}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_store_cat<H: ShellHost>(host: &mut H, state: &ShellState, target: &str) -> i64 {
    fetch_scoped_store_object(host, state, "cat", target, &[], false)
}

pub(super) fn cmd_store_get<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    let mut ignore_scope = false;
    let mut target: Option<&str> = None;
    let mut extra_tags: Vec<(String, String)> = Vec::new();

    for arg in args {
        match arg.as_str() {
            "--global" | "--raw" => ignore_scope = true,
            "--help" | "-h" => {
                host.write_str("usage: store get [--global|--raw] <name> [key=val|#label ...]\n");
                return 0;
            }
            other => {
                if target.is_none() && parse_tag_token(other).is_none() && !other.starts_with('-')
                {
                    target = Some(other);
                } else if let Some(pair) = parse_tag_token(other) {
                    extra_tags.push(pair);
                } else {
                    host.write_err(&format!(
                        "{BOLD_RED}store get:{RESET} invalid argument '{other}' (usage: store get [--global|--raw] <name> [tags...])\n"
                    ));
                    return 1;
                }
            }
        }
    }

    let Some(name) = target else {
        host.write_err("usage: store get [--global|--raw] <name> [key=val|#label ...]\n");
        return 1;
    };

    fetch_scoped_store_object(host, state, "store get", name, &extra_tags, ignore_scope)
}

pub(super) fn cmd_use<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) -> i64 {
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}use{RESET} — manage Cairn's active pathless tag scope (auto-applied to `store`, `ls`, `put`)\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
        let _ = writeln!(out, "    use                               Print current active scope");
        let _ = writeln!(out, "    use space=<name> [kind=<k> ...]   Set one or more active scope tags");
        let _ = writeln!(out, "    use +<key>=<val> [+#label ...]    Add or update tag(s) in current scope");
        let _ = writeln!(out, "    use -<key> | use unset <key...>   Remove key(s) from current scope");
        let _ = writeln!(out, "    use clear | use -                 Clear all active scope tags");
        host.write_str(&out);
        return 0;
    }

    if args.is_empty() {
        if state.scope.is_empty() {
            host.write_str(&format!("{DIM_GRAY}(no active scope){RESET}\n"));
        } else {
            host.write_str(&format!(
                "{BOLD_GREEN}scope:{RESET} {}\n",
                format_scope_colored(&state.scope)
            ));
        }
        return 0;
    }

    if args.len() == 1 && matches!(args[0].as_str(), "/" | "-" | "clear" | "none") {
        state.scope.clear();
        host.write_str(&format!("{DIM_GRAY}scope cleared{RESET}\n"));
        return 0;
    }

    if args[0] == "unset" {
        if args.len() < 2 {
            host.write_err("usage: use unset <key|#label> [...]\n");
            return 1;
        }
        for raw_key in &args[1..] {
            remove_scope_key(&mut state.scope, raw_key);
        }
        if state.scope.is_empty() {
            host.write_str(&format!("{DIM_GRAY}(no active scope){RESET}\n"));
        } else {
            host.write_str(&format!(
                "{BOLD_GREEN}scope:{RESET} {}\n",
                format_scope_colored(&state.scope)
            ));
        }
        return 0;
    }

    // Incremental update mode when all tokens start with '+' or '-' (e.g. `use +kind=doc`, `use -format`).
    let incremental = args
        .iter()
        .all(|a| (a.starts_with('+') || a.starts_with('-')) && a.len() > 1);
    if incremental {
        let mut working = state.scope.clone();
        for arg in args {
            if let Some(rest) = arg.strip_prefix('+') {
                let Some((k, v)) = parse_tag_token(rest) else {
                    host.write_err(&format!(
                        "{BOLD_RED}use:{RESET} invalid additive tag '{arg}' (expected +key=val, +key:val, or +#label)\n"
                    ));
                    return 1;
                };
                if let Err(msg) = validate_scope_tag(&k, &v) {
                    host.write_err(&format!("{BOLD_RED}use:{RESET} '{arg}': {msg}\n"));
                    return 1;
                }
                working = merge_tags(&working, &[(k, v)]);
            } else if let Some(rest) = arg.strip_prefix('-') {
                remove_scope_key(&mut working, rest);
            }
        }
        state.scope = working;
        if state.scope.is_empty() {
            host.write_str(&format!("{DIM_GRAY}(no active scope){RESET}\n"));
        } else {
            host.write_str(&format!(
                "{BOLD_GREEN}scope:{RESET} {}\n",
                format_scope_colored(&state.scope)
            ));
        }
        return 0;
    }

    // Replace mode: `use space=myproject kind=video` (or `use space:myproject`, `use #config app=httpd`).
    let mut next_scope = Vec::with_capacity(args.len());
    for arg in args {
        let clean = arg.strip_prefix('+').unwrap_or(arg.as_str());
        match parse_tag_token(clean) {
            Some((k, v)) => {
                if let Err(msg) = validate_scope_tag(&k, &v) {
                    host.write_err(&format!("{BOLD_RED}use:{RESET} '{arg}': {msg}\n"));
                    return 1;
                }
                next_scope.push((k, v));
            }
            None => {
                host.write_err(&format!(
                    "{BOLD_RED}use:{RESET} invalid tag '{arg}' (expected #label, key=val, or key:val)\n"
                ));
                return 1;
            }
        }
    }
    state.scope = merge_tags(&[], &next_scope);
    host.write_str(&format!(
        "{BOLD_GREEN}scope:{RESET} {}\n",
        format_scope_colored(&state.scope)
    ));
    0
}

fn remove_scope_key(scope: &mut Vec<(String, String)>, spec: &str) {
    if let Some(label) = spec.strip_prefix('#') {
        scope.retain(|(k, v)| !(k == "tag" && v == label));
        return;
    }
    if let Some((key, _, val)) = split_kv_token(spec) {
        scope.retain(|(k, v)| !(k == key && v == val));
        return;
    }
    let before = scope.len();
    scope.retain(|(k, _)| k != spec);
    if scope.len() == before {
        scope.retain(|(k, v)| !(k == "tag" && v == spec));
    }
}

pub(super) fn cmd_put<H: ShellHost>(host: &mut H, state: &ShellState, args: &[String]) -> i64 {
    let mut ignore_scope = false;
    let mut positional: Vec<&str> = Vec::with_capacity(args.len());

    for arg in args {
        match arg.as_str() {
            "--global" | "--raw" => ignore_scope = true,
            "--help" | "-h" => {
                host.write_str("usage: put [--global|--raw] <name> <text> [#label|key=val ...]\n");
                return 0;
            }
            other => positional.push(other),
        }
    }

    if positional.len() < 2 {
        host.write_err("usage: put [--global|--raw] <name> <text> [#label|key=val ...]\n");
        return 1;
    }
    let name = positional[0];
    if name.starts_with('/') {
        host.write_err(&format!(
            "{BOLD_RED}put:{RESET} '{name}' looks like a filesystem path (use 'write /ext4/...' for ext4 files)\n"
        ));
        return 1;
    }
    let text = positional[1];

    let mut inline_tags = Vec::with_capacity(positional.len().saturating_sub(2));
    for &arg in &positional[2..] {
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

    let base_scope: &[(String, String)] = if ignore_scope { &[] } else { &state.scope };
    let merged = merge_tags(base_scope, &inline_tags);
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
pub(super) fn merge_tags(
    base: &[(String, String)],
    overlay: &[(String, String)],
) -> Vec<(String, String)> {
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

/// Format active session scope tags compactly for the shell prompt badge
/// (`space:myproject kind:video`, `#config app:httpd`).
pub fn format_scope_label(tags: &[(String, String)]) -> String {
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
            out.push(':');
            out.push_str(v);
        }
    }
    out
}

fn format_scope_colored(tags: &[(String, String)]) -> String {
    let mut out = String::new();
    for (i, (k, v)) in tags.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if k == "tag" {
            let _ = write!(out, "{BOLD_MAGENTA}#{v}{RESET}");
        } else {
            let _ = write!(out, "{CYAN}{k}{RESET}{DIM_GRAY}:{RESET}{v}");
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
