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
use crate::{ShellHost, ShellPrivilege, ShellStoreObj, errno_name, format_shell_error};

use super::util_cmds::{is_fs_target, normalize_abs_path, resolve_path};
use super::{
    ShellState, as_printable_utf8, format_hex_dump, format_human_size, fs_cmds,
    write_admin_required,
};

const MAX_IDENT_LEN: usize = 64;

/// Classified storage target combining explicit prefixes (`/path`, `#<id>`, `store:<name>`)
/// with the active shell working context (`store` default vs mounted filesystem `cwd`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TargetSpec {
    /// Absolute path on a mounted filesystem (`fs-svc`).
    FsPath(String),
    /// Numeric `cairn-store` object handle (`#<id>` or `store:#<id>`).
    StoreId(u64),
    /// Named `cairn-store` object (`store:<name>` or bare name in `store` context).
    StoreName { name: String, explicit_store: bool },
}

/// Outcome of resolving a `cairn-store` target against `ShellHost::store_query`.
pub(super) enum StoreLookup {
    Found(ShellStoreObj),
    Ambiguous(Vec<ShellStoreObj>),
    NotFound,
    QueryErr(i64),
}

/// Parse an explicit numeric store object handle (`#39` -> `Some(39)`).
/// Returns `None` for non-numeric label tokens such as `#config` or `#notes`.
pub(super) fn parse_store_id_token(tok: &str) -> Option<u64> {
    let digits = tok.strip_prefix('#')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

/// Classify a raw user argument into a mounted-filesystem path or a `cairn-store` reference.
pub(super) fn classify_target(state: &ShellState, raw: &str) -> TargetSpec {
    if raw.starts_with('/') {
        return TargetSpec::FsPath(normalize_abs_path(raw));
    }
    if let Some(rest) = raw.strip_prefix("store:") {
        if let Some(id) = parse_store_id_token(rest) {
            return TargetSpec::StoreId(id);
        }
        return TargetSpec::StoreName {
            name: String::from(rest),
            explicit_store: true,
        };
    }
    if let Some(id) = parse_store_id_token(raw) {
        return TargetSpec::StoreId(id);
    }
    if !state.cwd.is_empty() {
        return TargetSpec::FsPath(resolve_path(state, raw));
    }
    TargetSpec::StoreName {
        name: String::from(raw),
        explicit_store: false,
    }
}

/// Read the verified payload bytes of an already-resolved [`ShellStoreObj`], preferring
/// `store_get_by_id` for disambiguation and falling back cleanly to `store_get(&obj.name)`.
pub(super) fn read_store_obj_bytes<H: ShellHost>(
    host: &mut H,
    obj: &ShellStoreObj,
) -> Result<Vec<u8>, i64> {
    match host.store_get_by_id(obj.id) {
        Err(e) if e == errno::ERR_NOSYS => host.store_get(&obj.name),
        other => other,
    }
}

/// Resolve a `StoreId` or `StoreName` target via `host.store_query`.
///
/// When `fallback_unscoped` is `true` and an active scope yields zero exact-name matches,
/// retries unscoped so bare names outside the active scope still resolve cleanly while
/// preserving ambiguity checks with `#id`s.
pub(super) fn resolve_store_object<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    spec: &TargetSpec,
    extra_tags: &[(String, String)],
    ignore_scope: bool,
    fallback_unscoped: bool,
) -> StoreLookup {
    match spec {
        TargetSpec::FsPath(_) => StoreLookup::NotFound,
        TargetSpec::StoreId(id) => match host.store_query(&[]) {
            Ok(objs) => match objs.into_iter().find(|o| o.id == *id) {
                Some(obj) => StoreLookup::Found(obj),
                None => StoreLookup::NotFound,
            },
            Err(e) => StoreLookup::QueryErr(e),
        },
        TargetSpec::StoreName { name, .. } => {
            if name.is_empty() {
                return StoreLookup::NotFound;
            }
            let base_scope: &[(String, String)] = if ignore_scope { &[] } else { &state.scope };
            let merged = merge_tags(base_scope, extra_tags);

            if !merged.is_empty() {
                let filter_refs: Vec<(&str, &str)> = merged
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                match host.store_query(&filter_refs) {
                    Ok(objs) => {
                        let matches: Vec<ShellStoreObj> =
                            objs.into_iter().filter(|o| o.name == *name).collect();
                        if matches.len() == 1 {
                            return StoreLookup::Found(matches.into_iter().next().unwrap());
                        }
                        if matches.len() > 1 {
                            return StoreLookup::Ambiguous(matches);
                        }
                        if !fallback_unscoped || !extra_tags.is_empty() {
                            return StoreLookup::NotFound;
                        }
                    }
                    Err(e) => return StoreLookup::QueryErr(e),
                }
            }

            match host.store_query(&[]) {
                Ok(objs) => {
                    let matches: Vec<ShellStoreObj> =
                        objs.into_iter().filter(|o| o.name == *name).collect();
                    if matches.len() == 1 {
                        StoreLookup::Found(matches.into_iter().next().unwrap())
                    } else if matches.len() > 1 {
                        StoreLookup::Ambiguous(matches)
                    } else {
                        StoreLookup::NotFound
                    }
                }
                Err(e) => StoreLookup::QueryErr(e),
            }
        }
    }
}

/// Resolve and read bytes for a store [`TargetSpec`] (used by `hexdump`, `cp`, `mv`, and
/// stream filters when passed `#<id>`, `store:<name>`, or a bare store object name).
pub(super) fn read_store_target_bytes<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    raw: &str,
    spec: &TargetSpec,
) -> Result<Vec<u8>, String> {
    match resolve_store_object(host, state, spec, &[], false, true) {
        StoreLookup::Found(obj) => read_store_obj_bytes(host, &obj)
            .map_err(|e| format!("cannot read '{raw}': {} ({e})", errno_name(e))),
        StoreLookup::Ambiguous(matches) => {
            let mut ids = String::new();
            for (i, o) in matches.iter().enumerate() {
                if i > 0 {
                    ids.push_str(", ");
                }
                let _ = write!(ids, "#{}", o.id);
            }
            Err(format!("ambiguous store object '{raw}' (matches: {ids})"))
        }
        StoreLookup::NotFound => match spec {
            TargetSpec::StoreId(id) => Err(format!("store object '#{id}' not found")),
            TargetSpec::StoreName { name, .. } => host
                .store_get(name)
                .map_err(|e| format!("cannot read '{raw}': {} ({e})", errno_name(e))),
            TargetSpec::FsPath(p) => Err(format!("'{p}' is not a store object")),
        },
        StoreLookup::QueryErr(_) => match spec {
            TargetSpec::StoreName { name, .. } => host
                .store_get(name)
                .map_err(|e| format!("cannot read '{raw}': {} ({e})", errno_name(e))),
            _ => Err(format!("cannot resolve '{raw}': store query unavailable")),
        },
    }
}

/// Format active scope tags as comma-separated `k=v` pairs for `CAIRN_SCOPE` child launch env.
pub(super) fn format_scope_env(scope: &[(String, String)]) -> String {
    let mut out = String::new();
    for (i, (k, v)) in scope.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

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
    let _ = writeln!(out, "    store find [--global|--raw] [tags...]          Query objects (auto-applies active `scope`)");
    let _ = writeln!(out, "    store ls   [--global|--raw] [-a|--tags] [tags] List objects in active scope");
    let _ = writeln!(out, "    store put  [--global|--raw] <name> <val> [tags] Save object (auto-stamps active scope)");
    let _ = writeln!(out, "    store get  [--global|--raw] <name|#id> [tags]  Read object (disambiguates by active scope)");
    let _ = writeln!(out, "    store append <name> <text>                     Append text to object");
    let _ = writeln!(out, "    store tag <name> [+...|-...]                   Show or edit object tags");
    let _ = writeln!(out, "    store seal|unseal <name>                       Seal or admin-unseal object");
    let _ = writeln!(out, "    store rm <name|#id...>                         Delete object(s)");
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

fn is_noisy_meta_tag(key: &str) -> bool {
    matches!(
        key,
        "name"
            | "sealed"
            | "created_at"
            | "created_ns"
            | "updated_ns"
            | "sha256"
            | "seq"
            | "format"
            | "label"
            | "desc"
            | "icon"
    )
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
    let mut verbose = false;
    let mut arg_filters = Vec::with_capacity(args.len());
    for arg in args {
        match arg.as_str() {
            "-a" | "--all" => show_all = true,
            "-v" | "--verbose" | "-l" => verbose = true,
            "-av" | "-va" | "-la" | "-al" => {
                show_all = true;
                verbose = true;
            }
            "-t" | "--tags" => show_tags_only = true,
            "--global" | "--raw" => ignore_scope = true,
            _ => match parse_tag_token(arg) {
                Some(pair) => arg_filters.push(pair),
                None => {
                    host.write_err(&format!(
                        "{BOLD_RED}{verb}:{RESET} invalid filter '{arg}' (use -a, -v, --tags, --global, /path, #label, or key=val)\n"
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
                    if is_noisy_meta_tag(k) {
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

            let name_w = visible
                .iter()
                .map(|o| o.name.len())
                .max()
                .unwrap_or(14)
                .clamp(12, 22);
            let mut hid_any_meta = false;

            let mut out = String::new();
            let _ = writeln!(
                out,
                "{BOLD_WHITE}{:<5} {:<name_w$} {:>7} {:>4}  {:<6} {}{RESET}",
                "ID", "NAME", "SIZE", "GEN", "FLAGS", "TAGS"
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
                    let id_col = format!("#{}", obj.id);
                    let size_str = format_human_size(obj.size);
                    let flags_col = if obj.sealed {
                        format!("{YELLOW}{:<6}{RESET}", "SEALED")
                    } else {
                        format!("{DIM_GRAY}{:<6}{RESET}", "mut")
                    };
                    let mut primary_tags: Vec<(String, String)> = Vec::new();
                    let mut meta_tags: Vec<(String, String)> = Vec::new();
                    for (k, v) in &obj.tags {
                        let in_active_scope =
                            merged.iter().any(|(sk, sv)| sk == k && sv == v);
                        if is_noisy_meta_tag(k) || in_active_scope {
                            if is_noisy_meta_tag(k) {
                                hid_any_meta = true;
                            }
                            meta_tags.push((k.clone(), v.clone()));
                        } else {
                            primary_tags.push((k.clone(), v.clone()));
                        }
                    }
                    let tags_col = format_tags_colored(&primary_tags);
                    let _ = writeln!(
                        out,
                        "{DIM_GRAY}{:<5}{RESET} {BOLD_CYAN}{:<name_w$}{RESET} {:>7} {:>4}  {} {}",
                        id_col, obj.name, size_str, obj.generation, flags_col, tags_col
                    );
                    if verbose && !meta_tags.is_empty() {
                        let meta_col = format_tags_colored(&meta_tags);
                        let _ = writeln!(out, "      {DIM_GRAY}meta:{RESET} {meta_col}");
                    }
                }
                if truncated > 0 {
                    let _ = writeln!(
                        out,
                        "{DIM_GRAY}... {truncated} older object(s) omitted — narrow with 'ls #tag', 'scope #tag', or 'ls -a'{RESET}"
                    );
                }
                if !verbose && hid_any_meta {
                    let _ = writeln!(
                        out,
                        "{DIM_GRAY}(internal metadata hidden — use 'ls -v' or 'stat <name>' for sha256/timestamps){RESET}"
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
            if verb == "ls" {
                append_mounts_footer(host, &mut out);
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

fn append_mounts_footer<H: ShellHost>(host: &mut H, out: &mut String) {
    let Ok(mount_table) = host.fs_list_mounts() else {
        return;
    };
    let mut mounts: Vec<String> = Vec::new();
    for line in mount_table.lines() {
        if let Some(tok) = line.split_whitespace().next()
            && tok.starts_with('/')
            && tok != "/"
            && !mounts.iter().any(|m| m == tok)
        {
            mounts.push(tok.to_string());
        }
    }
    if mounts.is_empty() {
        return;
    }
    let hint = mounts
        .iter()
        .find(|m| m.as_str() == "/host")
        .or_else(|| mounts.iter().find(|m| m.as_str() == "/ext4"))
        .unwrap_or(&mounts[0]);
    let _ = writeln!(
        out,
        "{DIM_GRAY}mounts: {}  (use 'ls {hint}' or 'cd {hint}'){RESET}",
        mounts.join("  ")
    );
}

fn tag_val_or<'a>(tags: &'a [(String, String)], key: &str, default: &'a str) -> &'a str {
    tags.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or(default)
}

pub(super) fn write_ambiguity_listing<H: ShellHost>(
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
        "  {DIM_GRAY}Hint: target by '#<id>' or narrow with 'scope space=<name> kind=<kind>'.{RESET}"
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
    raw_target: &str,
    extra_tags: &[(String, String)],
    ignore_scope: bool,
    fallback_unscoped: bool,
) -> i64 {
    let spec = if let Some(rest) = raw_target.strip_prefix("store:") {
        if let Some(id) = parse_store_id_token(rest) {
            TargetSpec::StoreId(id)
        } else {
            TargetSpec::StoreName {
                name: String::from(rest),
                explicit_store: true,
            }
        }
    } else if let Some(id) = parse_store_id_token(raw_target) {
        TargetSpec::StoreId(id)
    } else {
        TargetSpec::StoreName {
            name: String::from(raw_target),
            explicit_store: false,
        }
    };

    match resolve_store_object(host, state, &spec, extra_tags, ignore_scope, fallback_unscoped) {
        StoreLookup::Found(obj) => match read_store_obj_bytes(host, &obj) {
            Ok(bytes) => {
                write_store_payload(host, raw_target, &bytes);
                0
            }
            Err(e) => {
                let msg = format_shell_error(host, e);
                host.write_err(&format!(
                    "{BOLD_RED}{verb}:{RESET} '{raw_target}' failed: {msg}\n"
                ));
                1
            }
        },
        StoreLookup::Ambiguous(matches) => {
            write_ambiguity_listing(host, verb, raw_target, &matches);
            1
        }
        StoreLookup::NotFound => match &spec {
            TargetSpec::StoreId(id) => {
                host.write_err(&format!(
                    "{BOLD_RED}{verb}:{RESET} store object '#{id}' not found\n"
                ));
                1
            }
            TargetSpec::StoreName { name, .. } => {
                let base_scope: &[(String, String)] = if ignore_scope { &[] } else { &state.scope };
                let merged = merge_tags(base_scope, extra_tags);
                if !merged.is_empty() && !fallback_unscoped {
                    host.write_err(&format!(
                        "{BOLD_RED}{verb}:{RESET} '{name}' not found in scope [{}]\n",
                        format_scope_label(&merged)
                    ));
                    return 1;
                }
                match host.store_get(name) {
                    Ok(bytes) => {
                        write_store_payload(host, raw_target, &bytes);
                        0
                    }
                    Err(e) => {
                        let msg = format_shell_error(host, e);
                        host.write_err(&format!(
                            "{BOLD_RED}{verb}:{RESET} '{raw_target}' failed: {msg}\n"
                        ));
                        1
                    }
                }
            }
            TargetSpec::FsPath(_) => 1,
        },
        StoreLookup::QueryErr(e) => match &spec {
            TargetSpec::StoreName { name, .. } => match host.store_get(name) {
                Ok(bytes) => {
                    write_store_payload(host, raw_target, &bytes);
                    0
                }
                Err(ge) => {
                    let msg = format_shell_error(host, ge);
                    host.write_err(&format!(
                        "{BOLD_RED}{verb}:{RESET} '{raw_target}' failed: {msg}\n"
                    ));
                    1
                }
            },
            _ => {
                let msg = format_shell_error(host, e);
                host.write_err(&format!(
                    "{BOLD_RED}{verb}:{RESET} '{raw_target}' failed: {msg}\n"
                ));
                1
            }
        },
    }
}

pub(super) fn cmd_store_cat<H: ShellHost>(host: &mut H, state: &ShellState, target: &str) -> i64 {
    fetch_scoped_store_object(host, state, "cat", target, &[], false, true)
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
                host.write_str("usage: store get [--global|--raw] <name|#id> [key=val|#label ...]\n");
                return 0;
            }
            other => {
                let is_store_ref = parse_store_id_token(other).is_some()
                    || other.starts_with("store:");
                if target.is_none()
                    && (is_store_ref || (parse_tag_token(other).is_none() && !other.starts_with('-')))
                {
                    target = Some(other);
                } else if let Some(pair) = parse_tag_token(other) {
                    extra_tags.push(pair);
                } else {
                    host.write_err(&format!(
                        "{BOLD_RED}store get:{RESET} invalid argument '{other}' (usage: store get [--global|--raw] <name|#id> [tags...])\n"
                    ));
                    return 1;
                }
            }
        }
    }

    let Some(name) = target else {
        host.write_err("usage: store get [--global|--raw] <name|#id> [key=val|#label ...]\n");
        return 1;
    };

    fetch_scoped_store_object(host, state, "store get", name, &extra_tags, ignore_scope, false)
}

pub(super) fn cmd_use_compat<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    args: &[String],
) -> i64 {
    host.write_err(&format!("{DIM_GRAY}hint: 'use' is now 'scope'{RESET}\n"));
    cmd_scope(host, state, args)
}

pub(super) fn cmd_scope<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    args: &[String],
) -> i64 {
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}scope{RESET} — manage Cairn's active pathless tag scope (auto-applied to `store`, `ls`, `put`)\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
        let _ = writeln!(out, "    scope                               Print current active scope");
        let _ = writeln!(out, "    scope space=<name> [kind=<k> ...]   Set one or more active scope tags");
        let _ = writeln!(out, "    scope +<key>=<val> [+#label ...]    Add or update tag(s) in current scope");
        let _ = writeln!(out, "    scope -<key> | scope unset <key...> Remove key(s) from current scope");
        let _ = writeln!(out, "    scope clear | scope -               Clear all active scope tags");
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
            host.write_err("usage: scope unset <key|#label> [...]\n");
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

    // Incremental update mode when all tokens start with '+' or '-' (e.g. `scope +kind=doc`, `scope -format`).
    let incremental = args
        .iter()
        .all(|a| (a.starts_with('+') || a.starts_with('-')) && a.len() > 1);
    if incremental {
        let mut working = state.scope.clone();
        for arg in args {
            if let Some(rest) = arg.strip_prefix('+') {
                let Some((k, v)) = parse_tag_token(rest) else {
                    host.write_err(&format!(
                        "{BOLD_RED}scope:{RESET} invalid additive tag '{arg}' (expected +key=val, +key:val, or +#label)\n"
                    ));
                    return 1;
                };
                if let Err(msg) = validate_scope_tag(&k, &v) {
                    host.write_err(&format!("{BOLD_RED}scope:{RESET} '{arg}': {msg}\n"));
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

    // Replace mode: `scope space=myproject kind=video` (or `scope space:myproject`, `scope #config app=httpd`).
    let mut next_scope = Vec::with_capacity(args.len());
    for arg in args {
        let clean = arg.strip_prefix('+').unwrap_or(arg.as_str());
        match parse_tag_token(clean) {
            Some((k, v)) => {
                if let Err(msg) = validate_scope_tag(&k, &v) {
                    host.write_err(&format!("{BOLD_RED}scope:{RESET} '{arg}': {msg}\n"));
                    return 1;
                }
                next_scope.push((k, v));
            }
            None => {
                host.write_err(&format!(
                    "{BOLD_RED}scope:{RESET} invalid tag '{arg}' (expected #label, key=val, or key:val)\n"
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
        host.write_err("usage: rm <name|#id|store:name|/ext4/...> [...]\n");
        return 1;
    }
    let mut code = 0i64;
    for raw in args.iter().map(String::as_str) {
        match classify_target(state, raw) {
            TargetSpec::FsPath(target) => {
                if target.starts_with("/ext4") {
                    if fs_cmds::cmd_ext4_rm(host, &target) != 0 {
                        code = 1;
                    }
                    continue;
                }
                host.write_err(&format!(
                    "{BOLD_RED}rm:{RESET} '{target}' is not under /ext4 (only /ext4 paths and cairn-store objects can be removed)\n"
                ));
                code = 1;
            }
            spec @ (TargetSpec::StoreId(_) | TargetSpec::StoreName { .. }) => {
                match resolve_store_object(host, state, &spec, &[], false, true) {
                    StoreLookup::Found(obj) => match host.store_delete(&obj.name) {
                        Ok(()) => {
                            host.write_str(&format!(
                                "{BOLD_GREEN}deleted{RESET} {BOLD_CYAN}{}{RESET} {DIM_GRAY}(#{}){RESET}\n",
                                obj.name, obj.id
                            ));
                        }
                        Err(e) => {
                            host.write_err(&format!(
                                "{BOLD_RED}rm:{RESET} '{raw}' failed: {} ({e})\n",
                                errno_name(e)
                            ));
                            code = 1;
                        }
                    },
                    StoreLookup::Ambiguous(matches) => {
                        write_ambiguity_listing(host, "rm", raw, &matches);
                        code = 1;
                    }
                    StoreLookup::NotFound => match &spec {
                        TargetSpec::StoreId(id) => {
                            host.write_err(&format!(
                                "{BOLD_RED}rm:{RESET} store object '#{id}' not found\n"
                            ));
                            code = 1;
                        }
                        TargetSpec::StoreName { name, .. } => match host.store_delete(name) {
                            Ok(()) => {
                                host.write_str(&format!(
                                    "{BOLD_GREEN}deleted{RESET} {BOLD_CYAN}{name}{RESET}\n"
                                ));
                            }
                            Err(e) => {
                                host.write_err(&format!(
                                    "{BOLD_RED}rm:{RESET} '{raw}' failed: {} ({e})\n",
                                    errno_name(e)
                                ));
                                code = 1;
                            }
                        },
                        TargetSpec::FsPath(_) => {}
                    },
                    StoreLookup::QueryErr(e) => match &spec {
                        TargetSpec::StoreName { name, .. } => match host.store_delete(name) {
                            Ok(()) => {
                                host.write_str(&format!(
                                    "{BOLD_GREEN}deleted{RESET} {BOLD_CYAN}{name}{RESET}\n"
                                ));
                            }
                            Err(de) => {
                                host.write_err(&format!(
                                    "{BOLD_RED}rm:{RESET} '{raw}' failed: {} ({de})\n",
                                    errno_name(de)
                                ));
                                code = 1;
                            }
                        },
                        _ => {
                            host.write_err(&format!(
                                "{BOLD_RED}rm:{RESET} '{raw}' failed: {} ({e})\n",
                                errno_name(e)
                            ));
                            code = 1;
                        }
                    },
                }
            }
        }
    }
    code
}

fn fs_path_exists<H: ShellHost>(host: &mut H, abs_path: &str) -> bool {
    if !is_fs_target(abs_path) {
        return false;
    }
    let (parent, name) = match abs_path.rfind('/') {
        Some(0) => ("/", &abs_path[1..]),
        Some(idx) => (&abs_path[..idx], &abs_path[idx + 1..]),
        None => return false,
    };
    if name.is_empty() {
        return host.fs_list("/").is_ok();
    }
    if let Ok(entries) = host.fs_list(parent)
        && entries.iter().any(|e| e.name == name)
    {
        return true;
    }
    if host.fs_cat(abs_path, 1).is_ok() {
        return true;
    }
    if abs_path.starts_with("/ext4") && host.fs_list(abs_path).is_ok() {
        return true;
    }
    false
}

/// `ref <target|key=val...>` — resolve any store object or mounted FS file to its canonical,
/// scriptable handle (`#<id>` or `/abs/path`), reporting ambiguity with `#id`s when needed.
pub(super) fn cmd_ref<H: ShellHost>(host: &mut H, state: &ShellState, args: &[String]) -> i64 {
    if args.is_empty() {
        host.write_err("usage: ref <name|#id|store:name|key=val|/path>\n");
        return 1;
    }
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}ref{RESET} — resolve an object or file to its unambiguous canonical handle\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}  ref <name | #id | store:name | key=val... | /path>");
        let _ = writeln!(
            out,
            "  {BOLD_CYAN}Output:{RESET} Prints '#<id>' for cairn-store objects or '/abs/path' for mounted FS entries."
        );
        host.write_str(&out);
        return 0;
    }

    // 1. Explicit single `/path` -> mounted filesystem.
    if args.len() == 1 && args[0].starts_with('/') {
        let norm = normalize_abs_path(&args[0]);
        if fs_path_exists(host, &norm) {
            host.write_str(&format!("{norm}\n"));
            return 0;
        }
        host.write_err(&format!("{BOLD_RED}ref:{RESET} '{norm}' not found\n"));
        return 1;
    }

    // 2. Explicit single `#<id>` or `store:#<id>` -> store object ID lookup.
    if args.len() == 1 {
        let explicit_id = parse_store_id_token(&args[0])
            .or_else(|| args[0].strip_prefix("store:").and_then(parse_store_id_token));
        if let Some(id) = explicit_id {
            return match resolve_store_object(host, state, &TargetSpec::StoreId(id), &[], true, true)
            {
                StoreLookup::Found(obj) => {
                    host.write_str(&format!("#{}\n", obj.id));
                    0
                }
                StoreLookup::NotFound => {
                    host.write_err(&format!("{BOLD_RED}ref:{RESET} '#{id}' not found\n"));
                    1
                }
                StoreLookup::QueryErr(e) => {
                    host.write_err(&format!(
                        "{BOLD_RED}ref:{RESET} '#{id}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                    1
                }
                StoreLookup::Ambiguous(m) => {
                    write_ambiguity_listing(host, "ref", &args[0], &m);
                    1
                }
            };
        }
    }

    // 3. Pure tag query (`ref kind=audio`, `ref space=work kind=doc`, `ref #config`).
    let all_tags = args.iter().all(|a| {
        !a.starts_with("store:") && parse_store_id_token(a).is_none() && parse_tag_token(a).is_some()
    });
    if all_tags {
        let query_tags: Vec<(String, String)> =
            args.iter().filter_map(|a| parse_tag_token(a)).collect();
        let query_desc = args.join(" ");
        let merged = merge_tags(&state.scope, &query_tags);
        let merged_refs: Vec<(&str, &str)> = merged
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let mut matches = match host.store_query(&merged_refs) {
            Ok(v) => v,
            Err(e) => {
                host.write_err(&format!(
                    "{BOLD_RED}ref:{RESET} query failed: {} ({e})\n",
                    errno_name(e)
                ));
                return 1;
            }
        };
        if matches.is_empty() && !state.scope.is_empty() {
            let raw_refs: Vec<(&str, &str)> = query_tags
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            if let Ok(unscoped) = host.store_query(&raw_refs) {
                matches = unscoped;
            }
        }
        return match matches.len() {
            0 => {
                host.write_err(&format!(
                    "{BOLD_RED}ref:{RESET} no object matches '{query_desc}'\n"
                ));
                1
            }
            1 => {
                host.write_str(&format!("#{}\n", matches[0].id));
                0
            }
            _ => {
                write_ambiguity_listing(host, "ref", &query_desc, &matches);
                1
            }
        };
    }

    // 4. `store:<name>` or bare `<name>` (with optional trailing tag filters).
    let raw_target = args[0].as_str();
    let mut extra_tags: Vec<(String, String)> = Vec::new();
    for extra in &args[1..] {
        match parse_tag_token(extra) {
            Some(pair) => extra_tags.push(pair),
            None => {
                host.write_err(&format!(
                    "{BOLD_RED}ref:{RESET} invalid filter '{extra}' (expected key=val or #label)\n"
                ));
                return 1;
            }
        }
    }

    // Bare name in mounted FS context checks `<cwd>/<name>` first, then falls back to store.
    if !raw_target.starts_with("store:") && extra_tags.is_empty() && !state.cwd.is_empty() {
        let candidate = resolve_path(state, raw_target);
        if fs_path_exists(host, &candidate) {
            host.write_str(&format!("{candidate}\n"));
            return 0;
        }
    }

    let name = raw_target.strip_prefix("store:").unwrap_or(raw_target);
    let spec = TargetSpec::StoreName {
        name: String::from(name),
        explicit_store: raw_target.starts_with("store:"),
    };
    match resolve_store_object(host, state, &spec, &extra_tags, false, extra_tags.is_empty()) {
        StoreLookup::Found(obj) => {
            host.write_str(&format!("#{}\n", obj.id));
            0
        }
        StoreLookup::Ambiguous(matches) => {
            write_ambiguity_listing(host, "ref", raw_target, &matches);
            1
        }
        StoreLookup::NotFound => {
            host.write_err(&format!("{BOLD_RED}ref:{RESET} '{raw_target}' not found\n"));
            1
        }
        StoreLookup::QueryErr(e) => {
            host.write_err(&format!(
                "{BOLD_RED}ref:{RESET} '{raw_target}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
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
