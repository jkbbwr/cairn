//! Shell navigation (`cd`, `pwd`), history (`history`), glob matching, Levenshtein
//! typo suggestions, per-command `help <cmd>`, and Unix-style text/file utilities
//! (`sort`, `uniq`, `cut`, `tr`, `tee`, `find`, `cp`, `mv`, `stat`, `diff`, `less`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt::Write;

use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_RED, BOLD_WHITE, DIM_GRAY, RESET, YELLOW,
    initrd_program_basename,
};
use crate::{ShellHost, errno_name};

use super::pipeline::{Redirect, read_text_source, write_redirect_output};
use super::store_cmds::{
    StoreLookup, TargetSpec, classify_target, read_store_obj_bytes, resolve_store_object,
    write_ambiguity_listing,
};
use super::{
    KNOWN_COMMANDS, MAX_CAT_BYTES, ShellState, format_human_size, is_shell_builtin, parse_u64_auto,
    save_persisted_history_entries, store_cmds,
};

// --- Path Normalization & Working Directory (`cd` / `pwd`) ---

/// Normalize an absolute filesystem path, resolving `.` and `..` and collapsing duplicate slashes.
pub(super) fn normalize_abs_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(p);
        }
        out
    }
}

/// Resolve `raw` against `state.cwd` when `state.cwd` is active or `raw` starts with `/`.
/// When `state.cwd` is empty and `raw` is bare (no leading `/`), returns `raw` unchanged
/// so `cairn-store` object names remain pathless.
pub(super) fn resolve_path(state: &ShellState, raw: &str) -> String {
    if raw.starts_with('/') {
        return normalize_abs_path(raw);
    }
    if !state.cwd.is_empty() {
        let joined = format!("{}/{}", state.cwd.trim_end_matches('/'), raw);
        return normalize_abs_path(&joined);
    }
    String::from(raw)
}

/// Returns `true` when `resolved` targets a mounted filesystem path (`/ext4`, `/boot`, `/...`).
pub(super) fn is_fs_target(resolved: &str) -> bool {
    resolved.starts_with('/')
}

pub(super) fn cmd_pwd<H: ShellHost>(host: &mut H, state: &ShellState) -> i64 {
    if state.cwd.is_empty() {
        if state.scope.is_empty() {
            host.write_str("store\n");
        } else {
            host.write_str(&format!(
                "store [{}]\n",
                store_cmds::format_tags_inline(&state.scope)
            ));
        }
    } else {
        host.write_str(&format!("{}\n", state.cwd));
    }
    0
}

pub(super) fn cmd_cd<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    args: &[String],
) -> i64 {
    let raw = match args.first().map(String::as_str) {
        None | Some("") | Some("/") | Some("~") | Some("store") => {
            state.cwd.clear();
            return 0;
        }
        Some(p) => p,
    };

    let target = if raw.starts_with('/') {
        normalize_abs_path(raw)
    } else if state.cwd.is_empty() {
        normalize_abs_path(&format!("/{raw}"))
    } else {
        normalize_abs_path(&format!("{}/{raw}", state.cwd.trim_end_matches('/')))
    };

    if target == "/" {
        state.cwd.clear();
        return 0;
    }

    match host.fs_list(&target) {
        Ok(_) => {
            state.cwd = target;
            0
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}cd:{RESET} '{target}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

// --- `history [N | -c]` ---

pub(super) fn cmd_history<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    args: &[String],
) -> i64 {
    if args.first().map(String::as_str) == Some("-c") {
        state.clear_history();
        save_persisted_history_entries(host, &[]);
        return 0;
    }

    let limit = match args.first() {
        None => state.history.len(),
        Some(s) => match parse_u64_auto(s) {
            Ok(n) => n as usize,
            Err(_) => {
                host.write_err("usage: history [N | -c]\n");
                return 1;
            }
        },
    };

    let total = state.history.len();
    let start = total.saturating_sub(limit);
    let mut out = String::new();
    for (idx, entry) in state.history[start..].iter().enumerate() {
        let _ = writeln!(out, "{DIM_GRAY}{:>4}{RESET}  {entry}", start + idx + 1);
    }
    host.write_str(&out);
    0
}

// --- Glob Matching (`*`, `?`) ---

/// Iterative UTF-8-safe wildcard matcher supporting `*` (0+ chars) and `?` (any 1 char).
pub(super) fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Expand an unquoted glob token containing `*` or `?` against `/ext4/...` (or `cwd`)
/// directory entries or `cairn-store` object names. Returns an empty `Vec` if no matches.
pub(super) fn expand_glob<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    pattern: &str,
) -> Vec<String> {
    if !pattern.contains('*') && !pattern.contains('?') {
        return Vec::new();
    }

    let mut matches = Vec::new();
    let is_abs = pattern.starts_with('/');

    if is_abs || !state.cwd.is_empty() {
        let resolved = resolve_path(state, pattern);
        let (dir, name_pat) = match resolved.rfind('/') {
            Some(0) => ("/", &resolved[1..]),
            Some(idx) => (&resolved[..idx], &resolved[idx + 1..]),
            None => return Vec::new(),
        };
        if dir.contains('*') || dir.contains('?') {
            return Vec::new();
        }
        let rel_prefix = if is_abs {
            if dir == "/" {
                String::from("/")
            } else {
                format!("{dir}/")
            }
        } else {
            match pattern.rfind('/') {
                Some(idx) => format!("{}/", &pattern[..idx]),
                None => String::new(),
            }
        };
        if let Ok(entries) = host.fs_list(dir) {
            for e in entries {
                if glob_match(name_pat, &e.name) {
                    matches.push(format!("{rel_prefix}{}", e.name));
                }
            }
        }
    } else if let Ok(objs) = host.store_query(&[]) {
        for obj in objs {
            if glob_match(pattern, &obj.name) {
                matches.push(obj.name);
            }
        }
    }

    matches.sort();
    matches.dedup();
    matches
}

// --- Stream & Text Utilities (`sort`, `uniq`, `cut`, `tr`, `tee`) ---

fn parse_leading_number(s: &str) -> f64 {
    let trimmed = s.trim_start();
    let bytes = trimmed.as_bytes();
    let mut end = 0usize;
    if bytes.first().is_some_and(|&b| b == b'+' || b == b'-') {
        end += 1;
    }
    let mut seen_dot = false;
    let mut seen_digit = false;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_digit() {
            seen_digit = true;
            end += 1;
        } else if b == b'.' && !seen_dot {
            seen_dot = true;
            end += 1;
        } else {
            break;
        }
    }
    if !seen_digit {
        return 0.0;
    }
    trimmed[..end].parse::<f64>().unwrap_or(0.0)
}

pub(super) fn cmd_sort<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    let mut reverse = false;
    let mut numeric = false;
    let mut unique = false;
    let mut target: Option<&str> = None;

    for a in args {
        if a.starts_with('-') && a.len() >= 2 && a != "-" {
            for ch in a[1..].chars() {
                match ch {
                    'r' => reverse = true,
                    'n' => numeric = true,
                    'u' => unique = true,
                    _ => {
                        host.write_err(&format!(
                            "{BOLD_RED}sort:{RESET} unknown flag '-{ch}' (supported: -r -n -u)\n"
                        ));
                        return 1;
                    }
                }
            }
        } else {
            target = Some(a.as_str());
        }
    }

    let text = match read_text_source(host, state, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}sort:{RESET} {msg}\n"));
            return 1;
        }
    };

    let mut lines: Vec<&str> = text.lines().collect();
    lines.sort_by(|a, b| {
        let ord = if numeric {
            let na = parse_leading_number(a);
            let nb = parse_leading_number(b);
            na.partial_cmp(&nb).unwrap_or(Ordering::Equal).then_with(|| a.cmp(b))
        } else {
            a.cmp(b)
        };
        if reverse { ord.reverse() } else { ord }
    });
    if unique {
        lines.dedup();
    }

    let mut out = String::new();
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
    host.write_str(&out);
    0
}

pub(super) fn cmd_uniq<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    let mut show_count = false;
    let mut target: Option<&str> = None;

    for a in args {
        match a.as_str() {
            "-c" => show_count = true,
            flag if flag.starts_with('-') && flag != "-" => {
                host.write_err(&format!(
                    "{BOLD_RED}uniq:{RESET} unknown flag '{flag}' (usage: uniq [-c] [target])\n"
                ));
                return 1;
            }
            pos => target = Some(pos),
        }
    }

    let text = match read_text_source(host, state, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}uniq:{RESET} {msg}\n"));
            return 1;
        }
    };

    let mut out = String::new();
    let mut current: Option<(&str, usize)> = None;
    for line in text.lines() {
        match current {
            Some((prev, cnt)) if prev == line => current = Some((prev, cnt + 1)),
            Some((prev, cnt)) => {
                if show_count {
                    let _ = writeln!(out, "{cnt:>7} {prev}");
                } else {
                    let _ = writeln!(out, "{prev}");
                }
                current = Some((line, 1));
            }
            None => current = Some((line, 1)),
        }
    }
    if let Some((prev, cnt)) = current {
        if show_count {
            let _ = writeln!(out, "{cnt:>7} {prev}");
        } else {
            let _ = writeln!(out, "{prev}");
        }
    }
    host.write_str(&out);
    0
}

fn parse_field_spec(spec: &str) -> Result<Vec<usize>, &'static str> {
    let mut fields = Vec::new();
    for part in spec.split(',') {
        if let Some((start_s, end_s)) = part.split_once('-') {
            let start: usize = start_s.parse().map_err(|_| "invalid field range")?;
            let end: usize = end_s.parse().map_err(|_| "invalid field range")?;
            if start == 0 || end < start || end > 1024 {
                return Err("invalid field range");
            }
            for f in start..=end {
                fields.push(f);
            }
        } else {
            let f: usize = part.parse().map_err(|_| "invalid field index")?;
            if f == 0 {
                return Err("fields are 1-based");
            }
            fields.push(f);
        }
    }
    if fields.is_empty() {
        return Err("missing field index");
    }
    Ok(fields)
}

pub(super) fn cmd_cut<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    let mut delim = '\t';
    let mut field_spec: Option<&str> = None;
    let mut target: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" => {
                let Some(val) = args.get(i + 1) else {
                    host.write_err("usage: cut [-d <delim>] -f <fields> [target]\n");
                    return 1;
                };
                let Some(ch) = val.chars().next() else {
                    host.write_err(&format!("{BOLD_RED}cut:{RESET} empty delimiter\n"));
                    return 1;
                };
                delim = ch;
                i += 2;
            }
            "-f" => {
                let Some(val) = args.get(i + 1) else {
                    host.write_err("usage: cut [-d <delim>] -f <fields> [target]\n");
                    return 1;
                };
                field_spec = Some(val.as_str());
                i += 2;
            }
            other => {
                if let Some(rest) = other.strip_prefix("-d")
                    && let Some(ch) = rest.chars().next()
                {
                    delim = ch;
                } else if let Some(rest) = other.strip_prefix("-f")
                    && !rest.is_empty()
                {
                    field_spec = Some(rest);
                } else if other.starts_with('-') && other != "-" {
                    host.write_err(&format!(
                        "{BOLD_RED}cut:{RESET} unknown flag '{other}'\n"
                    ));
                    return 1;
                } else {
                    target = Some(other);
                }
                i += 1;
            }
        }
    }

    let Some(spec) = field_spec else {
        host.write_err("usage: cut [-d <delim>] -f <1-based-field> [target]\n");
        return 1;
    };
    let fields = match parse_field_spec(spec) {
        Ok(f) => f,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}cut:{RESET} {msg}\n"));
            return 1;
        }
    };

    let text = match read_text_source(host, state, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}cut:{RESET} {msg}\n"));
            return 1;
        }
    };

    let mut out = String::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split(delim).collect();
        let mut first = true;
        for &f in &fields {
            if !first {
                out.push(delim);
            }
            first = false;
            if let Some(val) = cols.get(f - 1) {
                out.push_str(val);
            }
        }
        out.push('\n');
    }
    host.write_str(&out);
    0
}

fn expand_tr_set(spec: &str) -> Vec<char> {
    let raw: Vec<char> = {
        let mut chars = spec.chars();
        let mut v = Vec::new();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => v.push('\n'),
                    Some('r') => v.push('\r'),
                    Some('t') => v.push('\t'),
                    Some('\\') => v.push('\\'),
                    Some(other) => v.push(other),
                    None => v.push('\\'),
                }
            } else {
                v.push(c);
            }
        }
        v
    };

    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        if i + 2 < raw.len() && raw[i + 1] == '-' && (raw[i] as u32) <= (raw[i + 2] as u32) {
            let start = raw[i] as u32;
            let end = raw[i + 2] as u32;
            if end - start <= 256 {
                for cp in start..=end {
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                }
                i += 3;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

pub(super) fn cmd_tr<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    let (delete_mode, from_spec, to_spec, target) = if args.first().map(String::as_str) == Some("-d")
    {
        let Some(from) = args.get(1).map(String::as_str) else {
            host.write_err("usage: tr [-d] <from> [to] [target]\n");
            return 1;
        };
        (true, from, "", args.get(2).map(String::as_str))
    } else {
        if args.len() < 2 {
            host.write_err("usage: tr <from> <to> [target]\n");
            return 1;
        }
        (
            false,
            args[0].as_str(),
            args[1].as_str(),
            args.get(2).map(String::as_str),
        )
    };

    let text = match read_text_source(host, state, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}tr:{RESET} {msg}\n"));
            return 1;
        }
    };

    let from_chars = expand_tr_set(from_spec);
    let to_chars = expand_tr_set(to_spec);

    let mut out = String::with_capacity(text.len());
    if delete_mode {
        for ch in text.chars() {
            if !from_chars.contains(&ch) {
                out.push(ch);
            }
        }
    } else {
        for ch in text.chars() {
            if let Some(idx) = from_chars.iter().position(|&c| c == ch) {
                if let Some(&mapped) = to_chars.get(idx).or_else(|| to_chars.last()) {
                    out.push(mapped);
                }
            } else {
                out.push(ch);
            }
        }
    }
    host.write_str(&out);
    0
}

pub(super) fn cmd_tee<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    let mut append = false;
    let mut paths: Vec<&str> = Vec::new();
    for a in args {
        match a.as_str() {
            "-a" | "--append" => append = true,
            flag if flag.starts_with('-') => {
                host.write_err(&format!(
                    "{BOLD_RED}tee:{RESET} unknown flag '{flag}' (usage: tee [-a] <path>...)\n"
                ));
                return 1;
            }
            p => paths.push(p),
        }
    }
    if paths.is_empty() {
        host.write_err("usage: tee [-a] <path>...\n");
        return 1;
    }

    let data = stdin.unwrap_or("");
    let mut ok = true;
    for path in paths {
        let redir = if append {
            Redirect::Append(String::from(path))
        } else {
            Redirect::Overwrite(String::from(path))
        };
        if !write_redirect_output(host, state, &redir, data) {
            ok = false;
        }
    }
    host.write_str(data);
    if ok { 0 } else { 1 }
}

// --- Filesystem & Storage Utilities (`find`, `cp`, `mv`, `stat`, `diff`, `less`) ---

pub(super) fn cmd_find<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    let mut dir_arg: Option<&str> = None;
    let mut name_pat: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-name" => {
                let Some(pat) = args.get(i + 1).map(String::as_str) else {
                    host.write_err("usage: find [dir] [-name <pattern>]\n");
                    return 1;
                };
                name_pat = Some(pat);
                i += 2;
            }
            flag if flag.starts_with('-') => {
                host.write_err(&format!(
                    "{BOLD_RED}find:{RESET} unknown flag '{flag}' (usage: find [dir] [-name <pattern>])\n"
                ));
                return 1;
            }
            pos => {
                dir_arg = Some(pos);
                i += 1;
            }
        }
    }

    let root = match dir_arg {
        Some(d) => {
            if d.starts_with('/') {
                normalize_abs_path(d)
            } else if !state.cwd.is_empty() {
                resolve_path(state, d)
            } else {
                normalize_abs_path(&format!("/{d}"))
            }
        }
        None => {
            if !state.cwd.is_empty() {
                state.cwd.clone()
            } else {
                String::from("/ext4")
            }
        }
    };

    const MAX_DEPTH: usize = 16;
    const MAX_ENTRIES: usize = 512;

    if let Err(e) = host.fs_list(&root) {
        host.write_err(&format!(
            "{BOLD_RED}find:{RESET} '{root}' failed: {} ({e})\n",
            errno_name(e)
        ));
        return 1;
    }

    let mut results = Vec::new();
    let mut stack: Vec<(String, usize)> = vec![(root, 0)];

    while let Some((dir, depth)) = stack.pop() {
        if results.len() >= MAX_ENTRIES {
            break;
        }
        let Ok(mut entries) = host.fs_list(&dir) else {
            continue;
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let base = dir.trim_end_matches('/');
        let mut subdirs = Vec::new();
        for e in entries {
            let full = if base.is_empty() {
                format!("/{}", e.name)
            } else {
                format!("{base}/{}", e.name)
            };
            let matched = name_pat.is_none_or(|pat| glob_match(pat, &e.name));
            if matched && results.len() < MAX_ENTRIES {
                results.push(full.clone());
            }
            if e.is_dir && depth + 1 < MAX_DEPTH {
                subdirs.push((full, depth + 1));
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    let mut out = String::new();
    for path in results {
        let _ = writeln!(out, "{path}");
    }
    host.write_str(&out);
    0
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ResolvedTarget {
    Fs(String),
    Store(String),
}

impl ResolvedTarget {
    fn as_str(&self) -> &str {
        match self {
            Self::Fs(p) | Self::Store(p) => p.as_str(),
        }
    }
}

fn basename_of(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
}

fn resolve_source_target<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    raw: &str,
) -> Result<(ResolvedTarget, Option<crate::ShellStoreObj>), String> {
    let spec = classify_target(state, raw);
    match &spec {
        TargetSpec::FsPath(resolved) => Ok((ResolvedTarget::Fs(resolved.clone()), None)),
        TargetSpec::StoreId(_) | TargetSpec::StoreName { .. } => {
            match resolve_store_object(host, state, &spec, &[], false, true) {
                StoreLookup::Found(obj) => {
                    let name = obj.name.clone();
                    Ok((ResolvedTarget::Store(name), Some(obj)))
                }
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
                    TargetSpec::StoreName { name, .. } => Ok((ResolvedTarget::Store(name), None)),
                    TargetSpec::FsPath(p) => Err(format!("'{p}' is not a store object")),
                },
                StoreLookup::QueryErr(_) => match spec {
                    TargetSpec::StoreName { name, .. } => Ok((ResolvedTarget::Store(name), None)),
                    _ => Err(format!("cannot resolve '{raw}': store query unavailable")),
                },
            }
        }
    }
}

fn resolve_dest_target<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    src: &ResolvedTarget,
    raw_dst: &str,
) -> Result<ResolvedTarget, String> {
    match classify_target(state, raw_dst) {
        TargetSpec::FsPath(dst_path) => {
            if host.fs_list(&dst_path).is_ok() {
                let base = dst_path.trim_end_matches('/');
                Ok(ResolvedTarget::Fs(format!(
                    "{base}/{}",
                    basename_of(src.as_str())
                )))
            } else {
                Ok(ResolvedTarget::Fs(dst_path))
            }
        }
        TargetSpec::StoreName { name, .. } => {
            if name.is_empty() {
                Err(format!("invalid store destination '{raw_dst}'"))
            } else {
                Ok(ResolvedTarget::Store(name))
            }
        }
        TargetSpec::StoreId(id) => match resolve_store_object(
            host,
            state,
            &TargetSpec::StoreId(id),
            &[],
            false,
            true,
        ) {
            StoreLookup::Found(obj) => Ok(ResolvedTarget::Store(obj.name)),
            StoreLookup::NotFound => Err(format!("store object '#{id}' not found")),
            StoreLookup::QueryErr(_) => {
                Err(format!("cannot resolve '{raw_dst}': store query unavailable"))
            }
            StoreLookup::Ambiguous(_) => Err(format!("ambiguous store destination '{raw_dst}'")),
        },
    }
}

fn read_resolved_target<H: ShellHost>(
    host: &mut H,
    target: &ResolvedTarget,
    store_obj: Option<&crate::ShellStoreObj>,
) -> Result<Vec<u8>, String> {
    match target {
        ResolvedTarget::Fs(path) => host
            .fs_cat(path, MAX_CAT_BYTES)
            .map_err(|e| format!("{} ({e})", errno_name(e))),
        ResolvedTarget::Store(name) => {
            let res = match store_obj {
                Some(obj) => read_store_obj_bytes(host, obj),
                None => host.store_get(name),
            };
            res.map_err(|e| format!("{} ({e})", errno_name(e)))
        }
    }
}

fn write_resolved_target<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    target: &ResolvedTarget,
    data: &[u8],
) -> Result<(), i64> {
    match target {
        ResolvedTarget::Fs(path) => host.ext4_write(path, data),
        ResolvedTarget::Store(name) => {
            let scope_refs: Vec<(&str, &str)> = state
                .scope
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            host.store_put(name, &scope_refs, data).map(|_| ())
        }
    }
}

pub(super) fn cmd_cp<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    if args.len() != 2 {
        host.write_err("usage: cp <src> <dst>\n");
        return 1;
    }
    let (src, src_obj) = match resolve_source_target(host, state, &args[0]) {
        Ok(v) => v,
        Err(msg) => {
            host.write_err(&format!(
                "{BOLD_RED}cp:{RESET} read '{}' failed: {msg}\n",
                args[0]
            ));
            return 1;
        }
    };
    let dst = match resolve_dest_target(host, state, &src, &args[1]) {
        Ok(v) => v,
        Err(msg) => {
            host.write_err(&format!(
                "{BOLD_RED}cp:{RESET} write '{}' failed: {msg}\n",
                args[1]
            ));
            return 1;
        }
    };

    let data = match read_resolved_target(host, &src, src_obj.as_ref()) {
        Ok(b) => b,
        Err(msg) => {
            host.write_err(&format!(
                "{BOLD_RED}cp:{RESET} read '{}' failed: {msg}\n",
                args[0]
            ));
            return 1;
        }
    };

    if let Err(e) = write_resolved_target(host, state, &dst, &data) {
        host.write_err(&format!(
            "{BOLD_RED}cp:{RESET} write '{}' failed: {} ({e})\n",
            dst.as_str(),
            errno_name(e)
        ));
        return 1;
    }

    host.write_str(&format!(
        "{BOLD_GREEN}copied{RESET} {BOLD_CYAN}{}{RESET} -> {BOLD_CYAN}{}{RESET} ({} bytes)\n",
        src.as_str(),
        dst.as_str(),
        data.len()
    ));
    0
}

pub(super) fn cmd_mv<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    if args.len() != 2 {
        host.write_err("usage: mv <src> <dst>\n");
        return 1;
    }
    let (src, src_obj) = match resolve_source_target(host, state, &args[0]) {
        Ok(v) => v,
        Err(msg) => {
            host.write_err(&format!(
                "{BOLD_RED}mv:{RESET} read '{}' failed: {msg}\n",
                args[0]
            ));
            return 1;
        }
    };
    let dst = match resolve_dest_target(host, state, &src, &args[1]) {
        Ok(v) => v,
        Err(msg) => {
            host.write_err(&format!(
                "{BOLD_RED}mv:{RESET} write '{}' failed: {msg}\n",
                args[1]
            ));
            return 1;
        }
    };

    if src == dst {
        return 0;
    }

    let data = match read_resolved_target(host, &src, src_obj.as_ref()) {
        Ok(b) => b,
        Err(msg) => {
            host.write_err(&format!(
                "{BOLD_RED}mv:{RESET} read '{}' failed: {msg}\n",
                args[0]
            ));
            return 1;
        }
    };

    if let Err(e) = write_resolved_target(host, state, &dst, &data) {
        host.write_err(&format!(
            "{BOLD_RED}mv:{RESET} write '{}' failed: {} ({e})\n",
            dst.as_str(),
            errno_name(e)
        ));
        return 1;
    }

    let rm_res = match &src {
        ResolvedTarget::Fs(path) => host.ext4_rm(path),
        ResolvedTarget::Store(name) => host.store_delete(name),
    };
    if let Err(e) = rm_res {
        host.write_err(&format!(
            "{BOLD_RED}mv:{RESET} copied to '{}', but removing '{}' failed: {} ({e})\n",
            dst.as_str(),
            src.as_str(),
            errno_name(e)
        ));
        return 1;
    }

    host.write_str(&format!(
        "{BOLD_GREEN}moved{RESET} {BOLD_CYAN}{}{RESET} -> {BOLD_CYAN}{}{RESET}\n",
        src.as_str(),
        dst.as_str()
    ));
    0
}

pub(super) fn cmd_stat<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    let Some(raw) = args.first().map(String::as_str) else {
        host.write_err("usage: stat <name|#id|store:name|/path>\n");
        return 1;
    };

    match classify_target(state, raw) {
        TargetSpec::FsPath(target) => {
            // Check if `target` is a directory first.
            if let Ok(entries) = host.fs_list(&target) {
                let mut out = String::new();
                let _ = writeln!(out, "{BOLD_WHITE}Path:{RESET}    {BOLD_CYAN}{target}{RESET}");
                let _ = writeln!(out, "{BOLD_WHITE}Type:{RESET}    directory");
                let _ = writeln!(out, "{BOLD_WHITE}Entries:{RESET} {}", entries.len());
                host.write_str(&out);
                return 0;
            }
            // Otherwise inspect parent directory for matching entry or fall back to `fs_cat`.
            let (parent, name) = match target.rfind('/') {
                Some(0) => ("/", &target[1..]),
                Some(idx) => (&target[..idx], &target[idx + 1..]),
                None => ("/", target.as_str()),
            };
            if let Ok(entries) = host.fs_list(parent)
                && let Some(entry) = entries.into_iter().find(|e| e.name == name)
            {
                let mut out = String::new();
                let _ = writeln!(out, "{BOLD_WHITE}Path:{RESET}    {BOLD_CYAN}{target}{RESET}");
                let _ = writeln!(
                    out,
                    "{BOLD_WHITE}Type:{RESET}    {}",
                    if entry.is_dir { "directory" } else { "file" }
                );
                let _ = writeln!(
                    out,
                    "{BOLD_WHITE}Size:{RESET}    {} bytes ({})",
                    entry.size,
                    format_human_size(u64::from(entry.size))
                );
                host.write_str(&out);
                return 0;
            }
            if let Ok(bytes) = host.fs_cat(&target, MAX_CAT_BYTES) {
                let mut out = String::new();
                let _ = writeln!(out, "{BOLD_WHITE}Path:{RESET}    {BOLD_CYAN}{target}{RESET}");
                let _ = writeln!(out, "{BOLD_WHITE}Type:{RESET}    file");
                let _ = writeln!(
                    out,
                    "{BOLD_WHITE}Size:{RESET}    {} bytes ({})",
                    bytes.len(),
                    format_human_size(bytes.len() as u64)
                );
                host.write_str(&out);
                return 0;
            }
            host.write_err(&format!("{BOLD_RED}stat:{RESET} '{target}' not found\n"));
            1
        }
        spec @ (TargetSpec::StoreId(_) | TargetSpec::StoreName { .. }) => {
            match resolve_store_object(host, state, &spec, &[], false, true) {
                StoreLookup::Found(obj) => {
                    let mut out = String::new();
                    let _ = writeln!(out, "{BOLD_WHITE}Object:{RESET}  {BOLD_CYAN}{}{RESET}", obj.name);
                    let _ = writeln!(
                        out,
                        "{BOLD_WHITE}Type:{RESET}    cairn-store object (id=#{})",
                        obj.id
                    );
                    let _ = writeln!(
                        out,
                        "{BOLD_WHITE}Size:{RESET}    {} bytes ({})",
                        obj.size,
                        format_human_size(obj.size)
                    );
                    let _ = writeln!(out, "{BOLD_WHITE}Gen:{RESET}     {}", obj.generation);
                    let _ = writeln!(
                        out,
                        "{BOLD_WHITE}Sealed:{RESET}  {}",
                        if obj.sealed { "yes" } else { "no" }
                    );
                    let tags_str = store_cmds::format_tags_inline(&obj.tags);
                    let _ = writeln!(
                        out,
                        "{BOLD_WHITE}Tags:{RESET}    {}",
                        if tags_str.is_empty() { "(none)" } else { &tags_str }
                    );
                    host.write_str(&out);
                    0
                }
                StoreLookup::Ambiguous(matches) => {
                    write_ambiguity_listing(host, "stat", raw, &matches);
                    1
                }
                StoreLookup::NotFound => {
                    host.write_err(&format!("{BOLD_RED}stat:{RESET} '{raw}' not found\n"));
                    1
                }
                StoreLookup::QueryErr(e) => {
                    host.write_err(&format!(
                        "{BOLD_RED}stat:{RESET} '{raw}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                    1
                }
            }
        }
    }
}

fn fs_file_exists<H: ShellHost>(host: &mut H, abs_path: &str) -> bool {
    let (parent, name) = match abs_path.rfind('/') {
        Some(0) => ("/", &abs_path[1..]),
        Some(idx) => (&abs_path[..idx], &abs_path[idx + 1..]),
        None => return false,
    };
    if name.is_empty() {
        return false;
    }
    if let Ok(entries) = host.fs_list(parent)
        && entries.iter().any(|e| !e.is_dir && e.name == name)
    {
        return true;
    }
    host.fs_cat(abs_path, 1).is_ok()
}

fn find_store_bin<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    cmd: &str,
) -> Option<crate::ShellStoreObj> {
    let base = initrd_program_basename(cmd);
    for filter in [[("kind", "bin")], [("tag", "bin")]] {
        let Ok(objs) = host.store_query(&filter) else {
            continue;
        };
        let matching: Vec<crate::ShellStoreObj> = objs
            .into_iter()
            .filter(|o| o.name == cmd || initrd_program_basename(&o.name) == base)
            .collect();
        if matching.is_empty() {
            continue;
        }
        if !state.scope.is_empty()
            && let Some(scoped) = matching.iter().find(|o| {
                state
                    .scope
                    .iter()
                    .all(|(k, v)| o.tags.iter().any(|(tk, tv)| tk == k && tv == v))
            })
        {
            return Some(scoped.clone());
        }
        return matching.into_iter().next();
    }
    None
}

/// `which <cmd> [...]` — resolve where a command comes from (`builtin:<cmd>`,
/// `store:#<id> (...)`, `initrd:<bin>`, or `/mounted/path`).
pub(super) fn cmd_which<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
) -> i64 {
    if args.is_empty() {
        host.write_err("usage: which <cmd> [...]\n");
        return 1;
    }
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}which{RESET} — locate a shell built-in, `cairn-store` binary, or mounted FS executable\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}  which <cmd> [...]");
        host.write_str(&out);
        return 0;
    }

    let mut code = 0i64;
    for raw in args.iter().map(String::as_str) {
        if raw == "use" {
            host.write_str("builtin:use (alias for scope)\n");
            continue;
        }
        if is_shell_builtin(raw) {
            host.write_str(&format!("builtin:{raw}\n"));
            continue;
        }
        if let Some(obj) = find_store_bin(host, state, raw) {
            let mut meta = format!("name={}", obj.name);
            if let Some((_, sp)) = obj.tags.iter().find(|(k, _)| k == "space") {
                let _ = write!(meta, " space={sp}");
            }
            if let Some((_, ui)) = obj.tags.iter().find(|(k, _)| k == "ui") {
                let _ = write!(meta, " ui={ui}");
            }
            if obj.sealed {
                meta.push_str(" sealed");
            }
            host.write_str(&format!("store:#{} ({meta})\n", obj.id));
            continue;
        }
        let base = initrd_program_basename(raw);
        if let Some((bin_name, _)) = host
            .list_initrd()
            .into_iter()
            .find(|(n, _)| n == raw || initrd_program_basename(n) == base)
        {
            host.write_str(&format!("initrd:{bin_name}\n"));
            continue;
        }
        if raw.starts_with('/') {
            let norm = normalize_abs_path(raw);
            if fs_file_exists(host, &norm) {
                host.write_str(&format!("{norm}\n"));
                continue;
            }
        } else {
            if !state.cwd.is_empty() {
                let cand = resolve_path(state, raw);
                if fs_file_exists(host, &cand) {
                    host.write_str(&format!("{cand}\n"));
                    continue;
                }
            }
            let ext4_bin = format!("/ext4/bin/{raw}");
            if fs_file_exists(host, &ext4_bin) {
                host.write_str(&format!("{ext4_bin}\n"));
                continue;
            }
        }

        host.write_err(&format!("which: {raw}: not found\n"));
        code = 1;
    }
    code
}

pub(super) fn cmd_diff<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    if args.len() != 2 {
        host.write_err("usage: diff <a> <b>\n");
        return 2;
    }
    let a_label = args[0].as_str();
    let b_label = args[1].as_str();

    let a_text = match read_text_source(host, state, Some(a_label), stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}diff:{RESET} {msg}\n"));
            return 2;
        }
    };
    let b_text = match read_text_source(host, state, Some(b_label), stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}diff:{RESET} {msg}\n"));
            return 2;
        }
    };

    let a_lines: Vec<&str> = a_text.lines().collect();
    let b_lines: Vec<&str> = b_text.lines().collect();
    if a_lines == b_lines {
        return 0;
    }

    let mut out = String::new();
    let _ = writeln!(out, "{BOLD_RED}--- {a_label}{RESET}");
    let _ = writeln!(out, "{BOLD_GREEN}+++ {b_label}{RESET}");

    // Bounded LCS diff table (exact up to 256x256 lines; simple line fallback above).
    if a_lines.len() <= 256 && b_lines.len() <= 256 {
        let m = a_lines.len();
        let n = b_lines.len();
        let mut dp = vec![vec![0u16; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if a_lines[i] == b_lines[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if a_lines[i] == b_lines[j] {
                let _ = writeln!(out, " {}", a_lines[i]);
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                let _ = writeln!(out, "{BOLD_RED}-{}{RESET}", a_lines[i]);
                i += 1;
            } else {
                let _ = writeln!(out, "{BOLD_GREEN}+{}{RESET}", b_lines[j]);
                j += 1;
            }
        }
        while i < m {
            let _ = writeln!(out, "{BOLD_RED}-{}{RESET}", a_lines[i]);
            i += 1;
        }
        while j < n {
            let _ = writeln!(out, "{BOLD_GREEN}+{}{RESET}", b_lines[j]);
            j += 1;
        }
    } else {
        let max_len = a_lines.len().max(b_lines.len());
        for idx in 0..max_len {
            match (a_lines.get(idx), b_lines.get(idx)) {
                (Some(la), Some(lb)) if la == lb => {
                    let _ = writeln!(out, " {la}");
                }
                (Some(la), Some(lb)) => {
                    let _ = writeln!(out, "{BOLD_RED}-{la}{RESET}");
                    let _ = writeln!(out, "{BOLD_GREEN}+{lb}{RESET}");
                }
                (Some(la), None) => {
                    let _ = writeln!(out, "{BOLD_RED}-{la}{RESET}");
                }
                (None, Some(lb)) => {
                    let _ = writeln!(out, "{BOLD_GREEN}+{lb}{RESET}");
                }
                (None, None) => {}
            }
        }
    }

    host.write_str(&out);
    1
}

pub(super) fn cmd_less<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    let target = args.first().map(String::as_str);
    let text = match read_text_source(host, state, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}less:{RESET} {msg}\n"));
            return 1;
        }
    };

    // Non-interactive (piped/redirected stdout): print full contents cleanly without pager chrome.
    if !host.is_interactive() {
        host.write_str(&text);
        if !text.is_empty() && !text.ends_with('\n') {
            host.write_str("\n");
        }
        return 0;
    }

    let lines: Vec<&str> = text.lines().collect();
    let label = target.unwrap_or("(stdin)");
    let page_rows = 22usize;
    let max_offset = lines.len().saturating_sub(page_rows);
    let mut offset = 0usize;
    let mut esc_phase = 0u8; // 0 = normal, 1 = ESC, 2 = CSI

    render_less_page(host, label, &lines, offset, page_rows);

    loop {
        let Some(b) = host.read_byte() else {
            host.wait_for_input_or_timeout(50);
            continue;
        };

        if esc_phase == 1 {
            if b == b'[' {
                esc_phase = 2;
            } else {
                esc_phase = 0;
            }
            continue;
        }
        if esc_phase == 2 {
            if (0x40..=0x7e).contains(&b) {
                esc_phase = 0;
                let prev = offset;
                match b {
                    b'B' => offset = (offset + 1).min(max_offset),
                    b'A' => offset = offset.saturating_sub(1),
                    _ => {}
                }
                if offset != prev {
                    render_less_page(host, label, &lines, offset, page_rows);
                }
            }
            continue;
        }

        let prev = offset;
        match b {
            0x1b => esc_phase = 1,
            b'q' | b'Q' | 0x03 | 0x04 => {
                host.write_str("\r\x1b[K");
                return 0;
            }
            b' ' => offset = (offset + page_rows).min(max_offset),
            b'b' => offset = offset.saturating_sub(page_rows),
            b'j' | b'\r' | b'\n' => offset = (offset + 1).min(max_offset),
            b'k' => offset = offset.saturating_sub(1),
            b'g' => offset = 0,
            b'G' => offset = max_offset,
            _ => {}
        }
        if offset != prev {
            render_less_page(host, label, &lines, offset, page_rows);
        }
    }
}

fn render_less_page<H: ShellHost>(
    host: &mut H,
    label: &str,
    lines: &[&str],
    offset: usize,
    page_rows: usize,
) {
    let mut out = String::new();
    out.push_str("\x1b[2J\x1b[H");
    let end = (offset + page_rows).min(lines.len());
    for line in &lines[offset..end] {
        let _ = writeln!(out, "{line}");
    }
    let start_1 = if lines.is_empty() { 0 } else { offset + 1 };
    let _ = write!(
        out,
        "{BOLD_CYAN}-- less: {label} (lines {start_1}-{end}/{} | Space/j/k/g/G/q) --{RESET}",
        lines.len()
    );
    host.write_str(&out);
}

// --- Discoverability: Levenshtein Typo Suggestions & `help <cmd>` ---

/// Compute the Levenshtein edit distance between two UTF-8 strings.
pub(super) fn levenshtein(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    if av.is_empty() {
        return bv.len();
    }
    if bv.is_empty() {
        return av.len();
    }

    let mut prev: Vec<usize> = (0..=bv.len()).collect();
    let mut cur = vec![0usize; bv.len() + 1];

    for (i, &ac) in av.iter().enumerate() {
        cur[0] = i + 1;
        for (j, &bc) in bv.iter().enumerate() {
            let cost = usize::from(ac != bc);
            cur[j + 1] = (prev[j + 1] + 1)
                .min(cur[j] + 1)
                .min(prev[j] + cost);
        }
        core::mem::swap(&mut prev, &mut cur);
    }
    prev[bv.len()]
}

/// Find the closest known command, alias, or program name for `unknown` via Levenshtein distance.
pub(super) fn suggest_command<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    unknown: &str,
) -> Option<String> {
    if unknown.is_empty() {
        return None;
    }
    let max_dist = match unknown.chars().count() {
        1..=3 => 1,
        4..=6 => 2,
        _ => 3,
    };

    let mut candidates: Vec<String> = Vec::new();
    for &c in KNOWN_COMMANDS {
        candidates.push(c.to_string());
    }
    for (a, _) in &state.aliases {
        candidates.push(a.clone());
    }
    for (bin, _) in host.list_initrd() {
        candidates.push(initrd_program_basename(&bin).to_string());
    }
    if let Ok(store_bins) = host.store_query(&[("kind", "bin")]) {
        for obj in store_bins {
            candidates.push(initrd_program_basename(&obj.name).to_string());
        }
    }

    let mut best: Option<(usize, String)> = None;
    for cand in candidates {
        let d = levenshtein(unknown, &cand);
        if d > 0 && d <= max_dist && d < unknown.chars().count() {
            let replace = match &best {
                None => true,
                Some((bd, bc)) => d < *bd || (d == *bd && cand < *bc),
            };
            if replace {
                best = Some((d, cand));
            }
        }
    }
    best.map(|(_, name)| name)
}

struct CmdDoc {
    name: &'static str,
    usage: &'static str,
    summary: &'static str,
    details: &'static str,
}

const CMD_DOCS: &[CmdDoc] = &[
    CmdDoc { name: "help", usage: "help [command]", summary: "Show shell command overview or detailed help for one command.", details: "Example: help grep" },
    CmdDoc { name: "clear", usage: "clear", summary: "Clear the terminal screen and home the cursor.", details: "Shortcut: Ctrl+L" },
    CmdDoc { name: "echo", usage: "echo [args...]", summary: "Print arguments separated by spaces.", details: "Supports $VAR, ${VAR:-default}, $?, 'literal', and \"interpolated\" quotes." },
    CmdDoc { name: "history", usage: "history [N | -c]", summary: "Show recorded command history (up to 512 entries) or clear it.", details: "Pass N to show last N entries; -c clears session and persisted history." },
    CmdDoc { name: "cd", usage: "cd [path|store]", summary: "Switch between cairn-store (default) and mounted filesystems (e.g. /host, /ext4).", details: "cd with no args or 'cd store' returns to the native cairn-store context." },
    CmdDoc { name: "pwd", usage: "pwd", summary: "Print current working context ('store' or mounted filesystem path).", details: "Displays 'store' (or 'store [space=...]' when scoped) in store context, or '/host' / '/ext4/...' when cd'd into a mount." },
    CmdDoc { name: "ls", usage: "ls [-a|--tags|#label|k=v|/path]", summary: "Query cairn-store objects (default) or list a mounted filesystem directory.", details: "Shows #id, name, size, sealed/mut, tags, and a compact mounts footer in store context." },
    CmdDoc { name: "cat", usage: "cat <name|#id|store:name|/path>", summary: "Print a cairn-store object or mounted filesystem file.", details: "Explicit /path reads fs; #<id> and store:<name> read store; bare names follow active context." },
    CmdDoc { name: "cp", usage: "cp <src> <dst>", summary: "Copy a file or cairn-store object to another path or object.", details: "Works across mounted filesystems and cairn-store; supports #<id> and store:<name>." },
    CmdDoc { name: "mv", usage: "mv <src> <dst>", summary: "Move or rename a file or cairn-store object.", details: "Copies data to <dst> then deletes <src>." },
    CmdDoc { name: "rm", usage: "rm <name|#id|store:name|/ext4/...> [...]", summary: "Delete cairn-store object(s) or /ext4 files/empty directories.", details: "Supports #<id>, store:<name>, bare names in store context, and glob expansion." },
    CmdDoc { name: "mkdir", usage: "mkdir </ext4/...>", summary: "Create a directory on the RW /ext4 volume.", details: "Relative paths resolve against cwd when inside /ext4." },
    CmdDoc { name: "write", usage: "write </ext4/...> <text>", summary: "Write UTF-8 text to a file on the RW /ext4 volume.", details: "Overwrites existing file contents." },
    CmdDoc { name: "stat", usage: "stat <name|#id|store:name|/path>", summary: "Display metadata (id, type, size, generation, tags) for a store object or FS path.", details: "Supports #<id>, store:<name>, bare names in store context, and /path on mounts." },
    CmdDoc { name: "which", usage: "which <cmd> [...]", summary: "Locate a shell built-in, cairn-store kind=bin object, initrd binary, or mounted FS executable.", details: "Prints builtin:<cmd>, store:#<id> (...), initrd:<bin>, or /path." },
    CmdDoc { name: "ref", usage: "ref <name|#id|store:name|key=val|/path>", summary: "Resolve an object or file reference to its canonical scriptable handle.", details: "Prints '#<id>' for cairn-store objects or '/abs/path' for mounted FS entries." },
    CmdDoc { name: "find", usage: "find [dir] [-name <glob>]", summary: "Recursively search directory entries matching optional wildcard pattern.", details: "Defaults to cwd or /ext4. Example: find /ext4 -name '*.txt'" },
    CmdDoc { name: "diff", usage: "diff <a> <b>", summary: "Show unified line-by-line differences between two files or objects.", details: "Exits 0 if identical, 1 if different, 2 on error. Pass '-' to read stdin." },
    CmdDoc { name: "less", usage: "less [path|object]", summary: "Interactive file/stream pager (or raw output when piped).", details: "Keys: Space=page down, b=page up, j/k=line down/up, g/G=top/bottom, q=quit." },
    CmdDoc { name: "grep", usage: "grep [-i] [-v] [-n] [-c] <pattern> [target]", summary: "Filter lines matching <pattern> from stdin or file/object.", details: "-i ignore case, -v invert match, -n line numbers, -c count only. Exits 0 on match, 1 if none." },
    CmdDoc { name: "head", usage: "head [-n N] [target]", summary: "Output the first N lines (default 10).", details: "Works with piped stdin or a file/store target." },
    CmdDoc { name: "tail", usage: "tail [-n N] [target]", summary: "Output the last N lines (default 10).", details: "Works with piped stdin or a file/store target." },
    CmdDoc { name: "wc", usage: "wc [-l|-w|-c] [target]", summary: "Count lines, words, and bytes.", details: "-l lines, -w words, -c bytes." },
    CmdDoc { name: "sort", usage: "sort [-r] [-n] [-u] [target]", summary: "Sort lines of text.", details: "-r reverse, -n numeric order, -u deduplicate unique lines." },
    CmdDoc { name: "uniq", usage: "uniq [-c] [target]", summary: "Filter adjacent duplicate lines.", details: "-c prefixes each line with occurrence count. Combine with 'sort | uniq -c'." },
    CmdDoc { name: "cut", usage: "cut [-d <delim>] -f <fields> [target]", summary: "Extract 1-based delimited fields from each line.", details: "Default delimiter is TAB. Supports single (-f 2), list (-f 1,3), or range (-f 2-4)." },
    CmdDoc { name: "tr", usage: "tr [-d] <from> [to] [target]", summary: "Translate or delete characters from stdin.", details: "Supports ranges like a-z A-Z and escapes \\n, \\t. Example: echo hi | tr a-z A-Z" },
    CmdDoc { name: "tee", usage: "tee [-a] <path>...", summary: "Copy stdin to stdout and one or more files/store objects.", details: "-a appends instead of overwriting." },
    CmdDoc { name: "hexdump", usage: "hexdump <name|#id|store:name|/path> [bytes]", summary: "Display hex + ASCII dump of a store object or file (default 512 bytes).", details: "Supports human sizes like 256, 4K, 0x200." },
    CmdDoc { name: "scope", usage: "scope [space=x kind=y | +k=v | -k | unset k | clear]", summary: "Show, set, incrementally update, or clear the active cairn-store tag scope.", details: "Active scope displays in the prompt badge and auto-applies to store find/ls/put/get." },
    CmdDoc { name: "store", usage: "store <find|ls|put|get|append|tag|seal|unseal|rm|snap|rollback> [args...]", summary: "Scoped pathless cairn-store object and snapshot commands.", details: "Automatically inherits active `scope`; pass --global or --raw to bypass scope." },
    CmdDoc { name: "mounts", usage: "mounts", summary: "List active declarative filesystem mounts served by fs-svc.", details: "Shows mount target, source, fs type, and capability rights." },
    CmdDoc { name: "mount", usage: "mount <target> <source> [fs] [rights]", summary: "Attach a declarative filesystem mount via fs-svc (Admin Console).", details: "Defaults: fs=auto (ext4|fat32|9p|tmpfs), rights=rw (ro|rw)." },
    CmdDoc { name: "umount", usage: "umount <target>", summary: "Detach a mounted filesystem via fs-svc (Admin Console).", details: "Requires Trusted Admin Console (press Ctrl+])." },
    CmdDoc { name: "audit", usage: "audit [verify|tail [lines]|rotate]", summary: "Inspect and verify log-svc SHA-256 hash-chained security audit trail.", details: "Default: verify. 'audit rotate' requires Admin Console." },
    CmdDoc { name: "time", usage: "time [status|tz <name> <offset_secs>]", summary: "Inspect time-svc clock discipline/slew or configure timezone.", details: "Example: time tz PST -28800" },
    CmdDoc { name: "session", usage: "session [list|who|lock|space <name>]", summary: "Inspect or lock session-svc capability sessions and default space.", details: "'session space <name>' also updates the shell prompt scope." },
    CmdDoc { name: "dev", usage: "dev [list|events|power]", summary: "Inspect dev-svc PCI/USB topology, hotplug events, and power/thermal state.", details: "Default: list." },
    CmdDoc { name: "crash", usage: "crash [list|show <id>|clear]", summary: "List and inspect relative-PC post-mortem crash dumps from crash-svc.", details: "'crash clear' requires Admin Console." },
    CmdDoc { name: "put", usage: "put <name> <text> [#label|k=v ...]", summary: "Save a named object in cairn-store.", details: "Automatically inherits active scope tags." },
    CmdDoc { name: "append", usage: "append <name> <text>", summary: "Append text to an existing cairn-store object.", details: "Fails with ERR_PERM if object is sealed." },
    CmdDoc { name: "tag", usage: "tag <name> [+#label|+k=v|-#label|-k ...]", summary: "Inspect or modify tags on a cairn-store object.", details: "Prefix with '+' to add or '-' to remove." },
    CmdDoc { name: "seal", usage: "seal <name>", summary: "Seal a cairn-store object immutable.", details: "Sealed objects cannot be overwritten or deleted." },
    CmdDoc { name: "unseal", usage: "unseal <name>", summary: "Unseal a sealed cairn-store object (Admin Console only).", details: "Requires Trusted Admin Console (Ctrl+]); revokes cached MAP_SEALED caps and preserves sealed snapshots." },
    CmdDoc { name: "snap", usage: "snap [ls|<name>|create <name>]", summary: "List or create O(1) CoW cairn-store snapshots.", details: "Example: snap baseline" },
    CmdDoc { name: "rollback", usage: "rollback <snapshot>", summary: "Atomically roll back cairn-store to a named snapshot.", details: "Use 'snap ls' to see available snapshots." },
    CmdDoc { name: "env", usage: "env [-E <cmd> | <@cap|alias>]", summary: "List session env, inherit into a command (-E), or inspect a domain.", details: "Children do not inherit env by default." },
    CmdDoc { name: "set", usage: "set [KEY=VAL | KEY VAL]", summary: "Set a session environment variable.", details: "Set NO_COLOR=1 to disable ANSI highlighting; COLUMNS=N for wrap width." },
    CmdDoc { name: "unset", usage: "unset <KEY>...", summary: "Remove one or more session environment variables.", details: "Example: unset NO_COLOR" },
    CmdDoc { name: "alias", usage: "alias [name=cmd | name cmd...]", summary: "List or define persistent command aliases.", details: "Saved in cairn-store object 'sh-aliases'." },
    CmdDoc { name: "unalias", usage: "unalias <name>...", summary: "Remove persisted command alias(es).", details: "Example: unalias ll" },
    CmdDoc { name: "jobs", usage: "jobs", summary: "List tracked background (&) jobs and their status.", details: "Use 'fg %id' to wait, 'stop %id' for graceful stop, or 'kill %id' to revoke." },
    CmdDoc { name: "fg", usage: "fg [%id]", summary: "Wait for a background job to finish and report its exit status.", details: "Defaults to the most recent running job." },
    CmdDoc { name: "stop", usage: "stop <%job_id | domain_id | alias | @cap> [grace_ms]", summary: "Send a graceful Stop lifecycle event to a supervised domain (Admin Console).", details: "Posts Stop into the domain's LifecycleMailbox and rings its Doorbell." },
    CmdDoc { name: "reload", usage: "reload <%job_id | domain_id | alias | @cap> [generation]", summary: "Send a live Reload lifecycle event to a supervised domain (Admin Console).", details: "Requests config/cert/store reload without restarting the domain." },
    CmdDoc { name: "upgrade", usage: "upgrade <%job_id | domain_id | alias | @cap> [generation] [grace_ms]", summary: "Send a live Upgrade lifecycle event to drain and hand off a domain (Admin Console).", details: "Posts Upgrade into the domain's LifecycleMailbox and rings its Doorbell." },
    CmdDoc { name: "kill", usage: "kill <%job_id | domain_id | alias | @cap>", summary: "Force-terminate a background job or revoke a domain capability.", details: "Performs immediate uncatchable CDT capability revocation." },
    CmdDoc { name: "ps", usage: "ps", summary: "Display capability-scoped domain telemetry table.", details: "Shows local domain aliases, caps, trust tier, state, SQEs, faults, and quota." },
    CmdDoc { name: "top", usage: "top", summary: "Interactive htop-style CPU, RAM, and domain monitor.", details: "Press q to quit." },
    CmdDoc { name: "sysinfo", usage: "sysinfo", summary: "Display architecture, CPU count, RAM, SQPOLL, IOMMU, and uptime.", details: "Read-only system summary." },
    CmdDoc { name: "uptime", usage: "uptime", summary: "Show monotonic uptime since boot.", details: "Formatted in hours/minutes/seconds." },
    CmdDoc { name: "date", usage: "date [--sync [ntp_host]]", summary: "Show UTC wall-clock time or synchronize via SNTP.", details: "Default SNTP server: pool.ntp.org." },
    CmdDoc { name: "rand", usage: "rand [bytes]", summary: "Print hex cryptographic entropy bytes from virtio-rng-pci.", details: "Defaults to 16 bytes (max 256)." },
    CmdDoc { name: "dmesg", usage: "dmesg", summary: "Dump the lock-free kernel log ring (kmsg).", details: "Pipe into grep/head/tail/less to filter." },
    CmdDoc { name: "logs", usage: "logs [service] [lines]", summary: "Read bounded rotated logs for a service.", details: "Defaults to 'kmsg' and 20 lines." },
    CmdDoc { name: "sv", usage: "sv [status|manifest]", summary: "Show supervision tree status or raw boot.tree manifest.", details: "Default subcommand: status." },
    CmdDoc { name: "caps", usage: "caps [alias|@cap]", summary: "Inspect live CSpace capability slots (Admin Console).", details: "Defaults to init / @0." },
    CmdDoc { name: "trace", usage: "trace [alias|@cap]", summary: "Dump lock-free flight-recorder events (Admin Console).", details: "Defaults to init / @0." },
    CmdDoc { name: "tap", usage: "tap @<cap>", summary: "Capture live OP_RING_TAP counters & RO slab preview (Admin Console).", details: "Specify an Endpoint capability slot (e.g. @11)." },
    CmdDoc { name: "lspci", usage: "lspci", summary: "List discovered PCIe ECAM devices and VirtIO capabilities.", details: "Requires Trusted Admin Console in User sh." },
    CmdDoc { name: "iommu", usage: "iommu", summary: "Display active hardware IOMMU DMA isolation status.", details: "Shows SMMUv3 / VT-d / RISC-V IOMMU status." },
    CmdDoc { name: "blk", usage: "blk info | blk read <lba>", summary: "Inspect block device info or dump a 512-byte sector (Admin Console).", details: "Example: blk read 0" },
    CmdDoc { name: "initrd", usage: "initrd", summary: "List raw files bundled in boot initrd.tar.", details: "Shows byte sizes." },
    CmdDoc { name: "programs", usage: "programs (alias: apps)", summary: "List installed user programs, system services, and shell built-ins.", details: "Programs can be invoked directly without '.elf'." },
    CmdDoc { name: "apps", usage: "apps", summary: "Alias for 'programs'.", details: "Lists user programs, system services, and built-ins." },
    CmdDoc { name: "run", usage: "run [--untrusted] [--ro] [--no-net] <program> [args...]", summary: "Execute a Cairn binary, GUI app, or Linux ELF with strictly attenuating sandbox flags.", details: "--untrusted forces TrustTier::Untrusted, --ro strips FS/store write rights, --no-net strips ProcCaps::NET." },
    CmdDoc { name: "vouch", usage: "vouch [--once|--this-run] [--cap <caps>] <program> [args...]", summary: "Request ephemeral SAK capability approval for a program and run it once approved.", details: "Submits a SAK Inbox request (lighting [SAK:N]); approve via sak-ui or Ctrl+] -> approve <id>. Example: vouch shutdown" },
    CmdDoc { name: "spawn", usage: "spawn <elf> [--tier system|user|untrusted] [--quota 4M] [--as alias] [&]", summary: "Spawn an isolated ELF domain from initrd (Admin Console).", details: "Append '&' to track as a background job." },
    CmdDoc { name: "revoke", usage: "revoke <alias|@cap>", summary: "Revoke a local capability and tear down its CDT subtree (Admin Console).", details: "Example: revoke ping0" },
    CmdDoc { name: "net", usage: "net", summary: "Show VirtIO-net MAC, IPv4, netmask, gateway, and IOMMU status.", details: "Read-only network interface summary." },
    CmdDoc { name: "dns", usage: "dns <hostname | stats | hosts | add-host <host> <ip> | flush>", summary: "Resolve a hostname or inspect/manage dns-svc cache & static hosts.", details: "Examples: dns example.com, dns stats, dns add-host db.local 10.0.2.50" },
    CmdDoc { name: "ssh", usage: "ssh [user@]host [command]", summary: "Standalone SSH client program.", details: "Runs in an isolated userspace domain." },
    CmdDoc { name: "curl", usage: "curl [options] <url>", summary: "Standalone HTTP/HTTPS transfer utility.", details: "Runs in an isolated userspace domain." },
    CmdDoc { name: "nc", usage: "nc <host> <port>", summary: "Standalone TCP/UDP netcat utility.", details: "Runs in an isolated userspace domain." },
    CmdDoc { name: "dig", usage: "dig <hostname> [type]", summary: "Standalone DNS lookup diagnostic utility.", details: "Runs in an isolated userspace domain." },
    CmdDoc { name: "tar", usage: "tar <flags> [archive] [files...]", summary: "Standalone tar archive utility.", details: "Runs in an isolated userspace domain." },
    CmdDoc { name: "ping", usage: "ping [host|ip] [count]", summary: "Send ICMP Echo Requests (default: 10.0.2.2, 3).", details: "Accepts IPv4 literal or DNS hostname." },
    CmdDoc { name: "http", usage: "http [--insecure|-k] <url|host[:port]> [path]", summary: "Perform an HTTP/1.0 or HTTPS GET request.", details: "Example: http 10.0.2.2:80 /" },
    CmdDoc { name: "https", usage: "https [--insecure|-k] <https://host[:port][/path]>", summary: "Perform a strict-by-default TLS 1.3 HTTPS GET request.", details: "Pass --insecure/-k to skip certificate verification." },
    CmdDoc { name: "describe", usage: "describe [svc [op] | protocol [proto] | caps [topic]]", summary: "Inspect live services and browse man-style Cairn protocol, opcode & capability docs.", details: "Examples: describe, describe audio, describe audio stream_open, describe protocol, describe caps audio" },
    CmdDoc { name: "stone", usage: "stone <subcommand> [args...]", summary: "Cairn package manager (pack, add, install, ls, verify, rollback, ...).", details: "Standalone program with tab-completed subcommands." },
    CmdDoc { name: "edit", usage: "edit <name|/ext4/...>", summary: "Launch the interactive TUI text editor.", details: "Standalone program." },
    CmdDoc { name: "fs_ls", usage: "fs_ls [path]", summary: "Backwards-compatible alias for filesystem 'ls /path'.", details: "Defaults to '/'." },
    CmdDoc { name: "ext4_rm", usage: "ext4_rm </ext4/...>", summary: "Backwards-compatible alias for 'rm /ext4/...'.", details: "Removes an /ext4 file or empty directory." },
    CmdDoc { name: "test", usage: "test", summary: "Run the on-demand Cairn integration self-test suite (Admin Console).", details: "Exits 0 if all tests pass, 1 if any fail." },
    CmdDoc { name: "back", usage: "back", summary: "Return from Trusted Admin Console to least-privilege User sh.", details: "Shortcut: Ctrl+]" },
    CmdDoc { name: "exit", usage: "exit [code]", summary: "Exit the current shell session (supervisor restarts cleanly).", details: "In Admin Console, returns to User sh." },
    CmdDoc { name: "reboot", usage: "reboot", summary: "Cleanly reboot the OS (Admin Console).", details: "Requires Trusted Admin Console." },
    CmdDoc { name: "topple", usage: "topple [--init]", summary: "Trigger CAIRN TOPPLED fatal screen test (Admin Console).", details: "Submits OP_DEBUG_TOPPLE to Ring 0 (or panics init with --init) to test the CAIRN TOPPLED diagnostic screen." },
    CmdDoc { name: "audio", usage: "audio [info|vol|mute|unmute|tone|chord|chime|melody|play|record|streams]", summary: "Control Intel HDA audio-svc playback, mixer & capture.", details: "Examples: audio melody, audio tone 440 500, audio play cairn-boot-jingle, audio record 500 rec.wav." },
    CmdDoc { name: "shutdown", usage: "shutdown [code]", summary: "Power off the OS with optional exit code (requires `sys` capability).", details: "Standalone cap-gated binary. From a normal console, run: vouch shutdown [code]" },
];

pub(super) fn cmd_help_topic<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    topic: &str,
) -> i64 {
    let lookup = if topic == "use" { "scope" } else { topic };
    if let Some(doc) = CMD_DOCS.iter().find(|d| d.name == lookup) {
        let mut out = String::new();
        if topic == "use" {
            let _ = writeln!(out, "{DIM_GRAY}hint: 'use' is now 'scope'{RESET}");
        }
        let _ = writeln!(out, "{BOLD_GREEN}{}{RESET} — {}", doc.name, doc.summary);
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}   {}", doc.usage);
        let _ = writeln!(out, "  {BOLD_CYAN}Notes:{RESET}   {}", doc.details);
        host.write_str(&out);
        return 0;
    }

    if let Some(suggestion) = suggest_command(host, state, topic) {
        host.write_err(&format!(
            "{BOLD_RED}help:{RESET} unknown command '{topic}' — did you mean '{YELLOW}{suggestion}{RESET}'?\n"
        ));
    } else {
        host.write_err(&format!(
            "{BOLD_RED}help:{RESET} no help topic for '{topic}' (run 'help' for all commands)\n"
        ));
    }
    1
}
