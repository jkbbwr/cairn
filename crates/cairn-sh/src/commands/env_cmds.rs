//! Scoped session environment commands (`env`, `set`, `unset`), inline `K=V` helpers,
//! and `$VAR` / `${VAR}` / `${VAR:-default}` / `$?` expansion.

use alloc::format;
use alloc::string::{String, ToString};
use core::fmt::Write;

use crate::highlight::{BOLD_CYAN, BOLD_RED, BOLD_WHITE, DIM_GRAY, RESET, YELLOW};
use crate::{ShellHost, errno_name};

use super::{ExecOutcome, ShellPrivilege, ShellState, exec_command_with_env_status};

pub(super) fn split_env_assign(token: &str) -> Option<(&str, &str)> {
    let (k, v) = token.split_once('=')?;
    if k.is_empty()
        || !k
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        || k.as_bytes()[0].is_ascii_digit()
    {
        return None;
    }
    Some((k, v))
}

/// Lookup a variable name in session env (`?` returns `state.last_exit_code`).
fn lookup_var(name: &str, state: &ShellState) -> Option<String> {
    if name == "?" {
        return Some(state.last_exit_code.to_string());
    }
    state
        .env
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}

/// Expand `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, and `$?` inside `token`.
///
/// UTF-8 safe: preserves all multibyte characters verbatim.
pub(super) fn expand_session_vars(token: &str, state: &ShellState) -> String {
    if !token.contains('$') {
        return String::from(token);
    }
    expand_session_vars_depth(token, state, 0)
}

fn expand_session_vars_depth(token: &str, state: &ShellState, depth: usize) -> String {
    if depth > 4 || !token.contains('$') {
        return String::from(token);
    }
    let bytes = token.as_bytes();
    let mut out = String::with_capacity(token.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'$' {
            // `$?` -> last exit code.
            if bytes.get(i + 1) == Some(&b'?') {
                let _ = write!(out, "{}", state.last_exit_code);
                i += 2;
                continue;
            }
            // `${...}` braced expansion: `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${?}`.
            if bytes.get(i + 1) == Some(&b'{')
                && let Some(close_rel) = find_matching_brace(&token[i + 2..])
            {
                let inner = &token[i + 2..i + 2 + close_rel];
                if let Some((name, default_val)) = inner.split_once(":-") {
                    match lookup_var(name, state) {
                        Some(v) if !v.is_empty() => out.push_str(&v),
                        _ => out.push_str(&expand_session_vars_depth(default_val, state, depth + 1)),
                    }
                } else if let Some((name, default_val)) = inner.split_once('-') {
                    match lookup_var(name, state) {
                        Some(v) => out.push_str(&v),
                        None => out.push_str(&expand_session_vars_depth(default_val, state, depth + 1)),
                    }
                } else if let Some(v) = lookup_var(inner, state) {
                    out.push_str(&v);
                }
                i += 2 + close_rel + 1;
                continue;
            }
            // Bare `$VAR` (`[A-Za-z_][A-Za-z0-9_]*`).
            if let Some(&first) = bytes.get(i + 1)
                && (first.is_ascii_alphabetic() || first == b'_')
            {
                let start = i + 1;
                let mut end = start + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let name = &token[start..end];
                if let Some(val) = lookup_var(name, state) {
                    out.push_str(&val);
                }
                i = end;
                continue;
            }
        }
        // Copy one complete UTF-8 scalar cleanly.
        let ch = token[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn find_matching_brace(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                if depth == 0 {
                    return Some(idx);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

pub(super) fn set_session_var(state: &mut ShellState, key: &str, value: &str) {
    if let Some((_, existing)) = state.env.iter_mut().find(|(k, _)| k == key) {
        *existing = String::from(value);
    } else {
        state.env.push((String::from(key), String::from(value)));
    }
}

pub(super) fn cmd_env<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    args: &[String],
    inline_env: &[(String, String)],
    stdin: Option<&str>,
) -> (ExecOutcome, i64) {
    // 1. `env -E <cmd...>` / `env --inherit <cmd...>`: explicitly inherit session vars (+ inline overrides).
    if let Some(first) = args.first().map(String::as_str)
        && (first == "-E" || first == "--inherit")
    {
        if args.len() < 2 {
            host.write_err("usage: env -E <cmd> [args...]\n");
            return (ExecOutcome::Continue, 1);
        }
        let mut merged = state.env.clone();
        for (k, v) in inline_env {
            if let Some((_, existing)) = merged.iter_mut().find(|(ek, _)| ek == k) {
                *existing = v.clone();
            } else {
                merged.push((k.clone(), v.clone()));
            }
        }
        return exec_command_with_env_status(host, state, privilege, &args[1..], &merged, stdin);
    }

    // 2. `env <@cap|alias>`: capability-gated inspection of another domain's launch env.
    if let Some(target) = args.first().map(String::as_str) {
        match host.inspect_domain_env(target) {
            Ok(pairs) => {
                let mut out = String::new();
                if pairs.is_empty() {
                    let _ = writeln!(out, "{DIM_GRAY}{target}: (empty env){RESET}");
                } else {
                    for (k, v) in pairs {
                        let _ = writeln!(out, "{BOLD_CYAN}{k}{RESET}={BOLD_WHITE}{v}{RESET}");
                    }
                }
                host.write_str(&out);
                return (ExecOutcome::Continue, 0);
            }
            Err(e) => {
                host.write_err(&format!(
                    "{BOLD_RED}env:{RESET} cannot inspect '{target}': {} ({e})\n",
                    errno_name(e)
                ));
                return (ExecOutcome::Continue, 1);
            }
        }
    }

    // 3. `env` with no args: print current shell session env.
    let mut out = String::new();
    if state.env.is_empty() {
        let _ = writeln!(
            out,
            "{DIM_GRAY}(session env is empty — use 'KEY=VAL' or 'set KEY=VAL'; pass inline 'KEY=VAL cmd' or 'env -E cmd'){RESET}"
        );
    } else {
        for (k, v) in &state.env {
            let _ = writeln!(out, "{BOLD_CYAN}{k}{RESET}={BOLD_WHITE}{v}{RESET}");
        }
        let _ = writeln!(
            out,
            "{DIM_GRAY}Children do not inherit by default — pass inline 'K=V cmd' or 'env -E cmd'{RESET}"
        );
    }
    host.write_str(&out);
    (ExecOutcome::Continue, 0)
}

pub(super) fn cmd_set<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) -> i64 {
    if args.is_empty() {
        let privilege = host.shell_privilege();
        return cmd_env(host, state, privilege, &[], &[], None).1;
    }
    let (key, value) = if args.len() == 1 {
        let Some((k, v)) = split_env_assign(&args[0]) else {
            host.write_err("usage: set KEY=VAL  (or: set KEY VAL)\n");
            return 1;
        };
        (String::from(k), String::from(v))
    } else {
        let k = &args[0];
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        {
            host.write_err(&format!("{BOLD_RED}set:{RESET} invalid variable name '{k}'\n"));
            return 1;
        }
        (k.clone(), args[1..].join(" "))
    };
    set_session_var(state, &key, &value);
    host.write_str(&format!(
        "{BOLD_CYAN}{key}{RESET}={BOLD_WHITE}{value}{RESET}\n"
    ));
    0
}

pub(super) fn cmd_unset<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    args: &[String],
) -> i64 {
    if args.is_empty() {
        host.write_err("usage: unset KEY [KEY2 ...]\n");
        return 1;
    }
    for key in args {
        let before = state.env.len();
        state.env.retain(|(k, _)| k != key);
        if state.env.len() == before {
            host.write_err(&format!("{YELLOW}unset:{RESET} '{key}' not set\n"));
        }
    }
    0
}
