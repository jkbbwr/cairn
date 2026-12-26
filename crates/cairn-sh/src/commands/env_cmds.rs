//! Scoped session environment commands (`env`, `set`, `unset`) and inline `K=V` helpers.

use alloc::format;
use alloc::string::String;
use core::fmt::Write;

use crate::highlight::{BOLD_CYAN, BOLD_RED, BOLD_WHITE, DIM_GRAY, RESET, YELLOW};
use crate::{ShellHost, errno_name};

use super::{ExecOutcome, ShellPrivilege, ShellState, exec_command_with_env};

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

pub(super) fn expand_session_vars(token: &str, state: &ShellState) -> String {
    if !token.contains('$') {
        return String::from(token);
    }
    let bytes = token.as_bytes();
    let mut out = String::with_capacity(token.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
            {
                end += 1;
            }
            if end > start {
                let name = &token[start..end];
                if let Some((_, val)) = state.env.iter().find(|(k, _)| k == name) {
                    out.push_str(val);
                }
                i = end;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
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
) -> ExecOutcome {
    // 1. `env -E <cmd...>` / `env --inherit <cmd...>`: explicitly inherit session vars (+ inline overrides).
    if let Some(first) = args.first().map(String::as_str)
        && (first == "-E" || first == "--inherit")
    {
        if args.len() < 2 {
            host.write_str("usage: env -E <cmd> [args...]\n");
            return ExecOutcome::Continue;
        }
        let mut merged = state.env.clone();
        for (k, v) in inline_env {
            if let Some((_, existing)) = merged.iter_mut().find(|(ek, _)| ek == k) {
                *existing = v.clone();
            } else {
                merged.push((k.clone(), v.clone()));
            }
        }
        return exec_command_with_env(host, state, privilege, &args[1..], &merged, stdin);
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
            }
            Err(e) => {
                host.write_str(&format!(
                    "{BOLD_RED}env:{RESET} cannot inspect '{target}': {} ({e})\n",
                    errno_name(e)
                ));
            }
        }
        return ExecOutcome::Continue;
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
    ExecOutcome::Continue
}

pub(super) fn cmd_set<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) {
    if args.is_empty() {
        let privilege = host.shell_privilege();
        let _ = cmd_env(host, state, privilege, &[], &[], None);
        return;
    }
    let (key, value) = if args.len() == 1 {
        let Some((k, v)) = split_env_assign(&args[0]) else {
            host.write_str("usage: set KEY=VAL  (or: set KEY VAL)\n");
            return;
        };
        (String::from(k), String::from(v))
    } else {
        let k = &args[0];
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        {
            host.write_str(&format!("{BOLD_RED}set:{RESET} invalid variable name '{k}'\n"));
            return;
        }
        (k.clone(), args[1..].join(" "))
    };
    set_session_var(state, &key, &value);
    host.write_str(&format!(
        "{BOLD_CYAN}{key}{RESET}={BOLD_WHITE}{value}{RESET}\n"
    ));
}

pub(super) fn cmd_unset<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) {
    if args.is_empty() {
        host.write_str("usage: unset KEY [KEY2 ...]\n");
        return;
    }
    for key in args {
        let before = state.env.len();
        state.env.retain(|(k, _)| k != key);
        if state.env.len() == before {
            host.write_str(&format!("{YELLOW}unset:{RESET} '{key}' not set\n"));
        }
    }
}
