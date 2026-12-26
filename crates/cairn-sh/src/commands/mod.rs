//! Capability-native shell commands, dispatch, session state, and main REPL loop.

mod env_cmds;
mod fs_cmds;
mod net_cmds;
mod pipeline;
mod store_cmds;
mod sys_cmds;

#[cfg(test)]
mod tests;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::PAGE_SIZE;

use crate::editor::{CompletionContext, EditEvent, LineEditor};
use crate::highlight::{BOLD_CYAN, BOLD_GREEN, BOLD_RED, BOLD_WHITE, DIM_GRAY, RESET, YELLOW};
use crate::{ShellHost, errno_name, iommu_kind_name};

pub use store_cmds::{format_tag_pair, format_tags_inline, parse_tag_token};

/// Complete list of built-in Cairn shell commands (used for syntax highlighting and completion).
pub const KNOWN_COMMANDS: &[&str] = &[
    "help",
    "clear",
    "echo",
    "uptime",
    "date",
    "rand",
    "sysinfo",
    "ps",
    "top",
    "dmesg",
    "logs",
    "sv",
    "caps",
    "trace",
    "tap",
    "lspci",
    "iommu",
    "blk",
    "ls",
    "cat",
    "hexdump",
    "grep",
    "head",
    "tail",
    "wc",
    "use",
    "put",
    "append",
    "tag",
    "seal",
    "rm",
    "snap",
    "rollback",
    "mkdir",
    "write",
    "initrd",
    "programs",
    "apps",
    "spawn",
    "revoke",
    "net",
    "dns",
    "ping",
    "http",
    "describe",
    "edit",
    "alias",
    "unalias",
    "env",
    "set",
    "unset",
    "test",
    "back",
    "shutdown",
    "exit",
];

/// Effective privilege level of an interactive Cairn shell session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ShellPrivilege {
    /// Least-privilege `TrustTier::User` shell (default for standalone `userspace/sh`).
    #[default]
    User,
    /// Trusted Path Admin Console running in the root supervisor (`init`).
    Admin,
}

const TRUSTED_ADMIN_HINT: &str = "requires Trusted Admin Console (press Ctrl+])";

/// Maximum bytes read by `cat` and stream filters (1 MiB).
pub(super) const MAX_CAT_BYTES: usize = 1024 * 1024;

const SHELL_ALIASES_OBJ: &str = "shell.aliases";
const SHELL_HISTORY_OBJ: &str = "shell.history";
const MAX_PERSISTED_HISTORY: usize = 128;

/// Persistent interactive shell session state (active `cairn-store` scope, session env vars, and aliases).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellState {
    /// Active working scope tags set by `use` (auto-applied to `ls` queries and `put` objects).
    pub scope: Vec<(String, String)>,
    /// Session `K=V` environment variables (`set KEY=VAL`, `unset KEY`, `env`).
    /// Never inherited by child domains by default — pass inline `K=V cmd` or `env -E cmd`.
    pub env: Vec<(String, String)>,
    /// Persistent command aliases (`alias name=cmd`, stored in `cairn-store` object `shell.aliases`).
    pub aliases: Vec<(String, String)>,
}

impl ShellState {
    /// Render the active scope as a concise prompt label (e.g. `#config app=httpd`),
    /// or an empty string when no scope is active.
    pub fn scope_label(&self) -> String {
        format_tags_inline(&self.scope)
    }
}

/// Build a live [`CompletionContext`] by querying domains, initrd binaries, `cairn-store`
/// objects/tags, and snapshots from `host`.
pub fn build_completion_context<H: ShellHost>(host: &mut H) -> CompletionContext {
    let domains = host.list_domains();
    let mut aliases: Vec<String> = Vec::with_capacity(domains.len() * 2);
    for d in &domains {
        aliases.push(d.alias.clone());
        aliases.push(format!("@{}", d.cap_id));
    }
    let initrd_bins: Vec<String> = host.list_initrd().into_iter().map(|(n, _)| n).collect();

    let mut store_objects = Vec::new();
    let mut store_tags = Vec::new();
    if let Ok(objs) = host.store_query(&[]) {
        for obj in objs {
            store_objects.push(obj.name);
            for (k, v) in &obj.tags {
                let formatted = format_tag_pair(k, v);
                if !store_tags.contains(&formatted) {
                    store_tags.push(formatted);
                }
            }
        }
    }

    let store_snaps: Vec<String> = host
        .store_snap_list()
        .map(|snaps| snaps.into_iter().map(|s| s.name).collect())
        .unwrap_or_default();

    CompletionContext {
        aliases,
        initrd_bins,
        store_objects,
        store_tags,
        store_snaps,
    }
}

pub(super) fn load_persisted_aliases<H: ShellHost>(host: &mut H, state: &mut ShellState) {
    let Ok(bytes) = host.store_get(SHELL_ALIASES_OBJ) else {
        return;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return;
    };
    state.aliases.clear();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && !k.is_empty()
        {
            set_alias_entry(state, k.trim(), v.trim());
        }
    }
}

fn save_persisted_aliases<H: ShellHost>(host: &mut H, state: &ShellState) {
    let mut body = String::new();
    for (k, v) in &state.aliases {
        let _ = writeln!(body, "{k}={v}");
    }
    let _ = host.store_put(
        SHELL_ALIASES_OBJ,
        &[("tag", "config"), ("tag", "shell")],
        body.as_bytes(),
    );
}

fn load_persisted_history<H: ShellHost>(host: &mut H, editor: &mut LineEditor) {
    let Ok(bytes) = host.store_get(SHELL_HISTORY_OBJ) else {
        return;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            editor.push_history(trimmed);
        }
    }
}

fn save_persisted_history<H: ShellHost>(host: &mut H, editor: &LineEditor) {
    let hist = editor.history();
    let start = hist.len().saturating_sub(MAX_PERSISTED_HISTORY);
    let mut body = String::new();
    for entry in &hist[start..] {
        let _ = writeln!(body, "{entry}");
    }
    let _ = host.store_put(
        SHELL_HISTORY_OBJ,
        &[("tag", "config"), ("tag", "shell")],
        body.as_bytes(),
    );
}

fn set_alias_entry(state: &mut ShellState, name: &str, value: &str) {
    if let Some((_, existing)) = state.aliases.iter_mut().find(|(k, _)| k == name) {
        *existing = String::from(value);
    } else {
        state.aliases.push((String::from(name), String::from(value)));
    }
}

/// Print the Cairn OS welcome banner and run the interactive capability-native REPL forever.
pub fn run_shell<H: ShellHost>(host: &mut H) -> ! {
    let privilege = host.shell_privilege();
    let info = host.sys_info();
    let total_mib = (info.total_frames * PAGE_SIZE as u64) / (1024 * 1024);
    let free_mib = (info.free_frames * PAGE_SIZE as u64) / (1024 * 1024);

    let mut banner = String::new();
    let _ = writeln!(banner);
    let _ = writeln!(
        banner,
        "{BOLD_CYAN}  ╔══════════════════════════════════════════════════════════════╗{RESET}"
    );
    let _ = writeln!(
        banner,
        "{BOLD_CYAN}  ║{RESET}  {BOLD_WHITE}CAIRN OS{RESET}  {DIM_GRAY}— Capability-Native Interactive Shell (cairn-sh){RESET}  {BOLD_CYAN}║{RESET}"
    );
    let _ = writeln!(
        banner,
        "{BOLD_CYAN}  ╚══════════════════════════════════════════════════════════════╝{RESET}"
    );
    let _ = writeln!(
        banner,
        "  {DIM_GRAY}arch:{RESET} {BOLD_WHITE}{}{RESET}  {DIM_GRAY}cpus:{RESET} {}  {DIM_GRAY}ram:{RESET} {}/{} MiB free  {DIM_GRAY}iommu:{RESET} {BOLD_GREEN}{}{RESET}",
        info.arch_name,
        info.online_cpus,
        free_mib,
        total_mib,
        iommu_kind_name(info.iommu_kind)
    );
    if privilege == ShellPrivilege::User {
        let _ = writeln!(
            banner,
            "  {DIM_GRAY}Quick start: '{RESET}help{DIM_GRAY}', '{RESET}ls /{DIM_GRAY}', '{RESET}programs{DIM_GRAY}'. Tab completes; {RESET}Ctrl+]{DIM_GRAY} = Trusted Admin Console.{RESET}\n"
        );
    } else {
        let _ = writeln!(
            banner,
            "  {DIM_GRAY}Quick start: type '{RESET}help{DIM_GRAY}', '{RESET}ps{DIM_GRAY}', '{RESET}top{DIM_GRAY}', '{RESET}caps{DIM_GRAY}', or '{RESET}ls /{DIM_GRAY}'. Tab completes; → accepts hints.{RESET}\n"
        );
    }
    host.write_str(&banner);

    let mut state = ShellState::default();
    let mut editor = LineEditor::new();
    editor.set_admin_mode(privilege == ShellPrivilege::Admin);
    load_persisted_aliases(host, &mut state);
    load_persisted_history(host, &mut editor);
    loop {
        editor.set_scope_label(state.scope_label());
        let ctx = build_completion_context(host);

        match editor.read_line(host, &ctx) {
            EditEvent::Submit(line) => {
                if !line.trim().is_empty() {
                    save_persisted_history(host, &editor);
                }
                if let ExecOutcome::ExitSession(code) =
                    exec_command_internal(host, &mut state, privilege, &line)
                {
                    host.write_str(&format!(
                        "{DIM_GRAY}cairn-sh: session exited (code {code}); supervisor restarting shell...{RESET}\n\n"
                    ));
                    state = ShellState::default();
                    editor = LineEditor::new();
                    editor.set_admin_mode(privilege == ShellPrivilege::Admin);
                    load_persisted_aliases(host, &mut state);
                    load_persisted_history(host, &mut editor);
                }
            }
            EditEvent::Cancel | EditEvent::Continue | EditEvent::Sak => {}
            EditEvent::Eof => {
                host.write_str(&format!(
                    "\n{DIM_GRAY}cairn-sh: session exited (EOF); supervisor restarting shell...{RESET}\n\n"
                ));
                state = ShellState::default();
                editor = LineEditor::new();
                editor.set_admin_mode(privilege == ShellPrivilege::Admin);
                load_persisted_aliases(host, &mut state);
                load_persisted_history(host, &mut editor);
            }
        }
    }
}

/// Run an interactive Trusted Path Admin Console session in the root supervisor (`init`).
///
/// Displays the bold red/yellow `cairn [admin] ▸ ` prompt and returns cleanly to the
/// caller (so `init` can snap back to the least-privilege `User` `sh` domain) on:
/// - `back`
/// - `exit`
/// - `Ctrl+D` ([`EditEvent::Eof`])
/// - `Ctrl+]` ([`EditEvent::Sak`])
pub fn run_admin_session<H: ShellHost>(host: &mut H) {
    let mut banner = String::new();
    let _ = writeln!(banner);
    let _ = writeln!(
        banner,
        "{BOLD_RED}  ╔══════════════════════════════════════════════════════════════╗{RESET}"
    );
    let _ = writeln!(
        banner,
        "{BOLD_RED}  ║{RESET}  {YELLOW}CAIRN OS — Trusted Admin Console{RESET}  {DIM_GRAY}(init / System Tier){RESET}      {BOLD_RED}║{RESET}"
    );
    let _ = writeln!(
        banner,
        "{BOLD_RED}  ╚══════════════════════════════════════════════════════════════╝{RESET}"
    );
    let _ = writeln!(
        banner,
        "  {DIM_GRAY}Trusted Path active: type '{RESET}back{DIM_GRAY}' or press {RESET}Ctrl+]{DIM_GRAY} to return to User sh.{RESET}\n"
    );
    host.write_str(&banner);

    let mut state = ShellState::default();
    let mut editor = LineEditor::new();
    editor.set_admin_mode(true);
    load_persisted_aliases(host, &mut state);
    load_persisted_history(host, &mut editor);

    loop {
        editor.set_scope_label(state.scope_label());
        let ctx = build_completion_context(host);

        match editor.read_line(host, &ctx) {
            EditEvent::Submit(line) => {
                if !line.trim().is_empty() {
                    save_persisted_history(host, &editor);
                }
                match exec_command_internal(host, &mut state, ShellPrivilege::Admin, &line) {
                    ExecOutcome::Continue => {}
                    ExecOutcome::ReturnToUser | ExecOutcome::ExitSession(_) => {
                        host.write_str(&format!(
                            "{DIM_GRAY}cairn: returning to User sh...{RESET}\n"
                        ));
                        return;
                    }
                }
            }
            EditEvent::Cancel | EditEvent::Continue => {}
            EditEvent::Eof | EditEvent::Sak => {
                host.write_str(&format!(
                    "{DIM_GRAY}cairn: returning to User sh...{RESET}\n"
                ));
                return;
            }
        }
    }
}

/// Alias for [`run_admin_session`].
#[inline]
pub fn run_admin_shell<H: ShellHost>(host: &mut H) {
    run_admin_session(host);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExecOutcome {
    Continue,
    ExitSession(u32),
    ReturnToUser,
}

/// Parse and execute a single command line against `host` using a fresh default [`ShellState`].
pub fn exec_command<H: ShellHost>(host: &mut H, line: &str) {
    let mut state = ShellState::default();
    let privilege = host.shell_privilege();
    let _ = exec_command_internal(host, &mut state, privilege, line);
}

/// Parse and execute a single command line against `host` with persistent [`ShellState`].
pub fn exec_command_with_state<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    line: &str,
) {
    let privilege = host.shell_privilege();
    let _ = exec_command_internal(host, state, privilege, line);
}

/// Parse and execute a single command line against `host` under an explicit [`ShellPrivilege`].
pub fn exec_command_with_privilege<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    line: &str,
) {
    let _ = exec_command_internal(host, state, privilege, line);
}

fn try_run_standalone<H: ShellHost>(
    host: &mut H,
    name: &str,
    rest: &[String],
    launch_env: &[(&str, &str)],
) -> bool {
    let arg_refs: Vec<&str> = rest.iter().map(String::as_str).collect();
    match host.exec_program_with_props(name, &arg_refs, launch_env) {
        Ok(Some(0)) => true,
        Ok(Some(code)) => {
            host.write_str(&format!("{YELLOW}{name}:{RESET} exited with code {code}\n"));
            true
        }
        Ok(None) => false,
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}{name}:{RESET} exec failed: {} ({e})\n",
                errno_name(e)
            ));
            true
        }
    }
}

fn expand_aliases(mut args: Vec<String>, state: &ShellState) -> Vec<String> {
    for _ in 0..4 {
        let Some(first) = args.first() else {
            break;
        };
        if let Some((_, replacement)) = state.aliases.iter().find(|(k, _)| k == first) {
            let mut expanded = parse_args(replacement);
            if expanded.is_empty() || expanded[0] == *first {
                break;
            }
            expanded.extend(args.into_iter().skip(1));
            args = expanded;
        } else {
            break;
        }
    }
    args
}

fn exec_command_internal<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    line: &str,
) -> ExecOutcome {
    let (stages, redirect) = pipeline::split_pipeline_and_redirect(line);
    if stages.len() == 1 && redirect.is_none() {
        return exec_stage(host, state, privilege, &stages[0], None);
    }

    let mut piped_in: Option<String> = None;
    let last_idx = stages.len().saturating_sub(1);
    for (idx, stage) in stages.iter().enumerate() {
        let must_capture = idx < last_idx || redirect.is_some();
        if must_capture {
            let mut cap_host = pipeline::CaptureHost::new(host);
            let outcome = exec_stage(&mut cap_host, state, privilege, stage, piped_in.as_deref());
            let captured = cap_host.into_captured();
            match outcome {
                ExecOutcome::Continue => {}
                other => return other,
            }
            piped_in = Some(captured);
        } else {
            return exec_stage(host, state, privilege, stage, piped_in.as_deref());
        }
    }

    if let (Some(redir), Some(data)) = (redirect, piped_in) {
        pipeline::write_redirect_output(host, state, &redir, &data);
    }
    ExecOutcome::Continue
}

fn exec_stage<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    stage: &str,
    stdin: Option<&str>,
) -> ExecOutcome {
    let raw_args = parse_args(stage);
    if raw_args.is_empty() {
        return ExecOutcome::Continue;
    }
    let aliased = expand_aliases(raw_args, state);
    let expanded: Vec<String> = aliased
        .iter()
        .map(|a| env_cmds::expand_session_vars(a, state))
        .collect();

    // Parse leading inline `KEY=VAL` assignments (e.g. `TABSTOP=2 edit notes`).
    // Children do NOT inherit session env by default; inline `K=V` passes only those keys.
    let mut inline_env: Vec<(String, String)> = Vec::new();
    let mut cmd_start = 0usize;
    while cmd_start < expanded.len() {
        if let Some((k, v)) = env_cmds::split_env_assign(&expanded[cmd_start]) {
            if let Some((_, existing)) = inline_env.iter_mut().find(|(ek, _)| ek == k) {
                *existing = String::from(v);
            } else {
                inline_env.push((String::from(k), String::from(v)));
            }
            cmd_start += 1;
        } else {
            break;
        }
    }

    // Bare `KEY=VAL` with no command sets session env vars directly.
    if cmd_start >= expanded.len() {
        for (k, v) in inline_env {
            env_cmds::set_session_var(state, &k, &v);
        }
        return ExecOutcome::Continue;
    }

    exec_command_with_env(
        host,
        state,
        privilege,
        &expanded[cmd_start..],
        &inline_env,
        stdin,
    )
}

fn write_admin_required<H: ShellHost>(host: &mut H, cmd: &str) {
    host.write_str(&format!(
        "{BOLD_RED}{cmd}:{RESET} ERR_PERM — {TRUSTED_ADMIN_HINT}\n"
    ));
}

pub(super) fn exec_command_with_env<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    args: &[String],
    launch_env: &[(String, String)],
    stdin: Option<&str>,
) -> ExecOutcome {
    let Some(cmd) = args.first().map(String::as_str) else {
        return ExecOutcome::Continue;
    };
    let rest = &args[1..];
    let env_refs: Vec<(&str, &str)> = launch_env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    match cmd {
        "help" => cmd_help(host, privilege),
        "clear" => host.write_str("\x1b[2J\x1b[H"),
        "echo" => {
            let mut out = rest.join(" ");
            out.push('\n');
            host.write_str(&out);
        }
        "uptime" => sys_cmds::cmd_uptime(host),
        "date" => net_cmds::cmd_date(host),
        "rand" => sys_cmds::cmd_rand(host, rest),
        "sysinfo" => sys_cmds::cmd_sysinfo(host),
        "ps" => sys_cmds::cmd_ps(host),
        "logs" => sys_cmds::cmd_logs(host, rest),
        "sv" => sys_cmds::cmd_sv(host, rest),
        "caps" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "caps");
            } else {
                sys_cmds::cmd_caps(host, rest);
            }
        }
        "trace" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "trace");
            } else {
                sys_cmds::cmd_trace(host, rest);
            }
        }
        "tap" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "tap");
            } else {
                sys_cmds::cmd_tap(host, rest);
            }
        }
        "iommu" => sys_cmds::cmd_iommu(host),
        "blk" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "blk");
            } else {
                fs_cmds::cmd_blk(host, rest);
            }
        }
        "ls" => store_cmds::cmd_ls(host, state, rest),
        "cat" => fs_cmds::cmd_cat(host, rest),
        "hexdump" => fs_cmds::cmd_hexdump(host, rest),
        "grep" => pipeline::cmd_grep(host, rest, stdin),
        "head" => pipeline::cmd_head(host, rest, stdin),
        "tail" => pipeline::cmd_tail(host, rest, stdin),
        "wc" => pipeline::cmd_wc(host, rest, stdin),
        "use" => store_cmds::cmd_use(host, state, rest),
        "put" => store_cmds::cmd_put(host, state, rest),
        "append" => store_cmds::cmd_append(host, rest),
        "tag" => store_cmds::cmd_tag(host, rest),
        "seal" => store_cmds::cmd_seal(host, rest),
        "rm" => store_cmds::cmd_rm(host, rest),
        "snap" => store_cmds::cmd_snap(host, rest),
        "rollback" => store_cmds::cmd_rollback(host, rest),
        "mkdir" => fs_cmds::cmd_mkdir(host, rest),
        "write" => fs_cmds::cmd_write(host, rest),
        "initrd" => sys_cmds::cmd_initrd(host),
        "programs" | "apps" => sys_cmds::cmd_programs(host),
        "spawn" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "spawn");
            } else {
                sys_cmds::cmd_spawn(host, rest, &env_refs);
            }
        }
        "revoke" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "revoke");
            } else {
                sys_cmds::cmd_revoke(host, rest);
            }
        }
        "net" => net_cmds::cmd_net(host),
        "dns" => net_cmds::cmd_dns(host, rest),
        "ping" => net_cmds::cmd_ping(host, rest),
        "http" => net_cmds::cmd_http(host, rest),
        "describe" => net_cmds::cmd_describe(host, rest),
        "alias" => cmd_alias(host, state, rest),
        "unalias" => cmd_unalias(host, state, rest),
        "env" => return env_cmds::cmd_env(host, state, privilege, rest, launch_env, stdin),
        "set" => env_cmds::cmd_set(host, state, rest),
        "unset" => env_cmds::cmd_unset(host, state, rest),
        "test" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "test");
            } else {
                sys_cmds::cmd_test(host);
            }
        }
        "back" => {
            if privilege == ShellPrivilege::Admin {
                return ExecOutcome::ReturnToUser;
            }
            // Ignored in User shell mode.
        }
        "exit" => {
            let code = rest
                .first()
                .and_then(|s| parse_u64_auto(s).ok())
                .map(|v| v as u32)
                .unwrap_or(0);
            return ExecOutcome::ExitSession(code);
        }
        "shutdown" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "shutdown");
            } else {
                let code = rest
                    .first()
                    .and_then(|s| parse_u64_auto(s).ok())
                    .map(|v| v as u32)
                    .unwrap_or(0);
                host.write_str("cairn: shutting down...\n");
                host.shutdown(code);
            }
        }
        unknown => {
            if !try_run_standalone(host, unknown, rest, &env_refs) {
                let msg = format!(
                    "{BOLD_RED}cairn:{RESET} unknown command '{unknown}' (try 'help' or 'initrd')\n"
                );
                host.write_str(msg.as_str());
            }
        }
    }
    ExecOutcome::Continue
}

// --- Built-in Shell Help & Alias Commands ---

fn cmd_help<H: ShellHost>(host: &mut H, privilege: ShellPrivilege) {
    let mut out = String::new();
    let _ = writeln!(out, "{BOLD_WHITE}Cairn OS Capability-Native Shell Commands{RESET}\n");

    let _ = writeln!(out, "  {BOLD_CYAN}System & Telemetry{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}sysinfo{RESET}                      Architecture, CPUs, RAM, SQPOLL & IOMMU");
    let _ = writeln!(out, "    {BOLD_GREEN}uptime{RESET} / {BOLD_GREEN}date{RESET}                Monotonic uptime or hardware RTC UTC wall-clock");
    let _ = writeln!(out, "    {BOLD_GREEN}rand{RESET} [bytes]                 Read cryptographic entropy from virtio-rng-pci");
    let _ = writeln!(out, "    {BOLD_GREEN}ps{RESET}                           Capability-scoped domain telemetry table");
    let _ = writeln!(out, "    {BOLD_GREEN}top{RESET}                          Live htop-style CPU/Mem/domain viewer (q to exit)");
    let _ = writeln!(out, "    {BOLD_GREEN}dmesg{RESET}                        Dump lock-free kernel log ring (kmsg)");
    let _ = writeln!(out, "    {BOLD_GREEN}logs{RESET} [service] [lines]       Read bounded service logs (default: kmsg, 20)");
    let _ = writeln!(out, "    {BOLD_GREEN}test{RESET}                         Run on-demand integration self-tests\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Capabilities & Live Inspection{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}caps{RESET} [alias|@cap]            Inspect CSpace slots (default: init / @0)");
    let _ = writeln!(out, "    {BOLD_GREEN}trace{RESET} [alias|@cap]           Dump lock-free flight-recorder ring");
    let _ = writeln!(out, "    {BOLD_GREEN}tap{RESET} [group]                  Snapshot live OP_RING_TAP counters & RO slab\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Hardware & DMA Isolation{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}lspci{RESET}                        List PCIe ECAM devices & VirtIO caps");
    let _ = writeln!(out, "    {BOLD_GREEN}iommu{RESET}                        Show active hardware IOMMU isolation status\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Storage (cairn-store & /ext4 Interop){RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}use{RESET} [#label|k=v ...|clear]   Set or clear active tag scope in prompt");
    let _ = writeln!(out, "    {BOLD_GREEN}ls{RESET} [-a|--tags|#tag|k=v|/path] Query store (hides #log unless -a), tags, or /dir");
    let _ = writeln!(out, "    {BOLD_GREEN}cat{RESET} <name|/path>             Print store object or /path file contents");
    let _ = writeln!(out, "    {BOLD_GREEN}put{RESET} <name> <text> [tags...]  Save store object (auto-tags active scope)");
    let _ = writeln!(out, "    {BOLD_GREEN}append{RESET} <name> <text>         Append text to an existing store object");
    let _ = writeln!(out, "    {BOLD_GREEN}tag{RESET} <name> [+...|-...]       Show or edit #label / k=v tags on an object");
    let _ = writeln!(out, "    {BOLD_GREEN}seal{RESET} <name>                  Seal store object immutable");
    let _ = writeln!(out, "    {BOLD_GREEN}rm{RESET} <name|/ext4/...>          Delete store object or /ext4 entry");
    let _ = writeln!(out, "    {BOLD_GREEN}snap{RESET} [ls|<name>]             List or create O(1) CoW store snapshots");
    let _ = writeln!(out, "    {BOLD_GREEN}rollback{RESET} <name>              Roll back store atomically to a snapshot");
    let _ = writeln!(out, "    {BOLD_GREEN}mkdir{RESET} </ext4/...>            Create a directory on RW /ext4 volume");
    let _ = writeln!(out, "    {BOLD_GREEN}write{RESET} </ext4/...> <text>     Write a file on RW /ext4 volume");
    let _ = writeln!(out, "    {BOLD_GREEN}edit{RESET} <name|/ext4/...>        Interactive TUI editor (standalone edit.elf)");
    let _ = writeln!(out, "    {BOLD_GREEN}blk info{RESET}                     Block device capacity, IOMMU & FS summary");
    let _ = writeln!(out, "    {BOLD_GREEN}blk read{RESET} <lba>               Hex+ASCII dump of a 512-byte disk sector");
    let _ = writeln!(out, "    {BOLD_GREEN}hexdump{RESET} <path> [bytes]       Hex+ASCII dump of a file (default: 512B)\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Domains & Lifecycle{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}sv{RESET} [status|manifest]         Show supervision tree or raw boot.tree manifest");
    let _ = writeln!(out, "    {BOLD_GREEN}programs{RESET} (or {BOLD_GREEN}apps{RESET})           List all installed programs (initrd + store #bin) & built-ins");
    let _ = writeln!(out, "    {BOLD_GREEN}initrd{RESET}                       List raw files bundled in initrd.tar");
    let _ = writeln!(out, "    {BOLD_GREEN}spawn{RESET} <elf> [--tier system|user|untrusted] [--quota 4M] [--as <alias>]");
    let _ = writeln!(out, "    {BOLD_GREEN}revoke{RESET} <alias|@cap>          Revoke a local capability (CDT teardown)\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Networking & Services{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}net{RESET}                          VirtIO-net MAC, IPv4, gateway & IOMMU status");
    let _ = writeln!(out, "    {BOLD_GREEN}dns{RESET} <hostname>               Resolve hostname to IPv4 via UDP/53 DNS");
    let _ = writeln!(out, "    {BOLD_GREEN}ping{RESET} [host|ip] [count]       Send ICMP Echo Requests (default: 10.0.2.2, 3)");
    let _ = writeln!(out, "    {BOLD_GREEN}http{RESET} <url|host[:port]> [path] HTTP/1.0 or TLS 1.3 HTTPS GET request");
    let _ = writeln!(out, "    {BOLD_GREEN}describe{RESET} <target>            Query service self-description (SVC_OP_DESCRIBE)\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Shell, Pipes, Env & Keys{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}cmd1 | cmd2{RESET} / {BOLD_GREEN}> out{RESET} / {BOLD_GREEN}>> out{RESET} Pipe stdout or redirect to store object or /ext4/path");
    let _ = writeln!(out, "    {BOLD_GREEN}grep{RESET} / {BOLD_GREEN}head{RESET} / {BOLD_GREEN}tail{RESET} / {BOLD_GREEN}wc{RESET}      Stream filters for piped input or files/objects");
    let _ = writeln!(out, "    {BOLD_GREEN}alias{RESET} [k=v] / {BOLD_GREEN}unalias{RESET} <k>    Manage persistent shell command aliases");
    let _ = writeln!(out, "    {BOLD_GREEN}K=V <cmd>{RESET}                    Pass env var(s) inline to a single launch (no default inheritance)");
    let _ = writeln!(out, "    {BOLD_GREEN}set{RESET} K=V / {BOLD_GREEN}unset{RESET} K / {BOLD_GREEN}env{RESET}      Manage session vars; 'env -E <cmd>' inherits; 'env @cap' inspects (cap-gated)");
    let _ = writeln!(out, "    {BOLD_GREEN}help{RESET}, {BOLD_GREEN}clear{RESET}, {BOLD_GREEN}echo{RESET}, {BOLD_GREEN}exit{RESET} (restart shell session), {BOLD_GREEN}shutdown{RESET} (power off OS)");
    if privilege == ShellPrivilege::Admin {
        let _ = writeln!(
            out,
            "    {BOLD_GREEN}back{RESET}                         Return from Trusted Admin Console to User sh"
        );
    }
    let _ = writeln!(
        out,
        "    {DIM_GRAY}Keys: Tab=complete  →/Ctrl+F=accept hint  ↑/↓=history  Ctrl+R=search  Ctrl+L=clear  Ctrl+]=toggle User sh / Trusted Admin Console{RESET}"
    );
    host.write_str(&out);
}

fn cmd_alias<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) {
    if args.is_empty() {
        if state.aliases.is_empty() {
            host.write_str(&format!(
                "{DIM_GRAY}(no aliases defined — use 'alias name=\"cmd args\"'){RESET}\n"
            ));
            return;
        }
        let mut out = String::new();
        for (k, v) in &state.aliases {
            let _ = writeln!(out, "{BOLD_CYAN}{k}{RESET}={BOLD_WHITE}'{v}'{RESET}");
        }
        host.write_str(&out);
        return;
    }
    if args.len() == 1 {
        if let Some((k, v)) = args[0].split_once('=') {
            if k.is_empty() || v.is_empty() {
                host.write_str("usage: alias [name=cmd | name cmd...]\n");
                return;
            }
            set_alias_entry(state, k, v);
            save_persisted_aliases(host, state);
            host.write_str(&format!("alias {BOLD_CYAN}{k}{RESET}='{v}'\n"));
            return;
        }
        if let Some((_, v)) = state.aliases.iter().find(|(k, _)| k == &args[0]) {
            host.write_str(&format!("{BOLD_CYAN}{}{RESET}='{v}'\n", args[0]));
        } else {
            host.write_str(&format!("{DIM_GRAY}alias: '{}' not found{RESET}\n", args[0]));
        }
        return;
    }
    let name = &args[0];
    let val = args[1..].join(" ");
    set_alias_entry(state, name, &val);
    save_persisted_aliases(host, state);
    host.write_str(&format!("alias {BOLD_CYAN}{name}{RESET}='{val}'\n"));
}

fn cmd_unalias<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) {
    if args.is_empty() {
        host.write_str("usage: unalias <name>...\n");
        return;
    }
    let mut changed = false;
    for name in args {
        let before = state.aliases.len();
        state.aliases.retain(|(k, _)| k != name);
        if state.aliases.len() != before {
            changed = true;
            host.write_str(&format!("unaliased {BOLD_CYAN}{name}{RESET}\n"));
        } else {
            host.write_str(&format!("{DIM_GRAY}unalias: '{name}' not found{RESET}\n"));
        }
    }
    if changed {
        save_persisted_aliases(host, state);
    }
}

// --- Shared Parsing & Formatting Helpers ---

pub(super) fn as_printable_utf8(bytes: &[u8]) -> Option<&str> {
    let s = core::str::from_utf8(bytes).ok()?;
    if s.chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
    {
        Some(s)
    } else {
        None
    }
}

/// Split a shell command line into arguments, respecting single and double quotes.
pub fn parse_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if q == '"' && c == '\\' {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else if c == q {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c.is_ascii_whitespace() {
                    if in_token {
                        args.push(core::mem::take(&mut cur));
                        in_token = false;
                    }
                } else if c == '"' || c == '\'' {
                    quote = Some(c);
                    in_token = true;
                } else {
                    cur.push(c);
                    in_token = true;
                }
            }
        }
    }
    if in_token {
        args.push(cur);
    }
    args
}

/// Parse decimal or `0x`-prefixed hexadecimal unsigned 64-bit integer.
pub(super) fn parse_u64_auto(s: &str) -> Result<u64, &'static str> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| "invalid hex number")
    } else {
        s.parse::<u64>().map_err(|_| "invalid decimal number")
    }
}

/// Parse a human-readable byte size (`512`, `0x2000`, `64K`, `4M`, `1G`, `4MiB`).
pub fn parse_human_size(s: &str) -> Result<u64, &'static str> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty size");
    }
    if s.starts_with("0x") || s.starts_with("0X") {
        return parse_u64_auto(s);
    }

    let bytes = s.as_bytes();
    let mut split = 0;
    while split < bytes.len() && bytes[split].is_ascii_digit() {
        split += 1;
    }
    if split == 0 {
        return Err("missing numeric prefix");
    }

    let num: u64 = s[..split].parse().map_err(|_| "number overflow")?;
    let mult: u64 = match s[split..].to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => return Err("unknown size suffix"),
    };
    num.checked_mul(mult).ok_or("size overflow")
}

/// Format a byte count concisely using binary units (`B`, `K`, `M`, `G`).
pub fn format_human_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    if bytes >= GIB {
        let whole = bytes / GIB;
        let tenths = ((bytes % GIB) * 10) / GIB;
        if tenths == 0 {
            format!("{whole}G")
        } else {
            format!("{whole}.{tenths}G")
        }
    } else if bytes >= MIB {
        let whole = bytes / MIB;
        let tenths = ((bytes % MIB) * 10) / MIB;
        if tenths == 0 {
            format!("{whole}M")
        } else {
            format!("{whole}.{tenths}M")
        }
    } else if bytes >= KIB {
        let whole = bytes / KIB;
        let tenths = ((bytes % KIB) * 10) / KIB;
        if tenths == 0 {
            format!("{whole}K")
        } else {
            format!("{whole}.{tenths}K")
        }
    } else {
        format!("{bytes}B")
    }
}

pub(super) fn format_uptime(ns: u64) -> String {
    let total_ms = ns / 1_000_000;
    let ms = total_ms % 1000;
    let total_s = total_ms / 1000;
    let secs = total_s % 60;
    let mins = (total_s / 60) % 60;
    let hours = total_s / 3600;
    if hours > 0 {
        format!("{hours}h {mins}m {secs}.{ms:03}s")
    } else if mins > 0 {
        format!("{mins}m {secs}.{ms:03}s")
    } else {
        format!("{secs}.{ms:03}s")
    }
}

/// Format a classic 16-byte-per-row hex + ASCII dump into `out`.
pub fn format_hex_dump(data: &[u8], base_offset: u64, out: &mut String) {
    for (row_idx, chunk) in data.chunks(16).enumerate() {
        let off = base_offset.saturating_add((row_idx * 16) as u64);
        let _ = write!(out, "{DIM_GRAY}{off:08x}{RESET}  ");
        for i in 0..16 {
            if i == 8 {
                out.push(' ');
            }
            if let Some(&b) = chunk.get(i) {
                let _ = write!(out, "{b:02x} ");
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" |");
        for &b in chunk {
            if (0x20..=0x7e).contains(&b) {
                out.push(b as char);
            } else {
                out.push('.');
            }
        }
        out.push_str("|\n");
    }
}
