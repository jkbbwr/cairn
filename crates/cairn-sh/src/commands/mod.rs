//! Capability-native shell commands, dispatch, session state, quoting/chaining/globs,
//! and main REPL loop.

mod env_cmds;
mod fs_cmds;
mod net_cmds;
mod pipeline;
mod store_cmds;
mod svc_cmds;
mod sys_cmds;
mod util_cmds;

#[cfg(test)]
mod tests;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::PAGE_SIZE;

use crate::editor::{CompletionContext, DEFAULT_EDITOR_COLS, EditEvent, LineEditor, MAX_HISTORY};
use crate::highlight::{BOLD_CYAN, BOLD_GREEN, BOLD_RED, BOLD_WHITE, DIM_GRAY, RESET, YELLOW};
use crate::{ShellHost, errno_name, iommu_kind_name};

pub use store_cmds::{format_scope_label, format_tag_pair, format_tags_inline, parse_tag_token};

/// Complete list of built-in Cairn shell commands (used for syntax highlighting and completion).
pub const KNOWN_COMMANDS: &[&str] = &[
    "help",
    "clear",
    "echo",
    "history",
    "cd",
    "pwd",
    "uptime",
    "date",
    "rand",
    "sysinfo",
    "ps",
    "top",
    "dmesg",
    "logs",
    "sv",
    "audit",
    "time",
    "session",
    "dev",
    "crash",
    "caps",
    "trace",
    "tap",
    "lspci",
    "iommu",
    "blk",
    "mounts",
    "mount",
    "umount",
    "ls",
    "cat",
    "cp",
    "mv",
    "stat",
    "find",
    "diff",
    "less",
    "hexdump",
    "grep",
    "head",
    "tail",
    "wc",
    "sort",
    "uniq",
    "cut",
    "tr",
    "tee",
    "scope",
    "which",
    "ref",
    "store",
    "put",
    "append",
    "tag",
    "seal",
    "unseal",
    "rm",
    "snap",
    "rollback",
    "mkdir",
    "write",
    "fs_ls",
    "ext4_rm",
    "initrd",
    "programs",
    "apps",
    "run",
    "vouch",
    "spawn",
    "revoke",
    "jobs",
    "fg",
    "stop",
    "reload",
    "upgrade",
    "kill",
    "stone",
    "net",
    "dns",
    "ping",
    "http",
    "https",
    "describe",
    "edit",
    "alias",
    "unalias",
    "env",
    "set",
    "unset",
    "test",
    "back",
    "reboot",
    "topple",
    "shutdown",
    "exit",
    "inbox",
    "approve",
    "deny",
    "grants",
    "caplist",
    "capset",
    "caprevoke",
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

const SHELL_ALIASES_OBJ: &str = "sh-aliases";
const SHELL_HISTORY_OBJ: &str = "sh-history";
const SHELL_RC_OBJ: &str = "sh-rc";
const MAX_PERSISTED_HISTORY: usize = MAX_HISTORY;

/// Execution state of a tracked shell job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobStatus {
    /// Background domain or command is currently running.
    Running,
    /// Command completed with the given exit status code.
    Done(i64),
    /// Job was terminated via `kill` (capability revocation).
    Killed,
}

/// Background or spawned job tracked in [`ShellState::jobs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellJob {
    pub id: usize,
    pub command: String,
    pub domain_id: Option<u32>,
    pub cap_id: Option<u32>,
    pub status: JobStatus,
}

/// Returns `true` if `cmd` is executed directly as an in-shell built-in command
/// (excluding standalone programs like `stone`, `edit`, `top`, `dmesg`, `lspci` that are
/// listed in [`KNOWN_COMMANDS`] for highlighting/completion but dispatched externally).
pub(super) fn is_shell_builtin(cmd: &str) -> bool {
    matches!(
        cmd,
        "help"
            | "clear"
            | "echo"
            | "history"
            | "cd"
            | "pwd"
            | "uptime"
            | "date"
            | "rand"
            | "sysinfo"
            | "ps"
            | "logs"
            | "sv"
            | "caps"
            | "trace"
            | "tap"
            | "iommu"
            | "blk"
            | "mounts"
            | "mount"
            | "umount"
            | "audit"
            | "time"
            | "session"
            | "dev"
            | "crash"
            | "audio"
            | "ls"
            | "store"
            | "fs_ls"
            | "cat"
            | "cp"
            | "mv"
            | "stat"
            | "find"
            | "diff"
            | "less"
            | "hexdump"
            | "grep"
            | "head"
            | "tail"
            | "wc"
            | "sort"
            | "uniq"
            | "cut"
            | "tr"
            | "tee"
            | "scope"
            | "which"
            | "ref"
            | "put"
            | "append"
            | "tag"
            | "seal"
            | "unseal"
            | "rm"
            | "ext4_rm"
            | "snap"
            | "rollback"
            | "mkdir"
            | "write"
            | "initrd"
            | "programs"
            | "apps"
            | "run"
            | "vouch"
            | "spawn"
            | "revoke"
            | "jobs"
            | "fg"
            | "stop"
            | "reload"
            | "upgrade"
            | "kill"
            | "net"
            | "dns"
            | "ping"
            | "http"
            | "https"
            | "describe"
            | "alias"
            | "unalias"
            | "env"
            | "set"
            | "unset"
            | "test"
            | "back"
            | "exit"
            | "reboot"
            | "topple"
            | "shutdown"
            | "inbox"
            | "approve"
            | "deny"
            | "grants"
            | "caplist"
            | "capset"
            | "caprevoke"
    )
}

/// Persistent interactive shell session state (active `cairn-store` scope, mounted FS cwd,
/// last exit code, session env vars, aliases, command history, and jobs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellState {
    /// Active working scope tags set by `scope` (auto-applied to `ls` queries and `put` objects).
    pub scope: Vec<(String, String)>,
    /// Active working context (empty string = native `store`; e.g. `"/host"` or `"/ext4/sub"` when in a mounted FS).
    pub cwd: String,
    /// Exit status code of the most recently executed command (`$?`).
    pub last_exit_code: i64,
    /// Session `K=V` environment variables (`set KEY=VAL`, `unset KEY`, `env`).
    /// Never inherited by child domains by default — pass inline `K=V cmd` or `env -E cmd`.
    pub env: Vec<(String, String)>,
    /// Persistent command aliases (`alias name=cmd`, stored in `cairn-store` object `sh-aliases`).
    pub aliases: Vec<(String, String)>,
    /// Session command history (oldest first, newest last, capped at [`MAX_HISTORY`]).
    pub history: Vec<String>,
    /// Tracked background jobs created with trailing `&`.
    pub jobs: Vec<ShellJob>,
    /// Next 1-based job ID to assign (`0` is treated as `1` so `Default` works cleanly).
    pub next_job_id: usize,
}

impl ShellState {
    /// Active session tag scope (`key -> val` pairs set by `use`).
    pub fn active_scope(&self) -> &[(String, String)] {
        &self.scope
    }

    /// Mutable reference to the active session tag scope.
    pub fn active_scope_mut(&mut self) -> &mut Vec<(String, String)> {
        &mut self.scope
    }

    /// Render the active scope as a concise prompt badge label (e.g. `space:myproject kind:video`),
    /// or an empty string when no scope is active.
    pub fn scope_label(&self) -> String {
        format_scope_label(&self.scope)
    }

    /// Allocate the next monotonic 1-based job ID.
    pub fn alloc_job_id(&mut self) -> usize {
        let id = self.next_job_id.max(1);
        self.next_job_id = id + 1;
        id
    }

    /// Returns `true` when `NO_COLOR` is set and non-empty in the session environment.
    pub fn no_color(&self) -> bool {
        self.env
            .iter()
            .find(|(k, _)| k == "NO_COLOR")
            .is_some_and(|(_, v)| !v.is_empty())
    }

    /// Optional terminal column width override from the `COLUMNS` session variable.
    pub fn term_cols_override(&self) -> Option<usize> {
        self.env
            .iter()
            .find(|(k, _)| k == "COLUMNS")
            .and_then(|(_, v)| v.parse::<usize>().ok())
            .filter(|&cols| cols >= 10)
    }

    /// Append a command to session history, deduplicating non-adjacent identical entries
    /// and keeping at most [`MAX_HISTORY`] entries.
    pub fn push_history(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        self.history.retain(|h| h != trimmed);
        if self.history.len() >= MAX_HISTORY {
            let excess = self.history.len() + 1 - MAX_HISTORY;
            self.history.drain(..excess);
        }
        self.history.push(trimmed.to_string());
    }

    /// Clear session command history.
    pub fn clear_history(&mut self) {
        self.history.clear();
    }

    /// Load and execute non-empty, non-`#` comment lines from `cairn-store` object
    /// `sh-rc` if it exists. Invoked once at shell startup; returns the number of
    /// lines executed.
    pub fn load_rc<H: ShellHost>(&mut self, host: &mut H) -> usize {
        let Ok(bytes) = host.store_get(SHELL_RC_OBJ) else {
            return 0;
        };
        let Ok(text) = core::str::from_utf8(&bytes) else {
            return 0;
        };
        let privilege = host.shell_privilege();
        let mut executed = 0usize;
        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            executed += 1;
            match exec_command_internal_inner(host, self, privilege, trimmed, false) {
                ExecOutcome::Continue => {}
                ExecOutcome::ExitSession(_) | ExecOutcome::ReturnToUser => break,
            }
        }
        executed
    }
}

/// Collect a bounded list of `/ext4/...` paths via `host.fs_list` for Tab completion.
fn collect_ext4_paths<H: ShellHost>(host: &mut H) -> Vec<String> {
    const MAX_PATHS: usize = 64;
    const MAX_DEPTH: usize = 3;

    let mut out = Vec::new();
    let mut stack: Vec<(String, usize)> = alloc::vec![(String::from("/ext4"), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if out.len() >= MAX_PATHS {
            break;
        }
        let Ok(entries) = host.fs_list(&dir) else {
            continue;
        };
        let base = dir.trim_end_matches('/');
        for e in entries {
            if out.len() >= MAX_PATHS {
                break;
            }
            if e.is_dir {
                let full = format!("{base}/{}/", e.name);
                if !out.contains(&full) {
                    out.push(full);
                }
                if depth + 1 < MAX_DEPTH {
                    stack.push((format!("{base}/{}", e.name), depth + 1));
                }
            } else {
                let full = format!("{base}/{}", e.name);
                if !out.contains(&full) {
                    out.push(full);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Build a live [`CompletionContext`] by querying domains, initrd binaries, `cairn-store`
/// objects/tags, snapshots, and `/ext4` entries from `host`.
pub fn build_completion_context<H: ShellHost>(host: &mut H) -> CompletionContext {
    build_completion_context_with_state(host, &ShellState::default())
}

/// Build a live [`CompletionContext`] incorporating [`ShellState`] aliases, `$VAR` env names,
/// active job IDs, and `/ext4` paths alongside live host queries.
pub fn build_completion_context_with_state<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
) -> CompletionContext {
    let mut ctx = build_prompt_completion_context(host, state);
    ctx.ext4_paths = collect_ext4_paths(host);
    ctx
}

/// Lightweight per-prompt [`CompletionContext`] builder that avoids recursively scanning `/ext4`
/// on every prompt tick (`/ext4` and relative paths are resolved lazily on `<Tab>` press).
pub fn build_prompt_completion_context<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
) -> CompletionContext {
    let domains = if host.shell_privilege() == ShellPrivilege::Admin {
        host.list_domains()
    } else {
        Vec::new()
    };
    let mut aliases: Vec<String> = Vec::with_capacity(domains.len() * 2);
    for d in &domains {
        aliases.push(d.alias.clone());
        aliases.push(format!("@{}", d.cap_id));
    }
    let mut initrd_bins: Vec<String> = host.list_initrd().into_iter().map(|(n, _)| n).collect();

    let mut store_objects = Vec::new();
    let mut store_tags = Vec::new();
    if let Ok(objs) = host.store_query(&[]) {
        for obj in objs {
            let is_bin = obj.tags.iter().any(|(k, v)| k == "kind" && v == "bin");
            if is_bin && !initrd_bins.contains(&obj.name) {
                initrd_bins.push(obj.name.clone());
            }
            store_objects.push(obj.name);
            for (k, v) in &obj.tags {
                let formatted = format_tag_pair(k, v);
                if !store_tags.contains(&formatted) {
                    store_tags.push(formatted);
                }
            }
        }
    }

    let mut mount_paths: Vec<String> = Vec::new();
    if let Ok(mount_table) = host.fs_list_mounts() {
        for line in mount_table.lines() {
            if let Some(tok) = line.split_whitespace().next()
                && tok.starts_with('/')
                && !mount_paths.iter().any(|m| m == tok)
            {
                mount_paths.push(tok.to_string());
            }
        }
    }

    let store_snaps: Vec<String> = host
        .store_snap_list()
        .map(|snaps| snaps.into_iter().map(|s| s.name).collect())
        .unwrap_or_default();

    let shell_aliases: Vec<String> = state.aliases.iter().map(|(k, _)| k.clone()).collect();
    let env_vars: Vec<String> = state.env.iter().map(|(k, _)| k.clone()).collect();
    let job_ids: Vec<String> = state.jobs.iter().map(|j| format!("%{}", j.id)).collect();

    CompletionContext {
        aliases,
        initrd_bins,
        store_objects,
        store_tags,
        store_snaps,
        shell_aliases,
        env_vars,
        ext4_paths: Vec::new(),
        mount_paths,
        job_ids,
        cwd: state.cwd.clone(),
        no_color: state.no_color(),
    }
}

pub(super) fn load_persisted_aliases<H: ShellHost>(host: &mut H, state: &mut ShellState) {
    let Ok(bytes) = host.store_get(SHELL_ALIASES_OBJ) else {
        return;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let k = k.trim();
            if !k.is_empty() && !state.aliases.iter().any(|(ek, _)| ek == k) {
                set_alias_entry(state, k, v.trim());
            }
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

fn load_persisted_history<H: ShellHost>(
    host: &mut H,
    editor: &mut LineEditor,
    state: &mut ShellState,
) {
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
            state.push_history(trimmed);
        }
    }
}

pub(super) fn save_persisted_history_entries<H: ShellHost>(host: &mut H, hist: &[String]) {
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

fn sync_editor_from_state<H: ShellHost>(
    host: &mut H,
    editor: &mut LineEditor,
    state: &ShellState,
) {
    editor.set_scope_label(state.scope_label());
    editor.set_cwd_label(state.cwd.clone());
    editor.set_last_exit_code(state.last_exit_code);
    editor.set_no_color(state.no_color());
    let cols = state
        .term_cols_override()
        .or_else(|| host.terminal_cols().filter(|&c| c > 0))
        .unwrap_or(DEFAULT_EDITOR_COLS);
    editor.set_term_cols(cols);
}

/// Print the Cairn OS welcome banner, load `sh-rc`, and run the interactive REPL forever.
pub fn run_shell<H: ShellHost>(host: &mut H) -> ! {
    let mut state = ShellState::default();
    load_persisted_aliases(host, &mut state);
    state.load_rc(host);
    run_shell_with_state(host, state)
}

/// Print the Cairn OS welcome banner and run the interactive REPL using a pre-initialized
/// [`ShellState`] (e.g. after the caller invoked [`ShellState::load_rc`]).
pub fn run_shell_with_state<H: ShellHost>(host: &mut H, mut state: ShellState) -> ! {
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
    if let Ok(inbox_txt) = host.sak_inbox_list()
        && !inbox_txt.contains("0 pending")
    {
        host.write_str(YELLOW);
        host.write_str(&inbox_txt);
        host.write_str(RESET);
        host.write_str("\n");
    }

    let mut editor = LineEditor::new();
    editor.set_admin_mode(privilege == ShellPrivilege::Admin);
    load_persisted_aliases(host, &mut state);
    load_persisted_history(host, &mut editor, &mut state);

    loop {
        sync_editor_from_state(host, &mut editor, &state);
        let ctx = build_prompt_completion_context(host, &state);

        match editor.read_line(host, &ctx) {
            EditEvent::Submit(line) => {
                let outcome = exec_command_internal(host, &mut state, privilege, &line);
                if state.history.is_empty() && !editor.history().is_empty() {
                    // `history -c` cleared session history; mirror in editor.
                    editor.clear_history();
                } else if !line.trim().is_empty() {
                    save_persisted_history_entries(host, &state.history);
                }
                if let ExecOutcome::ExitSession(code) = outcome {
                    host.write_str(&format!(
                        "{DIM_GRAY}cairn-sh: session exited (code {code}); supervisor restarting shell...{RESET}\n\n"
                    ));
                    state = ShellState::default();
                    editor = LineEditor::new();
                    editor.set_admin_mode(privilege == ShellPrivilege::Admin);
                    load_persisted_aliases(host, &mut state);
                    state.load_rc(host);
                    load_persisted_history(host, &mut editor, &mut state);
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
                state.load_rc(host);
                load_persisted_history(host, &mut editor, &mut state);
            }
        }
    }
}

/// Run one interactive shell session with `state`, returning the exit code on `exit` or EOF
/// (used by PTY-backed GUI terminal sessions so `exit`/`Ctrl+D` closes the window cleanly).
pub fn run_shell_once_with_state<H: ShellHost>(host: &mut H, mut state: ShellState) -> i32 {
    let privilege = host.shell_privilege();
    let si = host.sys_info();
    let total_mib = (si.total_frames * 4096) / (1024 * 1024);
    let free_mib = (si.free_frames * 4096) / (1024 * 1024);
    let iommu = iommu_kind_name(si.iommu_kind);

    let mut banner = String::new();
    let _ = writeln!(banner);
    let _ = writeln!(
        banner,
        "{BOLD_CYAN}  Cairn OS Interactive Shell{RESET}  {DIM_GRAY}({} | {} CPU | {}/{} MiB | {}){RESET}",
        si.arch_name, si.online_cpus, free_mib, total_mib, iommu
    );
    let _ = writeln!(
        banner,
        "  {DIM_GRAY}Type '{RESET}help{DIM_GRAY}' for commands, '{RESET}describe{DIM_GRAY}' for protocols/caps, '{RESET}scope{DIM_GRAY}' for store context, {RESET}Ctrl+]{DIM_GRAY} for SAK.{RESET}\n"
    );
    host.write_str(&banner);
    if let Ok(inbox_txt) = host.sak_inbox_list()
        && !inbox_txt.contains("0 pending")
    {
        host.write_str(YELLOW);
        host.write_str(&inbox_txt);
        host.write_str(RESET);
        host.write_str("\n");
    }

    let mut editor = LineEditor::new();
    editor.set_admin_mode(privilege == ShellPrivilege::Admin);
    load_persisted_aliases(host, &mut state);
    load_persisted_history(host, &mut editor, &mut state);

    loop {
        sync_editor_from_state(host, &mut editor, &state);
        let ctx = build_prompt_completion_context(host, &state);

        match editor.read_line(host, &ctx) {
            EditEvent::Submit(line) => {
                let outcome = exec_command_internal(host, &mut state, privilege, &line);
                if state.history.is_empty() && !editor.history().is_empty() {
                    editor.clear_history();
                } else if !line.trim().is_empty() {
                    save_persisted_history_entries(host, &state.history);
                }
                if let ExecOutcome::ExitSession(code) = outcome {
                    return code as i32;
                }
            }
            EditEvent::Cancel | EditEvent::Continue | EditEvent::Sak => {}
            EditEvent::Eof => return 0,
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
    if let Ok(inbox_txt) = host.sak_inbox_list()
        && !inbox_txt.contains("0 pending")
    {
        host.write_str(YELLOW);
        host.write_str(&inbox_txt);
        host.write_str(RESET);
        host.write_str("\n");
    }

    let mut state = ShellState::default();
    let mut editor = LineEditor::new();
    editor.set_admin_mode(true);
    // Deliberately do not load or persist user-writable `sh-rc`, `sh-aliases`, or
    // `sh-history` in the Trusted Admin Console so unprivileged User domains cannot
    // inject Admin commands/aliases or read Admin command history via `cairn-store`.

    loop {
        sync_editor_from_state(host, &mut editor, &state);
        let ctx = build_prompt_completion_context(host, &state);

        match editor.read_line(host, &ctx) {
            EditEvent::Submit(line) => {
                let outcome = exec_command_internal(host, &mut state, ShellPrivilege::Admin, &line);
                if state.history.is_empty() && !editor.history().is_empty() {
                    editor.clear_history();
                }
                match outcome {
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

// --- Command Chaining (`;`, `&&`, `||`) & Background (`&`) Parsing ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ChainOp {
    Always,
    And,
    Or,
}

/// Split a shell command line on unquoted `;`, `&&`, and `||` control operators.
pub(super) fn split_command_list(line: &str) -> Vec<(String, ChainOp)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut next_op = ChainOp::Always;

    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if escape {
            let ch = line[i..].chars().next().unwrap();
            cur.push(ch);
            i += ch.len_utf8();
            escape = false;
            continue;
        }
        if b == b'\\' && !in_single {
            cur.push('\\');
            escape = true;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            cur.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            cur.push('"');
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if b == b';' {
                out.push((core::mem::take(&mut cur), next_op));
                next_op = ChainOp::Always;
                i += 1;
                continue;
            }
            if b == b'&' && bytes.get(i + 1) == Some(&b'&') {
                out.push((core::mem::take(&mut cur), next_op));
                next_op = ChainOp::And;
                i += 2;
                continue;
            }
            if b == b'|' && bytes.get(i + 1) == Some(&b'|') {
                out.push((core::mem::take(&mut cur), next_op));
                next_op = ChainOp::Or;
                i += 2;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap();
        cur.push(ch);
        i += ch.len_utf8();
    }
    out.push((cur, next_op));
    out
}

/// Detect and strip an unquoted trailing `&` background marker on a command line.
///
/// Returns `(stripped_command, is_background)`. Does not strip `&` inside quotes,
/// escaped `\&`, `2>&1`, or `&&`.
pub(super) fn strip_background_ampersand(line: &str) -> (&str, bool) {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut esc = false;
    let mut last_unquoted_non_ws: Option<usize> = None;

    for (i, &b) in bytes.iter().enumerate() {
        if esc {
            esc = false;
            if !b.is_ascii_whitespace() {
                last_unquoted_non_ws = None;
            }
            continue;
        }
        if b == b'\\' && !in_single {
            esc = true;
            last_unquoted_non_ws = None;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            last_unquoted_non_ws = None;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            last_unquoted_non_ws = None;
            continue;
        }
        if !in_single && !in_double && !b.is_ascii_whitespace() {
            last_unquoted_non_ws = Some(i);
        }
    }

    if let Some(idx) = last_unquoted_non_ws
        && bytes[idx] == b'&'
        && (idx == 0 || (bytes[idx - 1] != b'&' && bytes[idx - 1] != b'>'))
    {
        return (line[..idx].trim_end(), true);
    }
    (line, false)
}

// --- Quote-Preserving Tokenization, Alias, Variable, and Glob Expansion ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuoteKind {
    Unquoted,
    Single,
    Double,
}

#[derive(Clone, Debug)]
struct TokenPart {
    text: String,
    quote: QuoteKind,
}

#[derive(Clone, Debug)]
struct RawToken {
    parts: Vec<TokenPart>,
}

impl RawToken {
    fn is_pure_unquoted(&self) -> bool {
        self.parts.iter().all(|p| p.quote == QuoteKind::Unquoted)
    }

    fn raw_text(&self) -> String {
        let mut s = String::new();
        for p in &self.parts {
            s.push_str(&p.text);
        }
        s
    }

    /// Expand variables in `Unquoted` and `Double` parts ONLY (`Single` stays literal).
    /// Returns `(expanded_text, has_unquoted_glob)`.
    fn expand_vars(&self, state: &ShellState) -> (String, bool) {
        let mut out = String::new();
        let mut has_unquoted_glob = false;
        for part in &self.parts {
            match part.quote {
                QuoteKind::Single => {
                    out.push_str(&part.text);
                }
                QuoteKind::Double => {
                    out.push_str(&env_cmds::expand_session_vars(&part.text, state));
                }
                QuoteKind::Unquoted => {
                    let expanded = env_cmds::expand_session_vars(&part.text, state);
                    if expanded.contains('*') || expanded.contains('?') {
                        has_unquoted_glob = true;
                    }
                    out.push_str(&expanded);
                }
            }
        }
        (out, has_unquoted_glob)
    }
}

fn push_part(parts: &mut Vec<TokenPart>, quote: QuoteKind, ch: char) {
    if let Some(last) = parts.last_mut()
        && last.quote == quote
    {
        last.text.push(ch);
        return;
    }
    let mut text = String::new();
    text.push(ch);
    parts.push(TokenPart { text, quote });
}

fn tokenize_raw(line: &str) -> Vec<RawToken> {
    let mut tokens = Vec::new();
    let mut cur: Vec<TokenPart> = Vec::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    push_part(&mut cur, QuoteKind::Single, c);
                }
            }
            Some('"') => {
                if c == '\\' {
                    if let Some(&next) = chars.peek() {
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            chars.next();
                            push_part(&mut cur, QuoteKind::Single, next);
                        } else {
                            push_part(&mut cur, QuoteKind::Double, '\\');
                        }
                    } else {
                        push_part(&mut cur, QuoteKind::Double, '\\');
                    }
                } else if c == '"' {
                    quote = None;
                } else {
                    push_part(&mut cur, QuoteKind::Double, c);
                }
            }
            Some(_) => unreachable!(),
            None => {
                if c.is_ascii_whitespace() {
                    if in_token {
                        tokens.push(RawToken {
                            parts: core::mem::take(&mut cur),
                        });
                        in_token = false;
                    }
                } else if c == '\'' || c == '"' {
                    quote = Some(c);
                    in_token = true;
                } else if c == '\\' {
                    in_token = true;
                    if let Some(next) = chars.next() {
                        push_part(&mut cur, QuoteKind::Single, next);
                    }
                } else {
                    push_part(&mut cur, QuoteKind::Unquoted, c);
                    in_token = true;
                }
            }
        }
    }
    if in_token {
        tokens.push(RawToken { parts: cur });
    }
    tokens
}

fn expand_aliases_raw(mut tokens: Vec<RawToken>, state: &ShellState) -> Vec<RawToken> {
    for _ in 0..4 {
        let Some(first) = tokens.first() else {
            break;
        };
        if !first.is_pure_unquoted() {
            break;
        }
        let first_name = first.raw_text();
        if let Some((_, replacement)) = state.aliases.iter().find(|(k, _)| k == &first_name) {
            let mut expanded = tokenize_raw(replacement);
            if expanded.is_empty()
                || (expanded[0].is_pure_unquoted() && expanded[0].raw_text() == first_name)
            {
                break;
            }
            expanded.extend(tokens.into_iter().skip(1));
            tokens = expanded;
        } else {
            break;
        }
    }
    tokens
}

fn expand_stage_args<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    stage: &str,
) -> Vec<String> {
    let raw = tokenize_raw(stage);
    if raw.is_empty() {
        return Vec::new();
    }
    let aliased = expand_aliases_raw(raw, state);
    let mut out = Vec::with_capacity(aliased.len());

    // Skip glob expansion for command position (idx 0) and leading inline `K=V` assignments.
    let mut saw_cmd = false;
    for tok in aliased {
        let (text, has_glob) = tok.expand_vars(state);
        if !saw_cmd {
            if env_cmds::split_env_assign(&text).is_none() {
                saw_cmd = true;
            }
            out.push(text);
            continue;
        }
        if has_glob {
            let matches = util_cmds::expand_glob(host, state, &text);
            if !matches.is_empty() {
                out.extend(matches);
                continue;
            }
        }
        out.push(text);
    }
    out
}

fn build_child_launch_env(
    state: &ShellState,
    explicit_env: &[(String, String)],
) -> Vec<(String, String)> {
    let mut merged = explicit_env.to_vec();
    if !merged.iter().any(|(k, _)| k == "CAIRN_CWD") {
        let cwd_val = if state.cwd.is_empty() {
            String::from("store")
        } else {
            state.cwd.clone()
        };
        merged.push((String::from("CAIRN_CWD"), cwd_val));
    }
    if !state.scope.is_empty() && !merged.iter().any(|(k, _)| k == "CAIRN_SCOPE") {
        merged.push((
            String::from("CAIRN_SCOPE"),
            store_cmds::format_scope_env(&state.scope),
        ));
    }
    merged
}

const RUN_USAGE: &str = "\
usage: run [--untrusted] [--ro] [--no-net] <program> [args...]

Execute a Cairn binary, GUI app, or foreign Linux ELF with strictly attenuating sandbox flags:
  --untrusted   Force TrustTier::Untrusted (purple [UNTRUSTED] badge; strips system caps)
  --ro          Attenuate filesystem to read-only (strips FS_WRITE & STORE_WRITE)
  --no-net      Strip ProcCaps::NET (denies all network sockets and DNS queries)
  -h, --help    Show this help message
";

enum ParsedRun<'a> {
    Help,
    Err(String),
    Exec {
        prog: &'a str,
        args: Vec<&'a str>,
        untrusted: bool,
        ro: bool,
        no_net: bool,
    },
}

fn parse_run_args(rest: &[String]) -> ParsedRun<'_> {
    let mut untrusted = false;
    let mut ro = false;
    let mut no_net = false;
    let mut idx = 0usize;
    while idx < rest.len() {
        match rest[idx].as_str() {
            "--untrusted" => {
                untrusted = true;
                idx += 1;
            }
            "--ro" => {
                ro = true;
                idx += 1;
            }
            "--no-net" => {
                no_net = true;
                idx += 1;
            }
            "--help" | "-h" => return ParsedRun::Help,
            "--" => {
                idx += 1;
                break;
            }
            flag if flag.starts_with('-') => {
                return ParsedRun::Err(format!(
                    "{BOLD_RED}run:{RESET} unknown flag '{flag}'\n{RUN_USAGE}"
                ));
            }
            _ => break,
        }
    }
    if idx >= rest.len() {
        return ParsedRun::Err(format!(
            "{BOLD_RED}run:{RESET} missing <program>\n{RUN_USAGE}"
        ));
    }
    let prog = rest[idx].as_str();
    let args = rest[idx + 1..].iter().map(String::as_str).collect();
    ParsedRun::Exec {
        prog,
        args,
        untrusted,
        ro,
        no_net,
    }
}

fn apply_run_sandbox_props(
    env: &mut Vec<(String, String)>,
    untrusted: bool,
    ro: bool,
    no_net: bool,
) {
    let mut set_prop = |key: &str, val: &str| {
        if let Some((_, existing)) = env.iter_mut().find(|(k, _)| k == key) {
            *existing = String::from(val);
        } else {
            env.push((String::from(key), String::from(val)));
        }
    };
    if untrusted {
        set_prop("LAUNCH_TIER", "untrusted");
    }
    if ro {
        set_prop("LAUNCH_FS_RO", "1");
    }
    if no_net {
        set_prop("LAUNCH_NO_NET", "1");
    }
}

fn cmd_run<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    rest: &[String],
    launch_env: &[(String, String)],
) -> i64 {
    let (prog, prog_args, untrusted, ro, no_net) = match parse_run_args(rest) {
        ParsedRun::Help => {
            host.write_str(RUN_USAGE);
            return 0;
        }
        ParsedRun::Err(msg) => {
            host.write_err(&msg);
            return 1;
        }
        ParsedRun::Exec {
            prog,
            args,
            untrusted,
            ro,
            no_net,
        } => (prog, args, untrusted, ro, no_net),
    };

    let mut effective_env = build_child_launch_env(state, launch_env);
    apply_run_sandbox_props(&mut effective_env, untrusted, ro, no_net);
    let env_refs: Vec<(&str, &str)> = effective_env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    match host.exec_program_with_props(prog, &prog_args, &env_refs) {
        Ok(Some(0)) => 0,
        Ok(Some(code)) => {
            host.write_err(&format!("{YELLOW}{prog}:{RESET} exited with code {code}\n"));
            code
        }
        Ok(None) => {
            host.write_err(&format!(
                "{BOLD_RED}run:{RESET} program '{prog}' not found (try 'programs' or 'initrd')\n"
            ));
            127
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}run:{RESET} exec '{prog}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

const VOUCH_USAGE: &str = "\
usage: vouch [--once | --this-run] [--cap <caps>] <program> [args...]

Request ephemeral SAK capability approval for a program and run it once approved.
  --once          Single-use grant for this invocation (default)
  --this-run      Session-scoped ephemeral grant
  --cap <caps>    Request additional capabilities (e.g. net,fs:w,store:w,sys)
  --              End of vouch options

Example: vouch shutdown
         vouch top
         vouch --cap net,fs:w my-tool /ext4/out.txt
";

const VOUCH_SCOPE_ONCE: u8 = 1;
const VOUCH_SCOPE_THIS_RUN: u8 = 2;
const VOUCH_STATE_PENDING: u8 = 0;
const VOUCH_STATE_APPROVED: u8 = 1;

fn cmd_vouch<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    privilege: ShellPrivilege,
    rest: &[String],
    launch_env: &[(String, String)],
) -> i64 {
    let mut scope: u8 = VOUCH_SCOPE_ONCE;
    let mut extra_caps = String::new();
    let mut idx = 0usize;

    while idx < rest.len() {
        match rest[idx].as_str() {
            "-h" | "--help" => {
                host.write_str(VOUCH_USAGE);
                return 0;
            }
            "--once" => {
                scope = VOUCH_SCOPE_ONCE;
                idx += 1;
            }
            "--this-run" | "--session" => {
                scope = VOUCH_SCOPE_THIS_RUN;
                idx += 1;
            }
            "--cap" | "--caps" => {
                let Some(val) = rest.get(idx + 1) else {
                    host.write_err("vouch: --cap requires a capability list (e.g. net,fs:w,sys)\n");
                    return 1;
                };
                if !extra_caps.is_empty() {
                    extra_caps.push(',');
                }
                extra_caps.push_str(val);
                idx += 2;
            }
            "--" => {
                idx += 1;
                break;
            }
            s if s.starts_with('-') => {
                host.write_err(&format!(
                    "{BOLD_RED}vouch:{RESET} unknown option '{s}'\n{VOUCH_USAGE}"
                ));
                return 1;
            }
            _ => break,
        }
    }

    let Some(prog) = rest.get(idx).map(String::as_str) else {
        host.write_err(&format!("{BOLD_RED}vouch:{RESET} missing <program>\n{VOUCH_USAGE}"));
        return 1;
    };
    let prog_args: Vec<&str> = rest[idx + 1..].iter().map(String::as_str).collect();

    // Admin console already holds full SAK privilege: execute directly.
    if privilege == ShellPrivilege::Admin {
        let effective_env = build_child_launch_env(state, launch_env);
        let env_refs: Vec<(&str, &str)> = effective_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        return match host.exec_program_with_props(prog, &prog_args, &env_refs) {
            Ok(Some(code)) => code,
            Ok(None) => {
                host.write_err(&format!(
                    "{BOLD_RED}vouch:{RESET} program '{prog}' not found (try 'programs' or 'initrd')\n"
                ));
                127
            }
            Err(e) => {
                host.write_err(&format!(
                    "{BOLD_RED}vouch:{RESET} exec '{prog}' failed: {} ({e})\n",
                    errno_name(e)
                ));
                1
            }
        };
    }

    let (req_id, init_state, missing_caps) =
        match host.vouch_request(prog, &prog_args, scope, &extra_caps) {
            Ok(v) => v,
            Err(e) if e == cairn_abi::errno::ERR_INVAL => {
                host.write_err(&format!(
                    "{BOLD_RED}vouch:{RESET} program '{prog}' not found (try 'programs' or 'initrd')\n"
                ));
                return 127;
            }
            Err(e) if e == cairn_abi::errno::ERR_AGAIN => {
                host.write_err(&format!(
                    "{BOLD_RED}vouch:{RESET} temporarily throttled after a recent SAK denial (retry in a few seconds)\n"
                ));
                return 1;
            }
            Err(e) if e == cairn_abi::errno::ERR_BUSY => {
                host.write_err(&format!(
                    "{BOLD_RED}vouch:{RESET} a SAK request is already pending for this console\n"
                ));
                return 1;
            }
            Err(e) => {
                host.write_err(&format!(
                    "{BOLD_RED}vouch:{RESET} request failed: {} ({e})\n",
                    errno_name(e)
                ));
                return 1;
            }
        };

    let mut effective_env = build_child_launch_env(state, launch_env);
    if req_id > 0 {
        let mut cur_state = init_state;
        if cur_state == VOUCH_STATE_PENDING {
            host.write_str(&format!(
                "{BOLD_CYAN}vouch:{RESET} requesting [{YELLOW}{missing_caps}{RESET}] for '{prog}' (SAK #{req_id})\n  approve via [SAK] / {BOLD_CYAN}sak-ui{RESET}, or Ctrl+] -> {BOLD_GREEN}approve {req_id}{RESET}  (Ctrl+C to cancel)\n"
            ));
            loop {
                while let Some(b) = host.read_byte() {
                    if b == 0x03 {
                        host.vouch_cancel(req_id);
                        host.write_str("^C\nvouch: cancelled\n");
                        return 130;
                    }
                }
                match host.vouch_poll(req_id) {
                    Ok((st, _)) => {
                        cur_state = st;
                        if st != VOUCH_STATE_PENDING {
                            break;
                        }
                    }
                    Err(e) => {
                        host.write_err(&format!(
                            "{BOLD_RED}vouch:{RESET} poll failed: {} ({e})\n",
                            errno_name(e)
                        ));
                        return 1;
                    }
                }
                host.wait_for_input_or_timeout(50);
            }
        }
        if cur_state != VOUCH_STATE_APPROVED {
            host.write_err(&format!(
                "{BOLD_RED}vouch:{RESET} request #{req_id} denied by SAK\n"
            ));
            return 1;
        }
        host.write_str(&format!(
            "{BOLD_GREEN}vouch:{RESET} approved #{req_id} — running '{prog}'\n"
        ));
        effective_env.push((String::from("LAUNCH_VOUCH_REQ"), format!("{req_id}")));
    }

    let env_refs: Vec<(&str, &str)> = effective_env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    match host.exec_program_with_props(prog, &prog_args, &env_refs) {
        Ok(Some(0)) => 0,
        Ok(Some(126)) => 126,
        Ok(Some(code)) => {
            host.write_err(&format!("{YELLOW}{prog}:{RESET} exited with code {code}\n"));
            code
        }
        Ok(None) => {
            host.write_err(&format!(
                "{BOLD_RED}vouch:{RESET} program '{prog}' not found\n"
            ));
            127
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}vouch:{RESET} exec '{prog}' failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

fn try_run_standalone<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    name: &str,
    rest: &[String],
    launch_env: &[(String, String)],
) -> Option<i64> {
    let arg_refs: Vec<&str> = rest.iter().map(String::as_str).collect();
    let effective_env = build_child_launch_env(state, launch_env);
    let env_refs: Vec<(&str, &str)> = effective_env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    match host.exec_program_with_props(name, &arg_refs, &env_refs) {
        Ok(Some(0)) => Some(0),
        Ok(Some(126)) => Some(126),
        Ok(Some(code)) => {
            host.write_err(&format!("{YELLOW}{name}:{RESET} exited with code {code}\n"));
            Some(code)
        }
        Ok(None) => None,
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}{name}:{RESET} exec failed: {} ({e})\n",
                errno_name(e)
            ));
            Some(1)
        }
    }
}

fn exec_command_internal<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    line: &str,
) -> ExecOutcome {
    exec_command_internal_inner(host, state, privilege, line, true)
}

fn exec_command_internal_inner<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    line: &str,
    record_history: bool,
) -> ExecOutcome {
    let trimmed_full = line.trim();
    if trimmed_full.is_empty() {
        return ExecOutcome::Continue;
    }
    if record_history {
        state.push_history(trimmed_full);
    }

    let segments = split_command_list(trimmed_full);
    for (raw_seg, op) in segments {
        let should_run = match op {
            ChainOp::Always => true,
            ChainOp::And => state.last_exit_code == 0,
            ChainOp::Or => state.last_exit_code != 0,
        };
        if !should_run {
            continue;
        }

        let (cmd_line, is_bg) = strip_background_ampersand(&raw_seg);
        let trimmed = cmd_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (outcome, code) = if is_bg {
            exec_background(host, state, privilege, trimmed)
        } else {
            exec_foreground(host, state, privilege, trimmed)
        };
        state.last_exit_code = code;

        match outcome {
            ExecOutcome::Continue => {}
            other => return other,
        }
    }
    ExecOutcome::Continue
}

fn exec_background<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    cmd_line: &str,
) -> (ExecOutcome, i64) {
    let stages = pipeline::split_pipeline_stages(cmd_line);
    if stages.len() == 1 {
        let (cleaned, redir) = pipeline::extract_stage_redirects(&stages[0], state);
        if redir.is_empty() {
            let expanded = expand_stage_args(host, state, &cleaned);
            if expanded.is_empty() {
                return (ExecOutcome::Continue, 0);
            }
            let (inline_env, cmd_start) = parse_inline_env(&expanded);
            if cmd_start < expanded.len() {
                let cmd = expanded[cmd_start].as_str();
                let rest = &expanded[cmd_start + 1..];
                let env_refs: Vec<(&str, &str)> = inline_env
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();

                // `spawn ... &` launches an asynchronous domain and tracks its live cap/domain_id.
                if cmd == "spawn" {
                    if privilege == ShellPrivilege::User {
                        write_admin_required(host, "spawn");
                        return (ExecOutcome::Continue, 1);
                    }
                    if let Some((_alias, cap_id, domain_id)) =
                        sys_cmds::spawn_domain_cmd(host, rest, &env_refs)
                    {
                        let id = state.alloc_job_id();
                        state.jobs.push(ShellJob {
                            id,
                            command: String::from(cmd_line),
                            domain_id: Some(domain_id),
                            cap_id: Some(cap_id.raw()),
                            status: JobStatus::Running,
                        });
                        host.write_str(&format!(
                            "{BOLD_CYAN}[{id}]{RESET} {cmd_line} {DIM_GRAY}(dom={domain_id}, @{}){RESET}\n",
                            cap_id.raw()
                        ));
                        return (ExecOutcome::Continue, 0);
                    }
                    return (ExecOutcome::Continue, 1);
                }

                // `run [--untrusted] [--ro] [--no-net] <prog> ... &` launches asynchronously with sandbox props.
                if cmd == "run" {
                    if let ParsedRun::Exec {
                        prog,
                        args: prog_args,
                        untrusted,
                        ro,
                        no_net,
                    } = parse_run_args(rest)
                    {
                        let mut effective_env = build_child_launch_env(state, &inline_env);
                        apply_run_sandbox_props(&mut effective_env, untrusted, ro, no_net);
                        let bg_env_refs: Vec<(&str, &str)> = effective_env
                            .iter()
                            .map(|(k, v)| (k.as_str(), v.as_str()))
                            .collect();
                        match host.spawn_background(prog, &prog_args, &bg_env_refs) {
                            Ok(Some((cap_id, domain_id))) => {
                                let id = state.alloc_job_id();
                                state.jobs.push(ShellJob {
                                    id,
                                    command: String::from(cmd_line),
                                    domain_id: Some(domain_id),
                                    cap_id: Some(cap_id.raw()),
                                    status: JobStatus::Running,
                                });
                                host.write_str(&format!(
                                    "{BOLD_CYAN}[{id}]{RESET} {cmd_line} {DIM_GRAY}(dom={domain_id}, @{}){RESET}\n",
                                    cap_id.raw()
                                ));
                                return (ExecOutcome::Continue, 0);
                            }
                            Ok(None) => {}
                            Err(e) => {
                                host.write_err(&format!(
                                    "{BOLD_RED}run:{RESET} background spawn '{prog}' failed: {} ({e})\n",
                                    errno_name(e)
                                ));
                                return (ExecOutcome::Continue, 1);
                            }
                        }
                    }
                }

                // If host supports asynchronous standalone launch, use it directly.
                if !KNOWN_COMMANDS.contains(&cmd) {
                    let arg_refs: Vec<&str> = rest.iter().map(String::as_str).collect();
                    let effective_env = build_child_launch_env(state, &inline_env);
                    let bg_env_refs: Vec<(&str, &str)> = effective_env
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str()))
                        .collect();
                    match host.spawn_background(cmd, &arg_refs, &bg_env_refs) {
                        Ok(Some((cap_id, domain_id))) => {
                            let id = state.alloc_job_id();
                            state.jobs.push(ShellJob {
                                id,
                                command: String::from(cmd_line),
                                domain_id: Some(domain_id),
                                cap_id: Some(cap_id.raw()),
                                status: JobStatus::Running,
                            });
                            host.write_str(&format!(
                                "{BOLD_CYAN}[{id}]{RESET} {cmd_line} {DIM_GRAY}(dom={domain_id}, @{}){RESET}\n",
                                cap_id.raw()
                            ));
                            return (ExecOutcome::Continue, 0);
                        }
                        Ok(None) => {}
                        Err(e) => {
                            host.write_err(&format!(
                                "{BOLD_RED}{cmd}:{RESET} background spawn failed: {} ({e})\n",
                                errno_name(e)
                            ));
                            return (ExecOutcome::Continue, 1);
                        }
                    }
                }
            }
        }
    }

    // Synchronous fallback: assign job ID, announce `[<id>] <cmd>`, execute, and record final status.
    let id = state.alloc_job_id();
    host.write_str(&format!("{BOLD_CYAN}[{id}]{RESET} {cmd_line}\n"));
    let (outcome, exit_code) = exec_foreground(host, state, privilege, cmd_line);
    state.jobs.push(ShellJob {
        id,
        command: String::from(cmd_line),
        domain_id: None,
        cap_id: None,
        status: JobStatus::Done(exit_code),
    });
    (outcome, exit_code)
}

fn parse_inline_env(expanded: &[String]) -> (Vec<(String, String)>, usize) {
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
    (inline_env, cmd_start)
}

fn exec_foreground<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    line: &str,
) -> (ExecOutcome, i64) {
    let stages = pipeline::split_pipeline_stages(line);
    let last_idx = stages.len().saturating_sub(1);
    let mut piped_in: Option<String> = None;
    let mut last_code = 0i64;

    for (idx, raw_stage) in stages.iter().enumerate() {
        let (cleaned_stage, redir) = pipeline::extract_stage_redirects(raw_stage, state);

        // Input redirection `< <path>` overrides/supplies stdin for this stage.
        let stage_stdin = if let Some(ref in_path) = redir.stdin {
            match pipeline::read_text_source(host, state, Some(in_path.as_str()), None) {
                Ok(content) => Some(content),
                Err(msg) => {
                    host.write_err(&format!("{BOLD_RED}redirect:{RESET} {msg}\n"));
                    return (ExecOutcome::Continue, 1);
                }
            }
        } else {
            piped_in.take()
        };

        let capture_stdout = idx < last_idx || redir.stdout.is_some();
        let merge_stderr = matches!(redir.stderr, Some(pipeline::StderrRedirect::ToStdout));
        let capture_stderr = matches!(redir.stderr, Some(pipeline::StderrRedirect::File(_)));

        if capture_stdout || capture_stderr || merge_stderr {
            let mut cap_host =
                pipeline::CaptureHost::new(host, capture_stdout, capture_stderr, merge_stderr);
            let (outcome, code) = exec_stage(
                &mut cap_host,
                state,
                privilege,
                &cleaned_stage,
                stage_stdin.as_deref(),
            );
            last_code = code;
            let (captured_out, captured_err) = cap_host.into_captured();

            if let Some(pipeline::StderrRedirect::File(ref err_redir)) = redir.stderr
                && !pipeline::write_redirect_output(host, state, err_redir, &captured_err)
            {
                last_code = 1;
            }

            if let Some(ref out_redir) = redir.stdout {
                if !pipeline::write_redirect_output(host, state, out_redir, &captured_out) {
                    last_code = 1;
                }
            } else if idx < last_idx {
                piped_in = Some(captured_out);
            }

            match outcome {
                ExecOutcome::Continue => {}
                other => return (other, last_code),
            }
        } else {
            let (outcome, code) = exec_stage(
                host,
                state,
                privilege,
                &cleaned_stage,
                stage_stdin.as_deref(),
            );
            last_code = code;
            match outcome {
                ExecOutcome::Continue => {}
                other => return (other, last_code),
            }
        }
    }

    (ExecOutcome::Continue, last_code)
}

fn exec_stage<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    stage: &str,
    stdin: Option<&str>,
) -> (ExecOutcome, i64) {
    let expanded = expand_stage_args(host, state, stage);
    if expanded.is_empty() {
        return (ExecOutcome::Continue, 0);
    }

    // Parse leading inline `KEY=VAL` assignments (e.g. `TABSTOP=2 edit notes`).
    // Children do NOT inherit session env by default; inline `K=V` passes only those keys.
    let (inline_env, cmd_start) = parse_inline_env(&expanded);

    // Bare `KEY=VAL` with no command sets session env vars directly.
    if cmd_start >= expanded.len() {
        for (k, v) in inline_env {
            env_cmds::set_session_var(state, &k, &v);
        }
        return (ExecOutcome::Continue, 0);
    }

    exec_command_with_env_status(
        host,
        state,
        privilege,
        &expanded[cmd_start..],
        &inline_env,
        stdin,
    )
}

pub(super) fn write_admin_required<H: ShellHost>(host: &mut H, cmd: &str) {
    host.write_err(&format!(
        "{BOLD_RED}{cmd}:{RESET} ERR_PERM — {TRUSTED_ADMIN_HINT}\n"
    ));
}

pub(super) fn exec_command_with_env_status<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    privilege: ShellPrivilege,
    args: &[String],
    launch_env: &[(String, String)],
    stdin: Option<&str>,
) -> (ExecOutcome, i64) {
    let Some(cmd) = args.first().map(String::as_str) else {
        return (ExecOutcome::Continue, 0);
    };
    let rest = &args[1..];
    let env_refs: Vec<(&str, &str)> = launch_env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let code = match cmd {
        "help" => {
            if let Some(topic) = rest.first() {
                util_cmds::cmd_help_topic(host, state, topic)
            } else {
                cmd_help(host, privilege);
                0
            }
        }
        "clear" => {
            host.write_str("\x1b[2J\x1b[H");
            0
        }
        "echo" => {
            let mut out = rest.join(" ");
            out.push('\n');
            host.write_str(&out);
            0
        }
        "history" => util_cmds::cmd_history(host, state, rest),
        "cd" => util_cmds::cmd_cd(host, state, rest),
        "pwd" => util_cmds::cmd_pwd(host, state),
        "uptime" => {
            sys_cmds::cmd_uptime(host);
            0
        }
        "date" => {
            net_cmds::cmd_date(host, rest);
            0
        }
        "rand" => {
            sys_cmds::cmd_rand(host, rest);
            0
        }
        "sysinfo" => {
            sys_cmds::cmd_sysinfo(host);
            0
        }
        "ps" => {
            sys_cmds::cmd_ps(host);
            0
        }
        "logs" => {
            sys_cmds::cmd_logs(host, rest);
            0
        }
        "sv" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "sv");
                1
            } else {
                sys_cmds::cmd_sv(host, rest);
                0
            }
        }
        "caps" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "caps");
                1
            } else {
                sys_cmds::cmd_caps(host, rest);
                0
            }
        }
        "trace" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "trace");
                1
            } else {
                sys_cmds::cmd_trace(host, rest);
                0
            }
        }
        "tap" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "tap");
                1
            } else {
                sys_cmds::cmd_tap(host, rest);
                0
            }
        }
        "iommu" => {
            sys_cmds::cmd_iommu(host);
            0
        }
        "blk" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "blk");
                1
            } else {
                fs_cmds::cmd_blk(host, rest)
            }
        }
        "mounts" => fs_cmds::cmd_mounts(host, rest),
        "mount" => fs_cmds::cmd_mount(host, privilege, rest),
        "umount" => fs_cmds::cmd_umount(host, privilege, rest),
        "audit" => svc_cmds::cmd_audit(host, privilege, rest),
        "time" => svc_cmds::cmd_time(host, privilege, rest),
        "session" => svc_cmds::cmd_session(host, state, rest),
        "dev" => svc_cmds::cmd_dev(host, rest),
        "crash" => svc_cmds::cmd_crash(host, privilege, rest),
        "audio" => svc_cmds::cmd_audio(host, rest),
        "ls" => store_cmds::cmd_ls(host, state, rest),
        "store" => store_cmds::cmd_store(host, state, privilege, rest),
        "fs_ls" => fs_cmds::cmd_fs_ls_alias(host, state, rest),
        "cat" => fs_cmds::cmd_cat(host, state, rest, stdin),
        "cp" => util_cmds::cmd_cp(host, state, rest),
        "mv" => util_cmds::cmd_mv(host, state, rest),
        "stat" => util_cmds::cmd_stat(host, state, rest),
        "find" => util_cmds::cmd_find(host, state, rest),
        "diff" => util_cmds::cmd_diff(host, state, rest, stdin),
        "less" => util_cmds::cmd_less(host, state, rest, stdin),
        "hexdump" => fs_cmds::cmd_hexdump(host, state, rest),
        "grep" => pipeline::cmd_grep(host, state, rest, stdin),
        "head" => pipeline::cmd_head(host, state, rest, stdin),
        "tail" => pipeline::cmd_tail(host, state, rest, stdin),
        "wc" => pipeline::cmd_wc(host, state, rest, stdin),
        "sort" => util_cmds::cmd_sort(host, state, rest, stdin),
        "uniq" => util_cmds::cmd_uniq(host, state, rest, stdin),
        "cut" => util_cmds::cmd_cut(host, state, rest, stdin),
        "tr" => util_cmds::cmd_tr(host, state, rest, stdin),
        "tee" => util_cmds::cmd_tee(host, state, rest, stdin),
        "scope" => store_cmds::cmd_scope(host, state, rest),
        "use" => store_cmds::cmd_use_compat(host, state, rest),
        "which" => util_cmds::cmd_which(host, state, rest),
        "ref" => store_cmds::cmd_ref(host, state, rest),
        "put" => store_cmds::cmd_put(host, state, rest),
        "append" => store_cmds::cmd_append(host, rest),
        "tag" => store_cmds::cmd_tag(host, rest),
        "seal" => store_cmds::cmd_seal(host, rest),
        "unseal" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "unseal");
                1
            } else {
                store_cmds::cmd_unseal(host, rest)
            }
        }
        "rm" => store_cmds::cmd_rm(host, state, rest),
        "ext4_rm" => fs_cmds::cmd_ext4_rm_alias(host, state, rest),
        "snap" => store_cmds::cmd_snap(host, rest),
        "rollback" => store_cmds::cmd_rollback(host, rest),
        "mkdir" => fs_cmds::cmd_mkdir(host, state, rest),
        "write" => fs_cmds::cmd_write(host, state, rest),
        "initrd" => {
            sys_cmds::cmd_initrd(host);
            0
        }
        "programs" | "apps" => {
            sys_cmds::cmd_programs(host);
            0
        }
        "run" => cmd_run(host, state, rest, launch_env),
        "vouch" => cmd_vouch(host, state, privilege, rest, launch_env),
        "spawn" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "spawn");
                1
            } else {
                sys_cmds::cmd_spawn(host, rest, &env_refs);
                0
            }
        }
        "revoke" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "revoke");
                1
            } else {
                sys_cmds::cmd_revoke(host, rest);
                0
            }
        }
        "jobs" => {
            sys_cmds::cmd_jobs(host, state);
            0
        }
        "fg" => sys_cmds::cmd_fg(host, state, rest),
        "stop" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "stop");
                1
            } else {
                sys_cmds::cmd_stop(host, state, rest)
            }
        }
        "reload" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "reload");
                1
            } else {
                sys_cmds::cmd_reload(host, state, rest)
            }
        }
        "upgrade" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "upgrade");
                1
            } else {
                sys_cmds::cmd_upgrade(host, state, rest)
            }
        }
        "kill" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "kill");
                1
            } else {
                sys_cmds::cmd_kill(host, state, rest)
            }
        }
        "net" => {
            net_cmds::cmd_net(host);
            0
        }
        "dns" => net_cmds::cmd_dns(host, privilege, rest),
        "ping" => {
            net_cmds::cmd_ping(host, rest);
            0
        }
        "http" => {
            net_cmds::cmd_http(host, rest);
            0
        }
        "https" => {
            net_cmds::cmd_https(host, rest);
            0
        }
        "describe" => svc_cmds::cmd_describe(host, rest),
        "alias" => {
            cmd_alias(host, state, rest);
            0
        }
        "unalias" => {
            cmd_unalias(host, state, rest);
            0
        }
        "env" => {
            return env_cmds::cmd_env(host, state, privilege, rest, launch_env, stdin);
        }
        "set" => env_cmds::cmd_set(host, state, rest),
        "unset" => env_cmds::cmd_unset(host, state, rest),
        "test" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "test");
                1
            } else {
                sys_cmds::cmd_test(host)
            }
        }
        "back" => {
            if privilege == ShellPrivilege::Admin {
                return (ExecOutcome::ReturnToUser, 0);
            }
            0
        }
        "exit" => {
            let code = rest
                .first()
                .and_then(|s| parse_u64_auto(s).ok())
                .map(|v| v as u32)
                .unwrap_or(0);
            return (ExecOutcome::ExitSession(code), code as i64);
        }
        "reboot" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "reboot");
                1
            } else {
                sys_cmds::cmd_reboot(host);
            }
        }
        "topple" => {
            if privilege == ShellPrivilege::User {
                host.write_err(
                    "topple: requires Trusted Admin Console (press Ctrl+] then run `topple` or `topple --init`)\n",
                );
                1
            } else {
                let mode = if rest.iter().any(|a| a == "--init") { 1 } else { 0 };
                match host.trigger_topple(mode) {
                    Ok(()) => 0,
                    Err(e) => {
                        host.write_err(&format!("topple failed: {} ({e})\n", errno_name(e)));
                        1
                    }
                }
            }
        }
        "inbox" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "inbox");
                1
            } else {
                match host.sak_inbox_list() {
                    Ok(txt) => {
                        host.write_str(&txt);
                        0
                    }
                    Err(e) => {
                        let msg = format!("inbox: {}\n", crate::format_shell_error(host, e));
                        host.write_err(&msg);
                        1
                    }
                }
            }
        }
        "approve" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "approve");
                1
            } else {
                let Some(id_str) = rest.first() else {
                    host.write_err("usage: approve <req_id> [--once|--this-run]\n");
                    return (ExecOutcome::Continue, 1);
                };
                let Ok(req_id) = parse_u64_auto(id_str.as_str()) else {
                    host.write_err("approve: invalid req_id\n");
                    return (ExecOutcome::Continue, 1);
                };
                let mut scope: u8 = 0;
                for flag in &rest[1..] {
                    match flag.as_str() {
                        "--once" => scope = 1,
                        "--this-run" | "--session" => scope = 2,
                        other => {
                            host.write_err(&format!(
                                "approve: unknown flag '{other}' (use --once or --this-run; persistent --always is disabled by design)\n"
                            ));
                            return (ExecOutcome::Continue, 1);
                        }
                    }
                }
                match host.sak_inbox_decide(req_id, true, scope) {
                    Ok(txt) => {
                        host.write_str(&txt);
                        0
                    }
                    Err(e) => {
                        let msg = format!("approve: {}\n", crate::format_shell_error(host, e));
                        host.write_err(&msg);
                        1
                    }
                }
            }
        }
        "deny" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "deny");
                1
            } else {
                let Some(id_str) = rest.first() else {
                    host.write_err("usage: deny <req_id>\n");
                    return (ExecOutcome::Continue, 1);
                };
                let Ok(req_id) = parse_u64_auto(id_str.as_str()) else {
                    host.write_err("deny: invalid req_id\n");
                    return (ExecOutcome::Continue, 1);
                };
                match host.sak_inbox_decide(req_id, false, 0) {
                    Ok(txt) => {
                        host.write_str(&txt);
                        0
                    }
                    Err(e) => {
                        let msg = format!("deny: {}\n", crate::format_shell_error(host, e));
                        host.write_err(&msg);
                        1
                    }
                }
            }
        }
        "grants" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "grants");
                1
            } else {
                match host.sak_grants_list() {
                    Ok(txt) => {
                        host.write_str(&txt);
                        0
                    }
                    Err(e) => {
                        let msg = format!("grants: {}\n", crate::format_shell_error(host, e));
                        host.write_err(&msg);
                        1
                    }
                }
            }
        }
        "caplist" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "caplist");
                1
            } else {
                match host.sak_cap_list() {
                    Ok(txt) => {
                        host.write_str(&txt);
                        0
                    }
                    Err(e) => {
                        let msg = format!("caplist: {}\n", crate::format_shell_error(host, e));
                        host.write_err(&msg);
                        1
                    }
                }
            }
        }
        "capset" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "capset");
                1
            } else if rest.len() < 2 {
                host.write_err("usage: capset <path_or_bin> <+net|-fs:w|net,fs:r|none>\n");
                1
            } else {
                let target = rest[0].as_str();
                let spec = rest[1..].join(",");
                match host.sak_cap_set(target, &spec) {
                    Ok(txt) => {
                        host.write_str(&txt);
                        0
                    }
                    Err(e) => {
                        let msg = format!("capset: {}\n", crate::format_shell_error(host, e));
                        host.write_err(&msg);
                        1
                    }
                }
            }
        }
        "caprevoke" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "caprevoke");
                1
            } else if rest.is_empty() {
                host.write_err("usage: caprevoke <path_or_bin>\n");
                1
            } else {
                match host.sak_cap_revoke(rest[0].as_str()) {
                    Ok(txt) => {
                        host.write_str(&txt);
                        0
                    }
                    Err(e) => {
                        let msg = format!("caprevoke: {}\n", crate::format_shell_error(host, e));
                        host.write_err(&msg);
                        1
                    }
                }
            }
        }
        "shutdown" => {
            if let Some(code) = try_run_standalone(host, state, "shutdown", rest, launch_env) {
                code
            } else if privilege == ShellPrivilege::User {
                let mut cmd_str = String::from("shutdown");
                for a in rest {
                    cmd_str.push(' ');
                    cmd_str.push_str(a);
                }
                host.write_err(&format!(
                    "{BOLD_RED}shutdown:{RESET} missing required capabilities: {YELLOW}sys{RESET}\n  run with: {BOLD_CYAN}vouch {cmd_str}{RESET}\n"
                ));
                126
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
            if let Some(code) = try_run_standalone(host, state, unknown, rest, launch_env) {
                return (ExecOutcome::Continue, code);
            }
            let msg = if let Some(suggestion) = util_cmds::suggest_command(host, state, unknown) {
                format!(
                    "{BOLD_RED}cairn:{RESET} unknown command '{unknown}' — did you mean '{YELLOW}{suggestion}{RESET}'? (try 'help' or 'initrd')\n"
                )
            } else {
                format!(
                    "{BOLD_RED}cairn:{RESET} unknown command '{unknown}' (try 'help' or 'initrd')\n"
                )
            };
            host.write_err(&msg);
            127
        }
    };
    (ExecOutcome::Continue, code)
}

// --- Built-in Shell Help & Alias Commands ---

fn cmd_help<H: ShellHost>(host: &mut H, privilege: ShellPrivilege) {
    let mut out = String::new();
    let _ = writeln!(out, "{BOLD_WHITE}Cairn OS Capability-Native Shell Commands{RESET}\n");

    let _ = writeln!(out, "  {BOLD_CYAN}System & Telemetry{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}sysinfo{RESET}                      Architecture, CPUs, RAM, SQPOLL & IOMMU");
    let _ = writeln!(out, "    {BOLD_GREEN}uptime{RESET} / {BOLD_GREEN}date{RESET} [--sync [host]] Monotonic uptime, RTC UTC clock, or SNTP sync");
    let _ = writeln!(out, "    {BOLD_GREEN}rand{RESET} [bytes]                 Read cryptographic entropy from virtio-rng-pci");
    let _ = writeln!(out, "    {BOLD_GREEN}ps{RESET}                           Capability-scoped domain telemetry table");
    let _ = writeln!(out, "    {BOLD_GREEN}top{RESET}                          Live htop-style CPU/Mem/domain viewer (q to exit)");
    let _ = writeln!(out, "    {BOLD_GREEN}dmesg{RESET}                        Dump lock-free kernel log ring (kmsg)");
    let _ = writeln!(out, "    {BOLD_GREEN}logs{RESET} [service] [lines]       Read bounded service logs (default: kmsg, 20)");
    let _ = writeln!(out, "    {BOLD_GREEN}test{RESET}                         Run on-demand integration self-tests\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Capabilities & Live Inspection{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}caps{RESET} [alias|@cap]            Inspect CSpace slots (default: init / @0)");
    let _ = writeln!(out, "    {BOLD_GREEN}trace{RESET} [alias|@cap]           Dump lock-free flight-recorder ring");
    let _ = writeln!(out, "    {BOLD_GREEN}tap{RESET} @<cap>                   Snapshot live OP_RING_TAP counters & RO slab\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Hardware & DMA Isolation{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}lspci{RESET}                        List PCIe ECAM devices & VirtIO caps");
    let _ = writeln!(out, "    {BOLD_GREEN}iommu{RESET}                        Show active hardware IOMMU isolation status\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Unified Storage (cairn-store Default & Mounted FS Interop){RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}cd{RESET} [path|store] / {BOLD_GREEN}pwd{RESET}        Switch context (default: store; e.g. cd /host, cd /ext4, cd)");
    let _ = writeln!(out, "    {BOLD_GREEN}scope{RESET} [space=x kind=y|+k=v|-k|unset k|clear] Manage active tag scope in prompt");
    let _ = writeln!(out, "    {BOLD_GREEN}which{RESET} <cmd> / {BOLD_GREEN}ref{RESET} <query>   Locate a command or resolve an unambiguous handle (#id or /path)");
    let _ = writeln!(out, "    {BOLD_GREEN}store{RESET} <find|ls|put|get|...>  Scoped pathless store commands (auto-applies active `scope`)");
    let _ = writeln!(out, "    {BOLD_GREEN}ls{RESET} [-a|--tags|#tag|k=v|/path] List store objects (with mounts footer) or mounted FS dir (alias: fs_ls)");
    let _ = writeln!(out, "    {BOLD_GREEN}cat{RESET} <name|#id|store:n|/path> Print store object or mounted FS file contents");
    let _ = writeln!(out, "    {BOLD_GREEN}cp{RESET} / {BOLD_GREEN}mv{RESET} <src> <dst>          Copy or move files/store objects");
    let _ = writeln!(out, "    {BOLD_GREEN}stat{RESET} <target> / {BOLD_GREEN}find{RESET} [dir] [-name pat] Inspect metadata or search directories");
    let _ = writeln!(out, "    {BOLD_GREEN}diff{RESET} <a> <b> / {BOLD_GREEN}less{RESET} [path]   Compare two files/objects or page interactively");
    let _ = writeln!(out, "    {BOLD_GREEN}put{RESET} [--global] <name> <text> [tags...] Save store object (auto-tags active scope)");
    let _ = writeln!(out, "    {BOLD_GREEN}append{RESET} <name> <text>         Append text to an existing store object");
    let _ = writeln!(out, "    {BOLD_GREEN}tag{RESET} <name> [+...|-...]       Show or edit #label / k=v tags on an object");
    let _ = writeln!(out, "    {BOLD_GREEN}seal{RESET} <name>                  Seal store object immutable");
    let _ = writeln!(out, "    {BOLD_GREEN}unseal{RESET} <name>                Unseal store object (Admin Console / Ctrl+] only)");
    let _ = writeln!(out, "    {BOLD_GREEN}rm{RESET} <name|#id|/ext4/...>      Delete store object or /ext4 entry (alias: ext4_rm)");
    let _ = writeln!(out, "    {BOLD_GREEN}snap{RESET} [ls|<name>]             List or create O(1) CoW store snapshots");
    let _ = writeln!(out, "    {BOLD_GREEN}rollback{RESET} <name>              Roll back store atomically to a snapshot");
    let _ = writeln!(out, "    {BOLD_GREEN}mounts{RESET} / {BOLD_GREEN}mount{RESET} / {BOLD_GREEN}umount{RESET}      List, attach, or detach declarative `fs-svc` mounts");
    let _ = writeln!(out, "    {BOLD_GREEN}mkdir{RESET} </ext4/...>            Create a directory on RW /ext4 volume");
    let _ = writeln!(out, "    {BOLD_GREEN}write{RESET} </ext4/...> <text>     Write a file on RW /ext4 volume");
    let _ = writeln!(out, "    {BOLD_GREEN}edit{RESET} <name|/ext4/...>        Interactive TUI editor (standalone edit.elf)");
    let _ = writeln!(out, "    {BOLD_GREEN}blk info{RESET} / {BOLD_GREEN}blk read{RESET} <lba>    Block device info or 512-byte sector dump");
    let _ = writeln!(out, "    {BOLD_GREEN}hexdump{RESET} <path> [bytes]       Hex+ASCII dump of a file (default: 512B)\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Domains & Lifecycle{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}sv{RESET} [status|manifest]         Show supervision tree or raw boot.tree manifest");
    let _ = writeln!(out, "    {BOLD_GREEN}programs{RESET} (or {BOLD_GREEN}apps{RESET})           List all installed programs (initrd + store #bin) & built-ins");
    let _ = writeln!(out, "    {BOLD_GREEN}initrd{RESET}                       List raw files bundled in initrd.tar");
    let _ = writeln!(out, "    {BOLD_GREEN}run{RESET} [--untrusted] [--ro] [--no-net] <prog> [args...] Run in attenuated sandbox");
    let _ = writeln!(out, "    {BOLD_GREEN}spawn{RESET} <elf> [--tier system|user|untrusted] [--quota 4M] [--as <alias>] [&]");
    let _ = writeln!(out, "    {BOLD_GREEN}revoke{RESET} <alias|@cap>          Revoke a local capability (CDT teardown)");
    let _ = writeln!(out, "    {BOLD_GREEN}jobs{RESET} / {BOLD_GREEN}fg{RESET} [%id] / {BOLD_GREEN}kill{RESET} <%id|dom> Manage background (&) jobs and hard-revoke domains");
    let _ = writeln!(out, "    {BOLD_GREEN}stop{RESET} / {BOLD_GREEN}reload{RESET} / {BOLD_GREEN}upgrade{RESET} <target> Send graceful lifecycle events via LifecycleMailbox\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Core System Services{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}audit{RESET} [verify|tail|rotate]   Verify/tail/rotate `log-svc` SHA-256 audit trail");
    let _ = writeln!(out, "    {BOLD_GREEN}time{RESET} [status|tz <n> <off>]   Inspect `time-svc` offset/slew or configure TZ");
    let _ = writeln!(out, "    {BOLD_GREEN}session{RESET} [list|who|lock|space] Inspect/lock `session-svc` capability sessions");
    let _ = writeln!(out, "    {BOLD_GREEN}dev{RESET} [list|events|power]      Inspect `dev-svc` PCI/USB topology, events & power");
    let _ = writeln!(out, "    {BOLD_GREEN}crash{RESET} [list|show <id>|clear] Inspect relative-PC crash dumps from `crash-svc`\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Networking & Services{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}net{RESET}                          VirtIO-net MAC, IPv4, gateway & IOMMU status");
    let _ = writeln!(out, "    {BOLD_GREEN}dns{RESET} <host|stats|hosts|add-host|flush> Resolve hostname or manage `dns-svc`");
    let _ = writeln!(out, "    {BOLD_GREEN}ping{RESET} [host|ip] [count]       Send ICMP Echo Requests (default: 10.0.2.2, 3)");
    let _ = writeln!(out, "    {BOLD_GREEN}http{RESET} <url|host[:port]> [path] HTTP/1.0 or TLS 1.3 HTTPS GET request");
    let _ = writeln!(out, "    {BOLD_GREEN}https{RESET} [--insecure|-k] <url>  Strict-by-default TLS 1.3 HTTPS GET request");
    let _ = writeln!(out, "    {BOLD_GREEN}describe{RESET} [svc [op]|protocol|caps] Live service introspection & man-style protocol/cap docs");
    let _ = writeln!(out, "    {BOLD_GREEN}ssh{RESET} / {BOLD_GREEN}curl{RESET} / {BOLD_GREEN}nc{RESET} / {BOLD_GREEN}dig{RESET} / {BOLD_GREEN}tar{RESET}  Standalone network & archive tools\n");

    let _ = writeln!(out, "  {BOLD_CYAN}Shell, Pipes, Filters, Env & Keys{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}c1 | c2{RESET} / {BOLD_GREEN};{RESET} / {BOLD_GREEN}&&{RESET} / {BOLD_GREEN}||{RESET}        Pipelines & control chaining; globs ({BOLD_GREEN}*{RESET}, {BOLD_GREEN}?{RESET}); {BOLD_GREEN}<{RESET} {BOLD_GREEN}>{RESET} {BOLD_GREEN}>>{RESET} {BOLD_GREEN}2>{RESET} {BOLD_GREEN}2>&1{RESET}");
    let _ = writeln!(out, "    {BOLD_GREEN}grep{RESET} / {BOLD_GREEN}head{RESET} / {BOLD_GREEN}tail{RESET} / {BOLD_GREEN}wc{RESET} / {BOLD_GREEN}sort{RESET} / {BOLD_GREEN}uniq{RESET} / {BOLD_GREEN}cut{RESET} / {BOLD_GREEN}tr{RESET} / {BOLD_GREEN}tee{RESET}  Stream filters");
    let _ = writeln!(out, "    {BOLD_GREEN}history{RESET} [N|-c]               View or clear 512-entry deduplicated history");
    let _ = writeln!(out, "    {BOLD_GREEN}alias{RESET} [k=v] / {BOLD_GREEN}unalias{RESET} <k>    Manage persistent shell command aliases");
    let _ = writeln!(out, "    {BOLD_GREEN}K=V <cmd>{RESET}                    Pass env var(s) inline to a single launch (no default inheritance)");
    let _ = writeln!(out, "    {BOLD_GREEN}set{RESET} K=V / {BOLD_GREEN}unset{RESET} K / {BOLD_GREEN}env{RESET}      Manage session vars ($VAR, ${{VAR:-def}}, $?); 'env -E <cmd>' inherits");
    let _ = writeln!(out, "    {BOLD_GREEN}help{RESET} [cmd], {BOLD_GREEN}clear{RESET}, {BOLD_GREEN}echo{RESET}, {BOLD_GREEN}exit{RESET}, {BOLD_GREEN}reboot{RESET}, {BOLD_GREEN}shutdown{RESET}  (startup script: store 'sh-rc')");
    if privilege == ShellPrivilege::Admin {
        let _ = writeln!(
            out,
            "    {BOLD_GREEN}back{RESET}                         Return from Trusted Admin Console to User sh"
        );
    }
    let _ = writeln!(
        out,
        "    {DIM_GRAY}Keys: Tab=complete  →/Ctrl+F=hint  Alt+B/F/D=word  Ctrl+W/Y=kill/yank  Ctrl+_=undo  Ctrl+R=search  Ctrl+]=Trusted Admin Console{RESET}"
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
                host.write_err("usage: alias [name=cmd | name cmd...]\n");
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
        host.write_err("usage: unalias <name>...\n");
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

#[cfg(test)]
mod term_cols_sync_tests {
    use super::*;
    use crate::{
        ShellCapEntry, ShellDomainEntry, ShellFsEntry, ShellPciDev, ShellSysInfo,
        ShellTapSnapshot,
    };
    use cairn_abi::{CapId, FlightRecord, TrustTier, errno, iommu_kind};

    struct ColsMockHost {
        cols: Option<usize>,
        rx: alloc::collections::VecDeque<u8>,
        tx: String,
    }

    impl ColsMockHost {
        fn new(cols: Option<usize>) -> Self {
            Self {
                cols,
                rx: alloc::collections::VecDeque::new(),
                tx: String::new(),
            }
        }
    }

    impl ShellHost for ColsMockHost {
        fn read_byte(&mut self) -> Option<u8> {
            self.rx.pop_front()
        }
        fn write_str(&mut self, s: &str) {
            self.tx.push_str(s);
        }
        fn terminal_cols(&mut self) -> Option<usize> {
            self.cols
        }
        fn wait_for_input_or_timeout(&mut self, _timeout_ms: u64) {}
        fn monotonic_ns(&mut self) -> u64 {
            0
        }
        fn sys_info(&mut self) -> ShellSysInfo {
            ShellSysInfo {
                online_cpus: 1,
                total_frames: 1024,
                free_frames: 512,
                sqpoll_serviced: 0,
                iommu_kind: iommu_kind::IDENTITY_FALLBACK,
                arch_name: "test",
            }
        }
        fn pci_devices(&mut self) -> Vec<ShellPciDev> {
            Vec::new()
        }
        fn list_domains(&mut self) -> Vec<ShellDomainEntry> {
            Vec::new()
        }
        fn inspect_caps(&mut self, _target_cap: CapId) -> Result<Vec<ShellCapEntry>, i64> {
            Err(errno::ERR_NOSYS)
        }
        fn read_flight_records(
            &mut self,
            _target_cap: CapId,
        ) -> Result<(Vec<FlightRecord>, u64), i64> {
            Err(errno::ERR_NOSYS)
        }
        fn tap_snapshot(&mut self, _endpoint_cap: CapId) -> Result<ShellTapSnapshot, i64> {
            Err(errno::ERR_NOSYS)
        }
        fn list_initrd(&mut self) -> Vec<(String, usize)> {
            Vec::new()
        }
        fn spawn_from_initrd(
            &mut self,
            _elf_name: &str,
            _alias: Option<&str>,
            _tier: TrustTier,
            _quota_bytes: u64,
        ) -> Result<(String, CapId, u32), i64> {
            Err(errno::ERR_NOSYS)
        }
        fn revoke_cap(&mut self, _cap_id: CapId) -> Result<u64, i64> {
            Err(errno::ERR_NOSYS)
        }
        fn blk_info(&mut self) -> Result<(u64, u32, String), i64> {
            Err(errno::ERR_NOSYS)
        }
        fn blk_read_sector(&mut self, _lba: u64) -> Result<[u8; 512], i64> {
            Err(errno::ERR_NOSYS)
        }
        fn fs_ls(&mut self, _path: &str) -> Result<Vec<ShellFsEntry>, i64> {
            Err(errno::ERR_NOSYS)
        }
        fn fs_cat(&mut self, _path: &str, _max_bytes: usize) -> Result<Vec<u8>, i64> {
            Err(errno::ERR_NOSYS)
        }
        fn run_self_tests(&mut self) -> (u32, u32, u32) {
            (0, 0, 0)
        }
        fn shutdown(&mut self, _exit_code: u32) -> ! {
            unreachable!()
        }
    }

    #[test]
    fn sync_editor_propagates_live_terminal_cols_and_handles_resizes() {
        let mut host = ColsMockHost::new(Some(132));
        let mut editor = LineEditor::new();
        let mut state = ShellState::default();

        // Live PTY column width propagates when COLUMNS override is absent.
        sync_editor_from_state(&mut host, &mut editor, &state);
        assert_eq!(editor.term_cols(), 132);

        // Live resize updates LineEditor immediately on the next prompt sync.
        host.cols = Some(54);
        sync_editor_from_state(&mut host, &mut editor, &state);
        assert_eq!(editor.term_cols(), 54);

        // Zero or None falls back cleanly to DEFAULT_EDITOR_COLS.
        host.cols = Some(0);
        sync_editor_from_state(&mut host, &mut editor, &state);
        assert_eq!(editor.term_cols(), DEFAULT_EDITOR_COLS);

        host.cols = None;
        sync_editor_from_state(&mut host, &mut editor, &state);
        assert_eq!(editor.term_cols(), DEFAULT_EDITOR_COLS);

        // Explicit COLUMNS env var still takes precedence over live host.terminal_cols().
        host.cols = Some(120);
        state.env.push((String::from("COLUMNS"), String::from("96")));
        sync_editor_from_state(&mut host, &mut editor, &state);
        assert_eq!(editor.term_cols(), 96);
    }
}
