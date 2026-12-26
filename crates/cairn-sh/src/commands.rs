//! Capability-native shell commands, live `top` viewer, and main REPL loop.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::{CapId, PAGE_SIZE, TrustTier};

use crate::boottree::{parse_boot_tree, render_supervision_tree};
use crate::editor::{CompletionContext, EditEvent, LineEditor};
use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_MAGENTA, BOLD_RED, BOLD_WHITE, CYAN, DIM_GRAY, MAGENTA, RESET,
    YELLOW, split_kv_token,
};
use crate::{
    ShellDomainEntry, ShellHost, cap_kind_name, domain_state_name, errno_name, flight_event_name,
    format_cap_rights, iommu_kind_name, trust_tier_name,
};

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

/// Compute default child memory quota proportional to host physical RAM
/// (`clamp(total_ram / 16, 16 MiB, 512 MiB)`).
fn default_spawn_quota_bytes<H: ShellHost>(host: &mut H) -> u64 {
    let ram = host.sys_info().total_frames.saturating_mul(PAGE_SIZE as u64);
    (ram / 16).clamp(16 * 1024 * 1024, 512 * 1024 * 1024)
}

/// Maximum bytes read by `cat` (1 MiB).
const MAX_CAT_BYTES: usize = 1024 * 1024;

/// Default bytes dumped by `hexdump`.
const DEFAULT_HEXDUMP_BYTES: usize = 512;

const SHELL_ALIASES_OBJ: &str = "shell.aliases";
const SHELL_HISTORY_OBJ: &str = "shell.history";
const MAX_PERSISTED_HISTORY: usize = 128;

fn load_persisted_aliases<H: ShellHost>(host: &mut H, state: &mut ShellState) {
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
enum ExecOutcome {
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

fn split_env_assign(token: &str) -> Option<(&str, &str)> {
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

fn expand_session_vars(token: &str, state: &ShellState) -> String {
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

/// Wrapper around any [`ShellHost`] that captures stdout (including standalone ELF output
/// via `exec_program_capture`) into an in-memory buffer for `|` pipelines and `>`/`>>` redirection.
struct CaptureHost<'a, H: ShellHost> {
    inner: &'a mut H,
    captured: String,
}

impl<'a, H: ShellHost> CaptureHost<'a, H> {
    fn new(inner: &'a mut H) -> Self {
        Self {
            inner,
            captured: String::new(),
        }
    }
}

impl<H: ShellHost> ShellHost for CaptureHost<'_, H> {
    fn write_str(&mut self, s: &str) {
        self.captured.push_str(s);
    }
    fn read_byte(&mut self) -> Option<u8> {
        self.inner.read_byte()
    }
    fn wait_for_input_or_timeout(&mut self, timeout_ms: u64) {
        self.inner.wait_for_input_or_timeout(timeout_ms);
    }
    fn monotonic_ns(&mut self) -> u64 {
        self.inner.monotonic_ns()
    }
    fn sys_info(&mut self) -> crate::ShellSysInfo {
        self.inner.sys_info()
    }
    fn pci_devices(&mut self) -> Vec<crate::ShellPciDev> {
        self.inner.pci_devices()
    }
    fn list_domains(&mut self) -> Vec<ShellDomainEntry> {
        self.inner.list_domains()
    }
    fn inspect_caps(&mut self, target_cap: CapId) -> Result<Vec<crate::ShellCapEntry>, i64> {
        self.inner.inspect_caps(target_cap)
    }
    fn read_flight_records(
        &mut self,
        target_cap: CapId,
    ) -> Result<(Vec<cairn_abi::FlightRecord>, u64), i64> {
        self.inner.read_flight_records(target_cap)
    }
    fn tap_snapshot(&mut self, ipc_group: u32) -> Result<crate::ShellTapSnapshot, i64> {
        self.inner.tap_snapshot(ipc_group)
    }
    fn list_initrd(&mut self) -> Vec<(String, usize)> {
        self.inner.list_initrd()
    }
    fn program_abi_layer(&mut self, name: &str) -> &'static str {
        self.inner.program_abi_layer(name)
    }
    fn spawn_from_initrd(
        &mut self,
        elf_name: &str,
        alias: Option<&str>,
        tier: TrustTier,
        quota_bytes: u64,
    ) -> Result<(String, CapId, u32), i64> {
        self.inner
            .spawn_from_initrd(elf_name, alias, tier, quota_bytes)
    }
    fn spawn_from_initrd_with_env(
        &mut self,
        elf_name: &str,
        alias: Option<&str>,
        tier: TrustTier,
        quota_bytes: u64,
        launch_env: &[(&str, &str)],
    ) -> Result<(String, CapId, u32), i64> {
        self.inner
            .spawn_from_initrd_with_env(elf_name, alias, tier, quota_bytes, launch_env)
    }
    fn revoke_cap(&mut self, cap_id: CapId) -> Result<u64, i64> {
        self.inner.revoke_cap(cap_id)
    }
    fn blk_info(&mut self) -> Result<(u64, u32, String), i64> {
        self.inner.blk_info()
    }
    fn blk_read_sector(&mut self, lba: u64) -> Result<[u8; 512], i64> {
        self.inner.blk_read_sector(lba)
    }
    fn fs_ls(&mut self, path: &str) -> Result<Vec<crate::ShellFsEntry>, i64> {
        self.inner.fs_ls(path)
    }
    fn fs_cat(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
        self.inner.fs_cat(path, max_bytes)
    }
    fn boot_tree_source(&mut self) -> Option<String> {
        self.inner.boot_tree_source()
    }
    fn store_query(&mut self, filters: &[(&str, &str)]) -> Result<Vec<crate::ShellStoreObj>, i64> {
        self.inner.store_query(filters)
    }
    fn store_put(&mut self, name: &str, tags: &[(&str, &str)], data: &[u8]) -> Result<u64, i64> {
        self.inner.store_put(name, tags, data)
    }
    fn store_append(&mut self, name: &str, data: &[u8]) -> Result<(), i64> {
        self.inner.store_append(name, data)
    }
    fn store_get(&mut self, name: &str) -> Result<Vec<u8>, i64> {
        self.inner.store_get(name)
    }
    fn store_tag_edit(
        &mut self,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>, i64> {
        self.inner.store_tag_edit(name, add, remove)
    }
    fn store_seal(&mut self, name: &str) -> Result<(), i64> {
        self.inner.store_seal(name)
    }
    fn store_delete(&mut self, name: &str) -> Result<(), i64> {
        self.inner.store_delete(name)
    }
    fn store_snap_create(&mut self, name: &str) -> Result<u64, i64> {
        self.inner.store_snap_create(name)
    }
    fn store_snap_list(&mut self) -> Result<Vec<crate::ShellStoreSnap>, i64> {
        self.inner.store_snap_list()
    }
    fn store_rollback(&mut self, name: &str) -> Result<(), i64> {
        self.inner.store_rollback(name)
    }
    fn ext4_mkdir(&mut self, path: &str) -> Result<(), i64> {
        self.inner.ext4_mkdir(path)
    }
    fn ext4_write(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        self.inner.ext4_write(path, data)
    }
    fn ext4_rm(&mut self, path: &str) -> Result<(), i64> {
        self.inner.ext4_rm(path)
    }
    fn net_info(&mut self) -> Result<crate::ShellNetInfo, i64> {
        self.inner.net_info()
    }
    fn net_ping(&mut self, dst_ip: [u8; 4], seq: u16) -> Result<u64, i64> {
        self.inner.net_ping(dst_ip, seq)
    }
    fn net_http_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        self.inner.net_http_get(dst_ip, port, host_hdr, path)
    }
    fn net_dns_resolve(&mut self, hostname: &str) -> Result<[u8; 4], i64> {
        self.inner.net_dns_resolve(hostname)
    }
    fn net_https_get(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        self.inner.net_https_get(dst_ip, port, host_hdr, path)
    }
    fn describe_service(&mut self, target: &str) -> Result<String, i64> {
        self.inner.describe_service(target)
    }
    fn system_telemetry(&mut self) -> Option<crate::ShellSystemTelemetry> {
        self.inner.system_telemetry()
    }
    fn read_kmsg(&mut self) -> Result<(Vec<crate::ShellKmsgEntry>, u64), i64> {
        self.inner.read_kmsg()
    }
    fn read_service_logs(&mut self, service: &str, max_lines: usize) -> Result<Vec<String>, i64> {
        self.inner.read_service_logs(service, max_lines)
    }
    fn exec_program(&mut self, name: &str, args: &[&str]) -> Result<Option<i64>, i64> {
        self.exec_program_with_props(name, args, &[])
    }
    fn exec_program_with_props(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
    ) -> Result<Option<i64>, i64> {
        self.inner
            .exec_program_capture(name, args, props, &mut self.captured)
    }
    fn exec_program_capture(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
        captured_out: &mut String,
    ) -> Result<Option<i64>, i64> {
        self.inner
            .exec_program_capture(name, args, props, captured_out)
    }
    fn inspect_domain_env(&mut self, target: &str) -> Result<Vec<(String, String)>, i64> {
        self.inner.inspect_domain_env(target)
    }
    fn wall_clock_unix_secs(&mut self) -> Option<u64> {
        self.inner.wall_clock_unix_secs()
    }
    fn random_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
        self.inner.random_bytes(dst)
    }
    fn shell_privilege(&self) -> ShellPrivilege {
        self.inner.shell_privilege()
    }
    fn run_self_tests(&mut self) -> (u32, u32, u32) {
        self.inner.run_self_tests()
    }
    fn shutdown(&mut self, exit_code: u32) -> ! {
        self.inner.shutdown(exit_code)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Redirect {
    Overwrite(String),
    Append(String),
}

/// Split a shell line on unquoted `|` into pipeline stages, plus optional trailing `>`/`>>` redirect.
fn split_pipeline_and_redirect(line: &str) -> (Vec<String>, Option<Redirect>) {
    let mut stages = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;

    for ch in line.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && !in_single {
            cur.push(ch);
            escape = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            continue;
        }
        if ch == '|' && !in_single && !in_double {
            stages.push(cur);
            cur = String::new();
            continue;
        }
        cur.push(ch);
    }
    stages.push(cur);

    // Check trailing `>` or `>>` outside quotes on the last stage.
    let mut redirect = None;
    if let Some(last) = stages.last_mut() {
        let mut s_single = false;
        let mut s_double = false;
        let mut s_esc = false;
        let mut redir_pos: Option<(usize, bool)> = None;
        let bytes = last.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if s_esc {
                s_esc = false;
                i += 1;
                continue;
            }
            if b == b'\\' && !s_single {
                s_esc = true;
                i += 1;
                continue;
            }
            if b == b'\'' && !s_double {
                s_single = !s_single;
                i += 1;
                continue;
            }
            if b == b'"' && !s_single {
                s_double = !s_double;
                i += 1;
                continue;
            }
            if b == b'>' && !s_single && !s_double {
                let append = bytes.get(i + 1) == Some(&b'>');
                redir_pos = Some((i, append));
                break;
            }
            i += 1;
        }
        if let Some((pos, append)) = redir_pos {
            let target_raw = &last[pos + if append { 2 } else { 1 }..];
            let target_tokens = parse_args(target_raw);
            if let Some(target) = target_tokens.into_iter().next() {
                last.truncate(pos);
                redirect = Some(if append {
                    Redirect::Append(target)
                } else {
                    Redirect::Overwrite(target)
                });
            }
        }
    }

    (stages, redirect)
}

fn write_redirect_output<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    redirect: &Redirect,
    data: &str,
) {
    let bytes = data.as_bytes();
    match redirect {
        Redirect::Overwrite(target) => {
            if target.starts_with("/ext4/") {
                if let Err(e) = host.ext4_write(target, bytes) {
                    host.write_str(&format!(
                        "{BOLD_RED}redirect:{RESET} write '{target}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                }
            } else {
                let scope_refs: Vec<(&str, &str)> = state
                    .scope
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                if let Err(e) = host.store_put(target, &scope_refs, bytes) {
                    host.write_str(&format!(
                        "{BOLD_RED}redirect:{RESET} store put '{target}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                }
            }
        }
        Redirect::Append(target) => {
            if target.starts_with("/ext4/") {
                let mut combined = host.fs_cat(target, MAX_CAT_BYTES).unwrap_or_default();
                combined.extend_from_slice(bytes);
                if let Err(e) = host.ext4_write(target, &combined) {
                    host.write_str(&format!(
                        "{BOLD_RED}redirect:{RESET} append '{target}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                }
            } else if host.store_append(target, bytes).is_err() {
                let scope_refs: Vec<(&str, &str)> = state
                    .scope
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                if let Err(e) = host.store_put(target, &scope_refs, bytes) {
                    host.write_str(&format!(
                        "{BOLD_RED}redirect:{RESET} store append '{target}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                }
            }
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
    let (stages, redirect) = split_pipeline_and_redirect(line);
    if stages.len() == 1 && redirect.is_none() {
        return exec_stage(host, state, privilege, &stages[0], None);
    }

    let mut piped_in: Option<String> = None;
    let last_idx = stages.len().saturating_sub(1);
    for (idx, stage) in stages.iter().enumerate() {
        let must_capture = idx < last_idx || redirect.is_some();
        if must_capture {
            let mut cap_host = CaptureHost::new(host);
            let outcome = exec_stage(&mut cap_host, state, privilege, stage, piped_in.as_deref());
            let captured = cap_host.captured;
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
        write_redirect_output(host, state, &redir, &data);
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
        .map(|a| expand_session_vars(a, state))
        .collect();

    // Parse leading inline `KEY=VAL` assignments (e.g. `TABSTOP=2 edit notes`).
    // Children do NOT inherit session env by default; inline `K=V` passes only those keys.
    let mut inline_env: Vec<(String, String)> = Vec::new();
    let mut cmd_start = 0usize;
    while cmd_start < expanded.len() {
        if let Some((k, v)) = split_env_assign(&expanded[cmd_start]) {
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
            set_session_var(state, &k, &v);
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

fn exec_command_with_env<H: ShellHost>(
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
        "uptime" => cmd_uptime(host),
        "date" => cmd_date(host),
        "rand" => cmd_rand(host, rest),
        "sysinfo" => cmd_sysinfo(host),
        "ps" => cmd_ps(host),
        "logs" => cmd_logs(host, rest),
        "sv" => cmd_sv(host, rest),
        "caps" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "caps");
            } else {
                cmd_caps(host, rest);
            }
        }
        "trace" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "trace");
            } else {
                cmd_trace(host, rest);
            }
        }
        "tap" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "tap");
            } else {
                cmd_tap(host, rest);
            }
        }
        "iommu" => cmd_iommu(host),
        "blk" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "blk");
            } else {
                cmd_blk(host, rest);
            }
        }
        "ls" => cmd_ls(host, state, rest),
        "cat" => cmd_cat(host, rest),
        "hexdump" => cmd_hexdump(host, rest),
        "grep" => cmd_grep(host, rest, stdin),
        "head" => cmd_head(host, rest, stdin),
        "tail" => cmd_tail(host, rest, stdin),
        "wc" => cmd_wc(host, rest, stdin),
        "use" => cmd_use(host, state, rest),
        "put" => cmd_put(host, state, rest),
        "append" => cmd_append(host, rest),
        "tag" => cmd_tag(host, rest),
        "seal" => cmd_seal(host, rest),
        "rm" => cmd_rm(host, rest),
        "snap" => cmd_snap(host, rest),
        "rollback" => cmd_rollback(host, rest),
        "mkdir" => cmd_mkdir(host, rest),
        "write" => cmd_write(host, rest),
        "initrd" => cmd_initrd(host),
        "programs" | "apps" => cmd_programs(host),
        "spawn" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "spawn");
            } else {
                cmd_spawn(host, rest, &env_refs);
            }
        }
        "revoke" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "revoke");
            } else {
                cmd_revoke(host, rest);
            }
        }
        "net" => cmd_net(host),
        "dns" => cmd_dns(host, rest),
        "ping" => cmd_ping(host, rest),
        "http" => cmd_http(host, rest),
        "describe" => cmd_describe(host, rest),
        "alias" => cmd_alias(host, state, rest),
        "unalias" => cmd_unalias(host, state, rest),
        "env" => return cmd_env(host, state, privilege, rest, launch_env, stdin),
        "set" => cmd_set(host, state, rest),
        "unset" => cmd_unset(host, state, rest),
        "test" => {
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "test");
            } else {
                cmd_test(host);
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

// --- Command Implementations ---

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

fn format_unix_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC")
}

fn cmd_date<H: ShellHost>(host: &mut H) {
    match host.wall_clock_unix_secs() {
        Some(secs) if secs > 0 => {
            host.write_str(&format!(
                "{BOLD_WHITE}{}{RESET} {DIM_GRAY}(unix={secs}){RESET}\n",
                format_unix_utc(secs)
            ));
        }
        _ => {
            let up = format_uptime(host.monotonic_ns());
            host.write_str(&format!(
                "{YELLOW}date:{RESET} hardware RTC unavailable (uptime {up})\n"
            ));
        }
    }
}

fn cmd_rand<H: ShellHost>(host: &mut H, args: &[String]) {
    let count = args
        .first()
        .and_then(|s| parse_u64_auto(s).ok())
        .map(|v| (v as usize).clamp(1, 256))
        .unwrap_or(16);
    let mut buf = alloc::vec![0u8; count];
    match host.random_bytes(&mut buf) {
        Ok(n) => {
            let mut out = String::with_capacity(n * 2 + 32);
            out.push_str(BOLD_CYAN);
            for &b in &buf[..n] {
                let _ = write!(out, "{b:02x}");
            }
            let _ = writeln!(out, "{RESET} {DIM_GRAY}({n} bytes){RESET}");
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}rand:{RESET} hardware entropy unavailable ({} / {e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_uptime<H: ShellHost>(host: &mut H) {
    let ns = host.monotonic_ns();
    let msg = format!("uptime: {}\n", format_uptime(ns));
    host.write_str(&msg);
}

fn cmd_sysinfo<H: ShellHost>(host: &mut H) {
    let info = host.sys_info();
    let ns = host.monotonic_ns();
    let total_bytes = info.total_frames * PAGE_SIZE as u64;
    let free_bytes = info.free_frames * PAGE_SIZE as u64;
    let used_bytes = total_bytes.saturating_sub(free_bytes);

    let mut out = String::new();
    let _ = writeln!(out, "{BOLD_WHITE}Cairn OS System Information{RESET}");
    let _ = writeln!(out, "  {BOLD_CYAN}Architecture:{RESET}  {}", info.arch_name);
    let _ = writeln!(out, "  {BOLD_CYAN}Online CPUs:{RESET}   {}", info.online_cpus);
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}Physical RAM:{RESET}  {} used / {} total ({} free, {}/{} frames)",
        format_human_size(used_bytes),
        format_human_size(total_bytes),
        format_human_size(free_bytes),
        info.free_frames,
        info.total_frames
    );
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}SQPOLL CQs:{RESET}    {} serviced",
        info.sqpoll_serviced
    );
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}IOMMU Backend:{RESET} {BOLD_GREEN}{}{RESET} (kind={})",
        iommu_kind_name(info.iommu_kind),
        info.iommu_kind
    );
    let _ = writeln!(out, "  {BOLD_CYAN}Uptime:{RESET}        {}", format_uptime(ns));
    host.write_str(&out);
}

fn cmd_ps<H: ShellHost>(host: &mut H) {
    let domains = host.list_domains();
    let mut out = String::new();
    format_domain_table(&domains, &mut out);
    host.write_str(&out);
}

fn cmd_sv<H: ShellHost>(host: &mut H, args: &[String]) {
    match args.first().map(String::as_str) {
        None | Some("status") => {
            let live = host.list_domains();
            let mut out = String::new();
            match host.boot_tree_source() {
                Some(src) => match parse_boot_tree(&src) {
                    Ok(roots) => {
                        render_supervision_tree(&roots, &live, &mut out);
                        host.write_str(&out);
                    }
                    Err(e) => {
                        host.write_str(&format!(
                            "{BOLD_RED}sv:{RESET} failed to parse boot.tree: {e}\n"
                        ));
                    }
                },
                None => {
                    render_supervision_tree(&[], &live, &mut out);
                    host.write_str(&out);
                }
            }
        }
        Some("manifest") => match host.boot_tree_source() {
            Some(src) => {
                let mut out = String::new();
                for (i, line) in src.lines().enumerate() {
                    let _ = writeln!(out, "{DIM_GRAY}{:>3} │{RESET} {line}", i + 1);
                }
                host.write_str(&out);
            }
            None => {
                host.write_str(&format!(
                    "{DIM_GRAY}(no boot.tree manifest provided by host){RESET}\n"
                ));
            }
        },
        _ => {
            host.write_str("usage: sv [status|manifest]\n");
        }
    }
}

fn cmd_logs<H: ShellHost>(host: &mut H, args: &[String]) {
    let service = args.first().map(String::as_str).unwrap_or("kmsg");
    let max_lines = match args.get(1) {
        None => 20usize,
        Some(s) => match parse_u64_auto(s) {
            Ok(v) if v >= 1 => v as usize,
            _ => {
                host.write_str(&format!(
                    "{BOLD_RED}logs:{RESET} invalid line count '{s}' (usage: logs [service] [lines])\n"
                ));
                return;
            }
        },
    };

    match host.read_service_logs(service, max_lines) {
        Ok(lines) => {
            if lines.is_empty() {
                host.write_str(&format!(
                    "{DIM_GRAY}(no log entries for '{service}'){RESET}\n"
                ));
                return;
            }
            let mut out = String::new();
            for line in &lines {
                out.push_str(line);
                if !line.ends_with('\n') {
                    out.push('\n');
                }
            }
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}logs:{RESET} '{service}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn format_domain_table(domains: &[ShellDomainEntry], out: &mut String) {
    let _ = writeln!(
        out,
        "{BOLD_WHITE}{:<12} {:<6} {:>4} {:<10} {:<8} {:>11} {:>8} {:>11} {:<15}{RESET}",
        "ALIAS", "CAP", "DOM", "TIER", "STATE", "RING_ENTERS", "SQES", "FAULTS(I/P)", "QUOTA"
    );
    if domains.is_empty() {
        let _ = writeln!(out, "  {DIM_GRAY}(no reachable domains in local CSpace){RESET}");
        return;
    }
    for d in domains {
        let cap_str = format!("@{}", d.cap_id);
        let state_str = domain_state_name(d.state);
        let state_color = match d.state {
            0 => BOLD_GREEN,
            1 => BOLD_CYAN,
            2 => BOLD_RED,
            _ => DIM_GRAY,
        };
        let faults_str = format!("{}/{}", d.faults_inline, d.faults_pager);
        let quota_str = format!(
            "{}/{}",
            format_human_size(d.quota_used),
            format_human_size(d.quota_limit)
        );
        let tap_badge = if d.tap_active {
            format!(" {YELLOW}[TAP]{RESET}")
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{BOLD_CYAN}{:<12}{RESET} {:<6} {:>4} {:<10} {}{:<8}{RESET} {:>11} {:>8} {:>11} {:<15}{}",
            d.alias,
            cap_str,
            d.domain_id,
            trust_tier_name(d.trust_tier),
            state_color,
            state_str,
            d.ring_enters,
            d.sqes_processed,
            faults_str,
            quota_str,
            tap_badge
        );
    }
}

fn cmd_caps<H: ShellHost>(host: &mut H, args: &[String]) {
    let domains = host.list_domains();
    let (label, cap_id) = match resolve_cap_target(args.first().map(String::as_str), &domains) {
        Ok(v) => v,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}caps:{RESET} {msg}\n"));
            return;
        }
    };

    match host.inspect_caps(cap_id) {
        Ok(entries) => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{BOLD_WHITE}CSpace for {BOLD_CYAN}{label}{RESET} (@{}) — {} slot(s):{RESET}",
                cap_id.raw(),
                entries.len()
            );
            let _ = writeln!(
                out,
                "{BOLD_WHITE}{:<6} {:<13} {:<13} {:>6} {:>7} {:<10}{RESET}",
                "SLOT", "KIND", "RIGHTS", "CDT", "OBJ_ID", "STATUS"
            );
            for e in &entries {
                let slot_str = format!("@{}", e.slot);
                let rights_str = format_cap_rights(e.rights);
                let (status_color, status_text) = if e.revoking {
                    (YELLOW, "REVOKING")
                } else {
                    (BOLD_GREEN, "ACTIVE")
                };
                let _ = writeln!(
                    out,
                    "{BOLD_CYAN}{:<6}{RESET} {:<13} {:<13} {:>6} {:>7} {}{:<10}{RESET}",
                    slot_str,
                    cap_kind_name(e.kind_tag),
                    rights_str,
                    e.cdt_node,
                    e.object_id,
                    status_color,
                    status_text
                );
            }
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}caps:{RESET} inspect {label} (@{}) failed: {} ({e})\n",
                cap_id.raw(),
                errno_name(e)
            ));
        }
    }
}

fn cmd_trace<H: ShellHost>(host: &mut H, args: &[String]) {
    let domains = host.list_domains();
    let (label, cap_id) = match resolve_cap_target(args.first().map(String::as_str), &domains) {
        Ok(v) => v,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}trace:{RESET} {msg}\n"));
            return;
        }
    };

    match host.read_flight_records(cap_id) {
        Ok((records, write_seq)) => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{BOLD_WHITE}Flight recorder for {BOLD_CYAN}{label}{RESET} (@{}) — total write_seq: {write_seq} (showing {}):{RESET}",
                cap_id.raw(),
                records.len()
            );
            let _ = writeln!(
                out,
                "{BOLD_WHITE}{:>12}  {:<13} {:>4} {:>10} {:>18} {:>18}{RESET}",
                "TIME(ms)", "EVENT", "DOM", "AUX32", "ARG0", "ARG1"
            );
            if records.is_empty() {
                let _ = writeln!(out, "  {DIM_GRAY}(no flight records yet){RESET}");
            } else {
                for rec in &records {
                    let ms = rec.timestamp_ns / 1_000_000;
                    let us = (rec.timestamp_ns % 1_000_000) / 1_000;
                    let ts = format!("{ms}.{us:03}");
                    let _ = writeln!(
                        out,
                        "{:>12}  {BOLD_CYAN}{:<13}{RESET} {:>4} {:#010x} {:#018x} {:#018x}",
                        ts,
                        flight_event_name(rec.event_kind),
                        rec.domain_id,
                        rec.aux32,
                        rec.arg0,
                        rec.arg1
                    );
                }
            }
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}trace:{RESET} read flight recorder for {label} (@{}) failed: {} ({e})\n",
                cap_id.raw(),
                errno_name(e)
            ));
        }
    }
}

fn cmd_tap<H: ShellHost>(host: &mut H, args: &[String]) {
    let group = match args.first() {
        None => 0u32,
        Some(s) => match parse_u64_auto(s) {
            Ok(v) => v as u32,
            Err(_) => {
                host.write_str(&format!("{BOLD_RED}tap:{RESET} invalid IPC group '{s}'\n"));
                return;
            }
        },
    };

    match host.tap_snapshot(group) {
        Ok(snap) => {
            let up_sq_pending = snap.upstream_sq_tail.wrapping_sub(snap.upstream_sq_head);
            let up_cq_pending = snap.upstream_cq_tail.wrapping_sub(snap.upstream_cq_head);
            let dn_sq_pending = snap.downstream_sq_tail.wrapping_sub(snap.downstream_sq_head);
            let dn_cq_pending = snap.downstream_cq_tail.wrapping_sub(snap.downstream_cq_head);

            let mut out = String::new();
            let _ = writeln!(
                out,
                "{BOLD_WHITE}OP_RING_TAP Snapshot — IPC Group {BOLD_CYAN}{}{RESET}",
                snap.ipc_group
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}Upstream:  {RESET} SQ head={} tail={} (pending={})  CQ head={} tail={} (pending={})",
                snap.upstream_sq_head,
                snap.upstream_sq_tail,
                up_sq_pending,
                snap.upstream_cq_head,
                snap.upstream_cq_tail,
                up_cq_pending
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}Downstream:{RESET} SQ head={} tail={} (pending={})  CQ head={} tail={} (pending={})",
                snap.downstream_sq_head,
                snap.downstream_sq_tail,
                dn_sq_pending,
                snap.downstream_cq_head,
                snap.downstream_cq_tail,
                dn_cq_pending
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}RO BufferSlab Preview ({} bytes):{RESET}",
                snap.slab_preview.len()
            );
            if snap.slab_preview.is_empty() {
                let _ = writeln!(out, "    {DIM_GRAY}(empty slab preview){RESET}");
            } else {
                format_hex_dump(&snap.slab_preview, 0, &mut out);
            }
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}tap:{RESET} snapshot for group {group} failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_iommu<H: ShellHost>(host: &mut H) {
    let info = host.sys_info();
    let devs = host.pci_devices();
    let virtio_cnt = devs.iter().filter(|d| d.has_virtio_caps).count();
    let hw_isolated = info.iommu_kind != cairn_abi::iommu_kind::IDENTITY_FALLBACK;

    let mut out = String::new();
    let _ = writeln!(out, "{BOLD_WHITE}Hardware IOMMU & DMA Isolation Status{RESET}");
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}Active Backend:{RESET}  {BOLD_GREEN}{}{RESET} (kind={})",
        iommu_kind_name(info.iommu_kind),
        info.iommu_kind
    );
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}DMA Translation:{RESET} {}",
        if hw_isolated {
            format!("{BOLD_GREEN}Hardware-enforced IOVA isolation{RESET}")
        } else {
            format!("{YELLOW}Identity-mapped fallback (no hardware IOMMU){RESET}")
        }
    );
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}PCIe Devices:{RESET}    {} total ({} VirtIO-modern)",
        devs.len(),
        virtio_cnt
    );
    if let Ok((sectors, blk_iommu, fs_summary)) = host.blk_info() {
        let _ = writeln!(
            out,
            "  {BOLD_CYAN}Block Driver:{RESET}    {} ({} sectors, IOMMU: {})",
            fs_summary,
            sectors,
            iommu_kind_name(blk_iommu)
        );
    }
    host.write_str(&out);
}

fn cmd_blk<H: ShellHost>(host: &mut H, args: &[String]) {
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

fn cmd_ls<H: ShellHost>(host: &mut H, state: &ShellState, args: &[String]) {
    if let Some(first) = args.first().map(String::as_str) {
        if first.starts_with('/') {
            match host.fs_ls(first) {
                Ok(entries) => {
                    let mut out = String::new();
                    let _ = writeln!(out, "{BOLD_WHITE}Directory {BOLD_CYAN}{first}{RESET}:");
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
                        "{BOLD_RED}ls:{RESET} '{first}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                }
            }
            return;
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
                    host.write_str(&format!(
                        "{BOLD_RED}ls:{RESET} invalid filter '{arg}' (use -a, --tags, /path, #label, or key=val)\n"
                    ));
                    return;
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
                let _ = writeln!(out, "{BOLD_WHITE}cairn-store Tag Index ({} objects):{RESET}", all_objs.len());
                if tag_counts.is_empty() {
                    let _ = writeln!(out, "  {DIM_GRAY}(no tags yet — use 'put <name> <text> #label'){RESET}");
                } else {
                    for (tag, count) in &tag_counts {
                        let _ = writeln!(out, "  {BOLD_MAGENTA}{:<24}{RESET} {:>4} object(s)", tag, count);
                    }
                }
                host.write_str(&out);
                return;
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
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}ls:{RESET} store query failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_cat<H: ShellHost>(host: &mut H, args: &[String]) {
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
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}cat:{RESET} '{target}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_use<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) {
    if args.is_empty()
        || (args.len() == 1 && matches!(args[0].as_str(), "/" | "clear" | "none"))
    {
        state.scope.clear();
        host.write_str(&format!("{DIM_GRAY}scope cleared{RESET}\n"));
        return;
    }

    let mut next_scope = Vec::with_capacity(args.len());
    for arg in args {
        match parse_tag_token(arg) {
            Some(pair) => next_scope.push(pair),
            None => {
                host.write_str(&format!(
                    "{BOLD_RED}use:{RESET} invalid tag '{arg}' (expected #label or key=val)\n"
                ));
                return;
            }
        }
    }
    state.scope = merge_tags(&[], &next_scope);
    host.write_str(&format!(
        "{BOLD_GREEN}scope:{RESET} {}\n",
        format_tags_colored(&state.scope)
    ));
}

fn cmd_put<H: ShellHost>(host: &mut H, state: &ShellState, args: &[String]) {
    if args.len() < 2 {
        host.write_str("usage: put <name> <text> [#label|key=val ...]\n");
        return;
    }
    let name = args[0].as_str();
    if name.starts_with('/') {
        host.write_str(&format!(
            "{BOLD_RED}put:{RESET} '{name}' looks like a filesystem path (use 'write /ext4/...' for ext4 files)\n"
        ));
        return;
    }
    let text = args[1].as_str();

    let mut inline_tags = Vec::with_capacity(args.len().saturating_sub(2));
    for arg in &args[2..] {
        match parse_tag_token(arg) {
            Some(pair) => inline_tags.push(pair),
            None => {
                host.write_str(&format!(
                    "{BOLD_RED}put:{RESET} invalid tag '{arg}' (expected #label or key=val)\n"
                ));
                return;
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
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}put:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_append<H: ShellHost>(host: &mut H, args: &[String]) {
    if args.len() < 2 {
        host.write_str("usage: append <name> <text>\n");
        return;
    }
    let name = args[0].as_str();
    let payload = args[1..].join(" ");
    match host.store_append(name, payload.as_bytes()) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}appended{RESET} {} bytes to {BOLD_CYAN}{name}{RESET}\n",
                payload.len()
            ));
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}append:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_tag<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(name) = args.first().map(String::as_str) else {
        host.write_str("usage: tag <name> [+#label|+key=val|-#label|-key=val|-key ...]\n");
        return;
    };

    if args.len() == 1 {
        match host.store_query(&[]) {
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
                }
                None => {
                    host.write_str(&format!("{BOLD_RED}tag:{RESET} object '{name}' not found\n"));
                }
            },
            Err(e) => {
                host.write_str(&format!(
                    "{BOLD_RED}tag:{RESET} '{name}' failed: {} ({e})\n",
                    errno_name(e)
                ));
            }
        }
        return;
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
                host.write_str(&format!("{BOLD_RED}tag:{RESET} {msg}\n"));
                return;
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
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}tag:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_seal<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(name) = args.first().map(String::as_str) else {
        host.write_str("usage: seal <name>\n");
        return;
    };
    match host.store_seal(name) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}sealed{RESET} {BOLD_CYAN}{name}{RESET} {YELLOW}[IMMUTABLE]{RESET}\n"
            ));
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}seal:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_rm<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str("usage: rm <name|/ext4/...>\n");
        return;
    };
    if target.starts_with("/ext4") {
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
        return;
    }
    if target.starts_with('/') {
        host.write_str(&format!(
            "{BOLD_RED}rm:{RESET} '{target}' is not under /ext4 (only /ext4 paths and cairn-store objects can be removed)\n"
        ));
        return;
    }

    match host.store_delete(target) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}deleted{RESET} {BOLD_CYAN}{target}{RESET}\n"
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

fn cmd_snap<H: ShellHost>(host: &mut H, args: &[String]) {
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
            }
            Err(e) => {
                host.write_str(&format!(
                    "{BOLD_RED}snap:{RESET} list failed: {} ({e})\n",
                    errno_name(e)
                ));
            }
        },
        Some("create") => {
            let Some(name) = args.get(1).map(String::as_str) else {
                host.write_str("usage: snap [ls|<name>|create <name>]\n");
                return;
            };
            create_snapshot(host, name);
        }
        Some(name) => create_snapshot(host, name),
    }
}

fn create_snapshot<H: ShellHost>(host: &mut H, name: &str) {
    match host.store_snap_create(name) {
        Ok(txg) => {
            host.write_str(&format!(
                "{BOLD_GREEN}snapshot{RESET} {BOLD_CYAN}{name}{RESET} created (txg={txg})\n"
            ));
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}snap:{RESET} create '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_rollback<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(name) = args.first().map(String::as_str) else {
        host.write_str("usage: rollback <snapshot>\n");
        return;
    };
    match host.store_rollback(name) {
        Ok(()) => {
            host.write_str(&format!(
                "{BOLD_GREEN}rolled back{RESET} store to snapshot {BOLD_CYAN}{name}{RESET}\n"
            ));
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}rollback:{RESET} '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_mkdir<H: ShellHost>(host: &mut H, args: &[String]) {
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

fn cmd_write<H: ShellHost>(host: &mut H, args: &[String]) {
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

fn cmd_hexdump<H: ShellHost>(host: &mut H, args: &[String]) {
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
            let _ = writeln!(
                out,
                "{BOLD_WHITE}{path} ({} bytes):{RESET}",
                bytes.len()
            );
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

fn set_session_var(state: &mut ShellState, key: &str, value: &str) {
    if let Some((_, existing)) = state.env.iter_mut().find(|(k, _)| k == key) {
        *existing = String::from(value);
    } else {
        state.env.push((String::from(key), String::from(value)));
    }
}

fn cmd_env<H: ShellHost>(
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

fn cmd_set<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) {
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

fn cmd_unset<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) {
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

fn cmd_programs<H: ShellHost>(host: &mut H) {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{BOLD_WHITE}{:<20} {:<11} {:<12} {:>8}{RESET}",
        "PROGRAM", "LAYER", "SOURCE", "SIZE"
    );

    let mut count = 0usize;

    // 1. Standalone programs bundled in initrd (display clean extensionless names + ABI layer).
    for (name, size) in host.list_initrd() {
        if name == "boot.tree" {
            continue;
        }
        let clean = name.strip_suffix(".elf").unwrap_or(&name);
        let layer = host.program_abi_layer(&name);
        let layer_color = if layer == "native" { BOLD_GREEN } else { YELLOW };
        let _ = writeln!(
            out,
            "{BOLD_GREEN}{:<20}{RESET} {layer_color}{:<11}{RESET} {:<12} {:>8}",
            clean,
            layer,
            "initrd",
            format_human_size(size as u64)
        );
        count += 1;
    }

    // 2. User-installed `#bin` programs stored in cairn-store.
    if let Ok(objs) = host.store_query(&[("tag", "bin")]) {
        for obj in objs {
            let clean = obj.name.strip_suffix(".elf").unwrap_or(&obj.name);
            let layer = obj
                .tags
                .iter()
                .find(|(k, _)| k == "layer")
                .map(|(_, v)| v.as_str())
                .unwrap_or("native");
            let layer_color = if layer == "native" { BOLD_GREEN } else { YELLOW };
            let _ = writeln!(
                out,
                "{BOLD_CYAN}{:<20}{RESET} {layer_color}{:<11}{RESET} {:<12} {:>8}",
                clean,
                layer,
                "store #bin",
                format_human_size(obj.size)
            );
            count += 1;
        }
    }

    if count == 0 {
        let _ = writeln!(out, "  {DIM_GRAY}(no standalone programs installed){RESET}");
    } else {
        let _ = writeln!(
            out,
            "{DIM_GRAY}{count} runnable program(s) — invoke directly by name (no '.elf' needed){RESET}"
        );
    }

    let _ = write!(out, "\n{BOLD_WHITE}Shell Built-ins:{RESET}\n  ");
    for (i, cmd) in KNOWN_COMMANDS.iter().enumerate() {
        if i > 0 {
            if i % 10 == 0 {
                out.push_str("\n  ");
            } else {
                out.push_str("  ");
            }
        }
        let _ = write!(out, "{CYAN}{cmd}{RESET}");
    }
    out.push('\n');
    host.write_str(&out);
}

fn cmd_initrd<H: ShellHost>(host: &mut H) {
    let bins = host.list_initrd();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{BOLD_WHITE}{:<28} {:>10}  {:<10}{RESET}",
        "BINARY", "BYTES", "SIZE"
    );
    let mut total_bytes: u64 = 0;
    for (name, size) in &bins {
        total_bytes += *size as u64;
        let _ = writeln!(
            out,
            "{BOLD_CYAN}{:<28}{RESET} {:>10}  {:<10}",
            name,
            size,
            format_human_size(*size as u64)
        );
    }
    let _ = writeln!(
        out,
        "{DIM_GRAY}{} file(s), {} total{RESET}",
        bins.len(),
        format_human_size(total_bytes)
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

fn read_text_source<H: ShellHost>(
    host: &mut H,
    target: Option<&str>,
    stdin: Option<&str>,
) -> Result<String, String> {
    if let Some(t) = target {
        let bytes = if t.starts_with('/') {
            host.fs_cat(t, MAX_CAT_BYTES)
                .map_err(|e| format!("cannot read '{t}': {} ({e})", errno_name(e)))?
        } else {
            host.store_get(t)
                .map_err(|e| format!("cannot read '{t}': {} ({e})", errno_name(e)))?
        };
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    } else if let Some(piped) = stdin {
        Ok(String::from(piped))
    } else {
        Err(String::from("missing input (pipe stdin or pass target)"))
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn cmd_grep<H: ShellHost>(host: &mut H, args: &[String], stdin: Option<&str>) {
    let mut ignore_case = false;
    let mut invert = false;
    let mut line_numbers = false;
    let mut positional: Vec<&str> = Vec::new();
    for a in args {
        match a.as_str() {
            "-i" => ignore_case = true,
            "-v" => invert = true,
            "-n" => line_numbers = true,
            _ => positional.push(a.as_str()),
        }
    }
    let Some(&pattern) = positional.first() else {
        host.write_str("usage: grep [-i] [-v] [-n] <pattern> [target]\n");
        return;
    };
    let text = match read_text_source(host, positional.get(1).copied(), stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}grep:{RESET} {msg}\n"));
            return;
        }
    };
    let pat_cmp = if ignore_case {
        pattern.to_ascii_lowercase()
    } else {
        String::from(pattern)
    };
    let mut out = String::new();
    for (idx, line) in text.lines().enumerate() {
        let plain = strip_ansi(line);
        let matched = if ignore_case {
            plain.to_ascii_lowercase().contains(&pat_cmp)
        } else {
            plain.contains(&pat_cmp)
        };
        if matched ^ invert {
            if line_numbers {
                let _ = writeln!(out, "{DIM_GRAY}{}:{RESET}{line}", idx + 1);
            } else {
                let _ = writeln!(out, "{line}");
            }
        }
    }
    host.write_str(&out);
}

fn parse_n_flag_and_target<'a>(args: &'a [String], default_n: usize) -> Result<(usize, Option<&'a str>), &'static str> {
    let mut n = default_n;
    let mut target = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n" {
            let Some(val) = args.get(i + 1) else {
                return Err("-n requires a count");
            };
            n = val.parse::<usize>().map_err(|_| "invalid line count")?;
            i += 2;
        } else if let Some(rest) = args[i].strip_prefix("-n") {
            n = rest.parse::<usize>().map_err(|_| "invalid line count")?;
            i += 1;
        } else {
            target = Some(args[i].as_str());
            i += 1;
        }
    }
    Ok((n, target))
}

fn cmd_head<H: ShellHost>(host: &mut H, args: &[String], stdin: Option<&str>) {
    let (n, target) = match parse_n_flag_and_target(args, 10) {
        Ok(v) => v,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}head:{RESET} {msg}\n"));
            return;
        }
    };
    let text = match read_text_source(host, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}head:{RESET} {msg}\n"));
            return;
        }
    };
    let mut out = String::new();
    for line in text.lines().take(n) {
        let _ = writeln!(out, "{line}");
    }
    host.write_str(&out);
}

fn cmd_tail<H: ShellHost>(host: &mut H, args: &[String], stdin: Option<&str>) {
    let (n, target) = match parse_n_flag_and_target(args, 10) {
        Ok(v) => v,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}tail:{RESET} {msg}\n"));
            return;
        }
    };
    let text = match read_text_source(host, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}tail:{RESET} {msg}\n"));
            return;
        }
    };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(n);
    let mut out = String::new();
    for line in &lines[start..] {
        let _ = writeln!(out, "{line}");
    }
    host.write_str(&out);
}

fn cmd_wc<H: ShellHost>(host: &mut H, args: &[String], stdin: Option<&str>) {
    let mut lines_only = false;
    let mut words_only = false;
    let mut bytes_only = false;
    let mut target = None;
    for a in args {
        match a.as_str() {
            "-l" => lines_only = true,
            "-w" => words_only = true,
            "-c" => bytes_only = true,
            _ => target = Some(a.as_str()),
        }
    }
    let text = match read_text_source(host, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}wc:{RESET} {msg}\n"));
            return;
        }
    };
    let lc = text.lines().count();
    let wc = text.split_whitespace().count();
    let bc = text.len();
    if lines_only {
        host.write_str(&format!("{lc}\n"));
    } else if words_only {
        host.write_str(&format!("{wc}\n"));
    } else if bytes_only {
        host.write_str(&format!("{bc}\n"));
    } else {
        host.write_str(&format!("{lc:>7} {wc:>7} {bc:>7}\n"));
    }
}

fn cmd_spawn<H: ShellHost>(host: &mut H, args: &[String], launch_env: &[(&str, &str)]) {
    if args.is_empty() {
        host.write_str(
            "usage: spawn <elf> [--tier system|user|untrusted] [--quota 4M] [--as <alias>]\n",
        );
        return;
    }

    let mut elf_name: Option<&str> = None;
    let mut tier = TrustTier::User;
    let mut quota_bytes = default_spawn_quota_bytes(host);
    let mut alias: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tier" => {
                let Some(val) = args.get(i + 1) else {
                    host.write_str(&format!("{BOLD_RED}spawn:{RESET} --tier requires a value\n"));
                    return;
                };
                tier = match val.as_str() {
                    "system" => TrustTier::System,
                    "user" => TrustTier::User,
                    "untrusted" => TrustTier::Untrusted,
                    other => {
                        host.write_str(&format!(
                            "{BOLD_RED}spawn:{RESET} invalid tier '{other}' (expected system|user|untrusted)\n"
                        ));
                        return;
                    }
                };
                i += 2;
            }
            "--quota" => {
                let Some(val) = args.get(i + 1) else {
                    host.write_str(&format!("{BOLD_RED}spawn:{RESET} --quota requires a value\n"));
                    return;
                };
                match parse_human_size(val) {
                    Ok(bytes) if bytes > 0 => quota_bytes = bytes,
                    _ => {
                        host.write_str(&format!(
                            "{BOLD_RED}spawn:{RESET} invalid quota '{val}' (e.g. 512K, 4M, 0x400000)\n"
                        ));
                        return;
                    }
                }
                i += 2;
            }
            "--as" => {
                let Some(val) = args.get(i + 1) else {
                    host.write_str(&format!("{BOLD_RED}spawn:{RESET} --as requires an alias\n"));
                    return;
                };
                alias = Some(val.as_str());
                i += 2;
            }
            flag if flag.starts_with('-') => {
                host.write_str(&format!("{BOLD_RED}spawn:{RESET} unknown flag '{flag}'\n"));
                return;
            }
            pos => {
                if elf_name.is_some() {
                    host.write_str(&format!(
                        "{BOLD_RED}spawn:{RESET} unexpected extra argument '{pos}'\n"
                    ));
                    return;
                }
                elf_name = Some(pos);
                i += 1;
            }
        }
    }

    let Some(elf) = elf_name else {
        host.write_str(&format!("{BOLD_RED}spawn:{RESET} missing ELF filename\n"));
        return;
    };

    match host.spawn_from_initrd_with_env(elf, alias, tier, quota_bytes, launch_env) {
        Ok((assigned_alias, cap_id, domain_id)) => {
            let msg = format!(
                "{BOLD_GREEN}spawned{RESET} {BOLD_CYAN}{assigned_alias}{RESET} (@{}, dom={domain_id}) from '{elf}' [tier={}, quota={}]\n",
                cap_id.raw(),
                trust_tier_name(tier),
                format_human_size(quota_bytes)
            );
            host.write_str(&msg);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}spawn:{RESET} failed to spawn '{elf}': {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_revoke<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str("usage: revoke <alias|@cap>\n");
        return;
    };
    let domains = host.list_domains();
    let (label, cap_id) = match resolve_cap_target(Some(target), &domains) {
        Ok(v) => v,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}revoke:{RESET} {msg}\n"));
            return;
        }
    };

    match host.revoke_cap(cap_id) {
        Ok(count) => {
            host.write_str(&format!(
                "{BOLD_GREEN}revoked{RESET} {BOLD_CYAN}{label}{RESET} (@{}): {count} CDT node(s) torn down\n",
                cap_id.raw()
            ));
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}revoke:{RESET} {label} (@{}) denied: {} ({e})\n",
                cap_id.raw(),
                errno_name(e)
            ));
        }
    }
}

fn cmd_net<H: ShellHost>(host: &mut H) {
    match host.net_info() {
        Ok(info) => {
            let mut out = String::new();
            let _ = writeln!(out, "{BOLD_WHITE}Network Interface Status{RESET}");
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}MAC Address:{RESET}  {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                info.mac[0], info.mac[1], info.mac[2], info.mac[3], info.mac[4], info.mac[5]
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}IPv4 Address:{RESET} {}",
                format_ipv4(info.ip)
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}Netmask:{RESET}      {}",
                format_ipv4(info.mask)
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}Gateway:{RESET}      {}",
                format_ipv4(info.gateway)
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}IOMMU:{RESET}        {BOLD_GREEN}{}{RESET} (kind={})",
                iommu_kind_name(info.iommu_kind),
                info.iommu_kind
            );
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}net:{RESET} error {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn resolve_host_or_ipv4<H: ShellHost>(host: &mut H, s: &str) -> Result<[u8; 4], String> {
    if let Ok(ip) = parse_ipv4(s) {
        return Ok(ip);
    }
    host.net_dns_resolve(s)
        .map_err(|e| format!("DNS lookup failed for '{s}': {} ({e})", errno_name(e)))
}

fn cmd_dns<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(name) = args.first().map(String::as_str) else {
        host.write_str("usage: dns <hostname>\n");
        return;
    };
    match host.net_dns_resolve(name) {
        Ok(ip) => {
            host.write_str(&format!(
                "{BOLD_CYAN}{name}{RESET} -> {BOLD_GREEN}{}{RESET}\n",
                format_ipv4(ip)
            ));
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}dns:{RESET} lookup '{name}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_ping<H: ShellHost>(host: &mut H, args: &[String]) {
    const DEFAULT_PING_IP: [u8; 4] = [10, 0, 2, 2];
    const DEFAULT_PING_COUNT: u16 = 3;
    const MAX_PING_COUNT: u16 = 10;

    let ip = match args.first() {
        None => DEFAULT_PING_IP,
        Some(s) => match resolve_host_or_ipv4(host, s) {
            Ok(addr) => addr,
            Err(msg) => {
                host.write_str(&format!("{BOLD_RED}ping:{RESET} {msg}\n"));
                return;
            }
        },
    };

    let count = match args.get(1) {
        None => DEFAULT_PING_COUNT,
        Some(s) => match parse_u64_auto(s) {
            Ok(v) if v >= 1 => (v as u16).min(MAX_PING_COUNT),
            _ => {
                host.write_str(&format!(
                    "{BOLD_RED}ping:{RESET} invalid count '{s}' (expected 1..={MAX_PING_COUNT})\n"
                ));
                return;
            }
        },
    };

    let ip_str = format_ipv4(ip);
    let mut received: u16 = 0;
    for seq in 1..=count {
        match host.net_ping(ip, seq) {
            Ok(rtt_us) => {
                received += 1;
                host.write_str(&format!(
                    "64 bytes from {ip_str}: icmp_seq={seq} time={rtt_us} us\n"
                ));
            }
            Err(e) => {
                host.write_str(&format!(
                    "{BOLD_RED}ping:{RESET} {ip_str} icmp_seq={seq} failed: {} ({e})\n",
                    errno_name(e)
                ));
            }
        }
    }
    host.write_str(&format!(
        "{DIM_GRAY}--- {ip_str} ping statistics: {count} transmitted, {received} received ---{RESET}\n"
    ));
}

fn cmd_http<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(raw_target) = args.first().map(String::as_str) else {
        host.write_str("usage: http <http[s]://host[:port][/path] | host[:port] [path]>\n");
        return;
    };

    let (is_https, rest) = if let Some(r) = raw_target.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw_target.strip_prefix("http://") {
        (false, r)
    } else {
        (false, raw_target)
    };

    let (host_port, url_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(&rest[idx..])),
        None => (rest, None),
    };

    let default_port = if is_https { 443u16 } else { 80u16 };
    let (host_only, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) if port > 0 => (h, port),
            _ => {
                host.write_str(&format!("{BOLD_RED}http:{RESET} invalid port '{p}'\n"));
                return;
            }
        },
        None => (host_port, default_port),
    };

    let ip = match resolve_host_or_ipv4(host, host_only) {
        Ok(ip) => ip,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}http:{RESET} {msg}\n"));
            return;
        }
    };

    let path = match (url_path, args.get(1).map(String::as_str)) {
        (Some(p), _) if !p.is_empty() => p,
        (_, Some(p)) if !p.is_empty() => p,
        _ => "/",
    };

    let scheme = if is_https { "https" } else { "http" };
    let resp = if is_https {
        host.net_https_get(ip, port, host_only, path)
    } else {
        host.net_http_get(ip, port, host_port, path)
    };

    match resp {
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
                    "{DIM_GRAY}{scheme}://{host_port}{path} ({} binary bytes):{RESET}",
                    bytes.len()
                );
                format_hex_dump(&bytes, 0, &mut out);
                host.write_str(&out);
            }
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}http:{RESET} GET {scheme}://{host_port}{path} failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_describe<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str("usage: describe <target>\n");
        return;
    };
    match host.describe_service(target) {
        Ok(desc) => {
            let mut out = desc;
            if !out.ends_with('\n') {
                out.push('\n');
            }
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}describe:{RESET} '{target}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn cmd_test<H: ShellHost>(host: &mut H) {
    host.write_str("Running Cairn integration self-test suite...\n");
    let (passed, failed, skipped) = host.run_self_tests();
    let status_color = if failed == 0 { BOLD_GREEN } else { BOLD_RED };
    let msg = format!(
        "{status_color}Self-test results:{RESET} {BOLD_GREEN}{passed} passed{RESET}, {status_color}{failed} failed{RESET}, {YELLOW}{skipped} skipped{RESET}\n"
    );
    host.write_str(&msg);
}

// --- Parsing & Formatting Helpers ---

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
enum TagEdit {
    Add(String, String),
    RemoveExact(String, String),
    RemoveKeyOrLabel(String),
}

fn parse_tag_edit_token(tok: &str) -> Result<TagEdit, String> {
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

fn as_printable_utf8(bytes: &[u8]) -> Option<&str> {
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

/// Resolve an optional domain alias or `@<slot>` capability handle against local domains.
fn resolve_cap_target(
    arg: Option<&str>,
    domains: &[ShellDomainEntry],
) -> Result<(String, CapId), String> {
    let Some(raw) = arg else {
        if let Some(d) = domains.iter().find(|d| d.alias == "init") {
            return Ok((d.alias.clone(), CapId(d.cap_id)));
        }
        return Ok(("init".to_string(), CapId::SELF_DOMAIN));
    };

    if let Some(num_str) = raw.strip_prefix('@') {
        let slot: u32 = num_str
            .parse()
            .map_err(|_| format!("invalid capability handle '{raw}'"))?;
        let label = domains
            .iter()
            .find(|d| d.cap_id == slot)
            .map(|d| d.alias.clone())
            .unwrap_or_else(|| raw.to_string());
        return Ok((label, CapId(slot)));
    }

    if let Some(d) = domains.iter().find(|d| d.alias == raw) {
        return Ok((d.alias.clone(), CapId(d.cap_id)));
    }

    Err(format!(
        "unknown domain alias '{raw}' (use '@<slot>' or run 'ps' to list local aliases)"
    ))
}

/// Format an IPv4 address as dotted-quad decimal text.
fn format_ipv4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// Parse a dotted-quad IPv4 address (`a.b.c.d`).
fn parse_ipv4(s: &str) -> Result<[u8; 4], &'static str> {
    let mut parts = s.split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        let Some(part) = parts.next() else {
            return Err("invalid IPv4 address");
        };
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid IPv4 address");
        }
        *slot = part.parse::<u8>().map_err(|_| "invalid IPv4 octet")?;
    }
    if parts.next().is_some() {
        return Err("invalid IPv4 address");
    }
    Ok(octets)
}

/// Parse decimal or `0x`-prefixed hexadecimal unsigned 64-bit integer.
fn parse_u64_auto(s: &str) -> Result<u64, &'static str> {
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

fn format_uptime(ns: u64) -> String {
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
mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use alloc::vec;
    use cairn_abi::{FlightRecord, cap_rights, errno, flight_event, iommu_kind};

    use crate::{
        ShellCapEntry, ShellFsEntry, ShellKmsgEntry, ShellNetInfo, ShellPciDev,
        ShellStoreObj, ShellStoreSnap, ShellSysInfo, ShellSystemTelemetry, ShellTapSnapshot,
    };

    #[derive(Clone)]
    struct MockStoreEntry {
        id: u64,
        name: String,
        generation: u64,
        sealed: bool,
        tags: Vec<(String, String)>,
        data: Vec<u8>,
    }

    #[derive(Clone)]
    struct MockSnap {
        name: String,
        txg: u64,
        entries: Vec<MockStoreEntry>,
    }

    struct MockHost {
        rx: VecDeque<u8>,
        tx: String,
        now_ns: u64,
        domains: Vec<ShellDomainEntry>,
        caps: Vec<ShellCapEntry>,
        records: Vec<FlightRecord>,
        spawned: Vec<(String, Option<String>, TrustTier, u64)>,
        spawned_env: Vec<Vec<(String, String)>>,
        revoked: Vec<CapId>,
        deny_revoke: bool,
        boot_tree: Option<String>,
        store: Vec<MockStoreEntry>,
        snaps: Vec<MockSnap>,
        next_obj_id: u64,
        txg: u64,
        ext4_dirs: Vec<String>,
        ext4_files: Vec<(String, Vec<u8>)>,
        ping_calls: Vec<([u8; 4], u16)>,
        http_calls: Vec<([u8; 4], u16, String, String)>,
        fail_ping_seq: Option<u16>,
        telemetry_frames: VecDeque<ShellSystemTelemetry>,
        auto_quit_top_after_waits: usize,
        wait_calls: usize,
        kmsg_entries: Vec<ShellKmsgEntry>,
        kmsg_dropped: u64,
        service_logs: Vec<(String, Vec<String>)>,
        log_calls: Vec<(String, usize)>,
        exec_calls: Vec<(String, Vec<String>)>,
        exec_props: Vec<Vec<(String, String)>>,
    }

    impl MockHost {
        fn new() -> Self {
            Self {
                rx: VecDeque::new(),
                tx: String::new(),
                now_ns: 12_345_000_000, // 12.345s
                domains: vec![
                    ShellDomainEntry {
                        alias: "init".into(),
                        cap_id: 0,
                        domain_id: 1,
                        trust_tier: TrustTier::System,
                        state: 0,
                        ring_enters: 420,
                        sqes_processed: 1337,
                        faults_inline: 4,
                        faults_pager: 1,
                        quota_used: 512 * 1024,
                        quota_limit: 16 * 1024 * 1024,
                        tap_active: false,
                    },
                    ShellDomainEntry {
                        alias: "blk0".into(),
                        cap_id: 7,
                        domain_id: 2,
                        trust_tier: TrustTier::User,
                        state: 1,
                        ring_enters: 88,
                        sqes_processed: 256,
                        faults_inline: 2,
                        faults_pager: 0,
                        quota_used: 256 * 1024,
                        quota_limit: 4 * 1024 * 1024,
                        tap_active: true,
                    },
                ],
                caps: vec![
                    ShellCapEntry {
                        slot: 0,
                        kind_tag: 1, // Domain
                        rights: cap_rights::ALL,
                        cdt_node: 1,
                        object_id: 1,
                        revoking: false,
                    },
                    ShellCapEntry {
                        slot: 7,
                        kind_tag: 1, // Domain
                        rights: cap_rights::READ | cap_rights::INSPECT | cap_rights::REVOKE,
                        cdt_node: 9,
                        object_id: 2,
                        revoking: false,
                    },
                ],
                records: vec![
                    FlightRecord {
                        timestamp_ns: 1_500_000,
                        event_kind: flight_event::RING_ENTER,
                        domain_id: 1,
                        aux32: 0x03,
                        arg0: 1,
                        arg1: 0,
                    },
                    FlightRecord {
                        timestamp_ns: 2_250_000,
                        event_kind: flight_event::IOMMU_OP,
                        domain_id: 2,
                        aux32: 1,
                        arg0: 0x4000_0000,
                        arg1: 4096,
                    },
                ],
                spawned: Vec::new(),
                spawned_env: Vec::new(),
                revoked: Vec::new(),
                deny_revoke: false,
                boot_tree: None,
                store: Vec::new(),
                snaps: Vec::new(),
                next_obj_id: 1,
                txg: 1,
                ext4_dirs: vec!["/ext4".into()],
                ext4_files: Vec::new(),
                ping_calls: Vec::new(),
                http_calls: Vec::new(),
                fail_ping_seq: None,
                telemetry_frames: VecDeque::new(),
                auto_quit_top_after_waits: 0,
                wait_calls: 0,
                kmsg_entries: Vec::new(),
                kmsg_dropped: 0,
                service_logs: Vec::new(),
                log_calls: Vec::new(),
                exec_calls: Vec::new(),
                exec_props: Vec::new(),
            }
        }

        fn take_out(&mut self) -> String {
            core::mem::take(&mut self.tx)
        }
    }

    impl ShellHost for MockHost {
        fn read_byte(&mut self) -> Option<u8> {
            self.rx.pop_front()
        }

        fn write_str(&mut self, s: &str) {
            const MAX_TX_BYTES: usize = 4 * 1024 * 1024;
            assert!(
                self.tx.len().saturating_add(s.len()) <= MAX_TX_BYTES,
                "MockHost tx exceeded {MAX_TX_BYTES} bytes — runaway output loop in test"
            );
            self.tx.push_str(s);
        }

        fn wait_for_input_or_timeout(&mut self, timeout_ms: u64) {
            const MAX_WAITS: usize = 10_000;
            self.wait_calls += 1;
            assert!(
                self.wait_calls <= MAX_WAITS,
                "MockHost wait_for_input_or_timeout exceeded {MAX_WAITS} calls — infinite loop in test"
            );
            self.now_ns += timeout_ms * 1_000_000;
            // Only count top's frame-refresh waits (>= 100 ms), not short VT100 probe polls.
            if timeout_ms >= 100 && self.auto_quit_top_after_waits > 0 {
                self.auto_quit_top_after_waits -= 1;
                if self.auto_quit_top_after_waits == 0 {
                    self.rx.push_back(b'q');
                }
            }
        }

        fn monotonic_ns(&mut self) -> u64 {
            self.now_ns
        }

        fn sys_info(&mut self) -> ShellSysInfo {
            ShellSysInfo {
                online_cpus: 4,
                total_frames: 65_536, // 256 MiB
                free_frames: 60_000,
                sqpoll_serviced: 9001,
                iommu_kind: iommu_kind::ARM_SMMUV3,
                arch_name: "aarch64",
            }
        }

        fn pci_devices(&mut self) -> Vec<ShellPciDev> {
            vec![ShellPciDev {
                idx: 0,
                bus: 0,
                dev: 2,
                func: 0,
                vendor_id: 0x1af4,
                device_id: 0x1042,
                class: 0x01,
                subclass: 0x00,
                irq_line: 36,
                bar0: 0x1000_0000,
                bar0_size: 16 * 1024,
                has_virtio_caps: true,
            }]
        }

        fn list_domains(&mut self) -> Vec<ShellDomainEntry> {
            self.domains.clone()
        }

        fn inspect_caps(&mut self, _target_cap: CapId) -> Result<Vec<ShellCapEntry>, i64> {
            Ok(self.caps.clone())
        }

        fn read_flight_records(
            &mut self,
            _target_cap: CapId,
        ) -> Result<(Vec<FlightRecord>, u64), i64> {
            Ok((self.records.clone(), 42))
        }

        fn tap_snapshot(&mut self, ipc_group: u32) -> Result<ShellTapSnapshot, i64> {
            Ok(ShellTapSnapshot {
                ipc_group,
                upstream_sq_tail: 10,
                upstream_sq_head: 9,
                upstream_cq_tail: 8,
                upstream_cq_head: 8,
                downstream_sq_tail: 10,
                downstream_sq_head: 10,
                downstream_cq_tail: 9,
                downstream_cq_head: 8,
                slab_preview: b"CAIRN-IPC-PING\x00\x01".to_vec(),
            })
        }

        fn list_initrd(&mut self) -> Vec<(String, usize)> {
            vec![
                ("ping.elf".into(), 32_768),
                ("virtio-blk.elf".into(), 65_536),
            ]
        }

        fn spawn_from_initrd(
            &mut self,
            elf_name: &str,
            alias: Option<&str>,
            tier: TrustTier,
            quota_bytes: u64,
        ) -> Result<(String, CapId, u32), i64> {
            self.spawn_from_initrd_with_env(elf_name, alias, tier, quota_bytes, &[])
        }

        fn spawn_from_initrd_with_env(
            &mut self,
            elf_name: &str,
            alias: Option<&str>,
            tier: TrustTier,
            quota_bytes: u64,
            launch_env: &[(&str, &str)],
        ) -> Result<(String, CapId, u32), i64> {
            let assigned = alias.unwrap_or("ping0").to_string();
            self.spawned.push((
                elf_name.to_string(),
                alias.map(str::to_string),
                tier,
                quota_bytes,
            ));
            self.spawned_env.push(
                launch_env
                    .iter()
                    .map(|&(k, v)| (String::from(k), String::from(v)))
                    .collect(),
            );
            Ok((assigned, CapId(12), 5))
        }

        fn revoke_cap(&mut self, cap_id: CapId) -> Result<u64, i64> {
            if self.deny_revoke {
                return Err(errno::ERR_PERM);
            }
            self.revoked.push(cap_id);
            Ok(3)
        }

        fn blk_info(&mut self) -> Result<(u64, u32, String), i64> {
            Ok((131_072, iommu_kind::ARM_SMMUV3, "FAT32 (CAIRN_BOOT)".into()))
        }

        fn blk_read_sector(&mut self, _lba: u64) -> Result<[u8; 512], i64> {
            let mut buf = [0u8; 512];
            buf[0..4].copy_from_slice(b"CAIR");
            buf[510] = 0x55;
            buf[511] = 0xaa;
            Ok(buf)
        }

        fn fs_ls(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64> {
            if path.starts_with("/ext4") {
                let norm = path.trim_end_matches('/');
                if !self.ext4_dirs.iter().any(|d| d == norm) {
                    return Err(errno::ERR_INVAL);
                }
                let prefix = format!("{norm}/");
                let mut entries = Vec::new();
                for d in &self.ext4_dirs {
                    if let Some(rest) = d.strip_prefix(&prefix) {
                        if !rest.is_empty() && !rest.contains('/') {
                            entries.push(ShellFsEntry {
                                name: rest.into(),
                                size: 0,
                                is_dir: true,
                            });
                        }
                    }
                }
                for (f, data) in &self.ext4_files {
                    if let Some(rest) = f.strip_prefix(&prefix) {
                        if !rest.is_empty() && !rest.contains('/') {
                            entries.push(ShellFsEntry {
                                name: rest.into(),
                                size: data.len() as u32,
                                is_dir: false,
                            });
                        }
                    }
                }
                return Ok(entries);
            }
            Ok(vec![
                ShellFsEntry {
                    name: "boot".into(),
                    size: 0,
                    is_dir: true,
                },
                ShellFsEntry {
                    name: "README.TXT".into(),
                    size: 18,
                    is_dir: false,
                },
            ])
        }

        fn fs_cat(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
            if path.starts_with("/ext4") {
                if let Some((_, data)) = self.ext4_files.iter().find(|(p, _)| p == path) {
                    return Ok(data[..data.len().min(max_bytes)].to_vec());
                }
                return Err(errno::ERR_INVAL);
            }
            if path == "/README.TXT" {
                let data = b"Hello from Cairn!\n";
                Ok(data[..data.len().min(max_bytes)].to_vec())
            } else {
                Err(errno::ERR_INVAL)
            }
        }

        fn boot_tree_source(&mut self) -> Option<String> {
            self.boot_tree.clone()
        }

        fn store_query(&mut self, filters: &[(&str, &str)]) -> Result<Vec<ShellStoreObj>, i64> {
            let mut out = Vec::new();
            for e in &self.store {
                let matches = filters
                    .iter()
                    .all(|(fk, fv)| e.tags.iter().any(|(k, v)| k == fk && v == fv));
                if matches {
                    out.push(ShellStoreObj {
                        id: e.id,
                        name: e.name.clone(),
                        size: e.data.len() as u64,
                        generation: e.generation,
                        sealed: e.sealed,
                        tags: e.tags.clone(),
                    });
                }
            }
            Ok(out)
        }

        fn store_put(
            &mut self,
            name: &str,
            tags: &[(&str, &str)],
            data: &[u8],
        ) -> Result<u64, i64> {
            self.txg += 1;
            let owned_tags: Vec<(String, String)> = tags
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect();
            if let Some(existing) = self.store.iter_mut().find(|e| e.name == name) {
                if existing.sealed {
                    return Err(errno::ERR_PERM);
                }
                existing.generation += 1;
                existing.tags = owned_tags;
                existing.data = data.to_vec();
                return Ok(existing.id);
            }
            let id = self.next_obj_id;
            self.next_obj_id += 1;
            self.store.push(MockStoreEntry {
                id,
                name: name.into(),
                generation: 1,
                sealed: false,
                tags: owned_tags,
                data: data.to_vec(),
            });
            Ok(id)
        }

        fn store_append(&mut self, name: &str, data: &[u8]) -> Result<(), i64> {
            let Some(entry) = self.store.iter_mut().find(|e| e.name == name) else {
                return Err(errno::ERR_INVAL);
            };
            if entry.sealed {
                return Err(errno::ERR_PERM);
            }
            self.txg += 1;
            entry.generation += 1;
            entry.data.extend_from_slice(data);
            Ok(())
        }

        fn store_get(&mut self, name: &str) -> Result<Vec<u8>, i64> {
            self.store
                .iter()
                .find(|e| e.name == name)
                .map(|e| e.data.clone())
                .ok_or(errno::ERR_INVAL)
        }

        fn store_tag_edit(
            &mut self,
            name: &str,
            add: &[(&str, &str)],
            remove: &[(&str, &str)],
        ) -> Result<Vec<(String, String)>, i64> {
            let Some(entry) = self.store.iter_mut().find(|e| e.name == name) else {
                return Err(errno::ERR_INVAL);
            };
            if entry.sealed {
                return Err(errno::ERR_PERM);
            }
            for (rk, rv) in remove {
                if rv.is_empty() {
                    entry
                        .tags
                        .retain(|(k, v)| !(k == rk || (k == "tag" && v == rk)));
                } else {
                    entry.tags.retain(|(k, v)| !(k == rk && v == rv));
                }
            }
            for (ak, av) in add {
                if *ak == "tag" {
                    if !entry.tags.iter().any(|(k, v)| k == "tag" && v == av) {
                        entry.tags.push(((*ak).into(), (*av).into()));
                    }
                } else if let Some(slot) = entry.tags.iter_mut().find(|(k, _)| k == ak) {
                    slot.1 = (*av).into();
                } else {
                    entry.tags.push(((*ak).into(), (*av).into()));
                }
            }
            entry.generation += 1;
            Ok(entry.tags.clone())
        }

        fn store_seal(&mut self, name: &str) -> Result<(), i64> {
            let Some(entry) = self.store.iter_mut().find(|e| e.name == name) else {
                return Err(errno::ERR_INVAL);
            };
            entry.sealed = true;
            Ok(())
        }

        fn store_delete(&mut self, name: &str) -> Result<(), i64> {
            let Some(idx) = self.store.iter().position(|e| e.name == name) else {
                return Err(errno::ERR_INVAL);
            };
            if self.store[idx].sealed {
                return Err(errno::ERR_PERM);
            }
            self.store.remove(idx);
            self.txg += 1;
            Ok(())
        }

        fn store_snap_create(&mut self, name: &str) -> Result<u64, i64> {
            self.txg += 1;
            self.snaps.retain(|s| s.name != name);
            self.snaps.push(MockSnap {
                name: name.into(),
                txg: self.txg,
                entries: self.store.clone(),
            });
            Ok(self.txg)
        }

        fn store_snap_list(&mut self) -> Result<Vec<ShellStoreSnap>, i64> {
            Ok(self
                .snaps
                .iter()
                .map(|s| ShellStoreSnap {
                    name: s.name.clone(),
                    txg: s.txg,
                    object_count: s.entries.len(),
                })
                .collect())
        }

        fn store_rollback(&mut self, name: &str) -> Result<(), i64> {
            let Some(snap) = self.snaps.iter().find(|s| s.name == name).cloned() else {
                return Err(errno::ERR_INVAL);
            };
            self.store = snap.entries;
            self.txg += 1;
            Ok(())
        }

        fn ext4_mkdir(&mut self, path: &str) -> Result<(), i64> {
            let norm = path.trim_end_matches('/');
            if !norm.starts_with("/ext4/") {
                return Err(errno::ERR_INVAL);
            }
            if !self.ext4_dirs.iter().any(|d| d == norm) {
                self.ext4_dirs.push(norm.into());
            }
            Ok(())
        }

        fn ext4_write(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
            if !path.starts_with("/ext4/") {
                return Err(errno::ERR_INVAL);
            }
            if let Some(slot) = self.ext4_files.iter_mut().find(|(p, _)| p == path) {
                slot.1 = data.to_vec();
            } else {
                self.ext4_files.push((path.into(), data.to_vec()));
            }
            Ok(())
        }

        fn ext4_rm(&mut self, path: &str) -> Result<(), i64> {
            let norm = path.trim_end_matches('/');
            if let Some(idx) = self.ext4_files.iter().position(|(p, _)| p == norm) {
                self.ext4_files.remove(idx);
                return Ok(());
            }
            if let Some(idx) = self.ext4_dirs.iter().position(|d| d == norm && d != "/ext4") {
                self.ext4_dirs.remove(idx);
                return Ok(());
            }
            Err(errno::ERR_INVAL)
        }

        fn net_info(&mut self) -> Result<ShellNetInfo, i64> {
            Ok(ShellNetInfo {
                mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
                ip: [10, 0, 2, 15],
                mask: [255, 255, 255, 0],
                gateway: [10, 0, 2, 2],
                iommu_kind: iommu_kind::ARM_SMMUV3,
            })
        }

        fn net_ping(&mut self, dst_ip: [u8; 4], seq: u16) -> Result<u64, i64> {
            self.ping_calls.push((dst_ip, seq));
            if self.fail_ping_seq == Some(seq) {
                return Err(errno::ERR_TIMEOUT);
            }
            Ok(250 + u64::from(seq) * 10)
        }

        fn net_http_get(
            &mut self,
            dst_ip: [u8; 4],
            port: u16,
            host_hdr: &str,
            path: &str,
        ) -> Result<Vec<u8>, i64> {
            self.http_calls
                .push((dst_ip, port, host_hdr.into(), path.into()));
            if path == "/missing" {
                return Err(errno::ERR_INVAL);
            }
            Ok(format!("HTTP/1.0 200 OK\r\n\r\nHello from {host_hdr}{path}").into_bytes())
        }

        fn net_dns_resolve(&mut self, hostname: &str) -> Result<[u8; 4], i64> {
            match hostname {
                "example.com" => Ok([93, 184, 216, 34]),
                "cairn.local" => Ok([10, 0, 2, 2]),
                _ => Err(errno::ERR_INVAL),
            }
        }

        fn net_https_get(
            &mut self,
            dst_ip: [u8; 4],
            port: u16,
            host_hdr: &str,
            path: &str,
        ) -> Result<Vec<u8>, i64> {
            self.http_calls
                .push((dst_ip, port, host_hdr.into(), path.into()));
            Ok(format!("HTTP/1.1 200 OK\r\n\r\nTLS13 from {host_hdr}{path}").into_bytes())
        }

        fn describe_service(&mut self, target: &str) -> Result<String, i64> {
            match target {
                "blk0" | "@7" => Ok(
                    "service=virtio-blk v1\nops: BLK_INFO, BLK_READ, SVC_OP_DESCRIBE\n".into(),
                ),
                "init" | "@0" => Ok("service=init v1\nops: SVC_OP_DESCRIBE\n".into()),
                _ => Err(errno::ERR_BADCAP),
            }
        }

        fn system_telemetry(&mut self) -> Option<ShellSystemTelemetry> {
            self.telemetry_frames.pop_front()
        }

        fn read_kmsg(&mut self) -> Result<(Vec<ShellKmsgEntry>, u64), i64> {
            Ok((self.kmsg_entries.clone(), self.kmsg_dropped))
        }

        fn read_service_logs(&mut self, service: &str, max_lines: usize) -> Result<Vec<String>, i64> {
            self.log_calls.push((service.into(), max_lines));
            if let Some((_, lines)) = self.service_logs.iter().find(|(s, _)| s == service) {
                let start = lines.len().saturating_sub(max_lines);
                Ok(lines[start..].to_vec())
            } else {
                Err(errno::ERR_INVAL)
            }
        }

        fn exec_program(&mut self, name: &str, args: &[&str]) -> Result<Option<i64>, i64> {
            self.exec_program_with_props(name, args, &[])
        }

        fn exec_program_with_props(
            &mut self,
            name: &str,
            args: &[&str],
            props: &[(&str, &str)],
        ) -> Result<Option<i64>, i64> {
            let mut buf = String::new();
            let res = self.exec_program_capture(name, args, props, &mut buf);
            if !buf.is_empty() {
                self.write_str(&buf);
            }
            res
        }

        fn exec_program_capture(
            &mut self,
            name: &str,
            args: &[&str],
            props: &[(&str, &str)],
            captured_out: &mut String,
        ) -> Result<Option<i64>, i64> {
            self.exec_calls.push((
                name.into(),
                args.iter().map(|s| (*s).into()).collect(),
            ));
            self.exec_props.push(
                props
                    .iter()
                    .map(|&(k, v)| (String::from(k), String::from(v)))
                    .collect(),
            );
            match name {
                "smp-probe" | "smp-probe.elf" => {
                    captured_out.push_str("smp-probe: 4 CPUs online OK\n");
                    Ok(Some(0))
                }
                "dmesg" | "dmesg.elf" => {
                    captured_out.push_str("[  12.4ms] [HW   ] ecam=0x4010000000\n[  25.0ms] [IOMMU] smmuv3 active\n");
                    Ok(Some(0))
                }
                "lspci" | "lspci.elf" => {
                    captured_out.push_str("00:02.0 1af4:1042 [VirtIO]\n");
                    Ok(Some(0))
                }
                "top" | "top.elf" => {
                    captured_out.push_str("cairn top: blk0 init\n");
                    Ok(Some(0))
                }
                "fault-probe" => Ok(Some(139)),
                "broken-elf" => Err(errno::ERR_NOMEM),
                "edit" => Ok(Some(0)),
                _ => Ok(None),
            }
        }

        fn inspect_domain_env(&mut self, target: &str) -> Result<Vec<(String, String)>, i64> {
            match target {
                "blk0" | "@7" => Ok(vec![("LOG".into(), "info".into())]),
                _ => Err(errno::ERR_PERM),
            }
        }

        fn wall_clock_unix_secs(&mut self) -> Option<u64> {
            Some(1_798_270_000) // 2026-12-26 07:26:40 UTC
        }

        fn random_bytes(&mut self, dst: &mut [u8]) -> Result<usize, i64> {
            for (i, b) in dst.iter_mut().enumerate() {
                *b = (0xA0u8).wrapping_add(i as u8);
            }
            Ok(dst.len())
        }

        fn run_self_tests(&mut self) -> (u32, u32, u32) {
            (19, 0, 1)
        }

        fn shutdown(&mut self, exit_code: u32) -> ! {
            panic!("mock shutdown({exit_code})")
        }
    }

    #[test]
    fn commands_sysinfo_ps_caps_trace_tap_lspci_iommu() {
        let mut host = MockHost::new();

        exec_command(&mut host, "sysinfo");
        let out = host.take_out();
        assert!(out.contains("aarch64"));
        assert!(out.contains("ARM SMMUv3"));
        assert!(out.contains("9001"));

        exec_command(&mut host, "ps");
        let out = host.take_out();
        assert!(out.contains("init"));
        assert!(out.contains("blk0"));
        assert!(out.contains("RUNNING"));
        assert!(out.contains("PARKED"));
        assert!(out.contains("[TAP]"));

        exec_command(&mut host, "caps");
        let out = host.take_out();
        assert!(out.contains("@0"));
        assert!(out.contains("Domain"));
        assert!(out.contains("RWXMGVSTDIPQ"));
        assert!(out.contains("ACTIVE"));

        exec_command(&mut host, "trace blk0");
        let out = host.take_out();
        assert!(out.contains("write_seq: 42"));
        assert!(out.contains("RING_ENTER"));
        assert!(out.contains("IOMMU_OP"));
        assert!(out.contains("1.500"));

        exec_command(&mut host, "tap 3");
        let out = host.take_out();
        assert!(out.contains("IPC Group"));
        assert!(out.contains("CAIRN-IPC-PING"));

        exec_command(&mut host, "lspci");
        let out = host.take_out();
        assert!(out.contains("00:02.0"));
        assert!(out.contains("1af4:1042"));
        assert!(out.contains("[VirtIO]"));

        exec_command(&mut host, "iommu");
        let out = host.take_out();
        assert!(out.contains("ARM SMMUv3"));
        assert!(out.contains("FAT32 (CAIRN_BOOT)"));
    }

    #[test]
    fn commands_blk_fs_initrd_spawn_revoke_help_test_top() {
        let mut host = MockHost::new();

        exec_command(&mut host, "blk info");
        let out = host.take_out();
        assert!(out.contains("131072 sectors"));
        assert!(out.contains("FAT32"));

        exec_command(&mut host, "blk read 0");
        let out = host.take_out();
        assert!(out.contains("43 41 49 52"));
        assert!(out.contains("55 aa"));

        exec_command(&mut host, "ls /");
        let out = host.take_out();
        assert!(out.contains("boot/"));
        assert!(out.contains("README.TXT"));

        exec_command(&mut host, "cat /README.TXT");
        assert_eq!(host.take_out(), "Hello from Cairn!\n");

        exec_command(&mut host, "hexdump /README.TXT 16");
        let out = host.take_out();
        assert!(out.contains("48 65 6c 6c"));

        exec_command(&mut host, "initrd");
        let out = host.take_out();
        assert!(out.contains("ping.elf"));
        assert!(out.contains("virtio-blk.elf"));

        exec_command(
            &mut host,
            "spawn ping.elf --tier untrusted --quota 2M --as myping",
        );
        let out = host.take_out();
        assert!(out.contains("spawned"));
        assert!(out.contains("myping"));
        assert!(out.contains("@12"));
        assert_eq!(
            host.spawned[0],
            (
                "ping.elf".into(),
                Some("myping".into()),
                TrustTier::Untrusted,
                2 * 1024 * 1024
            )
        );

        exec_command(&mut host, "revoke blk0");
        let out = host.take_out();
        assert!(out.contains("revoked"));
        assert!(out.contains("3 CDT node(s)"));
        assert_eq!(host.revoked, vec![CapId(7)]);

        host.deny_revoke = true;
        exec_command(&mut host, "revoke @0");
        let out = host.take_out();
        assert!(out.contains("ERR_PERM"));

        exec_command(&mut host, "help");
        let out = host.take_out();
        assert!(out.contains("System & Telemetry"));
        assert!(out.contains("blk read"));

        exec_command(&mut host, "test");
        let out = host.take_out();
        assert!(out.contains("19 passed"));

        // Interactive top viewer exits cleanly when 'q' arrives.
        host.rx.push_back(b'q');
        exec_command(&mut host, "top");
        let out = host.take_out();
        assert!(out.contains("cairn top"));
        assert!(out.contains("blk0"));
    }

    #[test]
    #[should_panic(expected = "mock shutdown(0)")]
    fn command_shutdown_invokes_host() {
        let mut host = MockHost::new();
        exec_command(&mut host, "shutdown");
    }

    #[test]
    fn human_size_parsing_and_misc_commands() {
        assert_eq!(parse_human_size("512"), Ok(512));
        assert_eq!(parse_human_size("0x2000"), Ok(0x2000));
        assert_eq!(parse_human_size("64K"), Ok(64 * 1024));
        assert_eq!(parse_human_size("4M"), Ok(4 * 1024 * 1024));
        assert_eq!(parse_human_size("1GiB"), Ok(1024 * 1024 * 1024));
        assert!(parse_human_size("bad").is_err());

        assert_eq!(
            parse_args("echo \"hello world\" 'single'"),
            vec!["echo", "hello world", "single"]
        );

        let mut host = MockHost::new();
        exec_command(&mut host, "echo \"hello cairn\"");
        assert_eq!(host.take_out(), "hello cairn\n");

        exec_command(&mut host, "uptime");
        assert!(host.take_out().contains("12.345s"));

        exec_command(&mut host, "clear");
        assert_eq!(host.take_out(), "\x1b[2J\x1b[H");

        exec_command(&mut host, "nonexistent");
        assert!(host.take_out().contains("unknown command 'nonexistent'"));
    }

    #[test]
    fn command_sv_status_manifest_and_fallback() {
        let mut host = MockHost::new();

        // Fallback when boot_tree_source() returns None.
        exec_command(&mut host, "sv");
        let out = host.take_out();
        assert!(out.contains("init"));
        assert!(out.contains("RUNNING @0"));
        assert!(out.contains("blk0"));

        exec_command(&mut host, "sv manifest");
        assert!(host.take_out().contains("no boot.tree manifest"));

        // With a declared boot.tree manifest + ad-hoc domain.
        host.boot_tree = Some(
            "# boot manifest\nsupervisor init tier=system {\n    service blk0 elf=virtio-blk.elf tier=system quota=4M restart=on-fault\n    service net0 elf=virtio-net.elf tier=system quota=4M optional=true\n}\n"
                .into(),
        );
        host.domains.push(ShellDomainEntry {
            alias: "ping0".into(),
            cap_id: 12,
            domain_id: 3,
            trust_tier: TrustTier::User,
            state: 0,
            ring_enters: 1,
            sqes_processed: 1,
            faults_inline: 0,
            faults_pager: 0,
            quota_used: 4096,
            quota_limit: 4 * 1024 * 1024,
            tap_active: false,
        });

        exec_command(&mut host, "sv status");
        let out = host.take_out();
        assert!(out.contains("init"));
        assert!(out.contains("blk0"));
        assert!(out.contains("OPTIONAL"));
        assert!(out.contains("ping0"));
        assert!(out.contains("RUNNING @12"));

        exec_command(&mut host, "sv manifest");
        let out = host.take_out();
        assert!(out.contains("1 │"));
        assert!(out.contains("supervisor init tier=system {"));
        assert!(out.contains("virtio-blk.elf"));

        exec_command(&mut host, "sv bogus");
        assert!(host.take_out().contains("usage: sv [status|manifest]"));

        exec_command(&mut host, "help");
        assert!(host.take_out().contains("sv"));
    }

    #[test]
    fn tag_grammar_parsing_and_formatting() {
        assert_eq!(
            parse_tag_token("#config"),
            Some(("tag".into(), "config".into()))
        );
        assert_eq!(
            parse_tag_token("app=httpd"),
            Some(("app".into(), "httpd".into()))
        );
        assert_eq!(
            parse_tag_token("env:prod"),
            Some(("env".into(), "prod".into()))
        );
        assert_eq!(parse_tag_token("#"), None);
        assert_eq!(parse_tag_token("/ext4/a:b"), None);
        assert_eq!(parse_tag_token("-foo=bar"), None);
        assert_eq!(parse_tag_token("+foo=bar"), None);
        assert_eq!(parse_tag_token("=val"), None);
        assert_eq!(parse_tag_token("key="), None);
        assert_eq!(parse_tag_token("plainword"), None);

        assert_eq!(
            parse_tag_edit_token("+#prod"),
            Ok(TagEdit::Add("tag".into(), "prod".into()))
        );
        assert_eq!(
            parse_tag_edit_token("+prod"),
            Ok(TagEdit::Add("tag".into(), "prod".into()))
        );
        assert_eq!(
            parse_tag_edit_token("+app=httpd"),
            Ok(TagEdit::Add("app".into(), "httpd".into()))
        );
        assert_eq!(
            parse_tag_edit_token("+env:staging"),
            Ok(TagEdit::Add("env".into(), "staging".into()))
        );
        assert_eq!(
            parse_tag_edit_token("-#draft"),
            Ok(TagEdit::RemoveExact("tag".into(), "draft".into()))
        );
        assert_eq!(
            parse_tag_edit_token("-env=dev"),
            Ok(TagEdit::RemoveExact("env".into(), "dev".into()))
        );
        assert_eq!(
            parse_tag_edit_token("-app"),
            Ok(TagEdit::RemoveKeyOrLabel("app".into()))
        );
        assert!(parse_tag_edit_token("bare").is_err());

        assert_eq!(format_tag_pair("tag", "config"), "#config");
        assert_eq!(format_tag_pair("app", "httpd"), "app=httpd");
    }

    #[test]
    fn store_scope_put_ls_cat_append_tag_seal_snap_rollback_rm() {
        let mut host = MockHost::new();
        let mut state = ShellState::default();

        // Set working scope and verify prompt label.
        exec_command_with_state(&mut host, &mut state, "use #config app=httpd");
        let out = host.take_out();
        assert!(out.contains("#config"));
        assert!(out.contains("app"));
        assert_eq!(state.scope_label(), "#config app=httpd");

        // `put` auto-applies active scope + inline tags.
        exec_command_with_state(
            &mut host,
            &mut state,
            "put httpd.conf \"port = 8080\" env:prod",
        );
        let out = host.take_out();
        assert!(out.contains("saved"));
        assert!(out.contains("httpd.conf"));
        assert!(out.contains("11 bytes"));
        assert!(out.contains("#config"));

        // Create a second object outside the current scope by clearing scope first.
        exec_command_with_state(&mut host, &mut state, "use clear");
        assert_eq!(state.scope_label(), "");
        let _ = host.take_out();

        exec_command_with_state(&mut host, &mut state, "put notes.md \"hello cairn\" #notes");
        let _ = host.take_out();

        // Unscoped `ls` lists both objects.
        exec_command_with_state(&mut host, &mut state, "ls");
        let out = host.take_out();
        assert!(out.contains("httpd.conf"));
        assert!(out.contains("notes.md"));
        assert!(out.contains("NAME"));
        assert!(out.contains("FLAGS"));

        // Scoped `ls` auto-filters to active scope.
        exec_command_with_state(&mut host, &mut state, "use #config app=httpd");
        let _ = host.take_out();
        exec_command_with_state(&mut host, &mut state, "ls");
        let out = host.take_out();
        assert!(out.contains("httpd.conf"));
        assert!(!out.contains("notes.md"));

        // Clear scope with `use /` and verify inline filter works.
        exec_command_with_state(&mut host, &mut state, "use /");
        assert_eq!(state.scope_label(), "");
        let _ = host.take_out();
        exec_command_with_state(&mut host, &mut state, "ls #notes");
        let out = host.take_out();
        assert!(out.contains("notes.md"));
        assert!(!out.contains("httpd.conf"));

        // `cat` reads store objects (UTF-8) and falls back to hex dump for binary payloads.
        exec_command_with_state(&mut host, &mut state, "cat httpd.conf");
        assert_eq!(host.take_out(), "port = 8080\n");

        host.store_put("blob.bin", &[("tag", "bin")], &[0xde, 0xad, 0xbe, 0xef, 0x00])
            .unwrap();
        exec_command_with_state(&mut host, &mut state, "cat blob.bin");
        let out = host.take_out();
        assert!(out.contains("binary bytes"));
        assert!(out.contains("de ad be ef 00"));

        // `append` extends an object.
        exec_command_with_state(&mut host, &mut state, "append notes.md \" + more\"");
        assert!(host.take_out().contains("appended"));
        exec_command_with_state(&mut host, &mut state, "cat notes.md");
        assert_eq!(host.take_out(), "hello cairn + more\n");

        // `tag` displays and edits tags (+label, +k=v, -#label, -key).
        exec_command_with_state(&mut host, &mut state, "tag httpd.conf");
        let out = host.take_out();
        assert!(out.contains("#config"));
        assert!(out.contains("httpd"));
        assert!(out.contains("prod"));

        exec_command_with_state(
            &mut host,
            &mut state,
            "tag httpd.conf +#pinned +tier=edge -env",
        );
        let out = host.take_out();
        assert!(out.contains("#pinned"));
        assert!(out.contains("edge"));
        assert!(!out.contains("prod"));

        // `snap` creates & lists O(1) snapshots; `rollback` restores previous state.
        exec_command_with_state(&mut host, &mut state, "snap baseline");
        assert!(host.take_out().contains("snapshot"));
        exec_command_with_state(&mut host, &mut state, "snap ls");
        let out = host.take_out();
        assert!(out.contains("NAME"));
        assert!(out.contains("baseline"));

        // Mutate + delete after snapshot, then roll back.
        exec_command_with_state(&mut host, &mut state, "rm notes.md");
        assert!(host.take_out().contains("deleted"));
        exec_command_with_state(&mut host, &mut state, "cat notes.md");
        assert!(host.take_out().contains("ERR_INVAL"));

        exec_command_with_state(&mut host, &mut state, "rollback baseline");
        assert!(host.take_out().contains("rolled back"));
        exec_command_with_state(&mut host, &mut state, "cat notes.md");
        assert_eq!(host.take_out(), "hello cairn + more\n");

        // `seal` marks object immutable; `rm` reports ERR_PERM cleanly and `ls` shows SEALED.
        exec_command_with_state(&mut host, &mut state, "seal httpd.conf");
        assert!(host.take_out().contains("IMMUTABLE"));

        exec_command_with_state(&mut host, &mut state, "ls");
        assert!(host.take_out().contains("SEALED"));

        exec_command_with_state(&mut host, &mut state, "rm httpd.conf");
        assert!(host.take_out().contains("ERR_PERM"));
    }

    #[test]
    fn ext4_rw_interop_and_live_tab_completion() {
        let mut host = MockHost::new();
        let mut state = ShellState::default();

        // /ext4 mkdir, write, ls, cat, rm workflow.
        exec_command_with_state(&mut host, &mut state, "mkdir /ext4/logs");
        assert!(host.take_out().contains("created"));

        exec_command_with_state(&mut host, &mut state, "write /ext4/logs/boot.txt \"cairn ok\"");
        let out = host.take_out();
        assert!(out.contains("wrote"));
        assert!(out.contains("8 bytes"));

        exec_command_with_state(&mut host, &mut state, "ls /ext4");
        assert!(host.take_out().contains("logs/"));

        exec_command_with_state(&mut host, &mut state, "ls /ext4/logs");
        assert!(host.take_out().contains("boot.txt"));

        exec_command_with_state(&mut host, &mut state, "cat /ext4/logs/boot.txt");
        assert_eq!(host.take_out(), "cairn ok\n");

        exec_command_with_state(&mut host, &mut state, "rm /ext4/logs/boot.txt");
        assert!(host.take_out().contains("removed"));

        exec_command_with_state(&mut host, &mut state, "cat /ext4/logs/boot.txt");
        assert!(host.take_out().contains("ERR_INVAL"));

        // Non-/ext4 paths are rejected cleanly by mkdir/write/rm.
        exec_command_with_state(&mut host, &mut state, "mkdir /boot/nope");
        assert!(host.take_out().contains("must be under /ext4"));
        exec_command_with_state(&mut host, &mut state, "rm /README.TXT");
        assert!(host.take_out().contains("not under /ext4"));

        // Populate store + snapshots and verify live build_completion_context + Tab completion.
        exec_command_with_state(&mut host, &mut state, "put service.cfg \"ok\" #svc app=api");
        exec_command_with_state(&mut host, &mut state, "snap release-1");
        let _ = host.take_out();

        let ctx = build_completion_context(&mut host);
        assert!(ctx.store_objects.contains(&"service.cfg".to_string()));
        assert!(ctx.store_tags.contains(&"#svc".to_string()));
        assert!(ctx.store_tags.contains(&"app=api".to_string()));
        assert!(ctx.store_snaps.contains(&"release-1".to_string()));

        let mut ed = LineEditor::new();
        let mut out = String::new();
        for &b in b"cat ser\t" {
            ed.handle_byte(b, &ctx, &mut out);
        }
        assert_eq!(ed.buffer(), "cat service.cfg ");

        let mut ed2 = LineEditor::new();
        out.clear();
        for &b in b"rollback rel\t" {
            ed2.handle_byte(b, &ctx, &mut out);
        }
        assert_eq!(ed2.buffer(), "rollback release-1 ");

        // Help groups all new storage verbs cleanly.
        exec_command_with_state(&mut host, &mut state, "help");
        let help = host.take_out();
        for verb in [
            "use", "put", "append", "tag", "seal", "rm", "snap", "rollback", "mkdir", "write",
        ] {
            assert!(help.contains(verb), "help missing verb '{verb}'");
        }
    }

    #[test]
    fn commands_net_ping_http_describe() {
        let mut host = MockHost::new();

        // `net` displays MAC, IPv4, netmask, gateway, and IOMMU backend.
        exec_command(&mut host, "net");
        let out = host.take_out();
        assert!(out.contains("52:54:00:12:34:56"));
        assert!(out.contains("10.0.2.15"));
        assert!(out.contains("255.255.255.0"));
        assert!(out.contains("10.0.2.2"));
        assert!(out.contains("ARM SMMUv3"));

        // `ping` with defaults targets 10.0.2.2 with 3 ICMP Echo Requests.
        exec_command(&mut host, "ping");
        let out = host.take_out();
        assert!(out.contains("64 bytes from 10.0.2.2: icmp_seq=1 time=260 us"));
        assert!(out.contains("64 bytes from 10.0.2.2: icmp_seq=2 time=270 us"));
        assert!(out.contains("64 bytes from 10.0.2.2: icmp_seq=3 time=280 us"));
        assert_eq!(
            host.ping_calls,
            vec![([10, 0, 2, 2], 1), ([10, 0, 2, 2], 2), ([10, 0, 2, 2], 3)]
        );

        // `ping` with custom IP, max-clamped count (15 -> 10), and cleanly formatted timeout error.
        host.ping_calls.clear();
        host.fail_ping_seq = Some(2);
        exec_command(&mut host, "ping 192.168.1.1 15");
        let out = host.take_out();
        assert_eq!(host.ping_calls.len(), 10);
        assert!(out.contains("64 bytes from 192.168.1.1: icmp_seq=1 time=260 us"));
        assert!(out.contains("ERR_TIMEOUT"));
        assert!(out.contains("64 bytes from 192.168.1.1: icmp_seq=10 time=350 us"));

        // Unresolvable host / invalid ping count are rejected cleanly.
        exec_command(&mut host, "ping not-an-ip");
        assert!(host.take_out().contains("DNS lookup failed"));
        exec_command(&mut host, "ping 10.0.2.2 0");
        assert!(host.take_out().contains("invalid count"));

        // `http` with default port 80 and default path `/`.
        exec_command(&mut host, "http 10.0.2.2");
        let out = host.take_out();
        assert!(out.contains("HTTP/1.0 200 OK"));
        assert!(out.contains("Hello from 10.0.2.2/"));
        assert_eq!(
            host.http_calls.last().unwrap(),
            &([10, 0, 2, 2], 80, "10.0.2.2".into(), "/".into())
        );

        // `http` with explicit `:port` and custom path.
        exec_command(&mut host, "http 10.0.2.2:8080 /status");
        let out = host.take_out();
        assert!(out.contains("Hello from 10.0.2.2:8080/status"));
        assert_eq!(
            host.http_calls.last().unwrap(),
            &([10, 0, 2, 2], 8080, "10.0.2.2:8080".into(), "/status".into())
        );

        // `http` error handling and usage.
        exec_command(&mut host, "http 10.0.2.2 /missing");
        assert!(host.take_out().contains("ERR_INVAL"));
        exec_command(&mut host, "http");
        assert!(host.take_out().contains("usage: http"));
        exec_command(&mut host, "http 10.0.2.2:0 /");
        assert!(host.take_out().contains("invalid port"));

        // `describe` prints SVC_OP_DESCRIBE payload and handles errors cleanly.
        exec_command(&mut host, "describe blk0");
        let out = host.take_out();
        assert!(out.contains("service=virtio-blk v1"));
        assert!(out.contains("SVC_OP_DESCRIBE"));

        exec_command(&mut host, "describe @0");
        assert!(host.take_out().contains("service=init v1"));

        exec_command(&mut host, "describe unknown");
        assert!(host.take_out().contains("ERR_BADCAP"));

        exec_command(&mut host, "describe");
        assert!(host.take_out().contains("usage: describe"));

        // `help` documents the new Networking & Services section.
        exec_command(&mut host, "help");
        let help = host.take_out();
        assert!(help.contains("Networking & Services"));
        for verb in ["net", "ping", "http", "describe"] {
            assert!(help.contains(verb), "help missing verb '{verb}'");
        }
    }

    #[test]
    fn commands_dmesg_logs_top_htop_and_standalone_elf_exec() {
        let mut host = MockHost::new();

        // `dmesg`, `lspci`, and `top` all dispatch directly to standalone ELFs (zero built-in duplication).
        exec_command(&mut host, "dmesg");
        let out = host.take_out();
        assert!(out.contains("[HW   ]"));
        assert!(out.contains("ecam=0x4010000000"));
        assert!(out.contains("[IOMMU]"));
        assert_eq!(host.exec_calls.last().unwrap().0, "dmesg");

        // `logs` defaults to service="kmsg", max_lines=20, and supports custom service + lines.
        host.service_logs = vec![
            (
                "kmsg".into(),
                vec!["line1".into(), "line2".into(), "line3".into()],
            ),
            (
                "blk-svc".into(),
                vec!["blk init".into(), "blk ready".into(), "blk io ok".into()],
            ),
        ];

        exec_command(&mut host, "logs");
        let out = host.take_out();
        assert_eq!(out, "line1\nline2\nline3\n");
        assert_eq!(host.log_calls.last().unwrap(), &("kmsg".into(), 20));

        exec_command(&mut host, "logs blk-svc 2");
        let out = host.take_out();
        assert_eq!(out, "blk ready\nblk io ok\n");
        assert_eq!(host.log_calls.last().unwrap(), &("blk-svc".into(), 2));

        exec_command(&mut host, "logs missing-svc");
        assert!(host.take_out().contains("ERR_INVAL"));

        exec_command(&mut host, "logs kmsg 0");
        assert!(host.take_out().contains("invalid line count"));

        // `top` dispatches directly to standalone `top.elf` with optional inline env (`REFRESH_MS=250 top`).
        exec_command(&mut host, "REFRESH_MS=250 top");
        let out = host.take_out();
        assert!(out.contains("cairn top"));
        assert_eq!(host.exec_calls.last().unwrap().0, "top");
        assert!(
            host.exec_props
                .last()
                .unwrap()
                .iter()
                .any(|(k, v)| k == "REFRESH_MS" && v == "250")
        );

        // Standalone `.elf` auto-execution fallback:
        // 1. Exit code 0 -> prints program output only (no extra exit banner).
        exec_command(&mut host, "smp-probe --verbose 4");
        assert_eq!(host.take_out(), "smp-probe: 4 CPUs online OK\n");
        assert_eq!(
            host.exec_calls.last().unwrap(),
            &("smp-probe".into(), vec!["--verbose".into(), "4".into()])
        );

        // 2. Non-zero exit code -> concise exit code message.
        exec_command(&mut host, "fault-probe");
        assert!(host.take_out().contains("exited with code 139"));

        // 3. Exec error -> formatted errno.
        exec_command(&mut host, "broken-elf");
        assert!(host.take_out().contains("ERR_NOMEM"));

        // 4. Ok(None) -> unknown command hint mentioning help and initrd.
        exec_command(&mut host, "definitely-not-a-bin");
        let out = host.take_out();
        assert!(out.contains("unknown command 'definitely-not-a-bin'"));
        assert!(out.contains("try 'help' or 'initrd'"));

        // `help` lists dmesg and logs.
        exec_command(&mut host, "help");
        let help = host.take_out();
        assert!(help.contains("dmesg"));
        assert!(help.contains("logs"));

        // `programs` (alias `apps`) lists extensionless initrd binaries and shell built-ins.
        exec_command(&mut host, "programs");
        let progs = host.take_out();
        assert!(progs.contains("virtio-blk"));
        assert!(!progs.contains("virtio-blk.elf"));
        assert!(progs.contains("initrd"));
        assert!(progs.contains("Shell Built-ins:"));
        exec_command(&mut host, "apps");
        assert!(host.take_out().contains("Shell Built-ins:"));

        // Simple K=V env: no default inheritance, inline K=V works, `env -E` explicitly inherits,
        // `unset` removes vars, and reading another domain's env is capability-gated!
        let mut st = ShellState::default();
        exec_command_with_state(&mut host, &mut st, "set TABSTOP=2");
        exec_command_with_state(&mut host, &mut st, "SECRET=hunter2");
        let _ = host.take_out();

        exec_command_with_state(&mut host, &mut st, "env");
        let env_out = host.take_out();
        assert!(env_out.contains("TABSTOP"));
        assert!(env_out.contains("SECRET"));

        // 1. Default launch does NOT inherit session env!
        exec_command_with_state(&mut host, &mut st, "edit notes");
        assert!(host.exec_props.last().unwrap().is_empty());

        // 2. Inline K=V passes ONLY the inline keys (and `$VAR` expands cleanly).
        exec_command_with_state(&mut host, &mut st, "TABSTOP=$TABSTOP COLOR=true edit notes");
        let inline_passed = host.exec_props.last().unwrap();
        assert!(inline_passed.iter().any(|(k, v)| k == "TABSTOP" && v == "2"));
        assert!(inline_passed.iter().any(|(k, v)| k == "COLOR" && v == "true"));
        assert!(!inline_passed.iter().any(|(k, _)| k == "SECRET"));

        // 3. Explicit `env -E` inherits session env.
        exec_command_with_state(&mut host, &mut st, "env -E edit notes");
        let inherited = host.exec_props.last().unwrap();
        assert!(inherited.iter().any(|(k, v)| k == "TABSTOP" && v == "2"));
        assert!(inherited.iter().any(|(k, v)| k == "SECRET" && v == "hunter2"));

        // 4. `unset` removes vars cleanly.
        exec_command_with_state(&mut host, &mut st, "unset SECRET");
        assert_eq!(st.env.len(), 1);

        // 5. Reading another domain's env is capability-gated (`blk0` allowed, `@99` -> ERR_PERM).
        exec_command_with_state(&mut host, &mut st, "env blk0");
        assert!(host.take_out().contains("LOG"));
        exec_command_with_state(&mut host, &mut st, "env @99");
        assert!(host.take_out().contains("ERR_PERM"));

        // Hardware RTC `date` and VirtIO-RNG `rand`.
        exec_command(&mut host, "date");
        assert!(host.take_out().contains("2026-12-26 07:26:40 UTC"));
        exec_command(&mut host, "rand 4");
        assert!(host.take_out().contains("a0a1a2a3"));

        // Pipes, filters (`grep`, `head`, `tail`, `wc`), and redirection (`>`, `>>`)!
        exec_command(&mut host, "dmesg | grep IOMMU");
        let piped = host.take_out();
        assert!(piped.contains("smmuv3 active"));
        assert!(!piped.contains("ecam="));

        exec_command(&mut host, "dmesg | grep -i -n iommu | wc -l");
        assert_eq!(host.take_out().trim(), "1");

        exec_command(&mut host, "dmesg | head -n 1 > iommu.log");
        assert_eq!(host.take_out(), "");
        let stored = String::from_utf8(host.store_get("iommu.log").unwrap()).unwrap();
        assert!(stored.contains("ecam="));
        assert!(!stored.contains("smmuv3"));

        exec_command(&mut host, "echo second >> iommu.log");
        let appended = String::from_utf8(host.store_get("iommu.log").unwrap()).unwrap();
        assert!(appended.contains("ecam="));
        assert!(appended.contains("second"));

        exec_command(&mut host, "dmesg | tail -n 1 > /ext4/tail.txt");
        let ext4_tail = String::from_utf8(host.fs_cat("/ext4/tail.txt", 1024).unwrap()).unwrap();
        assert!(ext4_tail.contains("smmuv3 active"));

        // Persistent `alias` / `unalias` + expansion + inline `K=V` passed into `spawn`.
        let mut st2 = ShellState::default();
        exec_command_with_state(&mut host, &mut st2, "alias fasttop=\"REFRESH_MS=100 top\"");
        let _ = host.take_out();
        exec_command_with_state(&mut host, &mut st2, "fasttop");
        assert_eq!(host.exec_calls.last().unwrap().0, "top");
        assert!(
            host.exec_props
                .last()
                .unwrap()
                .iter()
                .any(|(k, v)| k == "REFRESH_MS" && v == "100")
        );

        // Reload persisted aliases from `cairn-store` into a fresh ShellState.
        let mut st_reloaded = ShellState::default();
        load_persisted_aliases(&mut host, &mut st_reloaded);
        assert_eq!(st_reloaded.aliases, st2.aliases);

        exec_command_with_state(&mut host, &mut st2, "unalias fasttop");
        assert!(st2.aliases.is_empty());

        exec_command_with_state(&mut host, &mut st2, "LOG=debug spawn ping.elf --as dbgping");
        assert_eq!(
            host.spawned_env.last().unwrap(),
            &vec![("LOG".into(), "debug".into())]
        );

        // DNS + hostname `ping` + `https://` GET.
        exec_command(&mut host, "dns example.com");
        assert!(host.take_out().contains("93.184.216.34"));
        exec_command(&mut host, "ping cairn.local 1");
        assert!(host.take_out().contains("10.0.2.2"));
        exec_command(&mut host, "http https://example.com/status");
        assert!(host.take_out().contains("TLS13 from example.com/status"));
    }

    #[test]
    fn run_admin_session_returns_on_back_exit_eof_and_sak() {
        // 1. Returns cleanly on `back`, rendering `[admin]` prompt and banner.
        let mut host = MockHost::new();
        for &b in b"echo hello-admin\rback\r" {
            host.rx.push_back(b);
        }
        run_admin_session(&mut host);
        let out = host.take_out();
        assert!(out.contains("Trusted Admin Console"));
        assert!(out.contains("[admin]"));
        assert!(out.contains("hello-admin"));
        assert!(out.contains("returning to User sh"));

        // 2. Returns cleanly on Ctrl+] (`0x1D` / EditEvent::Sak).
        let mut host2 = MockHost::new();
        host2.rx.push_back(0x1D);
        run_admin_session(&mut host2);
        let out2 = host2.take_out();
        assert!(out2.contains("[admin]"));
        assert!(out2.contains("returning to User sh"));

        // 3. Returns cleanly on `exit`.
        let mut host3 = MockHost::new();
        for &b in b"exit\r" {
            host3.rx.push_back(b);
        }
        run_admin_session(&mut host3);
        assert!(host3.take_out().contains("returning to User sh"));

        // 4. Returns cleanly on Ctrl+D (`0x04` / EditEvent::Eof).
        let mut host4 = MockHost::new();
        host4.rx.push_back(0x04);
        run_admin_session(&mut host4);
        assert!(host4.take_out().contains("returning to User sh"));
    }

    #[test]
    fn user_privilege_denies_admin_commands_and_ignores_back() {
        let mut host = MockHost::new();
        let mut state = ShellState::default();

        // `back` is ignored in User mode (no error, no output).
        exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "back");
        assert_eq!(host.take_out(), "");

        // Privileged commands print a clear ERR_PERM + Trusted Admin Console hint.
        for cmd in [
            "revoke @1",
            "spawn ping.elf --tier system",
            "caps init",
            "trace init",
            "tap 0",
            "blk info",
            "blk read 0",
            "test",
            "shutdown",
        ] {
            exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, cmd);
            let out = host.take_out();
            assert!(
                out.contains("ERR_PERM"),
                "expected ERR_PERM for '{cmd}', got: {out}"
            );
            assert!(
                out.contains("requires Trusted Admin Console (press Ctrl+])"),
                "expected Trusted Admin Console hint for '{cmd}', got: {out}"
            );
        }
        assert!(host.revoked.is_empty());
        assert!(host.spawned.is_empty());

        // `help` notes Ctrl+] toggle in both User and Admin modes, and `back` in Admin mode.
        exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::User, "help");
        let user_help = host.take_out();
        assert!(user_help.contains("Ctrl+]"));
        assert!(user_help.contains("Trusted Admin Console"));

        exec_command_with_privilege(&mut host, &mut state, ShellPrivilege::Admin, "help");
        let admin_help = host.take_out();
        assert!(admin_help.contains("Ctrl+]"));
        assert!(admin_help.contains("back"));
    }
}
