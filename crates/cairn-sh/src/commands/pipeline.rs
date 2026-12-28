//! Shell pipelines (`|`), redirections (`<`, `>`, `>>`, `2>`, `2>>`, `2>&1`),
//! and stream filters (`grep`, `head`, `tail`, `wc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::{CapId, TrustTier};

use crate::highlight::{BOLD_RED, DIM_GRAY, RESET};
use crate::{ShellDomainEntry, ShellHost, errno_name};

use super::store_cmds::{TargetSpec, classify_target, read_store_target_bytes};
use super::util_cmds::resolve_path;
use super::{MAX_CAT_BYTES, ShellPrivilege, ShellState, env_cmds};

/// Wrapper around any [`ShellHost`] that selectively captures stdout and/or stderr
/// for `|` pipelines and `>`/`>>`/`2>`/`2>>`/`2>&1` redirection.
pub(super) struct CaptureHost<'a, H: ShellHost> {
    inner: &'a mut H,
    capture_stdout: bool,
    capture_stderr: bool,
    merge_stderr_to_stdout: bool,
    captured_out: String,
    captured_err: String,
}

impl<'a, H: ShellHost> CaptureHost<'a, H> {
    pub(super) fn new(
        inner: &'a mut H,
        capture_stdout: bool,
        capture_stderr: bool,
        merge_stderr_to_stdout: bool,
    ) -> Self {
        Self {
            inner,
            capture_stdout,
            capture_stderr,
            merge_stderr_to_stdout,
            captured_out: String::new(),
            captured_err: String::new(),
        }
    }

    pub(super) fn into_captured(self) -> (String, String) {
        (self.captured_out, self.captured_err)
    }
}

impl<H: ShellHost> ShellHost for CaptureHost<'_, H> {
    fn write_str(&mut self, s: &str) {
        if self.capture_stdout {
            self.captured_out.push_str(s);
        } else {
            self.inner.write_str(s);
        }
    }

    fn write_err(&mut self, s: &str) {
        if self.merge_stderr_to_stdout {
            if self.capture_stdout {
                self.captured_out.push_str(s);
            } else {
                self.inner.write_str(s);
            }
        } else if self.capture_stderr {
            self.captured_err.push_str(s);
        } else {
            self.inner.write_err(s);
        }
    }

    fn is_interactive(&self) -> bool {
        !self.capture_stdout && self.inner.is_interactive()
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
    fn tap_snapshot(&mut self, endpoint_cap: CapId) -> Result<crate::ShellTapSnapshot, i64> {
        self.inner.tap_snapshot(endpoint_cap)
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
    fn revoke_domain(&mut self, domain_id: u32) -> Result<u64, i64> {
        self.inner.revoke_domain(domain_id)
    }
    fn send_lifecycle_event(
        &mut self,
        cap_id: CapId,
        event: crate::ShellLifecycleEvent,
    ) -> Result<u32, i64> {
        self.inner.send_lifecycle_event(cap_id, event)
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
    fn fs_list(&mut self, path: &str) -> Result<Vec<crate::ShellFsEntry>, i64> {
        self.inner.fs_list(path)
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
    fn store_get_by_id(&mut self, id: u64) -> Result<Vec<u8>, i64> {
        self.inner.store_get_by_id(id)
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
    fn store_unseal(&mut self, name: &str) -> Result<(), i64> {
        self.inner.store_unseal(name)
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
    fn fs_list_mounts(&mut self) -> Result<String, i64> {
        self.inner.fs_list_mounts()
    }
    fn fs_mount(
        &mut self,
        target: &str,
        source: &str,
        fs_kind: &str,
        rights: &str,
    ) -> Result<String, i64> {
        self.inner.fs_mount(target, source, fs_kind, rights)
    }
    fn fs_umount(&mut self, target: &str) -> Result<(), i64> {
        self.inner.fs_umount(target)
    }
    fn last_error_detail(&mut self) -> Option<crate::ErrorDetail> {
        self.inner.last_error_detail()
    }
    fn audit_verify(&mut self) -> Result<String, i64> {
        self.inner.audit_verify()
    }
    fn audit_tail(&mut self, limit: usize) -> Result<String, i64> {
        self.inner.audit_tail(limit)
    }
    fn audit_rotate(&mut self) -> Result<String, i64> {
        self.inner.audit_rotate()
    }
    fn time_status(&mut self) -> Result<String, i64> {
        self.inner.time_status()
    }
    fn time_set_tz(&mut self, tz_name: &str, offset_secs: i32) -> Result<String, i64> {
        self.inner.time_set_tz(tz_name, offset_secs)
    }
    fn session_list(&mut self) -> Result<String, i64> {
        self.inner.session_list()
    }
    fn session_who(&mut self) -> Result<String, i64> {
        self.inner.session_who()
    }
    fn session_lock(&mut self) -> Result<String, i64> {
        self.inner.session_lock()
    }
    fn session_set_space(&mut self, space: &str) -> Result<String, i64> {
        self.inner.session_set_space(space)
    }
    fn dns_stats(&mut self) -> Result<String, i64> {
        self.inner.dns_stats()
    }
    fn dns_hosts(&mut self) -> Result<String, i64> {
        self.inner.dns_hosts()
    }
    fn dns_add_host(&mut self, hostname: &str, ip: [u8; 4]) -> Result<String, i64> {
        self.inner.dns_add_host(hostname, ip)
    }
    fn dns_flush(&mut self) -> Result<String, i64> {
        self.inner.dns_flush()
    }
    fn dev_list(&mut self) -> Result<String, i64> {
        self.inner.dev_list()
    }
    fn dev_events(&mut self) -> Result<String, i64> {
        self.inner.dev_events()
    }
    fn dev_power(&mut self) -> Result<String, i64> {
        self.inner.dev_power()
    }
    fn crash_list(&mut self) -> Result<String, i64> {
        self.inner.crash_list()
    }
    fn crash_show(&mut self, crash_id: u64) -> Result<String, i64> {
        self.inner.crash_show(crash_id)
    }
    fn crash_clear(&mut self) -> Result<String, i64> {
        self.inner.crash_clear()
    }
    fn audio_cmd(&mut self, args: &str) -> Result<String, i64> {
        self.inner.audio_cmd(args)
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
    fn net_https_get_with_opts(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
        insecure: bool,
    ) -> Result<Vec<u8>, i64> {
        self.inner
            .net_https_get_with_opts(dst_ip, port, host_hdr, path, insecure)
    }
    fn net_sntp_sync(&mut self, server_ip: [u8; 4]) -> Result<u64, i64> {
        self.inner.net_sntp_sync(server_ip)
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
        if self.capture_stdout {
            self.inner
                .exec_program_capture(name, args, props, &mut self.captured_out)
        } else {
            self.inner.exec_program_with_props(name, args, props)
        }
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
    fn spawn_background(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
    ) -> Result<Option<(CapId, u32)>, i64> {
        self.inner.spawn_background(name, args, props)
    }
    fn wait_domain(&mut self, cap_id: CapId) -> Result<i32, i64> {
        self.inner.wait_domain(cap_id)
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
    fn reboot(&mut self) -> ! {
        self.inner.reboot()
    }
    fn trigger_topple(&mut self, mode: u32) -> Result<(), i64> {
        self.inner.trigger_topple(mode)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Redirect {
    Overwrite(String),
    Append(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StderrRedirect {
    ToStdout,
    File(Redirect),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct StageRedirects {
    pub(super) stdin: Option<String>,
    pub(super) stdout: Option<Redirect>,
    pub(super) stderr: Option<StderrRedirect>,
}

impl StageRedirects {
    pub(super) fn is_empty(&self) -> bool {
        self.stdin.is_none() && self.stdout.is_none() && self.stderr.is_none()
    }
}

/// Split a single pipeline command line on unquoted `|` characters into stages.
pub(super) fn split_pipeline_stages(line: &str) -> Vec<String> {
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
    stages
}

/// Extract `< path`, `> path`, `>> path`, `2> path`, `2>> path`, and `2>&1` redirections
/// from a single pipeline stage (respecting quotes) and return `(cleaned_stage, redirects)`.
pub(super) fn extract_stage_redirects(stage: &str, state: &ShellState) -> (String, StageRedirects) {
    let bytes = stage.as_bytes();
    let len = bytes.len();
    let mut cleaned = String::with_capacity(len);
    let mut redir = StageRedirects::default();

    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if escape {
            let ch = stage[i..].chars().next().unwrap();
            cleaned.push(ch);
            i += ch.len_utf8();
            escape = false;
            continue;
        }
        if b == b'\\' && !in_single {
            cleaned.push('\\');
            escape = true;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            cleaned.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            cleaned.push('"');
            i += 1;
            continue;
        }

        if !in_single && !in_double {
            let at_boundary = i == 0 || bytes[i - 1].is_ascii_whitespace();
            let rem = &bytes[i..];

            if at_boundary && rem.starts_with(b"2>&1") {
                let after = i + 4;
                if after == len || bytes[after].is_ascii_whitespace() {
                    redir.stderr = Some(StderrRedirect::ToStdout);
                    i = after;
                    continue;
                }
            }
            if at_boundary && rem.starts_with(b"2>>") {
                if let Some((target, next_i)) = consume_redirect_target(stage, i + 3, state) {
                    redir.stderr = Some(StderrRedirect::File(Redirect::Append(target)));
                    i = next_i;
                    continue;
                }
            }
            if at_boundary && rem.starts_with(b"2>") {
                if let Some((target, next_i)) = consume_redirect_target(stage, i + 2, state) {
                    redir.stderr = Some(StderrRedirect::File(Redirect::Overwrite(target)));
                    i = next_i;
                    continue;
                }
            }
            if rem.starts_with(b">>") {
                if let Some((target, next_i)) = consume_redirect_target(stage, i + 2, state) {
                    redir.stdout = Some(Redirect::Append(target));
                    i = next_i;
                    continue;
                }
            }
            if b == b'>' {
                if let Some((target, next_i)) = consume_redirect_target(stage, i + 1, state) {
                    redir.stdout = Some(Redirect::Overwrite(target));
                    i = next_i;
                    continue;
                }
            }
            if b == b'<' {
                if let Some((target, next_i)) = consume_redirect_target(stage, i + 1, state) {
                    redir.stdin = Some(target);
                    i = next_i;
                    continue;
                }
            }
        }

        let ch = stage[i..].chars().next().unwrap();
        cleaned.push(ch);
        i += ch.len_utf8();
    }

    (cleaned, redir)
}

fn consume_redirect_target(
    stage: &str,
    mut pos: usize,
    state: &ShellState,
) -> Option<(String, usize)> {
    let bytes = stage.as_bytes();
    let len = bytes.len();
    while pos < len && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= len {
        return None;
    }

    let mut out = String::new();
    let mut quote: Option<u8> = None;
    let mut had_any = false;
    while pos < len {
        let b = bytes[pos];
        match quote {
            Some(q) => {
                if q == b'"' && b == b'\\' {
                    pos += 1;
                    if pos < len {
                        let ch = stage[pos..].chars().next().unwrap();
                        out.push(ch);
                        pos += ch.len_utf8();
                    } else {
                        out.push('\\');
                    }
                } else if b == q {
                    quote = None;
                    pos += 1;
                } else {
                    let ch = stage[pos..].chars().next().unwrap();
                    if q == b'\'' {
                        out.push(ch);
                        pos += ch.len_utf8();
                    } else {
                        // Collect double-quoted chunk up to next quote/escape for var expansion.
                        let chunk_start = pos;
                        while pos < len && bytes[pos] != b'"' && bytes[pos] != b'\\' {
                            pos += 1;
                        }
                        out.push_str(&env_cmds::expand_session_vars(
                            &stage[chunk_start..pos],
                            state,
                        ));
                    }
                }
            }
            None => {
                if b.is_ascii_whitespace() || b == b'<' || b == b'>' {
                    break;
                }
                if b == b'\'' || b == b'"' {
                    quote = Some(b);
                    had_any = true;
                    pos += 1;
                } else if b == b'\\' {
                    pos += 1;
                    if pos < len {
                        let ch = stage[pos..].chars().next().unwrap();
                        out.push(ch);
                        pos += ch.len_utf8();
                    } else {
                        out.push('\\');
                    }
                    had_any = true;
                } else {
                    let chunk_start = pos;
                    while pos < len
                        && !bytes[pos].is_ascii_whitespace()
                        && bytes[pos] != b'\''
                        && bytes[pos] != b'"'
                        && bytes[pos] != b'\\'
                        && bytes[pos] != b'<'
                        && bytes[pos] != b'>'
                    {
                        pos += 1;
                    }
                    out.push_str(&env_cmds::expand_session_vars(
                        &stage[chunk_start..pos],
                        state,
                    ));
                    had_any = true;
                }
            }
        }
    }

    if had_any && !out.is_empty() {
        Some((out, pos))
    } else {
        None
    }
}

pub(super) fn write_redirect_output<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    redirect: &Redirect,
    data: &str,
) -> bool {
    let bytes = data.as_bytes();
    match redirect {
        Redirect::Overwrite(raw_target) => {
            let target = resolve_path(state, raw_target);
            if target.starts_with("/ext4/") {
                if let Err(e) = host.ext4_write(&target, bytes) {
                    host.write_err(&format!(
                        "{BOLD_RED}redirect:{RESET} write '{target}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                    return false;
                }
            } else {
                let scope_refs: Vec<(&str, &str)> = state
                    .scope
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                if let Err(e) = host.store_put(&target, &scope_refs, bytes) {
                    host.write_err(&format!(
                        "{BOLD_RED}redirect:{RESET} store put '{target}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                    return false;
                }
            }
            true
        }
        Redirect::Append(raw_target) => {
            let target = resolve_path(state, raw_target);
            if target.starts_with("/ext4/") {
                let mut combined = host.fs_cat(&target, MAX_CAT_BYTES).unwrap_or_default();
                combined.extend_from_slice(bytes);
                if let Err(e) = host.ext4_write(&target, &combined) {
                    host.write_err(&format!(
                        "{BOLD_RED}redirect:{RESET} append '{target}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                    return false;
                }
            } else if host.store_append(&target, bytes).is_err() {
                let scope_refs: Vec<(&str, &str)> = state
                    .scope
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                if let Err(e) = host.store_put(&target, &scope_refs, bytes) {
                    host.write_err(&format!(
                        "{BOLD_RED}redirect:{RESET} store append '{target}' failed: {} ({e})\n",
                        errno_name(e)
                    ));
                    return false;
                }
            }
            true
        }
    }
}

pub(super) fn read_text_source<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    target: Option<&str>,
    stdin: Option<&str>,
) -> Result<String, String> {
    if let Some(raw) = target {
        if raw == "-"
            && let Some(piped) = stdin
        {
            return Ok(String::from(piped));
        }
        let spec = classify_target(state, raw);
        let bytes = match &spec {
            TargetSpec::FsPath(resolved) => host
                .fs_cat(resolved, MAX_CAT_BYTES)
                .map_err(|e| format!("cannot read '{resolved}': {} ({e})", errno_name(e)))?,
            TargetSpec::StoreId(_) | TargetSpec::StoreName { .. } => {
                read_store_target_bytes(host, state, raw, &spec)?
            }
        };
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    } else if let Some(piped) = stdin {
        Ok(String::from(piped))
    } else {
        Err(String::from("missing input (pipe stdin or pass target)"))
    }
}

pub(super) fn strip_ansi(s: &str) -> String {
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

pub(super) fn cmd_grep<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    let mut ignore_case = false;
    let mut invert = false;
    let mut line_numbers = false;
    let mut count_only = false;
    let mut positional: Vec<&str> = Vec::new();
    let mut stop_flags = false;

    for a in args {
        if !stop_flags && a == "--" {
            stop_flags = true;
            continue;
        }
        if !stop_flags && a.starts_with('-') && a.len() >= 2 && a != "-" {
            let mut valid = true;
            for ch in a[1..].chars() {
                match ch {
                    'i' => ignore_case = true,
                    'v' => invert = true,
                    'n' => line_numbers = true,
                    'c' => count_only = true,
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
            if !valid {
                host.write_err(&format!(
                    "{BOLD_RED}grep:{RESET} unknown flag '{a}' (supported: -i -v -n -c)\n"
                ));
                return 2;
            }
        } else {
            positional.push(a.as_str());
        }
    }

    let Some(&pattern) = positional.first() else {
        host.write_err("usage: grep [-i] [-v] [-n] [-c] <pattern> [target]\n");
        return 2;
    };
    let text = match read_text_source(host, state, positional.get(1).copied(), stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}grep:{RESET} {msg}\n"));
            return 2;
        }
    };
    let pat_cmp = if ignore_case {
        pattern.to_ascii_lowercase()
    } else {
        String::from(pattern)
    };
    let mut out = String::new();
    let mut matches = 0usize;
    for (idx, line) in text.lines().enumerate() {
        let plain = strip_ansi(line);
        let matched = if ignore_case {
            plain.to_ascii_lowercase().contains(&pat_cmp)
        } else {
            plain.contains(&pat_cmp)
        };
        if matched ^ invert {
            matches += 1;
            if !count_only {
                if line_numbers {
                    let _ = writeln!(out, "{DIM_GRAY}{}:{RESET}{line}", idx + 1);
                } else {
                    let _ = writeln!(out, "{line}");
                }
            }
        }
    }
    if count_only {
        let _ = writeln!(out, "{matches}");
    }
    host.write_str(&out);
    if matches > 0 { 0 } else { 1 }
}

fn parse_n_flag_and_target<'a>(
    args: &'a [String],
    default_n: usize,
) -> Result<(usize, Option<&'a str>), &'static str> {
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

pub(super) fn cmd_head<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    let (n, target) = match parse_n_flag_and_target(args, 10) {
        Ok(v) => v,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}head:{RESET} {msg}\n"));
            return 1;
        }
    };
    let text = match read_text_source(host, state, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}head:{RESET} {msg}\n"));
            return 1;
        }
    };
    let mut out = String::new();
    for line in text.lines().take(n) {
        let _ = writeln!(out, "{line}");
    }
    host.write_str(&out);
    0
}

pub(super) fn cmd_tail<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
    let (n, target) = match parse_n_flag_and_target(args, 10) {
        Ok(v) => v,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}tail:{RESET} {msg}\n"));
            return 1;
        }
    };
    let text = match read_text_source(host, state, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}tail:{RESET} {msg}\n"));
            return 1;
        }
    };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(n);
    let mut out = String::new();
    for line in &lines[start..] {
        let _ = writeln!(out, "{line}");
    }
    host.write_str(&out);
    0
}

pub(super) fn cmd_wc<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    args: &[String],
    stdin: Option<&str>,
) -> i64 {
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
    let text = match read_text_source(host, state, target, stdin) {
        Ok(t) => t,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}wc:{RESET} {msg}\n"));
            return 1;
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
    0
}
