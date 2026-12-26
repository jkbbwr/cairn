//! Shell pipelines (`|`), output redirection (`>` / `>>`), and stream filters (`grep`, `head`, `tail`, `wc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::{CapId, TrustTier};

use crate::highlight::{BOLD_RED, DIM_GRAY, RESET};
use crate::{ShellDomainEntry, ShellHost, errno_name};

use super::{MAX_CAT_BYTES, ShellPrivilege, ShellState, parse_args};

/// Wrapper around any [`ShellHost`] that captures stdout (including standalone ELF output
/// via `exec_program_capture`) into an in-memory buffer for `|` pipelines and `>`/`>>` redirection.
pub(super) struct CaptureHost<'a, H: ShellHost> {
    inner: &'a mut H,
    captured: String,
}

impl<'a, H: ShellHost> CaptureHost<'a, H> {
    pub(super) fn new(inner: &'a mut H) -> Self {
        Self {
            inner,
            captured: String::new(),
        }
    }

    pub(super) fn into_captured(self) -> String {
        self.captured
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
    fn revoke_domain(&mut self, domain_id: u32) -> Result<u64, i64> {
        self.inner.revoke_domain(domain_id)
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
    fn spawn_background(
        &mut self,
        name: &str,
        args: &[&str],
        props: &[(&str, &str)],
    ) -> Result<Option<(CapId, u32)>, i64> {
        self.inner.spawn_background(name, args, props)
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
pub(super) enum Redirect {
    Overwrite(String),
    Append(String),
}

/// Split a shell line on unquoted `|` into pipeline stages, plus optional trailing `>`/`>>` redirect.
pub(super) fn split_pipeline_and_redirect(line: &str) -> (Vec<String>, Option<Redirect>) {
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

pub(super) fn write_redirect_output<H: ShellHost>(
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

pub(super) fn cmd_grep<H: ShellHost>(host: &mut H, args: &[String], stdin: Option<&str>) {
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

pub(super) fn cmd_head<H: ShellHost>(host: &mut H, args: &[String], stdin: Option<&str>) {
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

pub(super) fn cmd_tail<H: ShellHost>(host: &mut H, args: &[String], stdin: Option<&str>) {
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

pub(super) fn cmd_wc<H: ShellHost>(host: &mut H, args: &[String], stdin: Option<&str>) {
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
