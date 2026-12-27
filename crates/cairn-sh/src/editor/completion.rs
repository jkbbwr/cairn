//! Contextual Tab completion engine for built-ins, initrd programs, store objects,
//! filesystem paths (including `/ext4` and relative paths under `cwd`), environment variables,
//! and subcommands.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use crate::ShellHost;
use crate::commands::KNOWN_COMMANDS;
use crate::highlight::{BOLD_GREEN, RESET, initrd_program_basename};

use super::{CompletionContext, LineEditor};

/// Fallback initrd binary suggestions when the host reports an empty initrd list.
const DEFAULT_INITRD_BINS: &[&str] = &[
    "broker-svc",
    "blk-svc",
    "tty-svc",
    "net-svc",
    "store-svc",
    "fb-svc",
    "audio-svc",
    "fs-svc",
    "log-svc",
    "time-svc",
    "session-svc",
    "dns-svc",
    "dev-svc",
    "crash-svc",
    "smp-probe",
    "fault-probe",
    "ping",
    "pong",
    "virtio-blk",
    "term",
    "linux-emu",
];

/// Well-known standalone external userspace tools always offered in command-position Tab completion.
const EXTERNAL_TOOL_PROGRAMS: &[&str] = &["ssh", "curl", "nc", "dig", "tar", "hexdump", "play", "tracker"];

/// Default mounted filesystem paths offered for `ls`, `cat`, `cd`, `use`, and `hexdump` completion.
const DEFAULT_FS_PATHS: &[&str] = &["/", "/boot", "/boot/limine", "/EFI", "/ext4"];

/// Subcommands offered for `stone <Tab>` completion.
pub(super) const STONE_SUBCOMMANDS: &[&str] = &[
    "pack",
    "add",
    "install",
    "ls",
    "info",
    "verify",
    "rm",
    "keygen",
    "keys",
    "rollback",
    "snapshots",
    "help",
];

impl LineEditor {
    /// Compute matching completion candidates for the token at the current cursor.
    pub fn complete_candidates(&self, ctx: &CompletionContext) -> (usize, Vec<String>) {
        let before = &self.buf[..self.cursor];
        let ends_with_ws = before.chars().last().is_some_and(char::is_whitespace);

        let tokens: Vec<&str> = before.split_whitespace().collect();
        let (tok_start, prefix, cmd, prev_tok, tok_idx) = if ends_with_ws || tokens.is_empty() {
            (
                self.cursor,
                "",
                tokens.first().copied().unwrap_or(""),
                tokens.last().copied().unwrap_or(""),
                tokens.len(),
            )
        } else {
            let last = *tokens.last().unwrap();
            let start = self.cursor - last.len();
            let prev = if tokens.len() >= 2 {
                tokens[tokens.len() - 2]
            } else {
                ""
            };
            (start, last, tokens[0], prev, tokens.len() - 1)
        };

        let mut pool: Vec<String> = Vec::new();
        if let Some(dollar_pos) = prefix.rfind('$') {
            // `$VAR` (or `KEY=$VAR`) environment variable completion in any token position.
            let head = &prefix[..dollar_pos];
            for var in &ctx.env_vars {
                pool.push(alloc::format!("{head}${var}"));
            }
        } else if tok_idx == 0 {
            for &c in KNOWN_COMMANDS {
                pool.push(c.to_string());
            }
            for &ext in EXTERNAL_TOOL_PROGRAMS {
                pool.push(ext.to_string());
            }
            for a in &ctx.shell_aliases {
                pool.push(a.clone());
            }
            if ctx.initrd_bins.is_empty() {
                for &b in DEFAULT_INITRD_BINS {
                    pool.push(initrd_program_basename(b).to_string());
                }
            } else {
                for b in &ctx.initrd_bins {
                    pool.push(initrd_program_basename(b).to_string());
                }
            }
        } else if prefix.starts_with("/ext4/") {
            for p in &ctx.ext4_paths {
                pool.push(p.clone());
            }
        } else {
            match cmd {
                "help" => {
                    if tok_idx == 1 {
                        for &c in KNOWN_COMMANDS {
                            pool.push(c.to_string());
                        }
                    }
                }
                "cd" => {
                    for &p in DEFAULT_FS_PATHS {
                        pool.push(p.to_string());
                    }
                    for p in &ctx.ext4_paths {
                        if p.ends_with('/') {
                            pool.push(p.clone());
                        }
                    }
                }
                "spawn" => {
                    if prev_tok == "--tier" {
                        for &t in &["system", "user", "untrusted"] {
                            pool.push(t.to_string());
                        }
                    } else if prev_tok == "--quota" {
                        for &q in &["1M", "2M", "4M", "8M", "16M"] {
                            pool.push(q.to_string());
                        }
                    } else {
                        if ctx.initrd_bins.is_empty() {
                            for &b in DEFAULT_INITRD_BINS {
                                pool.push(b.to_string());
                            }
                        } else {
                            for b in &ctx.initrd_bins {
                                pool.push(b.clone());
                            }
                        }
                        for &f in &["--tier", "--quota", "--as"] {
                            pool.push(f.to_string());
                        }
                    }
                }
                "stone" => {
                    if tok_idx == 1 {
                        for &sub in STONE_SUBCOMMANDS {
                            pool.push(sub.to_string());
                        }
                    }
                }
                "fg" => {
                    for j in &ctx.job_ids {
                        pool.push(j.clone());
                    }
                }
                "kill" | "stop" | "reload" | "upgrade" => {
                    for j in &ctx.job_ids {
                        pool.push(j.clone());
                    }
                    for a in &ctx.aliases {
                        if !pool.contains(a) {
                            pool.push(a.clone());
                        }
                    }
                }
                "date" => {
                    if tok_idx == 1 {
                        pool.push("--sync".to_string());
                    }
                }
                "http" | "https" => {
                    pool.push("--insecure".to_string());
                    pool.push("-k".to_string());
                }
                "caps" | "trace" | "revoke" | "describe" => {
                    for a in &ctx.aliases {
                        if !pool.contains(a) {
                            pool.push(a.clone());
                        }
                    }
                    if !pool.iter().any(|s| s == "init") {
                        pool.push("init".to_string());
                    }
                    if !pool.iter().any(|s| s == "@0") {
                        pool.push("@0".to_string());
                    }
                }
                "blk" => {
                    if tok_idx == 1 {
                        pool.push("info".to_string());
                        pool.push("read".to_string());
                    }
                }
                "sv" => {
                    if tok_idx == 1 {
                        pool.push("status".to_string());
                        pool.push("manifest".to_string());
                    }
                }
                "logs" => {
                    if tok_idx == 1 {
                        pool.push("kmsg".to_string());
                        for a in &ctx.aliases {
                            if !a.starts_with('@') {
                                pool.push(a.clone());
                            }
                        }
                        if ctx.initrd_bins.is_empty() {
                            for &b in DEFAULT_INITRD_BINS {
                                pool.push(initrd_program_basename(b).to_string());
                            }
                        } else {
                            for b in &ctx.initrd_bins {
                                pool.push(initrd_program_basename(b).to_string());
                            }
                        }
                    }
                }
                "ls" | "fs_ls" => {
                    for t in &ctx.store_tags {
                        pool.push(t.clone());
                    }
                    for &p in DEFAULT_FS_PATHS {
                        pool.push(p.to_string());
                    }
                    for p in &ctx.ext4_paths {
                        pool.push(p.clone());
                    }
                }
                "use" => {
                    for t in &ctx.store_tags {
                        pool.push(t.clone());
                    }
                    for &kw in &["clear", "unset", "space=", "kind=", "owner=", "--help"] {
                        pool.push(kw.to_string());
                    }
                    for &p in DEFAULT_FS_PATHS {
                        pool.push(p.to_string());
                    }
                }
                "store" => {
                    if tok_idx == 1 {
                        for &sub in &[
                            "find", "ls", "put", "get", "append", "tag", "seal", "unseal", "rm",
                            "snap", "rollback", "--help",
                        ] {
                            pool.push(sub.to_string());
                        }
                    } else if matches!(prev_tok, "find" | "ls") {
                        for t in &ctx.store_tags {
                            pool.push(t.clone());
                        }
                        for &f in &["--global", "--raw", "-a", "--tags"] {
                            pool.push(f.to_string());
                        }
                    } else if tok_idx == 2 {
                        for obj in &ctx.store_objects {
                            pool.push(obj.clone());
                        }
                    }
                }
                "mounts" => {
                    if tok_idx == 1 {
                        pool.push("--help".to_string());
                    }
                }
                "mount" => {
                    if tok_idx == 1 {
                        for &p in &["/mnt", "/tmp", "/ext4", "/boot", "--help"] {
                            pool.push(p.to_string());
                        }
                    } else if tok_idx == 3 {
                        for &fs in &["ext4", "fat32", "9p", "tmpfs", "auto"] {
                            pool.push(fs.to_string());
                        }
                    } else if tok_idx == 4 {
                        pool.push("ro".to_string());
                        pool.push("rw".to_string());
                    }
                }
                "umount" => {
                    if tok_idx == 1 {
                        for &p in &["/mnt", "/tmp", "/ext4", "/boot", "--help"] {
                            pool.push(p.to_string());
                        }
                    }
                }
                "audit" => {
                    if tok_idx == 1 {
                        for &sub in &["verify", "tail", "rotate", "--help"] {
                            pool.push(sub.to_string());
                        }
                    }
                }
                "time" => {
                    if tok_idx == 1 {
                        for &sub in &["status", "tz", "--help"] {
                            pool.push(sub.to_string());
                        }
                    }
                }
                "session" => {
                    if tok_idx == 1 {
                        for &sub in &["list", "who", "lock", "space", "--help"] {
                            pool.push(sub.to_string());
                        }
                    }
                }
                "dns" => {
                    if tok_idx == 1 {
                        for &sub in &["stats", "hosts", "add-host", "flush", "--help"] {
                            pool.push(sub.to_string());
                        }
                    }
                }
                "dev" => {
                    if tok_idx == 1 {
                        for &sub in &["list", "events", "power", "--help"] {
                            pool.push(sub.to_string());
                        }
                    }
                }
                "crash" => {
                    if tok_idx == 1 {
                        for &sub in &["list", "show", "clear", "--help"] {
                            pool.push(sub.to_string());
                        }
                    }
                }
                "cat" | "less" | "stat" | "diff" | "cp" | "mv" | "sort" | "uniq" | "cut"
                | "tee" => {
                    for obj in &ctx.store_objects {
                        pool.push(obj.clone());
                    }
                    for &p in DEFAULT_FS_PATHS {
                        pool.push(p.to_string());
                    }
                    for p in &ctx.ext4_paths {
                        pool.push(p.clone());
                    }
                }
                "find" => {
                    pool.push("-name".to_string());
                    for &p in DEFAULT_FS_PATHS {
                        pool.push(p.to_string());
                    }
                    for p in &ctx.ext4_paths {
                        if p.ends_with('/') {
                            pool.push(p.clone());
                        }
                    }
                }
                "tag" => {
                    if tok_idx == 1 {
                        for obj in &ctx.store_objects {
                            pool.push(obj.clone());
                        }
                    } else {
                        for t in &ctx.store_tags {
                            pool.push(alloc::format!("+{t}"));
                            pool.push(alloc::format!("-{t}"));
                        }
                    }
                }
                "seal" | "unseal" | "append" => {
                    if tok_idx == 1 {
                        for obj in &ctx.store_objects {
                            pool.push(obj.clone());
                        }
                    }
                }
                "rm" | "ext4_rm" => {
                    for obj in &ctx.store_objects {
                        pool.push(obj.clone());
                    }
                    pool.push("/ext4".to_string());
                    for p in &ctx.ext4_paths {
                        pool.push(p.clone());
                    }
                }
                "put" => {
                    if tok_idx == 1 {
                        for obj in &ctx.store_objects {
                            pool.push(obj.clone());
                        }
                    } else if tok_idx >= 3 {
                        for t in &ctx.store_tags {
                            pool.push(t.clone());
                        }
                    }
                }
                "rollback" => {
                    if tok_idx == 1 {
                        for s in &ctx.store_snaps {
                            pool.push(s.clone());
                        }
                    }
                }
                "snap" => {
                    if tok_idx == 1 {
                        pool.push("ls".to_string());
                        pool.push("create".to_string());
                    }
                }
                "mkdir" | "write" => {
                    if tok_idx == 1 {
                        pool.push("/ext4".to_string());
                        for p in &ctx.ext4_paths {
                            pool.push(p.clone());
                        }
                    }
                }
                "hexdump" => {
                    for &p in DEFAULT_FS_PATHS {
                        pool.push(p.to_string());
                    }
                    for p in &ctx.ext4_paths {
                        pool.push(p.clone());
                    }
                }
                _ => {}
            }
        }

        let mut matches: Vec<String> = pool
            .into_iter()
            .filter(|cand| cand.starts_with(prefix))
            .collect();
        matches.sort();
        matches.dedup();
        (tok_start, matches)
    }

    /// Compute completion candidates using `ctx` plus live on-demand `host.fs_list` lookup
    /// for `/ext4/...`, `/boot/...`, or relative paths when `ctx.cwd` is active.
    pub fn complete_candidates_with_host<H: ShellHost>(
        &self,
        ctx: &CompletionContext,
        host: &mut H,
    ) -> (usize, Vec<String>) {
        let (tok_start, mut matches) = self.complete_candidates(ctx);
        let prefix = &self.buf[tok_start..self.cursor];
        let is_arg_pos = tok_start > 0;

        if prefix.starts_with("/ext4/") || prefix.starts_with("/boot/") {
            let slash_pos = prefix.rfind('/').unwrap_or(0);
            let dir = &prefix[..slash_pos];
            let dir_query = if dir.is_empty() { "/" } else { dir };
            if let Ok(entries) = host.fs_list(dir_query) {
                let base = dir_query.trim_end_matches('/');
                for e in entries {
                    let cand = if e.is_dir {
                        alloc::format!("{base}/{}/", e.name)
                    } else {
                        alloc::format!("{base}/{}", e.name)
                    };
                    if cand.starts_with(prefix) {
                        matches.push(cand);
                    }
                }
                matches.sort();
                matches.dedup();
            }
        } else if is_arg_pos && !ctx.cwd.is_empty() && !prefix.starts_with('/') && !prefix.starts_with('-') && !prefix.starts_with('$') {
            let (rel_dir, query_dir) = match prefix.rfind('/') {
                Some(idx) => {
                    let sub = &prefix[..idx];
                    (
                        alloc::format!("{sub}/"),
                        alloc::format!("{}/{sub}", ctx.cwd.trim_end_matches('/')),
                    )
                }
                None => (String::new(), ctx.cwd.clone()),
            };
            if let Ok(entries) = host.fs_list(&query_dir) {
                for e in entries {
                    let cand = if e.is_dir {
                        alloc::format!("{rel_dir}{}/", e.name)
                    } else {
                        alloc::format!("{rel_dir}{}", e.name)
                    };
                    if cand.starts_with(prefix) {
                        matches.push(cand);
                    }
                }
                matches.sort();
                matches.dedup();
            }
        }
        (tok_start, matches)
    }

    fn apply_tab_matches(
        &mut self,
        ctx: &CompletionContext,
        tok_start: usize,
        matches: &[String],
        out: &mut String,
    ) {
        if matches.is_empty() {
            return;
        }
        if matches.len() == 1 {
            self.push_undo();
            let mut replacement = matches[0].clone();
            let trailing_space_needed = !replacement.ends_with('/')
                && self.buf[self.cursor..]
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_whitespace());
            if trailing_space_needed {
                replacement.push(' ');
            }
            self.buf.replace_range(tok_start..self.cursor, &replacement);
            self.cursor = tok_start + replacement.len();
            self.history_pos = None;
            self.redraw(ctx, out, true);
            return;
        }

        // Multiple matches: extend to longest common prefix and display tidy columns.
        let lcp = longest_common_prefix(matches);
        let current_len = self.cursor - tok_start;
        if lcp.len() > current_len {
            self.push_undo();
            self.buf.replace_range(tok_start..self.cursor, &lcp);
            self.cursor = tok_start + lcp.len();
            self.history_pos = None;
        }

        out.push('\n');
        self.last_cursor_row.set(0);
        let max_w = matches.iter().map(String::len).max().unwrap_or(1) + 2;
        let cols = ((self.term_cols.saturating_sub(2)) / max_w).max(1);
        let no_color = self.no_color || ctx.no_color;
        for (i, cand) in matches.iter().enumerate() {
            if i > 0 && i % cols == 0 {
                out.push('\n');
            }
            if no_color {
                let _ = write!(out, "{cand:<width$}", width = max_w);
            } else {
                let _ = write!(out, "{BOLD_GREEN}{cand:<width$}{RESET}", width = max_w);
            }
        }
        out.push('\n');
        self.redraw(ctx, out, true);
    }

    pub(super) fn tab_complete(&mut self, ctx: &CompletionContext, out: &mut String) {
        let (tok_start, matches) = self.complete_candidates(ctx);
        self.apply_tab_matches(ctx, tok_start, &matches, out);
    }

    pub(super) fn tab_complete_with_host<H: ShellHost>(
        &mut self,
        ctx: &CompletionContext,
        host: &mut H,
        out: &mut String,
    ) {
        let (tok_start, matches) = self.complete_candidates_with_host(ctx, host);
        self.apply_tab_matches(ctx, tok_start, &matches, out);
    }
}

fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut prefix = first.as_str();
    for item in &items[1..] {
        let mut common = 0;
        for (a, b) in prefix.bytes().zip(item.bytes()) {
            if a == b {
                common += 1;
            } else {
                break;
            }
        }
        while common > 0 && !prefix.is_char_boundary(common) {
            common -= 1;
        }
        prefix = &prefix[..common];
        if prefix.is_empty() {
            break;
        }
    }
    prefix.to_string()
}
