//! Fish-like interactive ANSI/VT100 line editor with live syntax highlighting,
//! inline ghost autosuggestions, contextual tab completion, command history, and
//! `Ctrl+R` reverse incremental search.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::ShellHost;
use crate::commands::KNOWN_COMMANDS;
use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_RED, CYAN, DIM_GRAY, RESET, YELLOW, initrd_program_basename,
    render_highlighted_with_programs,
};

/// Secure Attention Key (`Ctrl+]` / ASCII GS `0x1D`) for Trusted Path toggling.
pub const SAK_BYTE: u8 = 0x1D;

/// Maximum number of history entries retained by [`LineEditor`].
pub const MAX_HISTORY: usize = 64;

/// Fish-inspired prompt: `cairn` (bold cyan) + `▸ ` (bold green).
pub const PROMPT: &str = "\x1b[1;36mcairn \x1b[1;32m▸ \x1b[0m";

/// Visible display width (in characters) of [`PROMPT`]: `"cairn ▸ "`.
const BASE_PROMPT_VISIBLE_WIDTH: usize = 8;

/// Built-in autosuggestion templates used when history does not provide a match.
const BUILTIN_SUGGESTIONS: &[&str] = &[
    "spawn ping.elf --tier user --quota 4M",
    "sysinfo",
    "ps",
    "top",
    "dmesg",
    "logs kmsg 20",
    "sv status",
    "sv manifest",
    "caps init",
    "trace init",
    "tap 0",
    "lspci",
    "iommu",
    "blk info",
    "blk read 0",
    "ls /",
    "ls /ext4",
    "cat /",
    "hexdump /",
    "use ",
    "put ",
    "append ",
    "tag ",
    "seal ",
    "rm ",
    "snap ",
    "rollback ",
    "mkdir /ext4/",
    "write /ext4/",
    "initrd",
    "revoke ",
    "net",
    "ping 10.0.2.2",
    "http 10.0.2.2:80 /",
    "describe blk0",
    "test",
    "uptime",
    "echo ",
    "clear",
    "help",
    "shutdown",
    "exit",
];

/// Fallback initrd binary suggestions when the host reports an empty initrd list.
const DEFAULT_INITRD_BINS: &[&str] = &[
    "broker-svc",
    "blk-svc",
    "tty-svc",
    "net-svc",
    "store-svc",
    "fb-svc",
    "smp-probe",
    "fault-probe",
    "ping",
    "pong",
    "virtio-blk",
    "term",
    "linux-emu",
];

/// Default mounted filesystem paths offered for `ls`, `cat`, `use`, and `hexdump` tab completion.
const DEFAULT_FS_PATHS: &[&str] = &["/", "/boot", "/boot/limine", "/EFI", "/ext4"];

/// Subcommands offered for `stone <Tab>` completion.
const STONE_SUBCOMMANDS: &[&str] = &[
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

/// Dynamic context passed to [`LineEditor`] for syntax highlighting and tab completion.
#[derive(Clone, Debug, Default)]
pub struct CompletionContext {
    /// Known local domain aliases (e.g. `init`, `blk0`, `@0`, ...).
    pub aliases: Vec<String>,
    /// Bundled initrd ELF binary names (e.g. `ping.elf`, `pong.elf`, ...).
    pub initrd_bins: Vec<String>,
    /// Live `cairn-store` object names (e.g. `httpd.conf`, `notes.md`).
    pub store_objects: Vec<String>,
    /// Live `cairn-store` tags formatted as `#label` or `key=val`.
    pub store_tags: Vec<String>,
    /// Live `cairn-store` snapshot names (e.g. `baseline`, `v1`).
    pub store_snaps: Vec<String>,
    /// User-defined shell command aliases (from `ShellState::aliases`).
    pub shell_aliases: Vec<String>,
    /// Active session environment variable names (from `ShellState::env`).
    pub env_vars: Vec<String>,
    /// Discovered `/ext4/...` paths (populated via `ShellHost::fs_list`).
    pub ext4_paths: Vec<String>,
    /// Active job IDs formatted as `%1`, `%2`, ... (for `fg` and `kill` completion).
    pub job_ids: Vec<String>,
}

/// Outcome of processing an input byte in [`LineEditor::handle_byte`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditEvent {
    /// Still editing the current line.
    Continue,
    /// User pressed Enter; contains the submitted command line.
    Submit(String),
    /// User pressed `Ctrl+C`; line was cancelled.
    Cancel,
    /// User pressed `Ctrl+D` on an empty line; request shell exit/shutdown.
    Eof,
    /// User pressed `Ctrl+]` (`0x1D`), the Secure Attention Key (Trusted Path toggle).
    Sak,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EscState {
    Normal,
    GotEsc,
    GotCsi(Vec<u8>),
    GotSs3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReverseSearch {
    query: String,
    /// Index into `history` of the current match (searching newest to oldest).
    match_idx: Option<usize>,
    saved_buf: String,
    saved_cursor: usize,
}

/// Interactive VT100 line editor with history, autosuggestion, and completion.
pub struct LineEditor {
    buf: String,
    /// Byte offset inside `buf` (always on a valid UTF-8 char boundary).
    cursor: usize,
    /// Optional active working scope label rendered in the prompt (`cairn [scope] ▸ `).
    scope_label: String,
    /// When `true`, renders the Trusted Admin Console indicator (`cairn [admin] ▸ `).
    admin_mode: bool,
    history: Vec<String>,
    /// Current navigation index into `history` (`None` = editing live draft).
    history_pos: Option<usize>,
    saved_draft: String,
    esc: EscState,
    search: Option<ReverseSearch>,
    last_was_cr: bool,
}

impl Default for LineEditor {
    fn default() -> Self {
        Self::new()
    }
}

impl LineEditor {
    /// Create a fresh line editor with empty history.
    pub fn new() -> Self {
        Self {
            buf: String::new(),
            cursor: 0,
            scope_label: String::new(),
            admin_mode: false,
            history: Vec::new(),
            history_pos: None,
            saved_draft: String::new(),
            esc: EscState::Normal,
            search: None,
            last_was_cr: false,
        }
    }

    /// Set the active working scope label shown in the prompt (`cairn [<label>] ▸ `).
    /// Pass an empty string to restore the default `cairn ▸ ` prompt.
    pub fn set_scope_label(&mut self, label: impl Into<String>) {
        self.scope_label = label.into();
    }

    /// Current active scope label rendered in the prompt (empty when unscoped).
    pub fn scope_label(&self) -> &str {
        &self.scope_label
    }

    /// Enable or disable the Trusted Admin Console prompt indicator (`cairn [admin] ▸ `).
    pub fn set_admin_mode(&mut self, admin: bool) {
        self.admin_mode = admin;
    }

    /// Returns `true` when the Trusted Admin Console prompt indicator is enabled.
    pub fn is_admin_mode(&self) -> bool {
        self.admin_mode
    }

    /// Exact visible character width of the current prompt (excluding ANSI escape codes).
    pub fn prompt_visible_width(&self) -> usize {
        let mut width = BASE_PROMPT_VISIBLE_WIDTH;
        if self.admin_mode {
            // "[admin] " = 8 visible chars
            width += 8;
        }
        if !self.scope_label.is_empty() {
            // "[<scope>] " = 3 + scope chars
            width += 3 + self.scope_label.chars().count();
        }
        width
    }

    /// Current visible 0-based terminal column of the edit cursor (prompt + prefix).
    pub fn cursor_column(&self) -> usize {
        self.prompt_visible_width() + self.buf[..self.cursor].chars().count()
    }

    /// Append the ANSI-styled prompt (including optional `[admin]` and `[scope]`) into `out`.
    pub fn render_prompt(&self, out: &mut String) {
        if self.admin_mode {
            out.push_str(BOLD_RED);
            out.push_str("cairn ");
            out.push_str(YELLOW);
            out.push_str("[admin] ");
            if !self.scope_label.is_empty() {
                out.push_str(CYAN);
                out.push('[');
                out.push_str(&self.scope_label);
                out.push_str("] ");
            }
            out.push_str(BOLD_RED);
            out.push_str("▸ ");
            out.push_str(RESET);
        } else if self.scope_label.is_empty() {
            out.push_str(PROMPT);
        } else {
            out.push_str(BOLD_CYAN);
            out.push_str("cairn ");
            out.push_str(CYAN);
            out.push('[');
            out.push_str(&self.scope_label);
            out.push_str("] ");
            out.push_str(BOLD_GREEN);
            out.push_str("▸ ");
            out.push_str(RESET);
        }
    }

    /// Current contents of the active edit buffer.
    pub fn buffer(&self) -> &str {
        &self.buf
    }

    /// Current cursor byte offset in the active edit buffer.
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Recorded command history (oldest first, newest last).
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// Returns `true` when currently inside `Ctrl+R` reverse incremental search.
    pub fn is_searching(&self) -> bool {
        self.search.is_some()
    }

    /// Append a command to history (deduplicating consecutive identical entries, max [`MAX_HISTORY`]).
    pub fn push_history(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.history.last().map(String::as_str) == Some(trimmed) {
            return;
        }
        if self.history.len() >= MAX_HISTORY {
            self.history.remove(0);
        }
        self.history.push(trimmed.to_string());
    }

    /// Compute the fish-style inline ghost autosuggestion suffix for `prefix`.
    ///
    /// Checks history (most recent first), then falls back to built-in command templates.
    pub fn suggest(&self, prefix: &str) -> Option<String> {
        if prefix.is_empty() {
            return None;
        }
        for entry in self.history.iter().rev() {
            if entry.len() > prefix.len() && entry.starts_with(prefix) {
                return Some(entry[prefix.len()..].to_string());
            }
        }
        for tmpl in BUILTIN_SUGGESTIONS {
            if tmpl.len() > prefix.len() && tmpl.starts_with(prefix) {
                return Some(tmpl[prefix.len()..].to_string());
            }
        }
        None
    }

    /// Read a complete command line interactively from `host`.
    pub fn read_line<H: ShellHost>(&mut self, host: &mut H, ctx: &CompletionContext) -> EditEvent {
        let mut out = String::new();
        self.redraw(ctx, &mut out, true);
        host.write_str(&out);

        loop {
            if let Some(byte) = host.read_byte() {
                out.clear();
                let ev = if byte == b'\t' && self.search.is_none() && self.esc == EscState::Normal {
                    self.tab_complete_with_host(ctx, host, &mut out);
                    EditEvent::Continue
                } else {
                    self.handle_byte(byte, ctx, &mut out)
                };
                if !out.is_empty() {
                    host.write_str(&out);
                }
                match ev {
                    EditEvent::Continue => {}
                    other => return other,
                }
            } else {
                host.wait_for_input_or_timeout(50);
            }
        }
    }

    /// Feed a single input byte into the line editor state machine, writing any
    /// resulting terminal redraw/escape bytes to `out`.
    pub fn handle_byte(
        &mut self,
        byte: u8,
        ctx: &CompletionContext,
        out: &mut String,
    ) -> EditEvent {
        // Swallow `\n` immediately following `\r` (CRLF normalization).
        if byte == b'\n' && self.last_was_cr {
            self.last_was_cr = false;
            return EditEvent::Continue;
        }
        self.last_was_cr = byte == b'\r';

        if self.search.is_some() {
            return self.handle_search_byte(byte, ctx, out);
        }

        // Escape sequence decoding.
        match core::mem::replace(&mut self.esc, EscState::Normal) {
            EscState::Normal => {}
            EscState::GotEsc => match byte {
                b'[' => {
                    self.esc = EscState::GotCsi(Vec::new());
                    return EditEvent::Continue;
                }
                b'O' => {
                    self.esc = EscState::GotSs3;
                    return EditEvent::Continue;
                }
                _ => {
                    // Unrecognized ESC sequence: ignore cleanly.
                    return EditEvent::Continue;
                }
            },
            EscState::GotSs3 => {
                match byte {
                    b'A' => self.history_prev(),
                    b'B' => self.history_next(),
                    b'C' => self.move_right_or_accept(),
                    b'D' => self.move_left(),
                    b'H' => self.cursor = 0,
                    b'F' => self.cursor = self.buf.len(),
                    _ => return EditEvent::Continue,
                }
                self.redraw(ctx, out, true);
                return EditEvent::Continue;
            }
            EscState::GotCsi(mut params) => {
                if (0x40..=0x7e).contains(&byte) {
                    self.dispatch_csi(&params, byte, ctx, out);
                } else if params.len() < 8 {
                    params.push(byte);
                    self.esc = EscState::GotCsi(params);
                }
                return EditEvent::Continue;
            }
        }

        match byte {
            0x1b => {
                self.esc = EscState::GotEsc;
                EditEvent::Continue
            }
            b'\r' | b'\n' => {
                // Final redraw without ghost text so submitted line stays crisp on screen.
                self.redraw(ctx, out, false);
                out.push('\n');
                let line = core::mem::take(&mut self.buf);
                self.cursor = 0;
                self.history_pos = None;
                self.saved_draft.clear();
                self.push_history(&line);
                EditEvent::Submit(line)
            }
            0x03 => {
                // Ctrl+C: cancel current line cleanly.
                self.redraw(ctx, out, false);
                out.push_str("^C\n");
                self.buf.clear();
                self.cursor = 0;
                self.history_pos = None;
                self.saved_draft.clear();
                EditEvent::Cancel
            }
            0x04 => {
                // Ctrl+D: EOF on empty line, otherwise delete at cursor.
                if self.buf.is_empty() {
                    out.push('\n');
                    EditEvent::Eof
                } else {
                    self.delete_at_cursor();
                    self.redraw(ctx, out, true);
                    EditEvent::Continue
                }
            }
            0x01 => {
                // Ctrl+A: Home.
                self.cursor = 0;
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x02 => {
                // Ctrl+B: Left.
                self.move_left();
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x05 => {
                // Ctrl+E: End.
                self.cursor = self.buf.len();
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x06 => {
                // Ctrl+F: accept full autosuggestion if available, else move right.
                if let Some(suffix) = self.suggest(&self.buf) {
                    self.buf.push_str(&suffix);
                    self.cursor = self.buf.len();
                    self.history_pos = None;
                } else {
                    self.move_right_or_accept();
                }
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x08 | 0x7f => {
                // Backspace.
                self.backspace();
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x0b => {
                // Ctrl+K: kill to EOL.
                self.buf.truncate(self.cursor);
                self.history_pos = None;
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x0c => {
                // Ctrl+L: clear screen & redraw.
                out.push_str("\x1b[2J\x1b[H");
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x12 => {
                // Ctrl+R: enter reverse incremental search.
                self.enter_reverse_search(out);
                EditEvent::Continue
            }
            0x15 => {
                // Ctrl+U: kill to BOL.
                self.buf.drain(..self.cursor);
                self.cursor = 0;
                self.history_pos = None;
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x17 => {
                // Ctrl+W: kill previous word.
                self.kill_prev_word();
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            SAK_BYTE => {
                // Ctrl+] (0x1D): Secure Attention Key (Trusted Path toggle).
                self.redraw(ctx, out, false);
                out.push('\n');
                self.buf.clear();
                self.cursor = 0;
                self.history_pos = None;
                self.saved_draft.clear();
                EditEvent::Sak
            }
            b'\t' => {
                self.tab_complete(ctx, out);
                EditEvent::Continue
            }
            0x20..=0x7e => {
                self.buf.insert(self.cursor, byte as char);
                self.cursor += 1;
                self.history_pos = None;
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            _ => EditEvent::Continue,
        }
    }

    fn dispatch_csi(
        &mut self,
        params: &[u8],
        final_byte: u8,
        ctx: &CompletionContext,
        out: &mut String,
    ) {
        match (params, final_byte) {
            (_, b'A') => self.history_prev(),
            (_, b'B') => self.history_next(),
            (_, b'C') => self.move_right_or_accept(),
            (_, b'D') => self.move_left(),
            (_, b'H') | (b"1", b'~') | (b"7", b'~') => self.cursor = 0,
            (_, b'F') | (b"4", b'~') | (b"8", b'~') => self.cursor = self.buf.len(),
            (b"3", b'~') => self.delete_at_cursor(),
            _ => return,
        }
        self.redraw(ctx, out, true);
    }

    fn move_left(&mut self) {
        if self.cursor > 0 {
            self.cursor = prev_char_boundary(&self.buf, self.cursor);
        }
    }

    fn move_right_or_accept(&mut self) {
        if self.cursor < self.buf.len() {
            self.cursor = next_char_boundary(&self.buf, self.cursor);
        } else if let Some(suffix) = self.suggest(&self.buf) {
            self.buf.push_str(&suffix);
            self.cursor = self.buf.len();
            self.history_pos = None;
        }
    }

    fn backspace(&mut self) {
        if self.cursor > 0 {
            let prev = prev_char_boundary(&self.buf, self.cursor);
            self.buf.drain(prev..self.cursor);
            self.cursor = prev;
            self.history_pos = None;
        }
    }

    fn delete_at_cursor(&mut self) {
        if self.cursor < self.buf.len() {
            let next = next_char_boundary(&self.buf, self.cursor);
            self.buf.drain(self.cursor..next);
            self.history_pos = None;
        }
    }

    fn kill_prev_word(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let mut idx = self.cursor;
        // Skip trailing whitespace before cursor.
        while idx > 0 {
            let prev = prev_char_boundary(&self.buf, idx);
            if self.buf[prev..idx].chars().all(char::is_whitespace) {
                idx = prev;
            } else {
                break;
            }
        }
        // Delete back to start of word.
        while idx > 0 {
            let prev = prev_char_boundary(&self.buf, idx);
            if self.buf[prev..idx].chars().all(char::is_whitespace) {
                break;
            }
            idx = prev;
        }
        self.buf.drain(idx..self.cursor);
        self.cursor = idx;
        self.history_pos = None;
    }

    fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let new_pos = match self.history_pos {
            None => {
                self.saved_draft = self.buf.clone();
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(pos) => pos - 1,
        };
        self.history_pos = Some(new_pos);
        self.buf = self.history[new_pos].clone();
        self.cursor = self.buf.len();
    }

    fn history_next(&mut self) {
        let Some(pos) = self.history_pos else {
            return;
        };
        if pos + 1 < self.history.len() {
            let next = pos + 1;
            self.history_pos = Some(next);
            self.buf = self.history[next].clone();
            self.cursor = self.buf.len();
        } else {
            self.history_pos = None;
            self.buf = core::mem::take(&mut self.saved_draft);
            self.cursor = self.buf.len();
        }
    }

    // --- Ctrl+R Reverse Incremental Search ---

    fn enter_reverse_search(&mut self, out: &mut String) {
        let match_idx = self.find_history_match("", self.history.len());
        self.search = Some(ReverseSearch {
            query: String::new(),
            match_idx,
            saved_buf: self.buf.clone(),
            saved_cursor: self.cursor,
        });
        self.redraw_search(out);
    }

    fn find_history_match(&self, query: &str, before_idx: usize) -> Option<usize> {
        let end = before_idx.min(self.history.len());
        for i in (0..end).rev() {
            if query.is_empty() || self.history[i].contains(query) {
                return Some(i);
            }
        }
        None
    }

    fn handle_search_byte(
        &mut self,
        byte: u8,
        ctx: &CompletionContext,
        out: &mut String,
    ) -> EditEvent {
        match byte {
            0x1b | 0x07 => {
                // Esc or Ctrl+G: cancel reverse search and restore previous buffer.
                if let Some(st) = self.search.take() {
                    self.buf = st.saved_buf;
                    self.cursor = st.saved_cursor;
                }
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x03 => {
                // Ctrl+C: cancel search and current line.
                self.search = None;
                self.buf.clear();
                self.cursor = 0;
                self.history_pos = None;
                out.push_str("^C\n");
                EditEvent::Cancel
            }
            SAK_BYTE => {
                // Ctrl+] (0x1D): Secure Attention Key immediately exits reverse search.
                self.search = None;
                self.buf.clear();
                self.cursor = 0;
                self.history_pos = None;
                self.saved_draft.clear();
                out.push('\n');
                EditEvent::Sak
            }
            b'\r' | b'\n' => {
                // Enter: accept matched command and submit.
                let st = self.search.take().unwrap();
                let accepted = st
                    .match_idx
                    .and_then(|i| self.history.get(i))
                    .cloned()
                    .unwrap_or_default();
                self.buf = accepted;
                self.cursor = self.buf.len();
                self.redraw(ctx, out, false);
                out.push('\n');
                let line = core::mem::take(&mut self.buf);
                self.cursor = 0;
                self.history_pos = None;
                self.saved_draft.clear();
                self.push_history(&line);
                EditEvent::Submit(line)
            }
            b'\t' => {
                // Tab: accept matched command into edit buffer without executing.
                let st = self.search.take().unwrap();
                if let Some(cmd) = st.match_idx.and_then(|i| self.history.get(i)) {
                    self.buf = cmd.clone();
                    self.cursor = self.buf.len();
                } else {
                    self.buf = st.saved_buf;
                    self.cursor = st.saved_cursor;
                }
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x12 => {
                // Ctrl+R again: step to the next older matching entry.
                let (query, next_before) = {
                    let st = self.search.as_ref().unwrap();
                    let next_before = st.match_idx.unwrap_or(self.history.len());
                    (st.query.clone(), next_before)
                };
                if let Some(next_idx) = self.find_history_match(&query, next_before) {
                    if let Some(st) = self.search.as_mut() {
                        st.match_idx = Some(next_idx);
                    }
                }
                self.redraw_search(out);
                EditEvent::Continue
            }
            0x08 | 0x7f => {
                // Backspace in search query.
                let query = {
                    let st = self.search.as_mut().unwrap();
                    st.query.pop();
                    st.query.clone()
                };
                let found = self.find_history_match(&query, self.history.len());
                if let Some(st) = self.search.as_mut() {
                    st.match_idx = found;
                }
                self.redraw_search(out);
                EditEvent::Continue
            }
            0x20..=0x7e => {
                let query = {
                    let st = self.search.as_mut().unwrap();
                    st.query.push(byte as char);
                    st.query.clone()
                };
                let found = self.find_history_match(&query, self.history.len());
                if let Some(st) = self.search.as_mut() {
                    st.match_idx = found;
                }
                self.redraw_search(out);
                EditEvent::Continue
            }
            _ => EditEvent::Continue,
        }
    }

    fn redraw_search(&self, out: &mut String) {
        let Some(st) = &self.search else { return };
        let matched = st
            .match_idx
            .and_then(|i| self.history.get(i))
            .map(String::as_str)
            .unwrap_or("");
        let _ = write!(
            out,
            "\r{}(reverse-i-search){}'{}': {}{}\x1b[K",
            BOLD_CYAN, RESET, st.query, matched, RESET
        );
    }

    // --- Contextual Tab Completion ---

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
                "kill" => {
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
                    pool.push("clear".to_string());
                    for &p in DEFAULT_FS_PATHS {
                        pool.push(p.to_string());
                    }
                }
                "cat" => {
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
                "seal" | "append" => {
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

    /// Compute completion candidates using `ctx` plus live `host.fs_list` lookup for `/ext4/...` paths.
    pub fn complete_candidates_with_host<H: ShellHost>(
        &self,
        ctx: &CompletionContext,
        host: &mut H,
    ) -> (usize, Vec<String>) {
        let (tok_start, mut matches) = self.complete_candidates(ctx);
        let prefix = &self.buf[tok_start..self.cursor];
        if prefix.starts_with("/ext4/") {
            let slash_pos = prefix.rfind('/').unwrap_or(5);
            let dir = &prefix[..slash_pos];
            let dir_query = if dir.is_empty() { "/ext4" } else { dir };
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
            self.buf.replace_range(tok_start..self.cursor, &lcp);
            self.cursor = tok_start + lcp.len();
            self.history_pos = None;
        }

        out.push('\n');
        let max_w = matches.iter().map(String::len).max().unwrap_or(1) + 2;
        let cols = (78 / max_w).max(1);
        for (i, cand) in matches.iter().enumerate() {
            if i > 0 && i % cols == 0 {
                out.push('\n');
            }
            let _ = write!(out, "{BOLD_GREEN}{cand:<width$}{RESET}", width = max_w);
        }
        out.push('\n');
        self.redraw(ctx, out, true);
    }

    fn tab_complete(&mut self, ctx: &CompletionContext, out: &mut String) {
        let (tok_start, matches) = self.complete_candidates(ctx);
        self.apply_tab_matches(ctx, tok_start, &matches, out);
    }

    fn tab_complete_with_host<H: ShellHost>(
        &mut self,
        ctx: &CompletionContext,
        host: &mut H,
        out: &mut String,
    ) {
        let (tok_start, matches) = self.complete_candidates_with_host(ctx, host);
        self.apply_tab_matches(ctx, tok_start, &matches, out);
    }

    // --- Redraw ---

    /// Render `\r` + prompt + highlighted buffer + optional ghost text + `\x1b[K` + cursor backtrack.
    pub fn redraw(&self, ctx: &CompletionContext, out: &mut String, show_ghost: bool) {
        let alias_refs: Vec<&str> = ctx.aliases.iter().map(String::as_str).collect();
        let mut prog_refs: Vec<&str> = ctx.initrd_bins.iter().map(String::as_str).collect();
        for a in &ctx.shell_aliases {
            prog_refs.push(a.as_str());
        }

        out.push('\r');
        self.render_prompt(out);
        render_highlighted_with_programs(&self.buf, &alias_refs, &prog_refs, out);

        let ghost = if show_ghost && !self.buf.is_empty() {
            self.suggest(&self.buf)
        } else {
            None
        };

        let ghost_chars = if let Some(ref suffix) = ghost {
            out.push_str(DIM_GRAY);
            out.push_str(suffix);
            out.push_str(RESET);
            suffix.chars().count()
        } else {
            0
        };

        out.push_str("\x1b[K");

        let buf_chars = self.buf.chars().count();
        let cursor_chars = self.buf[..self.cursor].chars().count();
        let back = (buf_chars - cursor_chars) + ghost_chars;
        if back > 0 {
            let _ = write!(out, "\x1b[{back}D");
        }
    }
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.saturating_sub(1);
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = (idx + 1).min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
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

/// Helper to create a default [`CompletionContext`] with standard aliases and initrd names.
pub fn default_context(aliases: Vec<String>, initrd_bins: Vec<String>) -> CompletionContext {
    CompletionContext {
        aliases: if aliases.is_empty() {
            vec!["init".to_string()]
        } else {
            aliases
        },
        initrd_bins,
        ..CompletionContext::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx() -> CompletionContext {
        CompletionContext {
            aliases: vec!["init".into(), "blk0".into(), "ping0".into(), "@0".into()],
            initrd_bins: vec![
                "ping.elf".into(),
                "pong.elf".into(),
                "fault-probe.elf".into(),
                "virtio-blk.elf".into(),
            ],
            store_objects: vec!["httpd.conf".into(), "notes.md".into(), "httpd.log".into()],
            store_tags: vec!["#config".into(), "app=httpd".into(), "#notes".into()],
            store_snaps: vec!["baseline".into(), "pre-upgrade".into()],
            ..CompletionContext::default()
        }
    }

    fn feed(ed: &mut LineEditor, bytes: &[u8], ctx: &CompletionContext) -> (Vec<EditEvent>, String) {
        let mut events = Vec::new();
        let mut out = String::new();
        for &b in bytes {
            let ev = ed.handle_byte(b, ctx, &mut out);
            if ev != EditEvent::Continue {
                events.push(ev);
            }
        }
        (events, out)
    }

    #[test]
    fn autosuggestion_predicts_and_accepts_via_right_and_ctrl_f() {
        let ctx = test_ctx();
        let mut ed = LineEditor::new();

        // Built-in template prediction for "sp".
        let (_, out) = feed(&mut ed, b"sp", &ctx);
        assert_eq!(
            ed.suggest("sp").as_deref(),
            Some("awn ping.elf --tier user --quota 4M")
        );
        assert!(out.contains("\x1b[90mawn ping.elf --tier user --quota 4M\x1b[0m"));

        // Right arrow at EOL accepts full suggestion.
        feed(&mut ed, b"\x1b[C", &ctx);
        assert_eq!(ed.buffer(), "spawn ping.elf --tier user --quota 4M");

        // Submit it, then push a different spawn into history and verify history wins.
        let (evs, _) = feed(&mut ed, b"\r", &ctx);
        assert_eq!(
            evs,
            vec![EditEvent::Submit(
                "spawn ping.elf --tier user --quota 4M".into()
            )]
        );
        ed.push_history("spawn pong.elf --tier untrusted");

        feed(&mut ed, b"sp", &ctx);
        assert_eq!(
            ed.suggest("sp").as_deref(),
            Some("awn pong.elf --tier untrusted")
        );

        // Ctrl+F accepts full autosuggestion immediately.
        feed(&mut ed, &[0x06], &ctx);
        assert_eq!(ed.buffer(), "spawn pong.elf --tier untrusted");
    }

    #[test]
    fn tab_completion_unique_ambiguous_and_contextual() {
        let ctx = test_ctx();
        let mut ed = LineEditor::new();

        // Unique command prefix: "sys" -> "sysinfo ".
        feed(&mut ed, b"sys\t", &ctx);
        assert_eq!(ed.buffer(), "sysinfo ");

        // Clear and test contextual spawn completion: "spawn p\t" -> common prefix "p" + list ping.elf/pong.elf.
        feed(&mut ed, &[0x15], &ctx); // Ctrl+U
        let (_, out) = feed(&mut ed, b"spawn p\t", &ctx);
        assert_eq!(ed.buffer(), "spawn p");
        assert!(out.contains("ping.elf"));
        assert!(out.contains("pong.elf"));

        // Narrow to unique match: "i\t" -> "spawn ping.elf ".
        feed(&mut ed, b"i\t", &ctx);
        assert_eq!(ed.buffer(), "spawn ping.elf ");

        // Flag value completion: "--tier un\t" -> "untrusted ".
        feed(&mut ed, b"--tier un\t", &ctx);
        assert_eq!(ed.buffer(), "spawn ping.elf --tier untrusted ");

        // Domain alias completion for caps: "caps bl\t" -> "caps blk0 ".
        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"caps bl\t", &ctx);
        assert_eq!(ed.buffer(), "caps blk0 ");

        // blk subcommand completion: "blk i\t" -> "blk info ".
        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"blk i\t", &ctx);
        assert_eq!(ed.buffer(), "blk info ");

        // sv subcommand completion: "sv \t" -> lists manifest/status; "sv s\t" -> "sv status ".
        feed(&mut ed, &[0x15], &ctx);
        let (_, out) = feed(&mut ed, b"sv \t", &ctx);
        assert_eq!(ed.buffer(), "sv ");
        assert!(out.contains("status"));
        assert!(out.contains("manifest"));
        feed(&mut ed, b"s\t", &ctx);
        assert_eq!(ed.buffer(), "sv status ");
        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"sv m\t", &ctx);
        assert_eq!(ed.buffer(), "sv manifest ");

        // ls path completion: "ls /bo\t" -> extends common prefix "/boot" + lists /boot, /boot/limine.
        feed(&mut ed, &[0x15], &ctx);
        let (_, out) = feed(&mut ed, b"ls /bo\t", &ctx);
        assert_eq!(ed.buffer(), "ls /boot");
        assert!(out.contains("/boot/limine"));
    }

    #[test]
    fn editing_keys_and_cursor_movement() {
        let ctx = test_ctx();
        let mut ed = LineEditor::new();

        feed(&mut ed, b"hello world", &ctx);
        assert_eq!(ed.buffer(), "hello world");
        assert_eq!(ed.cursor(), 11);

        // Ctrl+A (Home) + insert "say "
        feed(&mut ed, &[0x01], &ctx);
        assert_eq!(ed.cursor(), 0);
        feed(&mut ed, b"say ", &ctx);
        assert_eq!(ed.buffer(), "say hello world");

        // Ctrl+E (End) + Ctrl+W (kill prev word "world")
        feed(&mut ed, &[0x05, 0x17], &ctx);
        assert_eq!(ed.buffer(), "say hello ");

        // Left arrow x2 + Delete (ESC [ 3 ~) + Backspace
        feed(&mut ed, b"\x1b[D\x1b[D", &ctx);
        assert_eq!(ed.cursor(), 8);
        feed(&mut ed, b"\x1b[3~", &ctx); // deletes 'o'
        assert_eq!(ed.buffer(), "say hell ");
        feed(&mut ed, &[0x7f], &ctx); // backspace deletes second 'l'
        assert_eq!(ed.buffer(), "say hel ");

        // Ctrl+K kills to EOL
        feed(&mut ed, &[0x0b], &ctx);
        assert_eq!(ed.buffer(), "say hel");

        // Ctrl+U kills to BOL
        feed(&mut ed, &[0x15], &ctx);
        assert_eq!(ed.buffer(), "");

        // Ctrl+D on empty line returns Eof
        let (evs, _) = feed(&mut ed, &[0x04], &ctx);
        assert_eq!(evs, vec![EditEvent::Eof]);
    }

    #[test]
    fn history_navigation_and_ctrl_r_reverse_search() {
        let ctx = test_ctx();
        let mut ed = LineEditor::new();

        ed.push_history("ps");
        ed.push_history("ps"); // consecutive dup ignored
        ed.push_history("lspci");
        ed.push_history("caps init");
        assert_eq!(ed.history().len(), 3);

        // Draft preserved across Up/Down
        feed(&mut ed, b"draft", &ctx);
        feed(&mut ed, b"\x1b[A", &ctx);
        assert_eq!(ed.buffer(), "caps init");
        feed(&mut ed, b"\x1b[A", &ctx);
        assert_eq!(ed.buffer(), "lspci");
        feed(&mut ed, b"\x1b[B", &ctx);
        assert_eq!(ed.buffer(), "caps init");
        feed(&mut ed, b"\x1b[B", &ctx);
        assert_eq!(ed.buffer(), "draft");

        // Ctrl+R reverse search + Esc cancels and restores draft
        let (_, out) = feed(&mut ed, b"\x12lsp", &ctx);
        assert!(ed.is_searching());
        assert!(out.contains("(reverse-i-search)"));
        assert!(out.contains("lspci"));
        feed(&mut ed, &[0x1b], &ctx);
        assert!(!ed.is_searching());
        assert_eq!(ed.buffer(), "draft");

        // Ctrl+R reverse search + Enter accepts and submits match
        let (evs, _) = feed(&mut ed, b"\x12caps\r", &ctx);
        assert!(!ed.is_searching());
        assert_eq!(evs, vec![EditEvent::Submit("caps init".into())]);
    }

    #[test]
    fn ctrl_c_ctrl_l_ss3_home_end_and_history_cap() {
        let ctx = test_ctx();
        let mut ed = LineEditor::new();

        feed(&mut ed, b"abc", &ctx);
        // SS3 Home (ESC O H) and End (ESC O F)
        feed(&mut ed, b"\x1bOH", &ctx);
        assert_eq!(ed.cursor(), 0);
        feed(&mut ed, b"\x1bOF", &ctx);
        assert_eq!(ed.cursor(), 3);

        // Ctrl+L emits clear-screen + redraws prompt
        let (_, out) = feed(&mut ed, &[0x0c], &ctx);
        assert!(out.contains("\x1b[2J\x1b[H"));
        assert!(out.contains("abc"));

        // Ctrl+C cancels line and resets buffer
        let (evs, out) = feed(&mut ed, &[0x03], &ctx);
        assert_eq!(evs, vec![EditEvent::Cancel]);
        assert!(out.contains("^C"));
        assert_eq!(ed.buffer(), "");

        // History caps at MAX_HISTORY (64), dropping oldest entries
        for i in 0..(MAX_HISTORY + 10) {
            ed.push_history(&alloc::format!("cmd{i}"));
        }
        assert_eq!(ed.history().len(), MAX_HISTORY);
        assert_eq!(ed.history()[0], "cmd10");
        assert_eq!(ed.history()[MAX_HISTORY - 1], "cmd73");
    }

    #[test]
    fn scope_prompt_width_rendering_and_store_tab_completion() {
        let ctx = test_ctx();
        let mut ed = LineEditor::new();

        // Unscoped prompt: "cairn ▸ " (width 8).
        assert_eq!(ed.prompt_visible_width(), 8);
        let mut p = String::new();
        ed.render_prompt(&mut p);
        assert_eq!(p, PROMPT);

        // Scoped prompt: "cairn [#config app=httpd] ▸ " (width 11 + 17 = 28).
        ed.set_scope_label("#config app=httpd");
        assert_eq!(ed.scope_label(), "#config app=httpd");
        assert_eq!(ed.prompt_visible_width(), 11 + "#config app=httpd".len());
        p.clear();
        ed.render_prompt(&mut p);
        assert!(p.contains("\x1b[36m[#config app=httpd] "));
        assert!(p.contains("▸ "));

        // Cursor math with scoped prompt stays exact.
        feed(&mut ed, b"ls", &ctx);
        assert_eq!(ed.cursor_column(), ed.prompt_visible_width() + 2);
        feed(&mut ed, b"\x1b[D", &ctx);
        assert_eq!(ed.cursor_column(), ed.prompt_visible_width() + 1);

        // Clearing scope restores base prompt.
        ed.set_scope_label("");
        assert_eq!(ed.prompt_visible_width(), 8);

        // Tab completion for live store objects: cat / tag / seal / rm / append.
        feed(&mut ed, &[0x05, 0x15], &ctx);
        let (_, out) = feed(&mut ed, b"cat htt\t", &ctx);
        assert_eq!(ed.buffer(), "cat httpd.");
        assert!(out.contains("httpd.conf"));
        assert!(out.contains("httpd.log"));
        feed(&mut ed, b"c\t", &ctx);
        assert_eq!(ed.buffer(), "cat httpd.conf ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"seal not\t", &ctx);
        assert_eq!(ed.buffer(), "seal notes.md ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"rm not\t", &ctx);
        assert_eq!(ed.buffer(), "rm notes.md ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"append httpd.l\t", &ctx);
        assert_eq!(ed.buffer(), "append httpd.log ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"tag not\t", &ctx);
        assert_eq!(ed.buffer(), "tag notes.md ");

        // Tab completion for ls/use tags and /ext4 path.
        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"ls #co\t", &ctx);
        assert_eq!(ed.buffer(), "ls #config ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"use app=\t", &ctx);
        assert_eq!(ed.buffer(), "use app=httpd ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"ls /ex\t", &ctx);
        assert_eq!(ed.buffer(), "ls /ext4 ");

        // Tab completion for live snapshots & snap subcommands.
        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"rollback ba\t", &ctx);
        assert_eq!(ed.buffer(), "rollback baseline ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"snap c\t", &ctx);
        assert_eq!(ed.buffer(), "snap create ");

        // Built-in autosuggestion templates for storage verbs.
        assert_eq!(ed.suggest("roll").as_deref(), Some("back "));
        assert_eq!(ed.suggest("ls /e").as_deref(), Some("xt4"));

        // Tab completion for `describe <tab>` completes domain aliases.
        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"describe bl\t", &ctx);
        assert_eq!(ed.buffer(), "describe blk0 ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"describe in\t", &ctx);
        assert_eq!(ed.buffer(), "describe init ");

        // Built-in autosuggestion templates for networking & describe commands.
        assert_eq!(ed.suggest("ne").as_deref(), Some("t"));
        assert_eq!(ed.suggest("pi").as_deref(), Some("ng 10.0.2.2"));
        assert_eq!(ed.suggest("ht").as_deref(), Some("tp 10.0.2.2:80 /"));
        assert_eq!(ed.suggest("des").as_deref(), Some("cribe blk0"));
    }

    #[test]
    fn tab_completion_and_suggestions_for_dmesg_logs_and_initrd_programs() {
        let mut ctx = test_ctx();
        ctx.initrd_bins.push("smp-probe.elf".into());
        ctx.initrd_bins.push("broker-svc".into());
        ctx.initrd_bins.push("blk-svc.elf".into());
        ctx.initrd_bins.push("tty-svc.elf".into());

        let mut ed = LineEditor::new();
        assert_eq!(ed.suggest("dm").as_deref(), Some("esg"));
        assert_eq!(ed.suggest("lo").as_deref(), Some("gs kmsg 20"));

        feed(&mut ed, b"dme\t", &ctx);
        assert_eq!(ed.buffer(), "dmesg ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"log\t", &ctx);
        assert_eq!(ed.buffer(), "logs ");
        feed(&mut ed, b"k\t", &ctx);
        assert_eq!(ed.buffer(), "logs kmsg ");

        // Standalone initrd binary basenames Tab-complete in command position and highlight green.
        feed(&mut ed, &[0x15], &ctx);
        let (_, out) = feed(&mut ed, b"smp\t", &ctx);
        assert_eq!(ed.buffer(), "smp-probe ");
        assert!(out.contains("\x1b[1;32msmp-probe\x1b[0m"));

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"tty\t", &ctx);
        assert_eq!(ed.buffer(), "tty-svc ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"faul\t", &ctx);
        assert_eq!(ed.buffer(), "fault-probe ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"blk-\t", &ctx);
        assert_eq!(ed.buffer(), "blk-svc ");

        feed(&mut ed, &[0x15], &ctx);
        let (_, out) = feed(&mut ed, b"brok\t", &ctx);
        assert_eq!(ed.buffer(), "broker-svc ");
        assert!(out.contains("\x1b[1;32mbroker-svc\x1b[0m"));
    }

    #[test]
    fn sak_ctrl_right_bracket_emits_edit_event_sak_and_admin_prompt_renders() {
        let ctx = test_ctx();
        let mut ed = LineEditor::new();

        // Normal editing mode: 0x1D emits EditEvent::Sak and clears active line cleanly.
        feed(&mut ed, b"partial", &ctx);
        let (evs, _) = feed(&mut ed, &[SAK_BYTE], &ctx);
        assert_eq!(evs, vec![EditEvent::Sak]);
        assert_eq!(ed.buffer(), "");
        assert_eq!(ed.cursor(), 0);

        // Reverse search mode: 0x1D exits search immediately and emits EditEvent::Sak.
        ed.push_history("sysinfo");
        feed(&mut ed, b"\x12sys", &ctx);
        assert!(ed.is_searching());
        let (evs, _) = feed(&mut ed, &[0x1D], &ctx);
        assert_eq!(evs, vec![EditEvent::Sak]);
        assert!(!ed.is_searching());
        assert_eq!(ed.buffer(), "");

        // Admin mode prompt rendering and exact visible width / cursor column math.
        assert!(!ed.is_admin_mode());
        ed.set_admin_mode(true);
        assert!(ed.is_admin_mode());
        assert_eq!(ed.prompt_visible_width(), 16); // "cairn [admin] ▸ "

        let mut p = String::new();
        ed.render_prompt(&mut p);
        assert!(p.contains("\x1b[1;31mcairn "));
        assert!(p.contains("\x1b[33m[admin] "));
        assert!(p.contains("▸ "));

        feed(&mut ed, b"back", &ctx);
        assert_eq!(ed.cursor_column(), 20);

        // Admin mode combined with active working scope.
        ed.set_scope_label("#ops");
        assert_eq!(ed.prompt_visible_width(), 16 + 3 + 4); // "cairn [admin] [#ops] ▸ "
        p.clear();
        ed.render_prompt(&mut p);
        assert!(p.contains("[admin] "));
        assert!(p.contains("[#ops] "));
        assert_eq!(ed.cursor_column(), 23 + 4);
    }

    #[test]
    fn tab_completion_for_aliases_env_vars_ext4_stone_and_job_control() {
        let mut ctx = test_ctx();
        ctx.shell_aliases = vec!["ll".into(), "fasttop".into()];
        ctx.env_vars = vec!["TABSTOP".into(), "TERM".into(), "HOME".into()];
        ctx.ext4_paths = vec![
            "/ext4/logs/".into(),
            "/ext4/logs/boot.txt".into(),
            "/ext4/readme.md".into(),
        ];
        ctx.job_ids = vec!["%1".into(), "%2".into()];

        let mut ed = LineEditor::new();

        // New built-in commands (`jobs`, `fg`, `kill`, `stone`, `https`).
        feed(&mut ed, b"jo\t", &ctx);
        assert_eq!(ed.buffer(), "jobs ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"ki\t", &ctx);
        assert_eq!(ed.buffer(), "kill ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"st\t", &ctx);
        assert_eq!(ed.buffer(), "stone ");

        // User-defined shell aliases complete in command position and highlight green.
        feed(&mut ed, &[0x15], &ctx);
        let (_, out) = feed(&mut ed, b"fastt\t", &ctx);
        assert_eq!(ed.buffer(), "fasttop ");
        assert!(out.contains("\x1b[1;32mfasttop\x1b[0m"));

        // `$VAR` completion (unique & ambiguous + inline `KEY=$VAR`).
        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"echo $HO\t", &ctx);
        assert_eq!(ed.buffer(), "echo $HOME ");

        feed(&mut ed, &[0x15], &ctx);
        let (_, out) = feed(&mut ed, b"echo $T\t", &ctx);
        assert_eq!(ed.buffer(), "echo $T");
        assert!(out.contains("$TABSTOP"));
        assert!(out.contains("$TERM"));

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"TAB=$TA\t", &ctx);
        assert_eq!(ed.buffer(), "TAB=$TABSTOP ");

        // `/ext4/...` completion (directories keep trailing `/` without space; files append space).
        feed(&mut ed, &[0x15], &ctx);
        let (_, out) = feed(&mut ed, b"ls /ext4/\t", &ctx);
        assert!(out.contains("/ext4/logs/"));
        assert!(out.contains("/ext4/readme.md"));

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"cat /ext4/logs/bo\t", &ctx);
        assert_eq!(ed.buffer(), "cat /ext4/logs/boot.txt ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"rm /ext4/rea\t", &ctx);
        assert_eq!(ed.buffer(), "rm /ext4/readme.md ");

        // `stone` subcommand completion.
        feed(&mut ed, &[0x15], &ctx);
        let (_, out) = feed(&mut ed, b"stone \t", &ctx);
        for sub in STONE_SUBCOMMANDS {
            assert!(out.contains(sub), "stone completion missing '{sub}'");
        }

        feed(&mut ed, &[0x15], &ctx);
        let (_, out) = feed(&mut ed, b"stone key\t", &ctx);
        assert_eq!(ed.buffer(), "stone key");
        assert!(out.contains("keygen"));
        assert!(out.contains("keys"));

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"stone ro\t", &ctx);
        assert_eq!(ed.buffer(), "stone rollback ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"stone sn\t", &ctx);
        assert_eq!(ed.buffer(), "stone snapshots ");

        // `fg` / `kill` job ID completion + `date --sync` + `https --insecure`.
        feed(&mut ed, &[0x15], &ctx);
        let (_, out) = feed(&mut ed, b"fg %\t", &ctx);
        assert!(out.contains("%1"));
        assert!(out.contains("%2"));

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"date --s\t", &ctx);
        assert_eq!(ed.buffer(), "date --sync ");

        feed(&mut ed, &[0x15], &ctx);
        feed(&mut ed, b"https --in\t", &ctx);
        assert_eq!(ed.buffer(), "https --insecure ");
    }
}
