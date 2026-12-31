//! Fish-like interactive ANSI/VT100 line editor with live syntax highlighting,
//! inline ghost autosuggestions, contextual tab completion, command history,
//! UTF-8 multibyte editing, kill-ring/undo, wrap-aware redraw, and `Ctrl+R` reverse search.

mod completion;
mod input;
mod render;
#[cfg(test)]
mod tests;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;

use crate::ShellHost;

/// Secure Attention Key (`Ctrl+]` / ASCII GS `0x1D`) for Trusted Path toggling.
pub const SAK_BYTE: u8 = 0x1D;

/// Maximum number of history entries retained by [`LineEditor`].
pub const MAX_HISTORY: usize = 512;

/// Maximum number of undo snapshots retained by [`LineEditor`].
pub const MAX_UNDO: usize = 32;

/// Default terminal width in columns used for wrap-aware line redraw.
pub const DEFAULT_EDITOR_COLS: usize = 80;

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
    "cd /ext4",
    "pwd",
    "cat /",
    "hexdump /",
    "find /ext4",
    "stat ",
    "diff ",
    "less ",
    "cp ",
    "mv ",
    "sort ",
    "uniq ",
    "cut -d ",
    "tr ",
    "tee ",
    "history",
    "scope ",
    "which ",
    "ref ",
    "store find ",
    "mounts",
    "mount ",
    "umount ",
    "audit verify",
    "time status",
    "session who",
    "dns stats",
    "dev list",
    "crash list",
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
    "describe blk",
    "test",
    "uptime",
    "echo ",
    "clear",
    "help",
    "shutdown",
    "exit",
];

/// Dynamic context passed to [`LineEditor`] for syntax highlighting and tab completion.
#[derive(Clone, Debug, Default)]
pub struct CompletionContext {
    /// Known local domain aliases (e.g. `init`, `blk`, `@0`, ...).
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
    /// Discovered `/ext4/...` paths (populated on demand or explicitly).
    pub ext4_paths: Vec<String>,
    /// Live mounted filesystem roots reported by `fs_list_mounts()` (e.g. `/`, `/boot`, `/ext4`, `/tmp`).
    pub mount_paths: Vec<String>,
    /// Active job IDs formatted as `%1`, `%2`, ... (for `fg` and `kill` completion).
    pub job_ids: Vec<String>,
    /// Active working directory (e.g. `/ext4/sub`), empty when at `/`.
    pub cwd: String,
    /// When `true` (`NO_COLOR` set and non-empty), disables ANSI color escapes in highlighting.
    pub no_color: bool,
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
pub(super) enum EscState {
    Normal,
    GotEsc,
    GotCsi(Vec<u8>),
    GotSs3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReverseSearch {
    pub(super) query: String,
    /// Index into `history` of the current match (searching newest to oldest).
    pub(super) match_idx: Option<usize>,
    pub(super) saved_buf: String,
    pub(super) saved_cursor: usize,
    pub(super) failed: bool,
}

/// Interactive VT100 line editor with UTF-8 editing, history, kill-ring, undo,
/// wrap-aware redraw, autosuggestion, and completion.
pub struct LineEditor {
    pub(super) buf: String,
    /// Byte offset inside `buf` (always on a valid UTF-8 char boundary).
    pub(super) cursor: usize,
    /// Optional active working scope label rendered in the prompt (`cairn [scope] ▸ `).
    pub(super) scope_label: String,
    /// Optional active filesystem working directory rendered in the prompt (`cairn /ext4 ▸ `).
    pub(super) cwd_label: String,
    /// Last command exit code (`0` = hidden; non-zero rendered as a red `[<code>]` badge).
    pub(super) last_exit_code: i64,
    /// When `true`, renders the Trusted Admin Console indicator (`cairn [admin] ▸ `).
    pub(super) admin_mode: bool,
    /// When `true`, suppresses ANSI color escapes (`NO_COLOR`).
    pub(super) no_color: bool,
    /// Terminal width in columns for wrap-aware redraw (defaults to 80).
    pub(super) term_cols: usize,
    /// Row offset (0-based from prompt start) of the cursor after the previous redraw.
    pub(super) last_cursor_row: Cell<usize>,
    pub(super) history: Vec<String>,
    /// Current navigation index into `history` (`None` = editing live draft).
    pub(super) history_pos: Option<usize>,
    pub(super) saved_draft: String,
    pub(super) kill_ring: String,
    pub(super) undo_stack: Vec<(String, usize)>,
    pub(super) esc: EscState,
    pub(super) search: Option<ReverseSearch>,
    pub(super) last_was_cr: bool,
    pub(super) utf8_buf: [u8; 4],
    pub(super) utf8_len: u8,
    pub(super) utf8_expected: u8,
}

impl Default for LineEditor {
    fn default() -> Self {
        Self::new()
    }
}

impl LineEditor {
    /// Create a fresh line editor with empty history and 80-column wrap width.
    pub fn new() -> Self {
        Self {
            buf: String::new(),
            cursor: 0,
            scope_label: String::new(),
            cwd_label: String::new(),
            last_exit_code: 0,
            admin_mode: false,
            no_color: false,
            term_cols: DEFAULT_EDITOR_COLS,
            last_cursor_row: Cell::new(0),
            history: Vec::new(),
            history_pos: None,
            saved_draft: String::new(),
            kill_ring: String::new(),
            undo_stack: Vec::new(),
            esc: EscState::Normal,
            search: None,
            last_was_cr: false,
            utf8_buf: [0; 4],
            utf8_len: 0,
            utf8_expected: 0,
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

    /// Set the active `/ext4` working directory label shown in the prompt.
    pub fn set_cwd_label(&mut self, cwd: impl Into<String>) {
        self.cwd_label = cwd.into();
    }

    /// Current active working directory label rendered in the prompt.
    pub fn cwd_label(&self) -> &str {
        &self.cwd_label
    }

    /// Set the last command exit code (`0` hides the badge; non-zero renders `[<code>]`).
    pub fn set_last_exit_code(&mut self, code: i64) {
        self.last_exit_code = code;
    }

    /// Last command exit code displayed in the prompt.
    pub fn last_exit_code(&self) -> i64 {
        self.last_exit_code
    }

    /// Enable or disable the Trusted Admin Console prompt indicator (`cairn [admin] ▸ `).
    pub fn set_admin_mode(&mut self, admin: bool) {
        self.admin_mode = admin;
    }

    /// Returns `true` when the Trusted Admin Console prompt indicator is enabled.
    pub fn is_admin_mode(&self) -> bool {
        self.admin_mode
    }

    /// Enable or disable `NO_COLOR` mode (disables ANSI color escapes in prompt & highlight).
    pub fn set_no_color(&mut self, no_color: bool) {
        self.no_color = no_color;
    }

    /// Returns `true` when `NO_COLOR` mode is active on the editor.
    pub fn is_no_color(&self) -> bool {
        self.no_color
    }

    /// Configure terminal width in columns used for wrap-aware redraw (minimum 1).
    pub fn set_term_cols(&mut self, cols: usize) {
        self.term_cols = cols.max(1);
    }

    /// Current terminal width in columns used for wrap-aware redraw.
    pub fn term_cols(&self) -> usize {
        self.term_cols
    }

    /// Exact visible character width of the current prompt (excluding ANSI escape codes).
    pub fn prompt_visible_width(&self) -> usize {
        let mut width = BASE_PROMPT_VISIBLE_WIDTH;
        if self.admin_mode {
            // "[admin] " = 8 visible chars
            width += 8;
        }
        if !self.cwd_label.is_empty() {
            // "<cwd> " = cwd chars + 1
            width += self.cwd_label.chars().count() + 1;
        }
        if !self.scope_label.is_empty() {
            // "[<scope>] " = 3 + scope chars
            width += 3 + self.scope_label.chars().count();
        }
        if self.last_exit_code != 0 {
            // "[<code>] " = 3 + digits
            width += 3 + alloc::format!("{}", self.last_exit_code).len();
        }
        width
    }

    /// Current visible 0-based terminal column of the edit cursor (prompt + prefix).
    pub fn cursor_column(&self) -> usize {
        self.prompt_visible_width() + self.buf[..self.cursor].chars().count()
    }

    /// Current contents of the active edit buffer.
    pub fn buffer(&self) -> &str {
        &self.buf
    }

    /// Current cursor byte offset in the active edit buffer.
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Last killed text stored in the kill-ring (`Ctrl+W`, `Alt+Backspace`, `Alt+D`, `Ctrl+K`, `Ctrl+U`).
    pub fn kill_ring(&self) -> &str {
        &self.kill_ring
    }

    /// Number of snapshots currently stored on the undo stack.
    pub fn undo_depth(&self) -> usize {
        self.undo_stack.len()
    }

    /// Recorded command history (oldest first, newest last).
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// Clear all recorded command history entries.
    pub fn clear_history(&mut self) {
        self.history.clear();
        self.history_pos = None;
    }

    /// Returns `true` when currently inside `Ctrl+R` reverse incremental search.
    pub fn is_searching(&self) -> bool {
        self.search.is_some()
    }

    /// Append a command to history, deduplicating any earlier identical entry (including
    /// non-adjacent duplicates) and keeping at most [`MAX_HISTORY`] entries.
    pub fn push_history(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        self.history.retain(|entry| entry != trimmed);
        if self.history.len() >= MAX_HISTORY {
            let excess = self.history.len() + 1 - MAX_HISTORY;
            self.history.drain(..excess);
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
        self.last_cursor_row.set(0);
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
            } else if self.search.is_some() && self.esc == EscState::GotEsc {
                // Distinguish standalone Esc (cancel reverse search) from CSI/SS3 arrow keys
                // (`\x1b[A`..`\x1b[D`) whose remaining bytes arrive immediately.
                host.wait_for_input_or_timeout(15);
                if let Some(next_byte) = host.read_byte() {
                    out.clear();
                    let ev = self.handle_byte(next_byte, ctx, &mut out);
                    if !out.is_empty() {
                        host.write_str(&out);
                    }
                    match ev {
                        EditEvent::Continue => {}
                        other => return other,
                    }
                } else {
                    out.clear();
                    self.flush_pending_esc(ctx, &mut out);
                    if !out.is_empty() {
                        host.write_str(&out);
                    }
                }
            } else {
                host.wait_for_input_or_timeout(50);
            }
        }
    }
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
