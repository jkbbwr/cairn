#![no_std]
#![no_main]

//! Cairn OS standalone text editor (`edit.elf`).
//!
//! Runs with zero raw disk, PCI, or IOMMU authority — all object/file reads and writes
//! flow through `cairn::std::store` (for `cairn-store` objects) and `cairn::std::fs`
//! (for `/ext4/...` paths).
//!
//! Supports both scripted batch mode (`--set <text>`, `--append <text>`) and a full-screen
//! 24-row ANSI/VT100 interactive TUI editor (`^S` Save, `^Q`/`^C` Quit) with full UTF-8
//! editing and unbounded chunked streaming saves (>4 KiB).

use core::fmt::Write as _;

use cairn::prelude::*;
use cairn::std::{env, fs, io, store, time};

/// Idle input poll sleep slice (25 ms).
const INPUT_POLL_SLICE_MS: u64 = 25;

/// Line-number gutter width (`"1234 "`).
const GUTTER_WIDTH: usize = 5;
const TEXT_FIRST_ROW: usize = 2;

const USAGE: &str = "usage: edit <object|/ext4/path> [--set <text> | --append <text>]";
const UNSAVED_QUIT_PROMPT: &str = "Unsaved changes! Press ^Q again to discard or ^S to save";

#[inline]
fn is_fs_target(target: &str) -> bool {
    target.starts_with('/')
}

#[inline]
fn backend_name(target: &str) -> &'static str {
    if is_fs_target(target) {
        "ext4"
    } else {
        "cairn-store"
    }
}

#[inline]
fn char_count(s: &str) -> usize {
    s.chars().count()
}

#[inline]
fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map(|(byte_idx, _)| byte_idx)
        .unwrap_or(s.len())
}

/// Loads `target` via `cairn::std::fs::read` (paths starting with `/`) or `cairn::std::store::get`.
/// Returns `(bytes, existed)` — missing targets yield an empty buffer so `edit newfile` works.
fn load_target(target: &str) -> (Vec<u8>, bool) {
    let res = if is_fs_target(target) {
        fs::read(target)
    } else {
        store::get(target)
    };
    match res {
        Ok(bytes) => (bytes, true),
        Err(_) => (Vec::new(), false),
    }
}

/// Saves `data` to `target` using full chunked streaming (`fs::write` / `store::put`) so
/// files larger than 4 KiB save completely without silent truncation.
fn save_target(target: &str, data: &[u8]) -> Result<usize> {
    if is_fs_target(target) {
        fs::write(target, data)?;
    } else {
        store::put(target, data)?;
    }
    Ok(data.len())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EscState {
    Normal,
    GotEsc,
    GotCsi(Vec<u8>),
    GotSs3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EditorAction {
    None,
    Save,
    Quit,
}

struct Editor {
    target: String,
    lines: Vec<String>,
    row: usize,
    /// Cursor column measured in Unicode scalar values (`char`s) on `lines[row]`.
    col: usize,
    scroll_row: usize,
    term_cols: usize,
    term_rows: usize,
    tab_width: usize,
    dirty: bool,
    quit_confirm: bool,
    status: String,
    esc: EscState,
    last_was_cr: bool,
    utf8_buf: [u8; 4],
    utf8_len: u8,
    utf8_expected: u8,
}

impl Editor {
    fn from_bytes(
        target: &str,
        bytes: &[u8],
        existed: bool,
        term_cols: usize,
        term_rows: usize,
        tab_width: usize,
    ) -> Self {
        let tab_width = tab_width.clamp(2, 8);
        let mut lines = Vec::new();
        let text = String::from_utf8_lossy(bytes);
        let trimmed = text.strip_suffix('\n').unwrap_or(&text);
        if trimmed.is_empty() && bytes.is_empty() {
            lines.push(String::new());
        } else {
            for raw_line in trimmed.split('\n') {
                let clean = raw_line.strip_suffix('\r').unwrap_or(raw_line);
                let mut line = String::with_capacity(clean.len());
                for ch in clean.chars() {
                    if ch == '\t' {
                        for _ in 0..tab_width {
                            line.push(' ');
                        }
                    } else if !ch.is_control() {
                        line.push(ch);
                    }
                }
                lines.push(line);
            }
        }
        if lines.is_empty() {
            lines.push(String::new());
        }

        let status = if existed {
            format!("Loaded {} bytes", bytes.len())
        } else {
            String::from("New buffer")
        };

        Self {
            target: String::from(target),
            lines,
            row: 0,
            col: 0,
            scroll_row: 0,
            term_cols: term_cols.clamp(80, 240),
            term_rows: term_rows.clamp(24, 120),
            tab_width,
            dirty: false,
            quit_confirm: false,
            status,
            esc: EscState::Normal,
            last_was_cr: false,
            utf8_buf: [0; 4],
            utf8_len: 0,
            utf8_expected: 0,
        }
    }

    #[inline]
    fn text_rows(&self) -> usize {
        // Row 1 header, last row status bar, second-to-last row spacer.
        self.term_rows.saturating_sub(3).max(1)
    }

    #[inline]
    fn text_cols(&self) -> usize {
        self.term_cols.saturating_sub(GUTTER_WIDTH).max(1)
    }

    #[inline]
    fn current_line_chars(&self) -> usize {
        char_count(&self.lines[self.row])
    }

    fn serialize(&self) -> Vec<u8> {
        if self.lines.len() == 1 && self.lines[0].is_empty() {
            return Vec::new();
        }
        let total: usize = self.lines.iter().map(|l| l.len() + 1).sum();
        let mut out = Vec::with_capacity(total);
        for line in &self.lines {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        out
    }

    fn adjust_scroll(&mut self) {
        let text_rows = self.text_rows();
        if self.row < self.scroll_row {
            self.scroll_row = self.row;
        } else if self.row >= self.scroll_row + text_rows {
            self.scroll_row = self.row + 1 - text_rows;
        }
    }

    fn move_up(&mut self) {
        if self.row > 0 {
            self.row -= 1;
            self.col = self.col.min(self.current_line_chars());
        }
    }

    fn move_down(&mut self) {
        if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = self.col.min(self.current_line_chars());
        }
    }

    fn move_left(&mut self) {
        if self.col > 0 {
            self.col -= 1;
        } else if self.row > 0 {
            self.row -= 1;
            self.col = self.current_line_chars();
        }
    }

    fn move_right(&mut self) {
        if self.col < self.current_line_chars() {
            self.col += 1;
        } else if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = 0;
        }
    }

    fn page_up(&mut self) {
        self.row = self.row.saturating_sub(self.text_rows());
        self.col = self.col.min(self.current_line_chars());
    }

    fn page_down(&mut self) {
        self.row = (self.row + self.text_rows()).min(self.lines.len() - 1);
        self.col = self.col.min(self.current_line_chars());
    }

    fn insert_char(&mut self, ch: char) {
        let byte_idx = char_to_byte_idx(&self.lines[self.row], self.col);
        self.lines[self.row].insert(byte_idx, ch);
        self.col += 1;
        self.dirty = true;
    }

    fn insert_newline(&mut self) {
        let byte_idx = char_to_byte_idx(&self.lines[self.row], self.col);
        let tail = self.lines[self.row].split_off(byte_idx);
        self.row += 1;
        self.lines.insert(self.row, tail);
        self.col = 0;
        self.dirty = true;
    }

    fn backspace(&mut self) {
        if self.col > 0 {
            self.col -= 1;
            let byte_idx = char_to_byte_idx(&self.lines[self.row], self.col);
            self.lines[self.row].remove(byte_idx);
            self.dirty = true;
        } else if self.row > 0 {
            let tail = self.lines.remove(self.row);
            self.row -= 1;
            self.col = self.current_line_chars();
            self.lines[self.row].push_str(&tail);
            self.dirty = true;
        }
    }

    fn delete_char(&mut self) {
        if self.col < self.current_line_chars() {
            let byte_idx = char_to_byte_idx(&self.lines[self.row], self.col);
            self.lines[self.row].remove(byte_idx);
            self.dirty = true;
        } else if self.row + 1 < self.lines.len() {
            let next = self.lines.remove(self.row + 1);
            self.lines[self.row].push_str(&next);
            self.dirty = true;
        }
    }

    #[inline]
    fn reset_utf8(&mut self) {
        self.utf8_len = 0;
        self.utf8_expected = 0;
    }

    fn handle_byte(&mut self, byte: u8) -> EditorAction {
        // Normalize CRLF sequences so `\r\n` inserts only one newline.
        if byte == b'\n' && self.last_was_cr {
            self.last_was_cr = false;
            return EditorAction::None;
        }
        self.last_was_cr = byte == b'\r';

        // Any input other than a second Ctrl+Q cancels a pending unsaved-quit prompt.
        if byte != 0x11 {
            self.quit_confirm = false;
        }

        match core::mem::replace(&mut self.esc, EscState::Normal) {
            EscState::Normal => {}
            EscState::GotEsc => {
                self.reset_utf8();
                match byte {
                    b'[' => {
                        self.esc = EscState::GotCsi(Vec::new());
                        return EditorAction::None;
                    }
                    b'O' => {
                        self.esc = EscState::GotSs3;
                        return EditorAction::None;
                    }
                    _ => return EditorAction::None,
                }
            }
            EscState::GotSs3 => {
                self.reset_utf8();
                match byte {
                    b'A' => self.move_up(),
                    b'B' => self.move_down(),
                    b'C' => self.move_right(),
                    b'D' => self.move_left(),
                    b'H' => self.col = 0,
                    b'F' => self.col = self.current_line_chars(),
                    _ => {}
                }
                self.adjust_scroll();
                return EditorAction::None;
            }
            EscState::GotCsi(mut params) => {
                self.reset_utf8();
                if (0x40..=0x7E).contains(&byte) {
                    self.dispatch_csi(&params, byte);
                    self.adjust_scroll();
                } else if params.len() < 8 {
                    params.push(byte);
                    self.esc = EscState::GotCsi(params);
                }
                return EditorAction::None;
            }
        }

        // Complete an in-progress multi-byte UTF-8 input sequence.
        if self.utf8_expected > 0 {
            if (byte & 0xC0) == 0x80 && (self.utf8_len as usize) < self.utf8_buf.len() {
                self.utf8_buf[self.utf8_len as usize] = byte;
                self.utf8_len += 1;
                if self.utf8_len == self.utf8_expected {
                    let len = self.utf8_len as usize;
                    let mut seq = [0u8; 4];
                    seq[..len].copy_from_slice(&self.utf8_buf[..len]);
                    self.reset_utf8();
                    if let Ok(s) = core::str::from_utf8(&seq[..len]) {
                        for ch in s.chars() {
                            if !ch.is_control() {
                                self.insert_char(ch);
                            }
                        }
                    }
                    self.adjust_scroll();
                }
                return EditorAction::None;
            }
            // Interrupted/malformed UTF-8 sequence: drop incomplete prefix and process `byte`.
            self.reset_utf8();
        }

        let action = match byte {
            0x1B => {
                self.esc = EscState::GotEsc;
                EditorAction::None
            }
            0x13 => EditorAction::Save, // Ctrl+S
            0x11 => {
                // Ctrl+Q: prompt before discarding unsaved edits; second ^Q quits.
                if self.dirty && !self.quit_confirm {
                    self.quit_confirm = true;
                    self.status = String::from(UNSAVED_QUIT_PROMPT);
                    EditorAction::None
                } else {
                    EditorAction::Quit
                }
            }
            0x03 => EditorAction::Quit, // Ctrl+C
            0x01 => {
                // Ctrl+A: Home
                self.col = 0;
                EditorAction::None
            }
            0x05 => {
                // Ctrl+E: End
                self.col = self.current_line_chars();
                EditorAction::None
            }
            b'\r' | b'\n' => {
                self.insert_newline();
                EditorAction::None
            }
            0x7F | 0x08 => {
                self.backspace();
                EditorAction::None
            }
            b'\t' => {
                for _ in 0..self.tab_width {
                    self.insert_char(' ');
                }
                EditorAction::None
            }
            0x20..=0x7E => {
                self.insert_char(byte as char);
                EditorAction::None
            }
            0xC2..=0xDF => {
                self.utf8_buf[0] = byte;
                self.utf8_len = 1;
                self.utf8_expected = 2;
                EditorAction::None
            }
            0xE0..=0xEF => {
                self.utf8_buf[0] = byte;
                self.utf8_len = 1;
                self.utf8_expected = 3;
                EditorAction::None
            }
            0xF0..=0xF4 => {
                self.utf8_buf[0] = byte;
                self.utf8_len = 1;
                self.utf8_expected = 4;
                EditorAction::None
            }
            _ => EditorAction::None,
        };

        self.adjust_scroll();
        action
    }

    fn dispatch_csi(&mut self, params: &[u8], final_byte: u8) {
        match (params, final_byte) {
            (_, b'A') => self.move_up(),
            (_, b'B') => self.move_down(),
            (_, b'C') => self.move_right(),
            (_, b'D') => self.move_left(),
            (_, b'H') | (b"1", b'~') | (b"7", b'~') => self.col = 0,
            (_, b'F') | (b"4", b'~') | (b"8", b'~') => self.col = self.current_line_chars(),
            (b"3", b'~') => self.delete_char(),
            (b"5", b'~') => self.page_up(),
            (b"6", b'~') => self.page_down(),
            _ => {}
        }
    }

    fn render(&self, out: &mut String) {
        out.clear();
        // Hide cursor while painting to keep redraws flicker-free.
        out.push_str("\x1b[?25l");

        // Row 1: inverse header bar.
        let modified_tag = if self.dirty { " [MODIFIED]" } else { "" };
        let header = format!(
            " CAIRN EDIT — {} [{}]{} ",
            self.target,
            backend_name(&self.target),
            modified_tag
        );
        out.push_str("\x1b[1;1H\x1b[7m");
        write_padded_bar(out, &header, self.term_cols);
        out.push_str("\x1b[0m\x1b[K");

        let text_rows = self.text_rows();
        let text_cols = self.text_cols();
        let spacer_row = TEXT_FIRST_ROW + text_rows;
        let status_row = self.term_rows;

        // Horizontal scroll offset for active line if cursor exceeds viewport width.
        let active_hscroll = self.col.saturating_sub(text_cols.saturating_sub(1));

        // Text viewport rows: 4-digit line numbers + line content (UTF-8 char-safe slicing).
        for view_idx in 0..text_rows {
            let screen_row = TEXT_FIRST_ROW + view_idx;
            let line_idx = self.scroll_row + view_idx;
            let _ = write!(out, "\x1b[{screen_row};1H");
            if let Some(line) = self.lines.get(line_idx) {
                let _ = write!(out, "\x1b[90m{:>4} \x1b[0m", line_idx + 1);
                let hscroll = if line_idx == self.row {
                    active_hscroll
                } else {
                    0
                };
                for ch in line.chars().skip(hscroll).take(text_cols) {
                    out.push(ch);
                }
            } else {
                out.push_str("\x1b[90m   ~ \x1b[0m");
            }
            out.push_str("\x1b[K");
        }

        // Clear spacer line cleanly above status bar.
        let _ = write!(out, "\x1b[{spacer_row};1H\x1b[K");

        // Bottom row: inverse status bar.
        let status_bar = format!(
            " ^S Save  |  ^Q Quit  |  Ln {}/{}, Col {}  |  {} ",
            self.row + 1,
            self.lines.len(),
            self.col + 1,
            self.status
        );
        let _ = write!(out, "\x1b[{status_row};1H\x1b[7m");
        write_padded_bar(out, &status_bar, self.term_cols);
        out.push_str("\x1b[0m\x1b[K");

        // Position terminal cursor inside the text viewport and show it.
        let cursor_screen_row = TEXT_FIRST_ROW + self.row.saturating_sub(self.scroll_row);
        let cursor_screen_col = GUTTER_WIDTH + 1 + self.col.saturating_sub(active_hscroll);
        let _ = write!(
            out,
            "\x1b[{cursor_screen_row};{cursor_screen_col}H\x1b[?25h"
        );
    }
}

fn write_padded_bar(out: &mut String, text: &str, width: usize) {
    let mut written = 0usize;
    for ch in text.chars() {
        if written >= width {
            break;
        }
        out.push(ch);
        written += 1;
    }
    while written < width {
        out.push(' ');
        written += 1;
    }
}

fn collect_args() -> Vec<String> {
    let mut args = env::args();
    // Tolerate supervisors that include argv[0] ("edit" or "edit.elf").
    if matches!(
        args.first().map(String::as_str),
        Some("edit" | "edit.elf")
    ) {
        args.remove(0);
    }
    args
}

#[cairn::main]
fn main() -> Result<()> {
    let args = collect_args();

    if args.is_empty() {
        return Err(Error::exit_with(1, USAGE));
    }

    if args[0] == "--help" || args[0] == "-h" {
        println!("{USAGE}");
        return Ok(());
    }

    let target = args[0].as_str();

    // Batch / scripted mode (`--set <text>` or `--append <text>`).
    if args.len() >= 2 {
        match args[1].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--set" => {
                if args.len() < 3 {
                    return Err(Error::exit_with(1, USAGE));
                }
                let mut payload = args[2..].join(" ");
                payload.push('\n');
                match save_target(target, payload.as_bytes()) {
                    Ok(n) => {
                        println!("edit: saved {n} bytes to {target}");
                        return Ok(());
                    }
                    Err(e) => {
                        return Err(Error::exit_with(
                            1,
                            format!("edit: failed to save {target} ({e})"),
                        ));
                    }
                }
            }
            "--append" => {
                if args.len() < 3 {
                    return Err(Error::exit_with(1, USAGE));
                }
                let (mut combined, _) = load_target(target);
                let prev_len = combined.len();
                let mut suffix = args[2..].join(" ");
                suffix.push('\n');
                combined.extend_from_slice(suffix.as_bytes());
                match save_target(target, &combined) {
                    Ok(saved_len) => {
                        let appended = saved_len.saturating_sub(prev_len);
                        println!("edit: appended {appended} bytes to {target}");
                        return Ok(());
                    }
                    Err(e) => {
                        return Err(Error::exit_with(
                            1,
                            format!("edit: failed to append to {target} ({e})"),
                        ));
                    }
                }
            }
            _ => return Err(Error::exit_with(1, USAGE)),
        }
    }

    // Interactive full-screen ANSI TUI mode with live VT100 terminal size probing
    // and explicit launch env (`TABSTOP=2 edit notes`).
    let probe = io::probe_terminal_size();
    let tab_width = env::var_or("TABSTOP", 4usize).clamp(2, 8);
    let (initial_bytes, existed) = load_target(target);
    let mut editor = Editor::from_bytes(
        target,
        &initial_bytes,
        existed,
        probe.cols,
        probe.rows,
        tab_width,
    );
    let mut frame = String::with_capacity(probe.cols * probe.rows + 512);
    let mut in_buf = [0u8; 64];

    // Clear screen once before first paint.
    io::write_raw(b"\x1b[2J\x1b[H")?;
    editor.render(&mut frame);
    io::write_raw(frame.as_bytes())?;

    loop {
        match io::read_stdin(&mut in_buf) {
            Ok(n) if n > 0 => {
                let mut should_quit = false;
                for &b in &in_buf[..n] {
                    match editor.handle_byte(b) {
                        EditorAction::None => {}
                        EditorAction::Save => {
                            let bytes = editor.serialize();
                            match save_target(target, &bytes) {
                                Ok(saved) => {
                                    editor.dirty = false;
                                    editor.quit_confirm = false;
                                    editor.status = format!("Saved {saved} bytes");
                                }
                                Err(e) => {
                                    editor.status = format!("Save failed ({e})");
                                }
                            }
                        }
                        EditorAction::Quit => {
                            should_quit = true;
                            break;
                        }
                    }
                }
                if should_quit {
                    break;
                }
                editor.render(&mut frame);
                if io::write_raw(frame.as_bytes()).is_err() {
                    break;
                }
            }
            Ok(_) => time::sleep_ms(INPUT_POLL_SLICE_MS),
            Err(_) => break,
        }
    }

    // Restore screen and print concise summary on clean exit.
    let state_label = if editor.dirty { "modified" } else { "clean" };
    println!(
        "\x1b[2J\x1b[H\x1b[?25hedit: closed {} ({} lines, {state_label})",
        editor.target,
        editor.lines.len()
    );
    Ok(())
}
