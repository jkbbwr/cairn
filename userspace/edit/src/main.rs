#![no_std]
#![no_main]

//! Cairn OS standalone text editor (`edit.elf`).
//!
//! Runs with zero raw disk, PCI, or IOMMU authority — all object/file reads and writes
//! flow through `cairn::std::store` (for `cairn-store` objects) and `cairn::std::fs`
//! (for `/ext4/...` paths).
//!
//! Supports both scripted batch mode (`--set <text>`, `--append <text>`) and a full-screen
//! 24-row ANSI/VT100 interactive TUI editor (`^S` Save, `^Q`/`^C` Quit).

use core::fmt::Write as _;

use cairn::prelude::*;
use cairn::std::{config, env, fs, io, store, time};

/// Idle input poll sleep slice (25 ms).
const INPUT_POLL_SLICE_MS: u64 = 25;

/// Line-number gutter width (`"1234 "`).
const GUTTER_WIDTH: usize = 5;
const TEXT_FIRST_ROW: usize = 2;

const USAGE: &str = "usage: edit <object|/ext4/path> [--set <text> | --append <text>]";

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

/// Saves `data` to `target`, clamping cleanly on a UTF-8 boundary if `data` exceeds the
/// shared `BufferSlab` slot capacity. Returns `(saved_bytes, was_capped)`.
fn save_target(target: &str, data: &[u8]) -> Result<(usize, bool)> {
    if is_fs_target(target) {
        fs::write_capped(target, data)
    } else {
        store::put_capped(target, data)
    }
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
    col: usize,
    scroll_row: usize,
    term_cols: usize,
    term_rows: usize,
    tab_width: usize,
    dirty: bool,
    status: String,
    esc: EscState,
    last_was_cr: bool,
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
                        line.push_str("    ");
                    } else if ch.is_ascii() && (0x20..=0x7E).contains(&(ch as u8)) {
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
            tab_width: tab_width.clamp(2, 8),
            dirty: false,
            status,
            esc: EscState::Normal,
            last_was_cr: false,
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
            self.col = self.col.min(self.lines[self.row].len());
        }
    }

    fn move_down(&mut self) {
        if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = self.col.min(self.lines[self.row].len());
        }
    }

    fn move_left(&mut self) {
        if self.col > 0 {
            self.col -= 1;
        } else if self.row > 0 {
            self.row -= 1;
            self.col = self.lines[self.row].len();
        }
    }

    fn move_right(&mut self) {
        if self.col < self.lines[self.row].len() {
            self.col += 1;
        } else if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = 0;
        }
    }

    fn page_up(&mut self) {
        self.row = self.row.saturating_sub(self.text_rows());
        self.col = self.col.min(self.lines[self.row].len());
    }

    fn page_down(&mut self) {
        self.row = (self.row + self.text_rows()).min(self.lines.len() - 1);
        self.col = self.col.min(self.lines[self.row].len());
    }

    fn insert_char(&mut self, ch: char) {
        self.lines[self.row].insert(self.col, ch);
        self.col += 1;
        self.dirty = true;
    }

    fn insert_newline(&mut self) {
        let tail = self.lines[self.row].split_off(self.col);
        self.row += 1;
        self.lines.insert(self.row, tail);
        self.col = 0;
        self.dirty = true;
    }

    fn backspace(&mut self) {
        if self.col > 0 {
            self.col -= 1;
            self.lines[self.row].remove(self.col);
            self.dirty = true;
        } else if self.row > 0 {
            let tail = self.lines.remove(self.row);
            self.row -= 1;
            self.col = self.lines[self.row].len();
            self.lines[self.row].push_str(&tail);
            self.dirty = true;
        }
    }

    fn delete_char(&mut self) {
        if self.col < self.lines[self.row].len() {
            self.lines[self.row].remove(self.col);
            self.dirty = true;
        } else if self.row + 1 < self.lines.len() {
            let next = self.lines.remove(self.row + 1);
            self.lines[self.row].push_str(&next);
            self.dirty = true;
        }
    }

    fn handle_byte(&mut self, byte: u8) -> EditorAction {
        // Normalize CRLF sequences so `\r\n` inserts only one newline.
        if byte == b'\n' && self.last_was_cr {
            self.last_was_cr = false;
            return EditorAction::None;
        }
        self.last_was_cr = byte == b'\r';

        match core::mem::replace(&mut self.esc, EscState::Normal) {
            EscState::Normal => {}
            EscState::GotEsc => match byte {
                b'[' => {
                    self.esc = EscState::GotCsi(Vec::new());
                    return EditorAction::None;
                }
                b'O' => {
                    self.esc = EscState::GotSs3;
                    return EditorAction::None;
                }
                _ => return EditorAction::None,
            },
            EscState::GotSs3 => {
                match byte {
                    b'A' => self.move_up(),
                    b'B' => self.move_down(),
                    b'C' => self.move_right(),
                    b'D' => self.move_left(),
                    b'H' => self.col = 0,
                    b'F' => self.col = self.lines[self.row].len(),
                    _ => {}
                }
                self.adjust_scroll();
                return EditorAction::None;
            }
            EscState::GotCsi(mut params) => {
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

        let action = match byte {
            0x1B => {
                self.esc = EscState::GotEsc;
                EditorAction::None
            }
            0x13 => EditorAction::Save,           // Ctrl+S
            0x11 | 0x03 => EditorAction::Quit,    // Ctrl+Q or Ctrl+C
            0x01 => {
                // Ctrl+A: Home
                self.col = 0;
                EditorAction::None
            }
            0x05 => {
                // Ctrl+E: End
                self.col = self.lines[self.row].len();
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
            (_, b'F') | (b"4", b'~') | (b"8", b'~') => self.col = self.lines[self.row].len(),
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

        // Text viewport rows: 4-digit line numbers + line content.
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
                if hscroll < line.len() {
                    let visible_end = (hscroll + text_cols).min(line.len());
                    out.push_str(&line[hscroll..visible_end]);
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
                    Ok((n, _)) => {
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
                    Ok((saved_len, _)) => {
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
    // and scoped launch config (`editor.tabstop` or `edit.tabstop`).
    let probe = io::probe_terminal_size();
    let tab_width = config::get_int("editor.tabstop")
        .or_else(|| config::get_int("edit.tabstop"))
        .map(|v| v.clamp(2, 8) as usize)
        .unwrap_or(4);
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
                                Ok((saved, capped)) => {
                                    editor.dirty = false;
                                    editor.status = if capped {
                                        format!("Saved {saved} bytes (capped)")
                                    } else {
                                        format!("Saved {saved} bytes")
                                    };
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
