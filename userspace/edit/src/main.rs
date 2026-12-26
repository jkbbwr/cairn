#![no_std]
#![no_main]

//! Cairn OS standalone text editor (`edit.elf`).
//!
//! Runs with zero raw disk, PCI, or IOMMU authority — all object/file reads and writes
//! flow through `cairn::std::store` (for `cairn-store` objects) and `cairn::std::fs`
//! (for `/ext4/...` paths).
//!
//! Supports both scripted batch mode (`--set <text>`, `--append <text>`) and a full-screen
//! ANSI/VT100 interactive TUI editor (`^S` Save, `^Q`/`^C` Quit, `^Z`/`^Y` Undo/Redo,
//! `^F` incremental search, `^G` goto line, `^K`/`^U` cut/paste line, word navigation)
//! with full UTF-8 editing, unbounded chunked streaming saves (>4 KiB), and automatic
//! pre-save `cairn-store` CoW snapshots.

use core::fmt::Write as _;

use cairn::abi::errno;
use cairn::prelude::*;
use cairn::std::{env, fs, io, store, time};

/// Idle input poll sleep slice (25 ms).
const INPUT_POLL_SLICE_MS: u64 = 25;

/// Bounded undo / redo history depth.
const MAX_UNDO: usize = 64;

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

#[inline]
fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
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

/// Takes a lightweight pre-save CoW snapshot in `cairn-store` (`auto-edit-<name>`),
/// ignoring any error if the store backend does not support snapshots or slots are full.
fn take_pre_save_snapshot(target: &str) -> Option<String> {
    let mut sanitized = String::with_capacity(18);
    for b in target.bytes() {
        if sanitized.len() >= 16 {
            break;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            sanitized.push(b as char);
        } else {
            sanitized.push('-');
        }
    }
    let base = if sanitized.is_empty() {
        String::from("pre-edit")
    } else {
        format!("auto-edit-{sanitized}")
    };

    match store::snap_create(&base) {
        Ok(_) => Some(base),
        Err(Error::Errno(errno::ERR_DUP_SLOT)) => {
            for suffix in 2u32..=32 {
                let candidate = format!("{base}-{suffix}");
                match store::snap_create(&candidate) {
                    Ok(_) => return Some(candidate),
                    Err(Error::Errno(errno::ERR_DUP_SLOT)) => continue,
                    Err(_) => return None,
                }
            }
            None
        }
        Err(_) => None,
    }
}

/// Saves `data` to `target` using full chunked streaming (`fs::write` / `store::put`) so
/// files larger than 4 KiB save completely without silent truncation.
/// For `cairn-store` objects, takes an automatic pre-save CoW snapshot first (best-effort).
fn save_target(target: &str, data: &[u8]) -> Result<(usize, Option<String>)> {
    if is_fs_target(target) {
        fs::write(target, data)?;
        Ok((data.len(), None))
    } else {
        let snap = take_pre_save_snapshot(target);
        store::put(target, data)?;
        Ok((data.len(), snap))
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

#[derive(Clone)]
struct EditorSnapshot {
    lines: Vec<String>,
    row: usize,
    col: usize,
    dirty: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PromptMode {
    None,
    Find {
        query: String,
        origin_row: usize,
        origin_col: usize,
        not_found: bool,
    },
    Goto {
        input: String,
    },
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
    undo_stack: Vec<EditorSnapshot>,
    redo_stack: Vec<EditorSnapshot>,
    clipboard: Option<String>,
    prompt: PromptMode,
    last_search: String,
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
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            clipboard: None,
            prompt: PromptMode::None,
            last_search: String::new(),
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

    fn snapshot(&self) -> EditorSnapshot {
        EditorSnapshot {
            lines: self.lines.clone(),
            row: self.row,
            col: self.col,
            dirty: self.dirty,
        }
    }

    fn push_undo(&mut self) {
        if self.undo_stack.len() >= MAX_UNDO {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(self.snapshot());
        self.redo_stack.clear();
    }

    fn restore_snapshot(&mut self, snap: EditorSnapshot) {
        self.lines = if snap.lines.is_empty() {
            vec![String::new()]
        } else {
            snap.lines
        };
        self.row = snap.row.min(self.lines.len() - 1);
        self.col = snap.col.min(self.current_line_chars());
        self.dirty = snap.dirty;
    }

    fn undo(&mut self) {
        if let Some(prev) = self.undo_stack.pop() {
            if self.redo_stack.len() >= MAX_UNDO {
                self.redo_stack.remove(0);
            }
            self.redo_stack.push(self.snapshot());
            self.restore_snapshot(prev);
            self.status = format!("Undo ({} left)", self.undo_stack.len());
        } else {
            self.status = String::from("Nothing to undo");
        }
    }

    fn redo(&mut self) {
        if let Some(next) = self.redo_stack.pop() {
            if self.undo_stack.len() >= MAX_UNDO {
                self.undo_stack.remove(0);
            }
            self.undo_stack.push(self.snapshot());
            self.restore_snapshot(next);
            self.status = format!("Redo ({} left)", self.redo_stack.len());
        } else {
            self.status = String::from("Nothing to redo");
        }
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

    fn move_word_left(&mut self) {
        if self.col == 0 {
            if self.row == 0 {
                return;
            }
            self.row -= 1;
            self.col = self.current_line_chars();
        }
        let chars: Vec<char> = self.lines[self.row].chars().collect();
        let mut c = self.col.min(chars.len());
        while c > 0 && !is_word_char(chars[c - 1]) {
            c -= 1;
        }
        while c > 0 && is_word_char(chars[c - 1]) {
            c -= 1;
        }
        self.col = c;
    }

    fn move_word_right(&mut self) {
        let chars: Vec<char> = self.lines[self.row].chars().collect();
        if self.col >= chars.len() {
            if self.row + 1 < self.lines.len() {
                self.row += 1;
                let next_chars: Vec<char> = self.lines[self.row].chars().collect();
                let mut c = 0usize;
                while c < next_chars.len() && !is_word_char(next_chars[c]) {
                    c += 1;
                }
                self.col = c;
            }
            return;
        }
        let mut c = self.col;
        while c < chars.len() && is_word_char(chars[c]) {
            c += 1;
        }
        while c < chars.len() && !is_word_char(chars[c]) {
            c += 1;
        }
        self.col = c;
    }

    fn page_up(&mut self) {
        self.row = self.row.saturating_sub(self.text_rows());
        self.col = self.col.min(self.current_line_chars());
    }

    fn page_down(&mut self) {
        self.row = (self.row + self.text_rows()).min(self.lines.len() - 1);
        self.col = self.col.min(self.current_line_chars());
    }

    fn insert_char_no_undo(&mut self, ch: char) {
        let byte_idx = char_to_byte_idx(&self.lines[self.row], self.col);
        self.lines[self.row].insert(byte_idx, ch);
        self.col += 1;
        self.dirty = true;
    }

    fn insert_char(&mut self, ch: char) {
        self.push_undo();
        self.insert_char_no_undo(ch);
    }

    fn insert_tab(&mut self) {
        self.push_undo();
        for _ in 0..self.tab_width {
            self.insert_char_no_undo(' ');
        }
    }

    fn insert_newline(&mut self) {
        self.push_undo();
        let byte_idx = char_to_byte_idx(&self.lines[self.row], self.col);
        let tail = self.lines[self.row].split_off(byte_idx);
        self.row += 1;
        self.lines.insert(self.row, tail);
        self.col = 0;
        self.dirty = true;
    }

    fn backspace(&mut self) {
        if self.col > 0 {
            self.push_undo();
            self.col -= 1;
            let byte_idx = char_to_byte_idx(&self.lines[self.row], self.col);
            self.lines[self.row].remove(byte_idx);
            self.dirty = true;
        } else if self.row > 0 {
            self.push_undo();
            let tail = self.lines.remove(self.row);
            self.row -= 1;
            self.col = self.current_line_chars();
            self.lines[self.row].push_str(&tail);
            self.dirty = true;
        }
    }

    fn delete_char(&mut self) {
        if self.col < self.current_line_chars() {
            self.push_undo();
            let byte_idx = char_to_byte_idx(&self.lines[self.row], self.col);
            self.lines[self.row].remove(byte_idx);
            self.dirty = true;
        } else if self.row + 1 < self.lines.len() {
            self.push_undo();
            let next = self.lines.remove(self.row + 1);
            self.lines[self.row].push_str(&next);
            self.dirty = true;
        }
    }

    fn cut_line(&mut self) {
        self.push_undo();
        if self.lines.len() > 1 {
            let cut = self.lines.remove(self.row);
            if self.row >= self.lines.len() {
                self.row = self.lines.len() - 1;
            }
            self.col = self.col.min(self.current_line_chars());
            self.clipboard = Some(cut);
        } else {
            let cut = core::mem::take(&mut self.lines[0]);
            self.col = 0;
            self.clipboard = Some(cut);
        }
        self.dirty = true;
        self.status = String::from("Cut line");
    }

    fn paste_line(&mut self) {
        let Some(clip) = self.clipboard.clone() else {
            self.status = String::from("Clipboard empty");
            return;
        };
        self.push_undo();
        if self.lines.len() == 1 && self.lines[0].is_empty() {
            self.lines[0] = clip;
        } else {
            self.lines.insert(self.row, clip);
        }
        self.col = 0;
        self.dirty = true;
        self.status = String::from("Pasted line");
    }

    /// Search forward from `(start_row, start_col)` wrapping around the entire buffer.
    fn find_next(&self, needle: &str, start_row: usize, start_col: usize) -> Option<(usize, usize)> {
        if needle.is_empty() || self.lines.is_empty() {
            return None;
        }
        let line_count = self.lines.len();
        let row0 = start_row.min(line_count - 1);

        // 1. Remainder of starting line from `start_col`.
        let first_line = &self.lines[row0];
        let start_byte = char_to_byte_idx(first_line, start_col);
        if start_byte <= first_line.len()
            && let Some(rel) = first_line[start_byte..].find(needle)
        {
            let match_col = start_col + first_line[start_byte..start_byte + rel].chars().count();
            return Some((row0, match_col));
        }

        // 2. Subsequent lines wrapping around back to `row0`.
        for step in 1..line_count {
            let r = (row0 + step) % line_count;
            let line = &self.lines[r];
            if let Some(byte_pos) = line.find(needle) {
                let match_col = line[..byte_pos].chars().count();
                return Some((r, match_col));
            }
        }

        // 3. Prefix of `row0` before `start_col` (wrap-around on the same line).
        if let Some(byte_pos) = first_line[..start_byte].find(needle) {
            let match_col = first_line[..byte_pos].chars().count();
            return Some((row0, match_col));
        }

        None
    }

    #[inline]
    fn reset_utf8(&mut self) {
        self.utf8_len = 0;
        self.utf8_expected = 0;
    }

    fn feed_utf8_char(&mut self, byte: u8) -> Option<char> {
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
                        return s.chars().next().filter(|c| !c.is_control());
                    }
                }
                return None;
            }
            self.reset_utf8();
        }
        match byte {
            0x20..=0x7E => Some(byte as char),
            0xC2..=0xDF => {
                self.utf8_buf[0] = byte;
                self.utf8_len = 1;
                self.utf8_expected = 2;
                None
            }
            0xE0..=0xEF => {
                self.utf8_buf[0] = byte;
                self.utf8_len = 1;
                self.utf8_expected = 3;
                None
            }
            0xF0..=0xF4 => {
                self.utf8_buf[0] = byte;
                self.utf8_len = 1;
                self.utf8_expected = 4;
                None
            }
            _ => None,
        }
    }

    fn handle_prompt_byte(&mut self, byte: u8) {
        let prompt = core::mem::replace(&mut self.prompt, PromptMode::None);
        match prompt {
            PromptMode::None => {}
            PromptMode::Find {
                mut query,
                origin_row,
                origin_col,
                mut not_found,
            } => match byte {
                0x1B | 0x03 => {
                    self.reset_utf8();
                    if !query.is_empty() {
                        self.last_search = query;
                    }
                    self.status = String::from("Search exited");
                }
                b'\r' | b'\n' | 0x06 => {
                    self.reset_utf8();
                    if query.is_empty() && !self.last_search.is_empty() {
                        query = self.last_search.clone();
                    }
                    if !query.is_empty() {
                        let next_col = self.col.saturating_add(1);
                        if let Some((r, c)) = self.find_next(&query, self.row, next_col) {
                            self.row = r;
                            self.col = c;
                            not_found = false;
                            self.last_search = query.clone();
                            self.adjust_scroll();
                        } else {
                            not_found = true;
                        }
                    }
                    self.prompt = PromptMode::Find {
                        query,
                        origin_row,
                        origin_col,
                        not_found,
                    };
                }
                0x7F | 0x08 => {
                    self.reset_utf8();
                    query.pop();
                    if query.is_empty() {
                        self.row = origin_row.min(self.lines.len() - 1);
                        self.col = origin_col.min(self.current_line_chars());
                        not_found = false;
                        self.adjust_scroll();
                    } else if let Some((r, c)) = self.find_next(&query, origin_row, origin_col) {
                        self.row = r;
                        self.col = c;
                        not_found = false;
                        self.adjust_scroll();
                    } else {
                        not_found = true;
                    }
                    self.prompt = PromptMode::Find {
                        query,
                        origin_row,
                        origin_col,
                        not_found,
                    };
                }
                _ => {
                    if let Some(ch) = self.feed_utf8_char(byte) {
                        query.push(ch);
                        if let Some((r, c)) = self.find_next(&query, origin_row, origin_col) {
                            self.row = r;
                            self.col = c;
                            not_found = false;
                            self.last_search = query.clone();
                            self.adjust_scroll();
                        } else {
                            not_found = true;
                        }
                    }
                    self.prompt = PromptMode::Find {
                        query,
                        origin_row,
                        origin_col,
                        not_found,
                    };
                }
            },
            PromptMode::Goto { mut input } => match byte {
                0x1B | 0x03 => {
                    self.reset_utf8();
                    self.status = String::from("Goto cancelled");
                }
                b'\r' | b'\n' => {
                    self.reset_utf8();
                    if input.is_empty() {
                        self.status = String::from("Goto cancelled");
                    } else if let Ok(line_num) = input.parse::<usize>()
                        && line_num >= 1
                    {
                        self.row = (line_num - 1).min(self.lines.len() - 1);
                        self.col = 0;
                        self.adjust_scroll();
                        self.status = format!("Line {}", self.row + 1);
                    } else {
                        self.status = String::from("Invalid line number");
                    }
                }
                0x7F | 0x08 => {
                    input.pop();
                    self.prompt = PromptMode::Goto { input };
                }
                b'0'..=b'9' => {
                    if input.len() < 10 {
                        input.push(byte as char);
                    }
                    self.prompt = PromptMode::Goto { input };
                }
                _ => {
                    self.prompt = PromptMode::Goto { input };
                }
            },
        }
    }

    fn handle_byte(&mut self, byte: u8) -> EditorAction {
        // Normalize CRLF sequences so `\r\n` inserts only one newline.
        if byte == b'\n' && self.last_was_cr {
            self.last_was_cr = false;
            return EditorAction::None;
        }
        self.last_was_cr = byte == b'\r';

        // Route input to active status-bar prompt (`Find` / `Goto`).
        if self.prompt != PromptMode::None {
            self.handle_prompt_byte(byte);
            return EditorAction::None;
        }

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
                    b'b' | b'B' => {
                        self.move_word_left();
                        self.adjust_scroll();
                        return EditorAction::None;
                    }
                    b'f' | b'F' => {
                        self.move_word_right();
                        self.adjust_scroll();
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
                    b'c' => self.move_word_right(),
                    b'd' => self.move_word_left(),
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
            if let Some(ch) = self.feed_utf8_char(byte) {
                self.insert_char(ch);
                self.adjust_scroll();
                return EditorAction::None;
            }
            if self.utf8_expected > 0 {
                return EditorAction::None;
            }
            // Interrupted/malformed UTF-8 sequence fell through: process `byte` normally.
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
            0x1A => {
                // Ctrl+Z: Undo
                self.undo();
                EditorAction::None
            }
            0x19 => {
                // Ctrl+Y: Redo
                self.redo();
                EditorAction::None
            }
            0x06 => {
                // Ctrl+F: Incremental search
                self.prompt = PromptMode::Find {
                    query: String::new(),
                    origin_row: self.row,
                    origin_col: self.col,
                    not_found: false,
                };
                EditorAction::None
            }
            0x07 => {
                // Ctrl+G: Goto line
                self.prompt = PromptMode::Goto {
                    input: String::new(),
                };
                EditorAction::None
            }
            0x0B => {
                // Ctrl+K: Cut current line
                self.cut_line();
                EditorAction::None
            }
            0x15 => {
                // Ctrl+U: Paste cut line
                self.paste_line();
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
                self.insert_tab();
                EditorAction::None
            }
            0x20..=0x7E => {
                self.insert_char(byte as char);
                EditorAction::None
            }
            0xC2..=0xF4 => {
                let _ = self.feed_utf8_char(byte);
                EditorAction::None
            }
            _ => EditorAction::None,
        };

        self.adjust_scroll();
        action
    }

    fn dispatch_csi(&mut self, params: &[u8], final_byte: u8) {
        match (params, final_byte) {
            (b"1;5" | b"5" | b"1;3" | b"3", b'C') => self.move_word_right(),
            (b"1;5" | b"5" | b"1;3" | b"3", b'D') => self.move_word_left(),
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

        // Bottom row: inverse status bar or active prompt (`Find:` / `Goto line:`).
        let status_bar = match &self.prompt {
            PromptMode::Find {
                query, not_found, ..
            } => {
                let suffix = if *not_found { " [not found]" } else { "" };
                format!(
                    " Find: {query}{suffix}  |  Enter: next  Esc: exit  |  Ln {}, Col {} ",
                    self.row + 1,
                    self.col + 1
                )
            }
            PromptMode::Goto { input } => {
                format!(
                    " Goto line (1-{}): {input}  |  Enter: jump  Esc: cancel ",
                    self.lines.len()
                )
            }
            PromptMode::None => format!(
                " ^S Save ^Q Quit ^F Find ^G Goto ^Z/^Y ^K/^U | Ln {}/{}, Col {} | {} ",
                self.row + 1,
                self.lines.len(),
                self.col + 1,
                self.status
            ),
        };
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
                                Ok((saved, snap)) => {
                                    editor.dirty = false;
                                    editor.quit_confirm = false;
                                    editor.status = match snap {
                                        Some(s) => format!("Saved {saved}B (snap {s})"),
                                        None => format!("Saved {saved} bytes"),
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
