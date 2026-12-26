//! Byte-level VT100 input state machine, cursor editing, history navigation,
//! and `Ctrl+R` reverse incremental search.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::highlight::{BOLD_CYAN, RESET};

use super::{CompletionContext, EditEvent, EscState, LineEditor, ReverseSearch, SAK_BYTE};

impl LineEditor {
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
