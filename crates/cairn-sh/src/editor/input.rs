//! Byte-level VT100 input state machine, UTF-8 multibyte decoding, modern readline keybinds,
//! kill-ring/yank, bounded undo stack, history navigation, and `Ctrl+R` reverse search.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::highlight::{BOLD_CYAN, BOLD_RED, BOLD_YELLOW, RESET};

use super::{CompletionContext, EditEvent, EscState, LineEditor, MAX_UNDO, ReverseSearch, SAK_BYTE};

impl LineEditor {
    /// Push the current `(buf, cursor)` onto the bounded undo stack (deduplicating identical top).
    pub(super) fn push_undo(&mut self) {
        if let Some((last_buf, last_cur)) = self.undo_stack.last()
            && *last_buf == self.buf
            && *last_cur == self.cursor
        {
            return;
        }
        if self.undo_stack.len() >= MAX_UNDO {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push((self.buf.clone(), self.cursor));
    }

    fn reset_utf8(&mut self) {
        self.utf8_len = 0;
        self.utf8_expected = 0;
    }

    /// Accumulate a non-ASCII UTF-8 byte (`>= 0x80`). Returns `Some(ch)` once a valid
    /// multibyte UTF-8 scalar is complete, or `None` while buffering or on invalid sequences.
    fn feed_utf8_byte(&mut self, byte: u8) -> Option<char> {
        if (0xC2..=0xDF).contains(&byte) {
            self.utf8_buf[0] = byte;
            self.utf8_len = 1;
            self.utf8_expected = 2;
            None
        } else if (0xE0..=0xEF).contains(&byte) {
            self.utf8_buf[0] = byte;
            self.utf8_len = 1;
            self.utf8_expected = 3;
            None
        } else if (0xF0..=0xF4).contains(&byte) {
            self.utf8_buf[0] = byte;
            self.utf8_len = 1;
            self.utf8_expected = 4;
            None
        } else if (0x80..=0xBF).contains(&byte) {
            if self.utf8_expected > 0 && self.utf8_len < self.utf8_expected {
                self.utf8_buf[self.utf8_len as usize] = byte;
                self.utf8_len += 1;
                if self.utf8_len == self.utf8_expected {
                    let len = self.utf8_len as usize;
                    self.reset_utf8();
                    return core::str::from_utf8(&self.utf8_buf[..len])
                        .ok()
                        .and_then(|s| s.chars().next());
                }
            } else {
                self.reset_utf8();
            }
            None
        } else {
            self.reset_utf8();
            None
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
            EscState::GotEsc => {
                self.reset_utf8();
                match byte {
                    b'[' => {
                        self.esc = EscState::GotCsi(Vec::new());
                        return EditEvent::Continue;
                    }
                    b'O' => {
                        self.esc = EscState::GotSs3;
                        return EditEvent::Continue;
                    }
                    b'b' | b'B' => {
                        // Alt+B: jump back one word.
                        self.move_word_left();
                        self.redraw(ctx, out, true);
                        return EditEvent::Continue;
                    }
                    b'f' | b'F' => {
                        // Alt+F: jump forward one word.
                        self.move_word_right();
                        self.redraw(ctx, out, true);
                        return EditEvent::Continue;
                    }
                    b'd' | b'D' => {
                        // Alt+D: kill word forward (into kill-ring).
                        self.kill_next_word();
                        self.redraw(ctx, out, true);
                        return EditEvent::Continue;
                    }
                    0x7f | 0x08 => {
                        // Alt+Backspace: kill word backward (into kill-ring).
                        self.kill_prev_word();
                        self.redraw(ctx, out, true);
                        return EditEvent::Continue;
                    }
                    _ => {
                        // Unrecognized ESC sequence: ignore cleanly.
                        return EditEvent::Continue;
                    }
                }
            }
            EscState::GotSs3 => {
                self.reset_utf8();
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
                self.reset_utf8();
                if (0x40..=0x7e).contains(&byte) {
                    self.dispatch_csi(&params, byte, ctx, out);
                } else if params.len() < 8 {
                    params.push(byte);
                    self.esc = EscState::GotCsi(params);
                }
                return EditEvent::Continue;
            }
        }

        // Handle UTF-8 multibyte input bytes (>= 0x80).
        if byte >= 0x80 {
            if let Some(ch) = self.feed_utf8_byte(byte) {
                self.push_undo();
                self.buf.insert(self.cursor, ch);
                self.cursor += ch.len_utf8();
                self.history_pos = None;
                self.redraw(ctx, out, true);
            }
            return EditEvent::Continue;
        }

        // Any ASCII byte aborts an incomplete UTF-8 sequence.
        self.reset_utf8();

        match byte {
            0x1b => {
                self.esc = EscState::GotEsc;
                EditEvent::Continue
            }
            b'\r' | b'\n' => {
                // Final redraw without ghost text, moving cursor to end of wrapped line.
                self.cursor = self.buf.len();
                self.redraw(ctx, out, false);
                out.push('\n');
                self.last_cursor_row.set(0);
                let line = core::mem::take(&mut self.buf);
                self.cursor = 0;
                self.history_pos = None;
                self.saved_draft.clear();
                self.undo_stack.clear();
                self.push_history(&line);
                EditEvent::Submit(line)
            }
            0x03 => {
                // Ctrl+C: cancel current line cleanly.
                self.cursor = self.buf.len();
                self.redraw(ctx, out, false);
                out.push_str("^C\n");
                self.last_cursor_row.set(0);
                self.buf.clear();
                self.cursor = 0;
                self.history_pos = None;
                self.saved_draft.clear();
                self.undo_stack.clear();
                EditEvent::Cancel
            }
            0x04 => {
                // Ctrl+D: EOF on empty line, otherwise delete at cursor.
                if self.buf.is_empty() {
                    out.push('\n');
                    self.last_cursor_row.set(0);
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
                    self.push_undo();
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
                // Ctrl+K: kill to EOL (into kill-ring).
                if self.cursor < self.buf.len() {
                    self.push_undo();
                    self.kill_ring = self.buf[self.cursor..].into();
                    self.buf.truncate(self.cursor);
                    self.history_pos = None;
                }
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x0c => {
                // Ctrl+L: clear screen & redraw.
                out.push_str("\x1b[2J\x1b[H");
                self.last_cursor_row.set(0);
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x12 => {
                // Ctrl+R: enter reverse incremental search.
                self.enter_reverse_search(out);
                EditEvent::Continue
            }
            0x15 => {
                // Ctrl+U: kill to BOL (into kill-ring).
                if self.cursor > 0 {
                    self.push_undo();
                    self.kill_ring = self.buf[..self.cursor].into();
                    self.buf.drain(..self.cursor);
                    self.cursor = 0;
                    self.history_pos = None;
                }
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x17 => {
                // Ctrl+W: kill previous word (into kill-ring).
                self.kill_prev_word();
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x19 => {
                // Ctrl+Y: yank last killed text at cursor.
                self.yank();
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x1f => {
                // Ctrl+_: undo last buffer mutation.
                self.undo();
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            SAK_BYTE => {
                // Ctrl+] (0x1D): Secure Attention Key (Trusted Path toggle).
                self.cursor = self.buf.len();
                self.redraw(ctx, out, false);
                out.push('\n');
                self.last_cursor_row.set(0);
                self.buf.clear();
                self.cursor = 0;
                self.history_pos = None;
                self.saved_draft.clear();
                self.undo_stack.clear();
                EditEvent::Sak
            }
            b'\t' => {
                self.tab_complete(ctx, out);
                EditEvent::Continue
            }
            0x20..=0x7e => {
                self.push_undo();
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
            (b"1;5", b'D') | (b"5", b'D') | (b"1;3", b'D') => self.move_word_left(),
            (b"1;5", b'C') | (b"5", b'C') | (b"1;3", b'C') => self.move_word_right(),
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
            self.push_undo();
            self.buf.push_str(&suffix);
            self.cursor = self.buf.len();
            self.history_pos = None;
        }
    }

    fn move_word_left(&mut self) {
        let mut idx = self.cursor;
        while idx > 0 {
            let prev = prev_char_boundary(&self.buf, idx);
            if self.buf[prev..idx].chars().all(char::is_whitespace) {
                idx = prev;
            } else {
                break;
            }
        }
        while idx > 0 {
            let prev = prev_char_boundary(&self.buf, idx);
            if self.buf[prev..idx].chars().all(char::is_whitespace) {
                break;
            }
            idx = prev;
        }
        self.cursor = idx;
    }

    fn move_word_right(&mut self) {
        let mut idx = self.cursor;
        let len = self.buf.len();
        while idx < len {
            let next = next_char_boundary(&self.buf, idx);
            if self.buf[idx..next].chars().all(char::is_whitespace) {
                idx = next;
            } else {
                break;
            }
        }
        while idx < len {
            let next = next_char_boundary(&self.buf, idx);
            if self.buf[idx..next].chars().all(char::is_whitespace) {
                break;
            }
            idx = next;
        }
        self.cursor = idx;
    }

    fn backspace(&mut self) {
        if self.cursor > 0 {
            self.push_undo();
            let prev = prev_char_boundary(&self.buf, self.cursor);
            self.buf.drain(prev..self.cursor);
            self.cursor = prev;
            self.history_pos = None;
        }
    }

    fn delete_at_cursor(&mut self) {
        if self.cursor < self.buf.len() {
            self.push_undo();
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
        self.push_undo();
        self.kill_ring = self.buf[idx..self.cursor].into();
        self.buf.drain(idx..self.cursor);
        self.cursor = idx;
        self.history_pos = None;
    }

    fn kill_next_word(&mut self) {
        if self.cursor >= self.buf.len() {
            return;
        }
        let len = self.buf.len();
        let mut idx = self.cursor;
        // Skip leading whitespace at cursor.
        while idx < len {
            let next = next_char_boundary(&self.buf, idx);
            if self.buf[idx..next].chars().all(char::is_whitespace) {
                idx = next;
            } else {
                break;
            }
        }
        // Delete forward to end of word.
        while idx < len {
            let next = next_char_boundary(&self.buf, idx);
            if self.buf[idx..next].chars().all(char::is_whitespace) {
                break;
            }
            idx = next;
        }
        if idx > self.cursor {
            self.push_undo();
            self.kill_ring = self.buf[self.cursor..idx].into();
            self.buf.drain(self.cursor..idx);
            self.history_pos = None;
        }
    }

    fn yank(&mut self) {
        if self.kill_ring.is_empty() {
            return;
        }
        self.push_undo();
        let text = self.kill_ring.clone();
        self.buf.insert_str(self.cursor, &text);
        self.cursor += text.len();
        self.history_pos = None;
    }

    fn undo(&mut self) {
        if let Some((prev_buf, prev_cursor)) = self.undo_stack.pop() {
            self.buf = prev_buf;
            self.cursor = prev_cursor.min(self.buf.len());
            self.history_pos = None;
        }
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
        self.reset_utf8();
        self.esc = EscState::Normal;
        let match_idx = self.find_history_match("", self.history.len());
        self.search = Some(ReverseSearch {
            query: String::new(),
            match_idx,
            saved_buf: self.buf.clone(),
            saved_cursor: self.cursor,
            failed: false,
        });
        self.redraw_search(out);
    }

    /// Flush a pending bare `Esc` byte while inside reverse search (cancels search and
    /// restores the pre-search edit buffer).
    pub fn flush_pending_esc(&mut self, ctx: &CompletionContext, out: &mut String) {
        if self.search.is_some() && self.esc == EscState::GotEsc {
            self.esc = EscState::Normal;
            if let Some(st) = self.search.take() {
                self.buf = st.saved_buf;
                self.cursor = st.saved_cursor;
            }
            self.redraw(ctx, out, true);
        }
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

    fn find_history_match_forward(&self, query: &str, after_idx: usize) -> Option<usize> {
        for i in after_idx..self.history.len() {
            if query.is_empty() || self.history[i].contains(query) {
                return Some(i);
            }
        }
        None
    }

    /// Accept the currently matched history entry (if any) into `self.buf`, exiting search
    /// mode. Preserves `history_pos` at the matched index so Up/Down continues from there.
    fn accept_search_match(&mut self) {
        if let Some(st) = self.search.take() {
            if let Some(idx) = st.match_idx
                && let Some(cmd) = self.history.get(idx).cloned()
            {
                self.push_undo();
                self.buf = cmd;
                self.cursor = self.buf.len();
                self.history_pos = Some(idx);
            } else {
                self.buf = st.saved_buf;
                self.cursor = st.saved_cursor;
            }
        }
    }

    fn update_search_after_query_push(&mut self, out: &mut String) {
        let (query, anchor) = {
            let st = self.search.as_ref().unwrap();
            let anchor = st
                .match_idx
                .map(|i| i.saturating_add(1))
                .unwrap_or(self.history.len());
            (st.query.clone(), anchor)
        };
        let found = self
            .find_history_match(&query, anchor)
            .or_else(|| self.find_history_match(&query, self.history.len()));
        if let Some(st) = self.search.as_mut() {
            st.match_idx = found;
            st.failed = !st.query.is_empty() && found.is_none();
        }
        self.redraw_search(out);
    }

    fn handle_search_byte(
        &mut self,
        byte: u8,
        ctx: &CompletionContext,
        out: &mut String,
    ) -> EditEvent {
        // Handle escape sequences (arrow keys, Home/End, Alt-motions) inside reverse search
        // so navigation keys accept the matched command instead of cancelling & leaking `[A`.
        match core::mem::replace(&mut self.esc, EscState::Normal) {
            EscState::Normal => {}
            EscState::GotEsc => {
                self.reset_utf8();
                match byte {
                    b'[' => {
                        self.esc = EscState::GotCsi(Vec::new());
                        return EditEvent::Continue;
                    }
                    b'O' => {
                        self.esc = EscState::GotSs3;
                        return EditEvent::Continue;
                    }
                    0x1b => {
                        // Second Esc immediately cancels reverse search and restores draft.
                        if let Some(st) = self.search.take() {
                            self.buf = st.saved_buf;
                            self.cursor = st.saved_cursor;
                        }
                        self.redraw(ctx, out, true);
                        return EditEvent::Continue;
                    }
                    b'b' | b'B' | b'f' | b'F' | b'd' | b'D' | 0x7f | 0x08 => {
                        // Alt word-motion/kill: accept match and dispatch normally.
                        self.accept_search_match();
                        self.esc = EscState::GotEsc;
                        return self.handle_byte(byte, ctx, out);
                    }
                    _ => {
                        // Standalone Esc followed by another key: cancel search and restore draft.
                        if let Some(st) = self.search.take() {
                            self.buf = st.saved_buf;
                            self.cursor = st.saved_cursor;
                        }
                        self.redraw(ctx, out, true);
                        return EditEvent::Continue;
                    }
                }
            }
            EscState::GotSs3 => {
                self.reset_utf8();
                self.accept_search_match();
                match byte {
                    b'A' => self.history_prev(),
                    b'B' => self.history_next(),
                    b'C' => self.move_right_or_accept(),
                    b'D' => self.move_left(),
                    b'H' => self.cursor = 0,
                    b'F' => self.cursor = self.buf.len(),
                    _ => {}
                }
                self.redraw(ctx, out, true);
                return EditEvent::Continue;
            }
            EscState::GotCsi(mut params) => {
                self.reset_utf8();
                if (0x40..=0x7e).contains(&byte) {
                    self.accept_search_match();
                    self.dispatch_csi(&params, byte, ctx, out);
                } else if params.len() < 8 {
                    params.push(byte);
                    self.esc = EscState::GotCsi(params);
                }
                return EditEvent::Continue;
            }
        }

        // Accept valid UTF-8 multibyte characters in reverse-search queries.
        if byte >= 0x80 {
            if let Some(ch) = self.feed_utf8_byte(byte) {
                self.search.as_mut().unwrap().query.push(ch);
                self.update_search_after_query_push(out);
            }
            return EditEvent::Continue;
        }

        self.reset_utf8();

        match byte {
            0x1b => {
                // Buffer ESC so CSI/SS3 arrow keys accept the match; standalone Esc cancels
                // via `flush_pending_esc` timeout or a second Esc.
                self.esc = EscState::GotEsc;
                EditEvent::Continue
            }
            0x07 => {
                // Ctrl+G: immediately cancel reverse search and restore previous buffer.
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
                self.undo_stack.clear();
                self.last_cursor_row.set(0);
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
                self.undo_stack.clear();
                self.last_cursor_row.set(0);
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
                self.last_cursor_row.set(0);
                let line = core::mem::take(&mut self.buf);
                self.cursor = 0;
                self.history_pos = None;
                self.saved_draft.clear();
                self.undo_stack.clear();
                self.push_history(&line);
                EditEvent::Submit(line)
            }
            b'\t' => {
                // Tab: accept matched command into edit buffer without executing.
                self.accept_search_match();
                self.redraw(ctx, out, true);
                EditEvent::Continue
            }
            0x01 | 0x02 | 0x05 | 0x06 | 0x0b | 0x15 | 0x17 => {
                // Readline movement/edit keys accept the matched command and apply immediately.
                self.accept_search_match();
                self.handle_byte(byte, ctx, out)
            }
            0x12 => {
                // Ctrl+R again: step to the next older matching entry, wrapping around to newest.
                let (query, next_before) = {
                    let st = self.search.as_ref().unwrap();
                    let next_before = st.match_idx.unwrap_or(self.history.len());
                    (st.query.clone(), next_before)
                };
                let next_idx = self
                    .find_history_match(&query, next_before)
                    .or_else(|| self.find_history_match(&query, self.history.len()));
                if let Some(st) = self.search.as_mut() {
                    st.match_idx = next_idx;
                    st.failed = !st.query.is_empty() && next_idx.is_none();
                }
                self.redraw_search(out);
                EditEvent::Continue
            }
            0x13 => {
                // Ctrl+S: step forward to the next newer matching entry, wrapping around to oldest.
                let (query, next_after) = {
                    let st = self.search.as_ref().unwrap();
                    let next_after = st.match_idx.map(|i| i + 1).unwrap_or(0);
                    (st.query.clone(), next_after)
                };
                let next_idx = self
                    .find_history_match_forward(&query, next_after)
                    .or_else(|| self.find_history_match_forward(&query, 0));
                if let Some(st) = self.search.as_mut() {
                    st.match_idx = next_idx;
                    st.failed = !st.query.is_empty() && next_idx.is_none();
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
                    st.failed = !st.query.is_empty() && found.is_none();
                }
                self.redraw_search(out);
                EditEvent::Continue
            }
            0x20..=0x7e => {
                self.search.as_mut().unwrap().query.push(byte as char);
                self.update_search_after_query_push(out);
                EditEvent::Continue
            }
            _ => EditEvent::Continue,
        }
    }

    fn redraw_search(&self, out: &mut String) {
        let Some(st) = &self.search else { return };
        let cols = self.term_cols.max(1);
        let prev_row = self.last_cursor_row.get();
        if prev_row > 0 {
            let _ = write!(out, "\x1b[{prev_row}A");
        }
        out.push('\r');

        let label = if st.failed && !st.query.is_empty() {
            "(failed reverse-i-search)"
        } else {
            "(reverse-i-search)"
        };
        let matched = st
            .match_idx
            .and_then(|i| self.history.get(i))
            .map(String::as_str)
            .unwrap_or("");

        if self.no_color {
            let _ = write!(out, "{label}'{}': {matched}", st.query);
        } else {
            let label_color = if st.failed && !st.query.is_empty() {
                BOLD_RED
            } else {
                BOLD_CYAN
            };
            let _ = write!(out, "{label_color}{label}{RESET}'{}': ", st.query);
            if !st.query.is_empty()
                && let Some(pos) = matched.find(&st.query)
            {
                let end = pos + st.query.len();
                out.push_str(&matched[..pos]);
                out.push_str(BOLD_YELLOW);
                out.push_str(&matched[pos..end]);
                out.push_str(RESET);
                out.push_str(&matched[end..]);
            } else {
                out.push_str(matched);
            }
            out.push_str(RESET);
        }

        // Clear to end of screen so wrapped tail rows from longer previous matches never linger.
        out.push_str("\x1b[J");

        let total_w = label.chars().count()
            + 1
            + st.query.chars().count()
            + 3
            + matched.chars().count();
        let end_row = if total_w > 0 && total_w % cols == 0 {
            total_w / cols - 1
        } else {
            total_w / cols
        };
        self.last_cursor_row.set(end_row);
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
