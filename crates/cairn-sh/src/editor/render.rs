//! Prompt rendering and wrap-aware VT100 line redraw with syntax highlighting,
//! `NO_COLOR` support, and inline ghost autosuggestions.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::highlight::{
    BLUE, BOLD_CYAN, BOLD_GREEN, BOLD_RED, CYAN, DIM_GRAY, RESET, YELLOW,
    render_highlighted_with_options,
};

use super::{CompletionContext, LineEditor, PROMPT};

impl LineEditor {
    /// Append the prompt (including optional `[admin]`, `<cwd>`, `[<scope>]`, and
    /// non-zero `[<exit>]` badge) into `out`.
    pub fn render_prompt(&self, out: &mut String) {
        self.render_prompt_with_color(out, !self.no_color);
    }

    fn render_prompt_with_color(&self, out: &mut String, color: bool) {
        let plain_default = !self.admin_mode
            && self.cwd_label.is_empty()
            && self.scope_label.is_empty()
            && self.last_exit_code == 0;

        if plain_default {
            if color {
                out.push_str(PROMPT);
            } else {
                out.push_str("cairn ▸ ");
            }
            return;
        }

        if !color {
            out.push_str("cairn ");
            if self.admin_mode {
                out.push_str("[admin] ");
            }
            if !self.cwd_label.is_empty() {
                out.push_str(&self.cwd_label);
                out.push(' ');
            }
            if !self.scope_label.is_empty() {
                out.push('[');
                out.push_str(&self.scope_label);
                out.push_str("] ");
            }
            if self.last_exit_code != 0 {
                let _ = write!(out, "[{}] ", self.last_exit_code);
            }
            out.push_str("▸ ");
            return;
        }

        if self.admin_mode {
            out.push_str(BOLD_RED);
            out.push_str("cairn ");
            out.push_str(YELLOW);
            out.push_str("[admin] ");
        } else {
            out.push_str(BOLD_CYAN);
            out.push_str("cairn ");
        }

        if !self.cwd_label.is_empty() {
            out.push_str(BLUE);
            out.push_str(&self.cwd_label);
            out.push(' ');
        }

        if !self.scope_label.is_empty() {
            out.push_str(CYAN);
            out.push('[');
            out.push_str(&self.scope_label);
            out.push_str("] ");
        }

        if self.last_exit_code != 0 {
            out.push_str(BOLD_RED);
            let _ = write!(out, "[{}] ", self.last_exit_code);
        }

        if self.admin_mode {
            out.push_str(BOLD_RED);
        } else {
            out.push_str(BOLD_GREEN);
        }
        out.push_str("▸ ");
        out.push_str(RESET);
    }

    /// Render the prompt + highlighted buffer + optional ghost text and reposition the
    /// cursor cleanly, accounting for multi-line wrapping at `self.term_cols`.
    pub fn redraw(&self, ctx: &CompletionContext, out: &mut String, show_ghost: bool) {
        let alias_refs: Vec<&str> = ctx.aliases.iter().map(String::as_str).collect();
        let mut prog_refs: Vec<&str> = ctx.initrd_bins.iter().map(String::as_str).collect();
        for a in &ctx.shell_aliases {
            prog_refs.push(a.as_str());
        }

        let no_color = self.no_color || ctx.no_color;
        let cols = self.term_cols.max(1);
        let prev_row = self.last_cursor_row.get();

        // Return to row 0, col 0 of the logical command line.
        if prev_row > 0 {
            let _ = write!(out, "\x1b[{prev_row}A");
        }
        out.push('\r');

        self.render_prompt_with_color(out, !no_color);
        render_highlighted_with_options(&self.buf, &alias_refs, &prog_refs, no_color, out);

        let ghost = if show_ghost && !self.buf.is_empty() && !no_color {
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

        let prompt_w = self.prompt_visible_width();
        let buf_chars = self.buf.chars().count();
        let cursor_chars = self.buf[..self.cursor].chars().count();
        let total_w = prompt_w + buf_chars + ghost_chars;
        let cursor_w = prompt_w + cursor_chars;

        if total_w < cols && prev_row == 0 {
            // Fast single-line path: clear to EOL and backtrack horizontally.
            out.push_str("\x1b[K");
            let back = total_w - cursor_w;
            if back > 0 {
                let _ = write!(out, "\x1b[{back}D");
            }
            self.last_cursor_row.set(0);
            return;
        }

        // Wrap-aware multi-line path: clear remainder of wrapped display and position cursor.
        out.push_str("\x1b[J");

        // On VT100 terminals, writing exactly `k * cols` characters leaves the cursor in
        // deferred-wrap state on row `k - 1`, col `cols - 1`.
        let end_row = if total_w > 0 && total_w % cols == 0 {
            total_w / cols - 1
        } else {
            total_w / cols
        };
        let target_row = cursor_w / cols;
        let target_col = cursor_w % cols;

        if target_row > end_row {
            // Cursor is right after an exact multiple of `cols` -> advance onto the next row.
            out.push_str("\r\n");
        } else {
            let up = end_row - target_row;
            if up > 0 {
                let _ = write!(out, "\x1b[{up}A");
            }
            out.push('\r');
            if target_col > 0 {
                let _ = write!(out, "\x1b[{target_col}C");
            }
        }
        self.last_cursor_row.set(target_row);
    }
}
