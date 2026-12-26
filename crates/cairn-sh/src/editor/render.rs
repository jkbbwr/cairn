//! Prompt rendering and VT100 line redraw with syntax highlighting and ghost text.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_RED, CYAN, DIM_GRAY, RESET, YELLOW,
    render_highlighted_with_programs,
};

use super::{CompletionContext, LineEditor, PROMPT};

impl LineEditor {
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
