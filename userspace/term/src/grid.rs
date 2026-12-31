//! Full VT100/ANSI graphical terminal cell grid (`TermGrid`) with dynamic geometry,
//! 200-line scrollback ring, complete CSI cursor/erase/private-mode/DSR handling,
//! 16-color / 256-color / 24-bit truecolor SGR attributes, alternate screen buffer, and
//! dirty-row `cairn_gpu::Canvas` rasterization.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_gpu::{Canvas, DirtyRect, GLYPH_8X16_H, GLYPH_8X16_W};

/// Default terminal grid width in character columns (`80`).
pub const TERM_COLS: usize = 80;

/// Default terminal grid height in character rows (`25`).
pub const TERM_ROWS: usize = 25;

/// Character cell width in pixels (`8`).
pub const CELL_W: u32 = GLYPH_8X16_W as u32;

/// Character cell height in pixels (`16`, giving `80×25` = `640×400` px).
pub const CELL_H: u32 = GLYPH_8X16_H as u32;

/// Default rendered terminal surface width in pixels (`640`).
pub const TERM_PIXEL_W: u32 = (TERM_COLS as u32) * CELL_W;

/// Default rendered terminal surface height in pixels (`400`).
pub const TERM_PIXEL_H: u32 = (TERM_ROWS as u32) * CELL_H;

/// Maximum retained scrollback lines above the live viewport (`200`).
pub const MAX_SCROLLBACK: usize = 200;

/// Default foreground color (crisp slate-white `0x00E2_E8F0`).
pub const DEFAULT_FG: u32 = 0x00E2_E8F0;

/// Default background color (deep Cairn slate `0x000F_172A`).
pub const DEFAULT_BG: u32 = 0x000F_172A;

/// Cursor accent color (sky blue `0x0038_BDF8`).
pub const CURSOR_COLOR: u32 = 0x0038_BDF8;

/// Selected cell highlight background color (vivid cobalt blue `0x0025_63EB`).
pub const SELECTION_BG: u32 = 0x0025_63EB;

/// Selected cell highlight foreground color (crisp white `0x00F8_FAFC`).
pub const SELECTION_FG: u32 = 0x00F8_FAFC;

/// Scrollback indicator badge background color (amber `0x00F5_9E0B`).
pub const SCROLL_BADGE_BG: u32 = 0x00F5_9E0B;

/// Scrollback indicator badge foreground color (deep slate `0x000F_172A`).
pub const SCROLL_BADGE_FG: u32 = 0x000F_172A;

/// Standard 8-color ANSI palette (`30..=37` / `40..=47`).
const ANSI_NORMAL: [u32; 8] = [
    0x001E_293B, // 0: Black (dark slate)
    0x00EF_4444, // 1: Red
    0x0022_C55E, // 2: Green
    0x00F5_9E0B, // 3: Yellow / Amber
    0x003B_82F6, // 4: Blue
    0x00A8_55F7, // 5: Magenta
    0x0006_B6D4, // 6: Cyan
    0x00E2_E8F0, // 7: White
];

/// Bright 8-color ANSI palette (`90..=97` / `100..=107` and bold foreground).
const ANSI_BRIGHT: [u32; 8] = [
    0x0064_748B, // 0: Bright Black (muted gray)
    0x00F8_7171, // 1: Bright Red
    0x004A_DE80, // 2: Bright Green
    0x00FB_BF24, // 3: Bright Yellow
    0x0060_A5FA, // 4: Bright Blue
    0x00C0_84FC, // 5: Bright Magenta
    0x0038_BDF8, // 6: Bright Cyan
    0x00F8_FAFC, // 7: Bright White
];

/// Converts an xterm 256-color index (`0..=255`) into `0x00RRGGBB`.
pub const fn ansi256_to_rgb(idx: u8) -> u32 {
    if idx < 8 {
        ANSI_NORMAL[idx as usize]
    } else if idx < 16 {
        ANSI_BRIGHT[(idx - 8) as usize]
    } else if idx < 232 {
        let c = idx - 16;
        let r = c / 36;
        let g = (c / 6) % 6;
        let b = c % 6;
        let rc = if r == 0 { 0u32 } else { 55 + (r as u32) * 40 };
        let gc = if g == 0 { 0u32 } else { 55 + (g as u32) * 40 };
        let bc = if b == 0 { 0u32 } else { 55 + (b as u32) * 40 };
        (rc << 16) | (gc << 8) | bc
    } else {
        let v = 8u32 + ((idx - 232) as u32) * 10;
        (v << 16) | (v << 8) | v
    }
}

/// Single character cell inside [`TermGrid`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermCell {
    pub ch: char,
    pub fg: u32,
    pub bg: u32,
}

impl Default for TermCell {
    #[inline]
    fn default() -> Self {
        Self {
            ch: ' ',
            fg: DEFAULT_FG,
            bg: DEFAULT_BG,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum AnsiState {
    Normal,
    Esc,
    Csi {
        private: bool,
        params: [u16; 16],
        count: usize,
        cur: u16,
        has_cur: bool,
    },
}

#[derive(Clone, Debug)]
struct SavedScreen {
    cols: usize,
    rows: usize,
    cells: Vec<TermCell>,
    cursor_col: usize,
    cursor_row: usize,
    saved_cursor: (usize, usize),
    cur_fg: u32,
    cur_bg: u32,
    bold: bool,
    reverse: bool,
    scroll_offset: usize,
}

/// Full VT100/ANSI graphical terminal emulator with dynamic sizing, 200-line scrollback,
/// alternate screen (`?1049h`/`?1049l`), 256-color/truecolor SGR, and dirty-row rendering.
pub struct TermGrid {
    cols: usize,
    rows: usize,
    cells: Vec<TermCell>,
    scrollback: VecDeque<Vec<TermCell>>,
    scroll_offset: usize,
    cursor_col: usize,
    cursor_row: usize,
    saved_cursor: (usize, usize),
    cursor_visible: bool,
    prev_cursor_row: usize,
    prev_cursor_col: usize,
    prev_cursor_visible: bool,
    prev_scroll_offset: usize,
    cur_fg: u32,
    cur_bg: u32,
    bold: bool,
    reverse: bool,
    ansi: AnsiState,
    dirty_rows: Vec<bool>,
    sel_anchor: Option<(usize, usize)>,
    sel_focus: Option<(usize, usize)>,
    alt_saved: Option<SavedScreen>,
    responses: Vec<u8>,
}

impl TermGrid {
    /// Creates a clean 80×25 terminal grid filled with spaces in default colors.
    pub fn new() -> Self {
        Self::with_size(TERM_COLS, TERM_ROWS)
    }

    /// Creates a terminal grid with explicit `(cols, rows)` dimensions (clamped to `>= 1`).
    pub fn with_size(cols: usize, rows: usize) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        Self {
            cols,
            rows,
            cells: vec![TermCell::default(); cols * rows],
            scrollback: VecDeque::new(),
            scroll_offset: 0,
            cursor_col: 0,
            cursor_row: 0,
            saved_cursor: (0, 0),
            cursor_visible: true,
            prev_cursor_row: 0,
            prev_cursor_col: 0,
            prev_cursor_visible: true,
            prev_scroll_offset: 0,
            cur_fg: DEFAULT_FG,
            cur_bg: DEFAULT_BG,
            bold: false,
            reverse: false,
            ansi: AnsiState::Normal,
            dirty_rows: vec![true; rows],
            sel_anchor: None,
            sel_focus: None,
            alt_saved: None,
            responses: Vec::new(),
        }
    }

    /// Current terminal width in columns.
    #[allow(dead_code)]
    #[inline]
    pub const fn cols(&self) -> usize {
        self.cols
    }

    /// Current terminal height in rows.
    #[allow(dead_code)]
    #[inline]
    pub const fn rows(&self) -> usize {
        self.rows
    }

    /// Rendered pixel dimensions `(width_px, height_px)` for the current grid geometry.
    #[allow(dead_code)]
    #[inline]
    pub const fn pixel_size(&self) -> (u32, u32) {
        ((self.cols as u32) * CELL_W, (self.rows as u32) * CELL_H)
    }

    /// Dynamically resizes the terminal grid to fit `(new_w_px, new_h_px)`, preserving
    /// overlapping screen contents and clamping cursor coordinates. Returns `true` if the
    /// cell dimensions changed.
    pub fn resize(&mut self, new_w_px: u32, new_h_px: u32) -> bool {
        let new_cols = (new_w_px / CELL_W).max(1) as usize;
        let new_rows = (new_h_px / CELL_H).max(1) as usize;
        if new_cols == self.cols && new_rows == self.rows {
            return false;
        }

        let mut next_cells = vec![TermCell::default(); new_cols * new_rows];
        let copy_rows = self.rows.min(new_rows);
        let copy_cols = self.cols.min(new_cols);
        for r in 0..copy_rows {
            let src_start = r * self.cols;
            let dst_start = r * new_cols;
            next_cells[dst_start..dst_start + copy_cols]
                .copy_from_slice(&self.cells[src_start..src_start + copy_cols]);
        }

        self.cols = new_cols;
        self.rows = new_rows;
        self.cells = next_cells;
        self.cursor_col = self.cursor_col.min(new_cols - 1);
        self.cursor_row = self.cursor_row.min(new_rows - 1);
        self.saved_cursor = (
            self.saved_cursor.0.min(new_cols - 1),
            self.saved_cursor.1.min(new_rows - 1),
        );
        self.prev_cursor_row = self.cursor_row;
        self.prev_cursor_col = self.cursor_col;
        self.prev_cursor_visible = self.cursor_visible;
        self.prev_scroll_offset = self.scroll_offset;
        self.sel_anchor = None;
        self.sel_focus = None;
        self.dirty_rows = vec![true; new_rows];
        true
    }

    /// Maps window-local pixel coordinates `(x, y)` to a clamped viewport cell `(col, row)`.
    #[inline]
    pub fn pixel_to_cell(&self, x: i32, y: i32) -> (usize, usize) {
        let col = ((x.max(0) as u32) / CELL_W) as usize;
        let row = ((y.max(0) as u32) / CELL_H) as usize;
        (col.min(self.cols - 1), row.min(self.rows - 1))
    }

    fn normalized_selection(&self) -> Option<((usize, usize), (usize, usize))> {
        let (ac, ar) = self.sel_anchor?;
        let (fc, fr) = self.sel_focus?;
        let a = (ac.min(self.cols - 1), ar.min(self.rows - 1));
        let f = (fc.min(self.cols - 1), fr.min(self.rows - 1));
        if (a.1, a.0) <= (f.1, f.0) {
            Some((a, f))
        } else {
            Some((f, a))
        }
    }

    fn mark_selection_dirty(&mut self) {
        if let Some(((_, sr), (_, er))) = self.normalized_selection() {
            for r in sr..=er.min(self.rows - 1) {
                self.dirty_rows[r] = true;
            }
        }
    }

    /// Starts a mouse selection anchored at visible viewport cell `(col, row)`.
    pub fn start_selection(&mut self, col: usize, row: usize) {
        self.mark_selection_dirty();
        let col = col.min(self.cols - 1);
        let row = row.min(self.rows - 1);
        self.sel_anchor = Some((col, row));
        self.sel_focus = Some((col, row));
        self.mark_row_dirty(row);
    }

    /// Updates the active selection focus endpoint to visible viewport cell `(col, row)`.
    pub fn update_selection(&mut self, col: usize, row: usize) {
        let col = col.min(self.cols - 1);
        let row = row.min(self.rows - 1);
        if self.sel_anchor.is_none() {
            self.start_selection(col, row);
            return;
        }
        if self.sel_focus == Some((col, row)) {
            return;
        }
        self.mark_selection_dirty();
        self.sel_focus = Some((col, row));
        self.mark_selection_dirty();
    }

    /// Selects the contiguous word (or single non-space punctuation glyph) at `(col, row)`.
    /// Clicking on whitespace clears any existing selection.
    pub fn select_word_at(&mut self, col: usize, row: usize) {
        self.mark_selection_dirty();
        let col = col.min(self.cols - 1);
        let row = row.min(self.rows - 1);
        let row_slice = self.visible_row(row);
        let cell_ch = |c: usize| row_slice.get(c).map(|cell| cell.ch).unwrap_or(' ');
        let ch = cell_ch(col);
        if ch.is_whitespace() {
            self.sel_anchor = None;
            self.sel_focus = None;
            return;
        }
        let (start_col, end_col) = if is_word_char(ch) {
            let mut s = col;
            while s > 0 && is_word_char(cell_ch(s - 1)) {
                s -= 1;
            }
            let mut e = col;
            while e + 1 < self.cols && is_word_char(cell_ch(e + 1)) {
                e += 1;
            }
            (s, e)
        } else {
            (col, col)
        };
        self.sel_anchor = Some((start_col, row));
        self.sel_focus = Some((end_col, row));
        self.mark_row_dirty(row);
    }

    /// Clears the active text selection and marks previously highlighted rows dirty.
    pub fn clear_selection(&mut self) {
        if self.sel_anchor.is_some() || self.sel_focus.is_some() {
            self.mark_selection_dirty();
            self.sel_anchor = None;
            self.sel_focus = None;
        }
    }

    /// Returns `true` when an active text selection is present.
    #[inline]
    pub const fn has_selection(&self) -> bool {
        self.sel_anchor.is_some() && self.sel_focus.is_some()
    }

    /// Extracts the currently selected text across viewport rows, trimming trailing spaces
    /// per line and joining multiple lines with `\n`.
    pub fn selected_text(&self) -> String {
        let Some(((sc, sr), (ec, er))) = self.normalized_selection() else {
            return String::new();
        };
        let mut out = String::new();
        let mut line = String::new();
        for r in sr..=er {
            if r > sr {
                out.push('\n');
            }
            line.clear();
            let row_slice = self.visible_row(r);
            let c_start = if r == sr { sc } else { 0 };
            let c_end = if r == er { ec } else { self.cols - 1 };
            for c in c_start..=c_end {
                let ch = row_slice.get(c).map(|cell| cell.ch).unwrap_or(' ');
                line.push(ch);
            }
            out.push_str(line.trim_end_matches(' '));
        }
        out
    }

    /// Reads the live cell at `(col, row)`, or `None` if out of bounds.
    #[allow(dead_code)]
    #[inline]
    pub fn cell(&self, col: usize, row: usize) -> Option<TermCell> {
        if col >= self.cols || row >= self.rows {
            None
        } else {
            Some(self.cells[row * self.cols + col])
        }
    }

    /// Number of lines currently stored in the scrollback ring.
    #[inline]
    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    /// Current upward scrollback offset (`0` = live bottom).
    #[allow(dead_code)]
    #[inline]
    pub const fn scroll_offset(&self) -> usize {
        self.scroll_offset
    }

    /// Current cursor position `(col, row)`.
    #[inline]
    pub const fn cursor(&self) -> (usize, usize) {
        (self.cursor_col, self.cursor_row)
    }

    /// `true` if cursor rendering is enabled (`?25h`).
    #[allow(dead_code)]
    #[inline]
    pub const fn cursor_visible(&self) -> bool {
        self.cursor_visible
    }

    /// `true` if currently inside the alternate screen buffer (`?1049h`).
    #[allow(dead_code)]
    #[inline]
    pub const fn in_alt_screen(&self) -> bool {
        self.alt_saved.is_some()
    }

    /// Takes and clears any queued terminal query replies (such as DSR `6n` `\x1b[row;colR`).
    pub fn take_responses(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.responses)
    }

    /// Scrolls the viewport up into scrollback history by `lines`.
    pub fn scroll_up(&mut self, lines: usize) {
        if self.alt_saved.is_some() {
            return;
        }
        let next = self
            .scroll_offset
            .saturating_add(lines)
            .min(self.scrollback.len());
        if next != self.scroll_offset {
            self.scroll_offset = next;
            self.sel_anchor = None;
            self.sel_focus = None;
            self.mark_all_dirty();
        }
    }

    /// Scrolls the viewport down toward the live bottom by `lines`.
    pub fn scroll_down(&mut self, lines: usize) {
        let next = self.scroll_offset.saturating_sub(lines);
        if next != self.scroll_offset {
            self.scroll_offset = next;
            self.sel_anchor = None;
            self.sel_focus = None;
            self.mark_all_dirty();
        }
    }

    /// Resets the viewport back to the live bottom (`scroll_offset = 0`).
    pub fn scroll_reset(&mut self) {
        if self.scroll_offset != 0 {
            self.scroll_offset = 0;
            self.sel_anchor = None;
            self.sel_focus = None;
            self.mark_all_dirty();
        }
    }

    /// Alias for [`Self::scroll_reset`].
    #[allow(dead_code)]
    #[inline]
    pub fn scroll_to_bottom(&mut self) {
        self.scroll_reset();
    }

    /// Marks every visible row dirty so the next [`Self::render_to_canvas`] redraws the full grid.
    pub fn mark_all_dirty(&mut self) {
        self.dirty_rows.fill(true);
    }

    /// Writes a UTF-8 string (supporting full VT100/ANSI escape sequences) into the grid.
    pub fn write_str(&mut self, s: &str) {
        self.scroll_reset();
        for ch in s.chars() {
            self.put_char(ch);
        }
    }

    /// Processes a single character through the VT100/ANSI state machine.
    pub fn put_char(&mut self, ch: char) {
        match self.ansi {
            AnsiState::Normal => match ch {
                '\x1b' => self.ansi = AnsiState::Esc,
                '\r' => {
                    self.cursor_col = 0;
                    self.mark_row_dirty(self.cursor_row);
                }
                '\n' => self.line_feed(),
                '\x08' | '\x7f' => self.backspace(),
                '\t' => {
                    let next_tab = ((self.cursor_col / 8) + 1) * 8;
                    let target = next_tab.min(self.cols - 1);
                    while self.cursor_col < target {
                        self.write_visible_char(' ');
                    }
                }
                c if c >= ' ' => self.write_visible_char(c),
                _ => {}
            },
            AnsiState::Esc => match ch {
                '[' => {
                    self.ansi = AnsiState::Csi {
                        private: false,
                        params: [0; 16],
                        count: 0,
                        cur: 0,
                        has_cur: false,
                    };
                }
                '7' => {
                    // DECSC: save cursor
                    self.saved_cursor = (self.cursor_col, self.cursor_row);
                    self.ansi = AnsiState::Normal;
                }
                '8' => {
                    // DECRC: restore cursor
                    self.restore_cursor();
                    self.ansi = AnsiState::Normal;
                }
                _ => {
                    self.ansi = AnsiState::Normal;
                }
            },
            AnsiState::Csi {
                mut private,
                mut params,
                mut count,
                mut cur,
                mut has_cur,
            } => {
                if ch == '?' && !has_cur && count == 0 && !private {
                    private = true;
                    self.ansi = AnsiState::Csi {
                        private,
                        params,
                        count,
                        cur,
                        has_cur,
                    };
                } else if let Some(d) = ch.to_digit(10) {
                    cur = cur.saturating_mul(10).saturating_add(d as u16);
                    has_cur = true;
                    self.ansi = AnsiState::Csi {
                        private,
                        params,
                        count,
                        cur,
                        has_cur,
                    };
                } else if ch == ';' {
                    if count < params.len() {
                        params[count] = cur;
                        count += 1;
                    }
                    self.ansi = AnsiState::Csi {
                        private,
                        params,
                        count,
                        cur: 0,
                        has_cur: false,
                    };
                } else {
                    if has_cur && count < params.len() {
                        params[count] = cur;
                        count += 1;
                    }
                    self.ansi = AnsiState::Normal;
                    self.dispatch_csi(private, ch, &params[..count]);
                }
            }
        }
    }

    #[inline]
    fn mark_row_dirty(&mut self, row: usize) {
        if let Some(slot) = self.dirty_rows.get_mut(row) {
            *slot = true;
        }
    }

    #[inline]
    fn blank_cell(&self) -> TermCell {
        TermCell {
            ch: ' ',
            fg: self.cur_fg,
            bg: self.cur_bg,
        }
    }

    fn restore_cursor(&mut self) {
        self.mark_row_dirty(self.cursor_row);
        self.cursor_col = self.saved_cursor.0.min(self.cols - 1);
        self.cursor_row = self.saved_cursor.1.min(self.rows - 1);
        self.mark_row_dirty(self.cursor_row);
    }

    fn enter_alt_screen(&mut self) {
        if self.alt_saved.is_some() {
            return;
        }
        let saved = SavedScreen {
            cols: self.cols,
            rows: self.rows,
            cells: core::mem::replace(
                &mut self.cells,
                vec![TermCell::default(); self.cols * self.rows],
            ),
            cursor_col: self.cursor_col,
            cursor_row: self.cursor_row,
            saved_cursor: self.saved_cursor,
            cur_fg: self.cur_fg,
            cur_bg: self.cur_bg,
            bold: self.bold,
            reverse: self.reverse,
            scroll_offset: self.scroll_offset,
        };
        self.alt_saved = Some(saved);
        self.cursor_col = 0;
        self.cursor_row = 0;
        self.scroll_offset = 0;
        self.sel_anchor = None;
        self.sel_focus = None;
        self.mark_all_dirty();
    }

    fn leave_alt_screen(&mut self) {
        let Some(saved) = self.alt_saved.take() else {
            return;
        };
        if saved.cols == self.cols && saved.rows == self.rows {
            self.cells = saved.cells;
        } else {
            let mut restored = vec![TermCell::default(); self.cols * self.rows];
            let copy_rows = saved.rows.min(self.rows);
            let copy_cols = saved.cols.min(self.cols);
            for r in 0..copy_rows {
                let s0 = r * saved.cols;
                let d0 = r * self.cols;
                restored[d0..d0 + copy_cols].copy_from_slice(&saved.cells[s0..s0 + copy_cols]);
            }
            self.cells = restored;
        }
        self.cursor_col = saved.cursor_col.min(self.cols - 1);
        self.cursor_row = saved.cursor_row.min(self.rows - 1);
        self.saved_cursor = (
            saved.saved_cursor.0.min(self.cols - 1),
            saved.saved_cursor.1.min(self.rows - 1),
        );
        self.cur_fg = saved.cur_fg;
        self.cur_bg = saved.cur_bg;
        self.bold = saved.bold;
        self.reverse = saved.reverse;
        self.scroll_offset = saved.scroll_offset.min(self.scrollback.len());
        self.sel_anchor = None;
        self.sel_focus = None;
        self.mark_all_dirty();
    }

    fn dispatch_csi(&mut self, private: bool, cmd: char, params: &[u16]) {
        if private {
            match cmd {
                'h' => {
                    for &p in params {
                        match p {
                            25 => {
                                self.cursor_visible = true;
                                self.mark_row_dirty(self.cursor_row);
                            }
                            1049 => self.enter_alt_screen(),
                            _ => {}
                        }
                    }
                }
                'l' => {
                    for &p in params {
                        match p {
                            25 => {
                                self.cursor_visible = false;
                                self.mark_row_dirty(self.cursor_row);
                            }
                            1049 => self.leave_alt_screen(),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
            return;
        }

        match cmd {
            'A' => {
                // CUU: cursor up
                let n = params.first().copied().unwrap_or(1).max(1) as usize;
                self.mark_row_dirty(self.cursor_row);
                self.cursor_row = self.cursor_row.saturating_sub(n);
                self.mark_row_dirty(self.cursor_row);
            }
            'B' => {
                // CUD: cursor down
                let n = params.first().copied().unwrap_or(1).max(1) as usize;
                self.mark_row_dirty(self.cursor_row);
                self.cursor_row = self.cursor_row.saturating_add(n).min(self.rows - 1);
                self.mark_row_dirty(self.cursor_row);
            }
            'C' => {
                // CUF: cursor right
                let n = params.first().copied().unwrap_or(1).max(1) as usize;
                self.cursor_col = self.cursor_col.saturating_add(n).min(self.cols - 1);
                self.mark_row_dirty(self.cursor_row);
            }
            'D' => {
                // CUB: cursor left
                let n = params.first().copied().unwrap_or(1).max(1) as usize;
                self.cursor_col = self.cursor_col.saturating_sub(n);
                self.mark_row_dirty(self.cursor_row);
            }
            'G' => {
                // CHA: horizontal absolute column (1-based)
                let col = params.first().copied().unwrap_or(1).saturating_sub(1) as usize;
                self.cursor_col = col.min(self.cols - 1);
                self.mark_row_dirty(self.cursor_row);
            }
            'H' | 'f' => {
                // CUP / HVP: cursor position (1-based row;col)
                let row = params.first().copied().unwrap_or(1).saturating_sub(1) as usize;
                let col = params.get(1).copied().unwrap_or(1).saturating_sub(1) as usize;
                self.mark_row_dirty(self.cursor_row);
                self.cursor_row = row.min(self.rows - 1);
                self.cursor_col = col.min(self.cols - 1);
                self.mark_row_dirty(self.cursor_row);
            }
            's' => {
                // SCP: save cursor position
                self.saved_cursor = (self.cursor_col, self.cursor_row);
            }
            'u' => {
                // RCP: restore cursor position
                self.restore_cursor();
            }
            'J' => {
                // ED: erase in display (0 = cursor..end, 1 = start..=cursor, 2/3 = all)
                let mode = params.first().copied().unwrap_or(0);
                let blank = self.blank_cell();
                match mode {
                    0 => {
                        let start = self.cursor_row * self.cols + self.cursor_col;
                        for cell in &mut self.cells[start..] {
                            *cell = blank;
                        }
                        for r in self.cursor_row..self.rows {
                            self.dirty_rows[r] = true;
                        }
                    }
                    1 => {
                        let end = (self.cursor_row * self.cols + self.cursor_col + 1)
                            .min(self.cells.len());
                        for cell in &mut self.cells[..end] {
                            *cell = blank;
                        }
                        for r in 0..=self.cursor_row {
                            self.dirty_rows[r] = true;
                        }
                    }
                    2 | 3 => {
                        self.cells.fill(blank);
                        self.mark_all_dirty();
                    }
                    _ => {}
                }
            }
            'K' => {
                // EL: erase in line (0 = cursor..end, 1 = start..=cursor, 2 = whole line)
                let mode = params.first().copied().unwrap_or(0);
                let blank = self.blank_cell();
                let row_start = self.cursor_row * self.cols;
                match mode {
                    0 => {
                        for c in self.cursor_col..self.cols {
                            self.cells[row_start + c] = blank;
                        }
                    }
                    1 => {
                        for c in 0..=self.cursor_col.min(self.cols - 1) {
                            self.cells[row_start + c] = blank;
                        }
                    }
                    2 => {
                        for c in 0..self.cols {
                            self.cells[row_start + c] = blank;
                        }
                    }
                    _ => {}
                }
                self.mark_row_dirty(self.cursor_row);
            }
            'n' => {
                // DSR: Device Status Report (`6n` -> cursor position report `\x1b[row;colR`)
                if params.first().copied() == Some(6) {
                    const MAX_RESPONSE_BYTES: usize = 256;
                    let reply = format!("\x1b[{};{}R", self.cursor_row + 1, self.cursor_col + 1);
                    if self.responses.len().saturating_add(reply.len()) <= MAX_RESPONSE_BYTES {
                        self.responses.extend_from_slice(reply.as_bytes());
                    }
                }
            }
            'm' => self.dispatch_sgr(params),
            _ => {}
        }
    }

    fn dispatch_sgr(&mut self, params: &[u16]) {
        if params.is_empty() {
            self.reset_sgr();
            return;
        }
        let mut i = 0usize;
        while i < params.len() {
            let p = params[i];
            match p {
                0 => self.reset_sgr(),
                1 => self.bold = true,
                7 => self.reverse = true,
                22 => self.bold = false,
                27 => self.reverse = false,
                30..=37 => {
                    let idx = (p - 30) as usize;
                    self.cur_fg = if self.bold {
                        ANSI_BRIGHT[idx]
                    } else {
                        ANSI_NORMAL[idx]
                    };
                }
                38 => {
                    if let Some((rgb, consumed)) = parse_extended_sgr_color(&params[i + 1..]) {
                        self.cur_fg = rgb;
                        i += consumed;
                    }
                }
                39 => self.cur_fg = DEFAULT_FG,
                40..=47 => self.cur_bg = ANSI_NORMAL[(p - 40) as usize],
                48 => {
                    if let Some((rgb, consumed)) = parse_extended_sgr_color(&params[i + 1..]) {
                        self.cur_bg = rgb;
                        i += consumed;
                    }
                }
                49 => self.cur_bg = DEFAULT_BG,
                90..=97 => self.cur_fg = ANSI_BRIGHT[(p - 90) as usize],
                100..=107 => self.cur_bg = ANSI_BRIGHT[(p - 100) as usize],
                _ => {}
            }
            i += 1;
        }
    }

    fn reset_sgr(&mut self) {
        self.cur_fg = DEFAULT_FG;
        self.cur_bg = DEFAULT_BG;
        self.bold = false;
        self.reverse = false;
    }

    fn write_visible_char(&mut self, ch: char) {
        if self.cursor_col >= self.cols {
            self.cursor_col = 0;
            self.line_feed();
        }
        let (fg, bg) = if self.reverse {
            (self.cur_bg, self.cur_fg)
        } else {
            (self.cur_fg, self.cur_bg)
        };
        let idx = self.cursor_row * self.cols + self.cursor_col;
        self.cells[idx] = TermCell { ch, fg, bg };
        self.mark_row_dirty(self.cursor_row);
        self.cursor_col += 1;
        if self.cursor_col >= self.cols {
            self.cursor_col = 0;
            self.line_feed();
        }
    }

    fn backspace(&mut self) {
        if self.cursor_col > 0 {
            self.cursor_col -= 1;
            let idx = self.cursor_row * self.cols + self.cursor_col;
            self.cells[idx] = self.blank_cell();
            self.mark_row_dirty(self.cursor_row);
        }
    }

    fn line_feed(&mut self) {
        self.cursor_col = 0;
        if self.cursor_row + 1 < self.rows {
            self.mark_row_dirty(self.cursor_row);
            self.cursor_row += 1;
            self.mark_row_dirty(self.cursor_row);
            return;
        }
        // Push top line into 200-line scrollback ring (only on primary screen).
        if self.alt_saved.is_none() {
            let top_line = self.cells[..self.cols].to_vec();
            if self.scrollback.len() >= MAX_SCROLLBACK {
                let _ = self.scrollback.pop_front();
            }
            self.scrollback.push_back(top_line);
        }

        self.cells.copy_within(self.cols.., 0);
        let last_start = (self.rows - 1) * self.cols;
        for cell in &mut self.cells[last_start..] {
            *cell = TermCell::default();
        }
        self.mark_all_dirty();
    }

    fn visible_row(&self, screen_row: usize) -> &[TermCell] {
        if self.alt_saved.is_some() || self.scroll_offset == 0 {
            let live_row = screen_row.min(self.rows - 1);
            let start = live_row * self.cols;
            return &self.cells[start..start + self.cols];
        }
        let sb_len = self.scrollback.len();
        let view_top = sb_len.saturating_sub(self.scroll_offset);
        let global_row = view_top + screen_row;
        if global_row < sb_len {
            &self.scrollback[global_row]
        } else {
            let live_row = (global_row - sb_len).min(self.rows - 1);
            let start = live_row * self.cols;
            &self.cells[start..start + self.cols]
        }
    }

    /// Rasterizes all dirty rows (plus cursor, selection, and scrollback indicator changes)
    /// into `canvas` via `cairn_gpu::Canvas`, returning the minimal [`DirtyRect`] covering
    /// modified pixels.
    pub fn render_to_canvas(&mut self, canvas: &mut Canvas<'_>) -> Option<DirtyRect> {
        canvas.clear_dirty();
        let scroll_changed = self.prev_scroll_offset != self.scroll_offset;
        let cursor_changed = self.prev_cursor_row != self.cursor_row
            || self.prev_cursor_col != self.cursor_col
            || self.prev_cursor_visible != self.cursor_visible
            || scroll_changed;
        if cursor_changed {
            if self.prev_cursor_row < self.rows {
                self.dirty_rows[self.prev_cursor_row] = true;
            }
            if self.cursor_row < self.rows {
                self.dirty_rows[self.cursor_row] = true;
            }
        }
        if scroll_changed && self.rows > 0 {
            self.dirty_rows[0] = true;
        }

        let all_dirty = self.dirty_rows.iter().all(|&d| d);
        let row0_was_dirty = self.dirty_rows.first().copied().unwrap_or(false);
        let norm_sel = self.normalized_selection();
        let default_cell = TermCell::default();
        for row in 0..self.rows {
            if !self.dirty_rows[row] {
                continue;
            }
            let py = (row as u32) * CELL_H;
            let row_slice = self.visible_row(row);
            let cursor_in_row = self.cursor_visible
                && self.scroll_offset == 0
                && row == self.cursor_row;
            let sel_cols = norm_sel.and_then(|((sc, sr), (ec, er))| {
                if row < sr || row > er {
                    None
                } else if sr == er {
                    Some((sc, ec))
                } else if row == sr {
                    Some((sc, self.cols - 1))
                } else if row == er {
                    Some((0, ec))
                } else {
                    Some((0, self.cols - 1))
                }
            });
            let mut col = 0usize;
            while col < self.cols {
                let cell = row_slice.get(col).copied().unwrap_or(default_cell);
                let is_cursor = cursor_in_row && col == self.cursor_col;
                let is_selected = sel_cols.is_some_and(|(s, e)| col >= s && col <= e);

                // Fast-path contiguous runs of blank cells sharing the same background color
                // into a single `fill_rect` (avoids per-cell bitmap glyph rasterization and
                // coalesces dirty-rect tracking for typical sparse terminal rows).
                if !is_cursor && cell.ch == ' ' {
                    let run_bg = if is_selected { SELECTION_BG } else { cell.bg };
                    let run_start = col;
                    col += 1;
                    while col < self.cols {
                        if cursor_in_row && col == self.cursor_col {
                            break;
                        }
                        let next = row_slice.get(col).copied().unwrap_or(default_cell);
                        let next_sel = sel_cols.is_some_and(|(s, e)| col >= s && col <= e);
                        let next_bg = if next_sel { SELECTION_BG } else { next.bg };
                        if next.ch != ' ' || next_bg != run_bg {
                            break;
                        }
                        col += 1;
                    }
                    let px = (run_start as u32) * CELL_W;
                    let run_w = ((col - run_start) as u32) * CELL_W;
                    canvas.fill_rect(px, py, run_w, CELL_H, run_bg);
                    continue;
                }

                let px = (col as u32) * CELL_W;
                let (fg, bg) = if is_cursor {
                    (DEFAULT_BG, CURSOR_COLOR)
                } else if is_selected {
                    (SELECTION_FG, SELECTION_BG)
                } else {
                    (cell.fg, cell.bg)
                };
                canvas.draw_char_8x16(px, py, cell.ch, fg, Some(bg));
                col += 1;
            }
            self.dirty_rows[row] = false;
        }

        // Overlay compact `[+N]` scrollback badge in the top-right corner of row 0.
        if self.scroll_offset > 0 && row0_was_dirty && self.rows > 0 {
            let badge = format!("[+{}]", self.scroll_offset);
            let badge_len = badge.len().min(self.cols);
            let start_col = self.cols - badge_len;
            for (i, ch) in badge.chars().take(badge_len).enumerate() {
                let px = ((start_col + i) as u32) * CELL_W;
                canvas.draw_char_8x16(px, 0, ch, SCROLL_BADGE_FG, Some(SCROLL_BADGE_BG));
            }
        }

        if all_dirty {
            let used_w = (self.cols as u32) * CELL_W;
            let used_h = (self.rows as u32) * CELL_H;
            if canvas.width() > used_w {
                canvas.fill_rect(used_w, 0, canvas.width() - used_w, canvas.height(), DEFAULT_BG);
            }
            if canvas.height() > used_h {
                canvas.fill_rect(0, used_h, canvas.width(), canvas.height() - used_h, DEFAULT_BG);
            }
        }

        self.prev_cursor_row = self.cursor_row;
        self.prev_cursor_col = self.cursor_col;
        self.prev_cursor_visible = self.cursor_visible;
        self.prev_scroll_offset = self.scroll_offset;
        canvas.take_dirty_rect()
    }
}

#[inline]
fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/')
}

/// Parses `5;n` (256-color) or `2;r;g;b` (24-bit truecolor) following SGR `38` or `48`.
fn parse_extended_sgr_color(rest: &[u16]) -> Option<(u32, usize)> {
    match rest.first().copied()? {
        5 => {
            let idx = (*rest.get(1)?).min(255) as u8;
            Some((ansi256_to_rgb(idx), 2))
        }
        2 => {
            let r = (*rest.get(1)?).min(255) as u32;
            let g = (*rest.get(2)?).min(255) as u32;
            let b = (*rest.get(3)?).min(255) as u32;
            Some(((r << 16) | (g << 8) | b, 4))
        }
        _ => None,
    }
}

/// Computes a deterministic 64-bit FNV-1a checksum over a BGRX pixel buffer.
#[allow(dead_code)]
pub fn fnv1a_pixels(pixels: &[u32]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &px in pixels {
        for b in px.to_le_bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csi_cursor_movement_save_restore_and_erase() {
        let mut g = TermGrid::with_size(20, 10);
        g.write_str("\x1b[4;6H");
        assert_eq!(g.cursor(), (5, 3));

        // Up/Down/Right/Left/Horizontal-Abs
        g.write_str("\x1b[2A\x1b[3C");
        assert_eq!(g.cursor(), (8, 1));
        g.write_str("\x1b[4B\x1b[2D");
        assert_eq!(g.cursor(), (6, 5));
        g.write_str("\x1b[3G");
        assert_eq!(g.cursor(), (2, 5));

        // Save (`s`) & Restore (`u`)
        g.write_str("\x1b[s\x1b[1;1HHello\x1b[u");
        assert_eq!(g.cursor(), (2, 5));
        assert_eq!(g.cell(0, 0).unwrap().ch, 'H');
        assert_eq!(g.cell(4, 0).unwrap().ch, 'o');

        // Erase in line: K0 (to end), K1 (from start), K2 (entire line)
        g.write_str("\x1b[1;3H\x1b[0K");
        assert_eq!(g.cell(1, 0).unwrap().ch, 'e');
        assert_eq!(g.cell(2, 0).unwrap().ch, ' ');
        assert_eq!(g.cell(4, 0).unwrap().ch, ' ');

        g.write_str("\x1b[2;1HABCDE\x1b[2;3H\x1b[1K");
        assert_eq!(g.cell(0, 1).unwrap().ch, ' ');
        assert_eq!(g.cell(2, 1).unwrap().ch, ' ');
        assert_eq!(g.cell(3, 1).unwrap().ch, 'D');

        g.write_str("\x1b[2K");
        assert_eq!(g.cell(3, 1).unwrap().ch, ' ');

        // Erase in display: J0, J1, J2
        g.write_str("\x1b[1;1HRow0\x1b[2;1HRow1\x1b[3;1HRow2");
        g.write_str("\x1b[2;3H\x1b[0J");
        assert_eq!(g.cell(0, 0).unwrap().ch, 'R');
        assert_eq!(g.cell(1, 1).unwrap().ch, 'o');
        assert_eq!(g.cell(2, 1).unwrap().ch, ' ');
        assert_eq!(g.cell(0, 2).unwrap().ch, ' ');

        g.write_str("\x1b[2;1H\x1b[1J");
        assert_eq!(g.cell(0, 0).unwrap().ch, ' ');
        assert_eq!(g.cell(1, 1).unwrap().ch, 'o');

        g.write_str("\x1b[2J");
        assert_eq!(g.cell(1, 1).unwrap().ch, ' ');
    }

    #[test]
    fn sgr_256color_truecolor_and_dsr_query() {
        let mut g = TermGrid::with_size(40, 10);

        // 256-color fg (196 = bright red 255,0,0) and bg (232 = darkest gray 8,8,8)
        g.write_str("\x1b[38;5;196;48;5;232mX");
        let cell = g.cell(0, 0).unwrap();
        assert_eq!(cell.ch, 'X');
        assert_eq!(cell.fg, 0x00FF_0000);
        assert_eq!(cell.bg, 0x0008_0808);

        // 24-bit truecolor fg + bg + reverse
        g.write_str("\x1b[38;2;18;52;86;48;2;171;205;239mY");
        let cell_tc = g.cell(1, 0).unwrap();
        assert_eq!(cell_tc.ch, 'Y');
        assert_eq!(cell_tc.fg, 0x0012_3456);
        assert_eq!(cell_tc.bg, 0x00AB_CDEF);

        g.write_str("\x1b[7mZ\x1b[0m");
        let cell_rev = g.cell(2, 0).unwrap();
        assert_eq!(cell_rev.fg, 0x00AB_CDEF);
        assert_eq!(cell_rev.bg, 0x0012_3456);

        // DSR 6n cursor position query
        g.write_str("\x1b[3;7H\x1b[6n");
        assert_eq!(g.take_responses(), b"\x1b[3;7R");
        assert!(g.take_responses().is_empty());
    }

    #[test]
    fn private_modes_cursor_visibility_and_alt_screen_restore() {
        let mut g = TermGrid::with_size(20, 6);
        g.write_str("PrimaryLine");
        let saved_pos = g.cursor();
        assert!(g.cursor_visible());

        // Hide cursor (?25l) and enter alt screen (?1049h)
        g.write_str("\x1b[?25l\x1b[?1049h");
        assert!(!g.cursor_visible());
        assert!(g.in_alt_screen());
        assert_eq!(g.cursor(), (0, 0));
        assert_eq!(g.cell(0, 0).unwrap().ch, ' ');

        g.write_str("AltScreenContent");
        assert_eq!(g.cell(0, 0).unwrap().ch, 'A');

        // Leave alt screen (?1049l) and show cursor (?25h)
        g.write_str("\x1b[?1049l\x1b[?25h");
        assert!(g.cursor_visible());
        assert!(!g.in_alt_screen());
        assert_eq!(g.cursor(), saved_pos);
        assert_eq!(g.cell(0, 0).unwrap().ch, 'P');
        assert_eq!(g.cell(7, 0).unwrap().ch, 'L');
    }

    #[test]
    fn scrollback_ring_200_lines_and_dynamic_resize() {
        let mut g = TermGrid::with_size(20, 5);
        for i in 0..250u32 {
            g.write_str(&format!("line-{i:03}\r\n"));
        }
        assert_eq!(g.scrollback_len(), MAX_SCROLLBACK);

        g.scroll_up(15);
        assert_eq!(g.scroll_offset(), 15);
        g.scroll_down(5);
        assert_eq!(g.scroll_offset(), 10);
        g.scroll_reset();
        assert_eq!(g.scroll_offset(), 0);

        // Dynamic resize: 640x400 -> 80x25, then shrink to 160x64 -> 20x4.
        g.write_str("\x1b[2J\x1b[HTopLeft");
        assert!(g.resize(640, 400));
        assert_eq!((g.cols(), g.rows()), (80, 25));
        assert_eq!(g.cell(0, 0).unwrap().ch, 'T');

        assert!(g.resize(160, 64));
        assert_eq!((g.cols(), g.rows()), (20, 4));
        assert_eq!(g.cell(0, 0).unwrap().ch, 'T');
        assert!(!g.resize(160, 64));

        // Render resized grid to matching canvas cleanly.
        let (pw, ph) = g.pixel_size();
        let mut fb = vec![0u32; (pw as usize) * (ph as usize)];
        let mut canvas = Canvas::new(pw, ph, pw, &mut fb);
        assert!(g.render_to_canvas(&mut canvas).is_some());
    }

    #[test]
    fn selection_single_line_reverse_drag_and_multiline_trim() {
        let mut g = TermGrid::with_size(24, 5);
        g.write_str("hello world   \r\n");
        g.write_str("second line\r\n");
        g.write_str("third");

        assert!(!g.has_selection());
        assert_eq!(g.selected_text(), "");

        // Forward single-line drag: "world"
        g.start_selection(6, 0);
        g.update_selection(10, 0);
        assert!(g.has_selection());
        assert_eq!(g.selected_text(), "world");

        // Reverse drag on same line: right-to-left over "hello"
        g.start_selection(4, 0);
        g.update_selection(0, 0);
        assert_eq!(g.selected_text(), "hello");

        // Multi-line forward drag: trailing spaces trimmed per row, joined with '\n'
        g.start_selection(6, 0);
        g.update_selection(4, 2);
        assert_eq!(g.selected_text(), "world\nsecond line\nthird");

        // Reverse multi-line drag (bottom-to-top) produces identical text
        g.start_selection(4, 2);
        g.update_selection(6, 0);
        assert_eq!(g.selected_text(), "world\nsecond line\nthird");

        // Clear selection
        g.clear_selection();
        assert!(!g.has_selection());
        assert_eq!(g.selected_text(), "");
    }

    #[test]
    fn select_word_at_identifiers_paths_punctuation_and_whitespace() {
        let mut g = TermGrid::with_size(40, 4);
        g.write_str("cat /ext4/hello_world.txt, done!\r\n");

        // Double-click inside path/identifier selects full token, excluding ','
        g.select_word_at(12, 0);
        assert!(g.has_selection());
        assert_eq!(g.selected_text(), "/ext4/hello_world.txt");

        // Double-click on 'done' excludes '!'
        g.select_word_at(29, 0);
        assert_eq!(g.selected_text(), "done");

        // Double-click on single punctuation selects just that glyph
        g.select_word_at(25, 0);
        assert_eq!(g.selected_text(), ",");

        // Double-click on whitespace clears selection
        g.select_word_at(3, 0);
        assert!(!g.has_selection());
        assert_eq!(g.selected_text(), "");
    }

    #[test]
    fn selection_highlight_and_scrollback_badge_render() {
        let mut g = TermGrid::with_size(20, 4);
        for i in 0..20u32 {
            g.write_str(&format!("row-{i:02}\r\n"));
        }

        let (pw, ph) = g.pixel_size();
        let mut fb = vec![0u32; (pw as usize) * (ph as usize)];

        // Initial render clears dirty flags.
        {
            let mut canvas = Canvas::new(pw, ph, pw, &mut fb);
            assert!(g.render_to_canvas(&mut canvas).is_some());
        }
        // No dirty work on second frame.
        {
            let mut canvas = Canvas::new(pw, ph, pw, &mut fb);
            assert!(g.render_to_canvas(&mut canvas).is_none());
        }

        // Selecting row 1 marks row 1 dirty and paints SELECTION_BG pixels.
        g.start_selection(0, 1);
        g.update_selection(5, 1);
        let dirty = {
            let mut canvas = Canvas::new(pw, ph, pw, &mut fb);
            g.render_to_canvas(&mut canvas)
        };
        let rect = dirty.expect("selection must dirty affected rows");
        assert_eq!(rect.y, CELL_H);
        assert_eq!(rect.height, CELL_H);
        let sel_bg_px = cairn_gpu::rgb_to_bgrx(SELECTION_BG);
        let row1_slice = &fb[(CELL_H as usize * pw as usize)..((2 * CELL_H) as usize * pw as usize)];
        assert!(row1_slice.contains(&sel_bg_px));

        // Scroll up 12 lines -> clears selection and renders `[+12]` badge in top-right of row 0.
        g.scroll_up(12);
        assert!(!g.has_selection());
        {
            let mut canvas = Canvas::new(pw, ph, pw, &mut fb);
            assert!(g.render_to_canvas(&mut canvas).is_some());
        }
        // Badge "[+12]" is 5 chars wide at columns 15..20 on row 0.
        let badge_bg_px = cairn_gpu::rgb_to_bgrx(SCROLL_BADGE_BG);
        let badge_x = 15 * (CELL_W as usize);
        let mut has_badge_bg = false;
        for y in 0..(CELL_H as usize) {
            for x in badge_x..(pw as usize) {
                if fb[y * (pw as usize) + x] == badge_bg_px {
                    has_badge_bg = true;
                    break;
                }
            }
        }
        assert!(has_badge_bg, "expected scrollback badge background in top-right corner");

        // Returning to live bottom clears row 0 and removes the badge.
        g.scroll_reset();
        {
            let mut canvas = Canvas::new(pw, ph, pw, &mut fb);
            assert!(g.render_to_canvas(&mut canvas).is_some());
        }
        let mut still_has_badge = false;
        for y in 0..(CELL_H as usize) {
            for x in badge_x..(pw as usize) {
                if fb[y * (pw as usize) + x] == badge_bg_px {
                    still_has_badge = true;
                    break;
                }
            }
        }
        assert!(!still_has_badge, "scrollback badge must disappear when scroll_offset == 0");
    }
}
