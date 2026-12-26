//! 80×25 (`640×400`) graphical terminal cell grid (`TermGrid`) with ANSI SGR color
//! parsing, cursor rendering, scrollback history, and dirty-tracked `cairn_gpu::Canvas`
//! rasterization.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use cairn_gpu::{Canvas, DirtyRect, FONT_HEIGHT, FONT_WIDTH};

/// Terminal grid width in character columns.
pub const TERM_COLS: usize = 80;

/// Terminal grid height in character rows.
pub const TERM_ROWS: usize = 25;

/// Character cell width in pixels (`8`).
pub const CELL_W: u32 = FONT_WIDTH as u32;

/// Character cell height in pixels (`16`, giving `80×25` = `640×400` px).
pub const CELL_H: u32 = 16;

/// Vertical pixel offset centering the 8×8 glyph inside each 8×16 cell.
const GLYPH_Y_PAD: u32 = (CELL_H - FONT_HEIGHT as u32) / 2;

/// Rendered terminal surface width in pixels (`640`).
pub const TERM_PIXEL_W: u32 = (TERM_COLS as u32) * CELL_W;

/// Rendered terminal surface height in pixels (`400`).
pub const TERM_PIXEL_H: u32 = (TERM_ROWS as u32) * CELL_H;

/// Maximum retained scrollback lines above the live viewport.
pub const MAX_SCROLLBACK: usize = 128;

/// Default foreground color (crisp slate-white `0x00E2_E8F0`).
pub const DEFAULT_FG: u32 = 0x00E2_E8F0;

/// Default background color (deep Cairn slate `0x000F_172A`).
pub const DEFAULT_BG: u32 = 0x000F_172A;

/// Cursor accent color (sky blue `0x0038_BDF8`).
pub const CURSOR_COLOR: u32 = 0x0038_BDF8;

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
        params: [u16; 8],
        count: usize,
        cur: u16,
        has_cur: bool,
    },
}

/// 80×25 (`640×400`) ANSI-capable terminal emulator with scrollback and dirty-row tracking.
pub struct TermGrid {
    cells: Vec<TermCell>,
    scrollback: VecDeque<Vec<TermCell>>,
    scroll_offset: usize,
    cursor_col: usize,
    cursor_row: usize,
    cursor_visible: bool,
    prev_cursor_row: usize,
    cur_fg: u32,
    cur_bg: u32,
    bold: bool,
    reverse: bool,
    ansi: AnsiState,
    dirty_rows: [bool; TERM_ROWS],
}

impl TermGrid {
    /// Creates a clean 80×25 terminal grid filled with spaces in default colors.
    pub fn new() -> Self {
        Self {
            cells: vec![TermCell::default(); TERM_COLS * TERM_ROWS],
            scrollback: VecDeque::new(),
            scroll_offset: 0,
            cursor_col: 0,
            cursor_row: 0,
            cursor_visible: true,
            prev_cursor_row: 0,
            cur_fg: DEFAULT_FG,
            cur_bg: DEFAULT_BG,
            bold: false,
            reverse: false,
            ansi: AnsiState::Normal,
            dirty_rows: [true; TERM_ROWS],
        }
    }

    /// Number of lines currently stored in the scrollback ring.
    #[inline]
    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    /// Current cursor position `(col, row)`.
    #[inline]
    pub const fn cursor(&self) -> (usize, usize) {
        (self.cursor_col, self.cursor_row)
    }

    /// Scrolls the viewport up into scrollback history by `lines`.
    pub fn scroll_up(&mut self, lines: usize) {
        let next = self
            .scroll_offset
            .saturating_add(lines)
            .min(self.scrollback.len());
        if next != self.scroll_offset {
            self.scroll_offset = next;
            self.mark_all_dirty();
        }
    }

    /// Scrolls the viewport down toward the live bottom by `lines`.
    pub fn scroll_down(&mut self, lines: usize) {
        let next = self.scroll_offset.saturating_sub(lines);
        if next != self.scroll_offset {
            self.scroll_offset = next;
            self.mark_all_dirty();
        }
    }

    /// Snaps the viewport back to the live bottom if scrolled up.
    pub fn scroll_to_bottom(&mut self) {
        if self.scroll_offset != 0 {
            self.scroll_offset = 0;
            self.mark_all_dirty();
        }
    }

    /// Marks every visible row dirty so the next [`Self::render_to_canvas`] redraws the full grid.
    pub fn mark_all_dirty(&mut self) {
        self.dirty_rows.fill(true);
    }

    /// Writes a UTF-8 string (supporting ANSI `\x1b[...m` colors, `\x1b[2J`, `\x1b[H`, `\x1b[K`,
    /// `\r`, `\n`, `\t`, and `\x08` backspace) into the terminal grid.
    pub fn write_str(&mut self, s: &str) {
        self.scroll_to_bottom();
        for ch in s.chars() {
            self.put_char(ch);
        }
    }

    /// Processes a single character through the ANSI escape state machine.
    pub fn put_char(&mut self, ch: char) {
        match self.ansi {
            AnsiState::Normal => match ch {
                '\x1b' => self.ansi = AnsiState::Esc,
                '\r' => {
                    self.cursor_col = 0;
                    self.dirty_rows[self.cursor_row] = true;
                }
                '\n' => self.line_feed(),
                '\x08' | '\x7f' => self.backspace(),
                '\t' => {
                    let next_tab = ((self.cursor_col / 8) + 1) * 8;
                    let target = next_tab.min(TERM_COLS - 1);
                    while self.cursor_col < target {
                        self.write_visible_char(' ');
                    }
                }
                c if c >= ' ' => self.write_visible_char(c),
                _ => {}
            },
            AnsiState::Esc => {
                if ch == '[' {
                    self.ansi = AnsiState::Csi {
                        params: [0; 8],
                        count: 0,
                        cur: 0,
                        has_cur: false,
                    };
                } else {
                    self.ansi = AnsiState::Normal;
                }
            }
            AnsiState::Csi {
                mut params,
                mut count,
                mut cur,
                mut has_cur,
            } => {
                if let Some(d) = ch.to_digit(10) {
                    cur = cur.saturating_mul(10).saturating_add(d as u16);
                    has_cur = true;
                    self.ansi = AnsiState::Csi {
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
                    self.dispatch_csi(ch, &params[..count]);
                }
            }
        }
    }

    fn dispatch_csi(&mut self, cmd: char, params: &[u16]) {
        match cmd {
            'm' => {
                if params.is_empty() {
                    self.reset_sgr();
                    return;
                }
                for &p in params {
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
                        39 => self.cur_fg = DEFAULT_FG,
                        40..=47 => self.cur_bg = ANSI_NORMAL[(p - 40) as usize],
                        49 => self.cur_bg = DEFAULT_BG,
                        90..=97 => self.cur_fg = ANSI_BRIGHT[(p - 90) as usize],
                        100..=107 => self.cur_bg = ANSI_BRIGHT[(p - 100) as usize],
                        _ => {}
                    }
                }
            }
            'J' => {
                let mode = params.first().copied().unwrap_or(0);
                if mode == 2 {
                    self.cells.fill(TermCell {
                        ch: ' ',
                        fg: self.cur_fg,
                        bg: self.cur_bg,
                    });
                    self.cursor_col = 0;
                    self.cursor_row = 0;
                    self.mark_all_dirty();
                }
            }
            'H' | 'f' => {
                let row = params.first().copied().unwrap_or(1).saturating_sub(1) as usize;
                let col = params.get(1).copied().unwrap_or(1).saturating_sub(1) as usize;
                self.dirty_rows[self.cursor_row] = true;
                self.cursor_row = row.min(TERM_ROWS - 1);
                self.cursor_col = col.min(TERM_COLS - 1);
                self.dirty_rows[self.cursor_row] = true;
            }
            'K' => {
                let row_start = self.cursor_row * TERM_COLS;
                for c in self.cursor_col..TERM_COLS {
                    self.cells[row_start + c] = TermCell {
                        ch: ' ',
                        fg: self.cur_fg,
                        bg: self.cur_bg,
                    };
                }
                self.dirty_rows[self.cursor_row] = true;
            }
            _ => {}
        }
    }

    fn reset_sgr(&mut self) {
        self.cur_fg = DEFAULT_FG;
        self.cur_bg = DEFAULT_BG;
        self.bold = false;
        self.reverse = false;
    }

    fn write_visible_char(&mut self, ch: char) {
        if self.cursor_col >= TERM_COLS {
            self.cursor_col = 0;
            self.line_feed();
        }
        let (fg, bg) = if self.reverse {
            (self.cur_bg, self.cur_fg)
        } else {
            (self.cur_fg, self.cur_bg)
        };
        let idx = self.cursor_row * TERM_COLS + self.cursor_col;
        self.cells[idx] = TermCell { ch, fg, bg };
        self.dirty_rows[self.cursor_row] = true;
        self.cursor_col += 1;
        if self.cursor_col >= TERM_COLS {
            self.cursor_col = 0;
            self.line_feed();
        }
    }

    fn backspace(&mut self) {
        if self.cursor_col > 0 {
            self.cursor_col -= 1;
            let idx = self.cursor_row * TERM_COLS + self.cursor_col;
            self.cells[idx] = TermCell {
                ch: ' ',
                fg: self.cur_fg,
                bg: self.cur_bg,
            };
            self.dirty_rows[self.cursor_row] = true;
        }
    }

    fn line_feed(&mut self) {
        self.cursor_col = 0;
        if self.cursor_row + 1 < TERM_ROWS {
            self.dirty_rows[self.cursor_row] = true;
            self.cursor_row += 1;
            self.dirty_rows[self.cursor_row] = true;
            return;
        }
        // Push top line into scrollback ring and scroll live viewport up by 1 row.
        let top_line = self.cells[..TERM_COLS].to_vec();
        if self.scrollback.len() >= MAX_SCROLLBACK {
            let _ = self.scrollback.pop_front();
        }
        self.scrollback.push_back(top_line);

        self.cells.copy_within(TERM_COLS.., 0);
        let last_start = (TERM_ROWS - 1) * TERM_COLS;
        for cell in &mut self.cells[last_start..] {
            *cell = TermCell {
                ch: ' ',
                fg: DEFAULT_FG,
                bg: DEFAULT_BG,
            };
        }
        self.mark_all_dirty();
    }

    fn visible_row(&self, screen_row: usize) -> &[TermCell] {
        let sb_len = self.scrollback.len();
        let view_top = sb_len.saturating_sub(self.scroll_offset);
        let global_row = view_top + screen_row;
        if global_row < sb_len {
            &self.scrollback[global_row]
        } else {
            let live_row = (global_row - sb_len).min(TERM_ROWS - 1);
            let start = live_row * TERM_COLS;
            &self.cells[start..start + TERM_COLS]
        }
    }

    /// Rasterizes all dirty rows (plus cursor changes) into `canvas` via `cairn_gpu::Canvas`,
    /// returning the minimal [`DirtyRect`] covering modified pixels.
    pub fn render_to_canvas(&mut self, canvas: &mut Canvas<'_>) -> Option<DirtyRect> {
        canvas.clear_dirty();
        if self.prev_cursor_row < TERM_ROWS && self.prev_cursor_row != self.cursor_row {
            self.dirty_rows[self.prev_cursor_row] = true;
        }
        self.dirty_rows[self.cursor_row] = true;

        for row in 0..TERM_ROWS {
            if !self.dirty_rows[row] {
                continue;
            }
            let py = (row as u32) * CELL_H;
            let cells = self.visible_row(row);
            for (col, cell) in cells.iter().enumerate() {
                let px = (col as u32) * CELL_W;
                let is_cursor = self.cursor_visible
                    && self.scroll_offset == 0
                    && row == self.cursor_row
                    && col == self.cursor_col;

                let (fg, bg) = if is_cursor {
                    (DEFAULT_BG, CURSOR_COLOR)
                } else {
                    (cell.fg, cell.bg)
                };

                // Fill vertical padding around the 8×8 glyph to form a crisp 8×16 cell.
                if GLYPH_Y_PAD > 0 {
                    canvas.fill_rect(px, py, CELL_W, GLYPH_Y_PAD, bg);
                    let bottom_y = py + GLYPH_Y_PAD + (FONT_HEIGHT as u32);
                    let bottom_h = CELL_H.saturating_sub(GLYPH_Y_PAD + FONT_HEIGHT as u32);
                    if bottom_h > 0 {
                        canvas.fill_rect(px, bottom_y, CELL_W, bottom_h, bg);
                    }
                }
                canvas.draw_char(px, py + GLYPH_Y_PAD, cell.ch, fg, bg);
            }
            self.dirty_rows[row] = false;
        }

        self.prev_cursor_row = self.cursor_row;
        canvas.take_dirty_rect()
    }
}

/// Computes a deterministic 64-bit FNV-1a checksum over a BGRX pixel buffer.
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
