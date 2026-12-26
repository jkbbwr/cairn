//! Software 2D framebuffer canvas with BGRX pixel packing, clipping, 8×8 bitmap text
//! rendering, and dirty-rectangle tracking.

use crate::font::{FONT_HEIGHT, FONT_WIDTH, glyph};
use crate::proto::VirtioGpuRect;

/// Converts `0x00RRGGBB` RGB color into little-endian `B8G8R8X8` (`0xFFRRGGBB`).
#[inline]
pub const fn rgb_to_bgrx(rgb: u32) -> u32 {
    0xFF00_0000 | (rgb & 0x00FF_FFFF)
}

/// Packs 8-bit `(r, g, b)` channels into a little-endian `B8G8R8X8` pixel word.
#[inline]
pub const fn pack_bgrx(r: u8, g: u8, b: u8) -> u32 {
    0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

/// Bounding rectangle of modified pixels tracked for incremental display flushes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl DirtyRect {
    /// Creates a new [`DirtyRect`], returning `None` if either dimension is zero.
    #[inline]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Option<Self> {
        if width == 0 || height == 0 {
            None
        } else {
            Some(Self {
                x,
                y,
                width,
                height,
            })
        }
    }

    /// Returns the smallest bounding rectangle covering both `self` and `other`.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        let x0 = if self.x < other.x { self.x } else { other.x };
        let y0 = if self.y < other.y { self.y } else { other.y };
        let r0 = self.x.saturating_add(self.width);
        let r1 = other.x.saturating_add(other.width);
        let b0 = self.y.saturating_add(self.height);
        let b1 = other.y.saturating_add(other.height);
        let x1 = if r0 > r1 { r0 } else { r1 };
        let y1 = if b0 > b1 { b0 } else { b1 };
        Self {
            x: x0,
            y: y0,
            width: x1.saturating_sub(x0),
            height: y1.saturating_sub(y0),
        }
    }

    /// Converts this dirty rectangle into a VirtIO-GPU [`VirtioGpuRect`].
    #[inline]
    pub const fn to_gpu_rect(self) -> VirtioGpuRect {
        VirtioGpuRect {
            x: self.x,
            y: self.y,
            width: self.width,
            height: self.height,
        }
    }
}

enum DirtyStorage<'a> {
    Owned(Option<DirtyRect>),
    Shared(&'a mut Option<DirtyRect>),
}

impl DirtyStorage<'_> {
    #[inline]
    fn get(&self) -> Option<DirtyRect> {
        match self {
            Self::Owned(d) => *d,
            Self::Shared(d) => **d,
        }
    }

    #[inline]
    fn slot_mut(&mut self) -> &mut Option<DirtyRect> {
        match self {
            Self::Owned(d) => d,
            Self::Shared(d) => d,
        }
    }
}

/// 2D BGRX/BGRA pixel canvas over a caller-owned `&mut [u32]` framebuffer with automatic
/// dirty bounding-box tracking.
pub struct Canvas<'a> {
    width: u32,
    height: u32,
    stride: u32,
    pixels: &'a mut [u32],
    dirty: DirtyStorage<'a>,
}

impl<'a> Canvas<'a> {
    /// Creates a standalone [`Canvas`] with its own internal dirty-rectangle tracker.
    ///
    /// If `pixels` is shorter than `height * stride`, the effective height is clamped so
    /// every pixel access stays safely in bounds.
    pub fn new(width: u32, height: u32, stride: u32, pixels: &'a mut [u32]) -> Self {
        let (eff_w, eff_h, eff_stride) = Self::clamp_dims(width, height, stride, pixels.len());
        Self {
            width: eff_w,
            height: eff_h,
            stride: eff_stride,
            pixels,
            dirty: DirtyStorage::Owned(None),
        }
    }

    /// Creates a [`Canvas`] that accumulates dirty-rectangle updates directly into `dirty`.
    pub fn with_dirty_tracker(
        width: u32,
        height: u32,
        stride: u32,
        pixels: &'a mut [u32],
        dirty: &'a mut Option<DirtyRect>,
    ) -> Self {
        let (eff_w, eff_h, eff_stride) = Self::clamp_dims(width, height, stride, pixels.len());
        Self {
            width: eff_w,
            height: eff_h,
            stride: eff_stride,
            pixels,
            dirty: DirtyStorage::Shared(dirty),
        }
    }

    fn clamp_dims(width: u32, height: u32, stride: u32, buf_len: usize) -> (u32, u32, u32) {
        let eff_stride = if stride < width { width } else { stride };
        if eff_stride == 0 || width == 0 || height == 0 {
            return (0, 0, eff_stride);
        }
        let max_rows = (buf_len / (eff_stride as usize)).min(u32::MAX as usize) as u32;
        let eff_h = height.min(max_rows);
        (width, eff_h, eff_stride)
    }

    /// Framebuffer width in pixels.
    #[inline]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Framebuffer height in pixels.
    #[inline]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Row stride in `u32` pixels.
    #[inline]
    pub const fn stride(&self) -> u32 {
        self.stride
    }

    /// Read-only view of the raw `B8G8R8X8` pixel buffer.
    #[inline]
    pub fn pixels(&self) -> &[u32] {
        self.pixels
    }

    /// Mutable view of the raw `B8G8R8X8` pixel buffer.
    #[inline]
    pub fn pixels_mut(&mut self) -> &mut [u32] {
        self.pixels
    }

    /// Returns the accumulated dirty bounding rectangle, if any pixels were modified.
    #[inline]
    pub fn dirty_rect(&self) -> Option<DirtyRect> {
        self.dirty.get()
    }

    /// Takes and clears the accumulated dirty bounding rectangle.
    #[inline]
    pub fn take_dirty_rect(&mut self) -> Option<DirtyRect> {
        self.dirty.slot_mut().take()
    }

    /// Clears the accumulated dirty bounding rectangle without modifying pixels.
    #[inline]
    pub fn clear_dirty(&mut self) {
        *self.dirty.slot_mut() = None;
    }

    /// Clips `(x, y, w, h)` to the canvas bounds and merges it into the dirty tracker.
    pub fn mark_dirty(&mut self, x: u32, y: u32, w: u32, h: u32) {
        if let Some((cx, cy, cw, ch)) = self.clip_rect(x, y, w, h) {
            self.record_clipped_dirty(cx, cy, cw, ch);
        }
    }

    #[inline]
    fn clip_rect(&self, x: u32, y: u32, w: u32, h: u32) -> Option<(u32, u32, u32, u32)> {
        if x >= self.width || y >= self.height || w == 0 || h == 0 {
            return None;
        }
        let cw = w.min(self.width - x);
        let ch = h.min(self.height - y);
        if cw == 0 || ch == 0 {
            None
        } else {
            Some((x, y, cw, ch))
        }
    }

    #[inline]
    fn record_clipped_dirty(&mut self, x: u32, y: u32, w: u32, h: u32) {
        let Some(rect) = DirtyRect::new(x, y, w, h) else {
            return;
        };
        let slot = self.dirty.slot_mut();
        *slot = Some(match *slot {
            Some(prev) => prev.union(rect),
            None => rect,
        });
    }

    /// Reads the raw `B8G8R8X8` pixel at `(x, y)`, or `None` if out of bounds.
    #[inline]
    pub fn get_pixel(&self, x: u32, y: u32) -> Option<u32> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = (y as usize) * (self.stride as usize) + (x as usize);
        self.pixels.get(idx).copied()
    }

    /// Writes a single pixel at `(x, y)` in `0x00RRGGBB` color (clipped if out of bounds).
    #[inline]
    pub fn put_pixel(&mut self, x: u32, y: u32, rgb: u32) {
        if x >= self.width || y >= self.height {
            return;
        }
        let idx = (y as usize) * (self.stride as usize) + (x as usize);
        self.pixels[idx] = rgb_to_bgrx(rgb);
        self.record_clipped_dirty(x, y, 1, 1);
    }

    /// Fills the entire visible canvas with `rgb` (`0x00RRGGBB`).
    pub fn clear(&mut self, rgb: u32) {
        self.fill_rect(0, 0, self.width, self.height, rgb);
    }

    /// Fills rectangle `(x, y, w, h)` with `rgb` (`0x00RRGGBB`), clipping to canvas bounds.
    pub fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, rgb: u32) {
        let Some((cx, cy, cw, ch)) = self.clip_rect(x, y, w, h) else {
            return;
        };
        let px = rgb_to_bgrx(rgb);
        let stride = self.stride as usize;
        let x0 = cx as usize;
        let x1 = x0 + (cw as usize);
        for row in cy..(cy + ch) {
            let row_start = (row as usize) * stride;
            self.pixels[row_start + x0..row_start + x1].fill(px);
        }
        self.record_clipped_dirty(cx, cy, cw, ch);
    }

    /// Draws a 1-pixel outline around rectangle `(x, y, w, h)` in `rgb` (`0x00RRGGBB`).
    pub fn draw_rect_outline(&mut self, x: u32, y: u32, w: u32, h: u32, rgb: u32) {
        if w == 0 || h == 0 {
            return;
        }
        // Top and bottom edges.
        self.fill_rect(x, y, w, 1, rgb);
        if h > 1 {
            self.fill_rect(x, y.saturating_add(h - 1), w, 1, rgb);
        }
        // Left and right vertical edges (between top and bottom).
        if h > 2 {
            self.fill_rect(x, y.saturating_add(1), 1, h - 2, rgb);
            if w > 1 {
                self.fill_rect(
                    x.saturating_add(w - 1),
                    y.saturating_add(1),
                    1,
                    h - 2,
                    rgb,
                );
            }
        }
    }

    /// Draws an 8×8 ASCII character at `(x, y)` with foreground `fg` and background `bg`.
    pub fn draw_char(&mut self, x: u32, y: u32, ch: char, fg: u32, bg: u32) {
        let Some((cx, cy, cw, ch_h)) =
            self.clip_rect(x, y, FONT_WIDTH as u32, FONT_HEIGHT as u32)
        else {
            return;
        };
        let bitmap = glyph(ch);
        let fg_px = rgb_to_bgrx(fg);
        let bg_px = rgb_to_bgrx(bg);
        let stride = self.stride as usize;

        for row in 0..(ch_h as usize) {
            let bits = bitmap[row];
            let dst_row = ((cy as usize) + row) * stride + (cx as usize);
            for col in 0..(cw as usize) {
                let is_fg = ((bits >> (7 - col)) & 1) != 0;
                self.pixels[dst_row + col] = if is_fg { fg_px } else { bg_px };
            }
        }
        self.record_clipped_dirty(cx, cy, cw, ch_h);
    }

    /// Draws a UTF-8 string starting at `(x, y)` using the 8×8 bitmap font.
    ///
    /// Supports `\n` line breaks (advancing `y` by 10 pixels and resetting `x`) and clips
    /// cleanly at canvas boundaries.
    pub fn draw_str(&mut self, x: u32, y: u32, s: &str, fg: u32, bg: u32) {
        let mut cursor_x = x;
        let mut cursor_y = y;
        let line_step = (FONT_HEIGHT as u32) + 2;

        for ch in s.chars() {
            if ch == '\n' {
                cursor_x = x;
                cursor_y = cursor_y.saturating_add(line_step);
                if cursor_y >= self.height {
                    break;
                }
                continue;
            }
            if ch == '\r' {
                cursor_x = x;
                continue;
            }
            if cursor_x < self.width && cursor_y < self.height {
                self.draw_char(cursor_x, cursor_y, ch, fg, bg);
            }
            cursor_x = cursor_x.saturating_add(FONT_WIDTH as u32);
        }
    }

    /// Draws a Cairn OS display status banner onto the framebuffer.
    pub fn draw_cairn_banner(&mut self, backend_label: &str) {
        const BG_DARK: u32 = 0x0F172A;
        const CARD_BG: u32 = 0x1E293B;
        const BORDER: u32 = 0x38BDF8;
        const ACCENT_A: u32 = 0x0EA5E9;
        const ACCENT_B: u32 = 0x22C55E;
        const ACCENT_C: u32 = 0xF59E0B;
        const ACCENT_D: u32 = 0xA855F7;
        const TEXT_PRIMARY: u32 = 0xF8FAFC;
        const TEXT_MUTED: u32 = 0x94A3B8;

        self.clear(BG_DARK);

        let w = self.width;
        let h = self.height;
        if w < 64 || h < 48 {
            return;
        }

        // Top accent bar.
        self.fill_rect(0, 0, w, 4, ACCENT_A);

        // Centered header panel.
        let margin = 20u32.min(w / 10);
        let card_w = w.saturating_sub(margin * 2);
        let card_h = 96u32.min(h.saturating_sub(32));
        let card_x = margin;
        let card_y = 20u32.min(h.saturating_sub(card_h));

        self.fill_rect(card_x, card_y, card_w, card_h, CARD_BG);
        self.draw_rect_outline(card_x, card_y, card_w, card_h, BORDER);

        // Decorative 4-color cairn stone glyph on the left of the header card.
        let icon_x = card_x + 14;
        let icon_y = card_y + 18;
        if card_w >= 80 && card_h >= 64 {
            self.fill_rect(icon_x + 10, icon_y, 12, 8, ACCENT_A);
            self.fill_rect(icon_x + 6, icon_y + 11, 20, 10, ACCENT_B);
            self.fill_rect(icon_x + 3, icon_y + 24, 26, 11, ACCENT_C);
            self.fill_rect(icon_x, icon_y + 38, 32, 12, ACCENT_D);
        }

        let text_x = card_x + 60;
        let text_y = card_y + 18;
        self.draw_str(
            text_x,
            text_y,
            "CAIRN OS // DISPLAY SUBSYSTEM",
            TEXT_PRIMARY,
            CARD_BG,
        );
        self.draw_str(
            text_x,
            text_y + 16,
            "Service : fb-svc (cairn.fb.v1)",
            TEXT_MUTED,
            CARD_BG,
        );

        // Format backend line using a small stack buffer.
        let mut line = [0u8; 64];
        let prefix = b"Backend : ";
        let mut pos = 0usize;
        let p_len = prefix.len().min(line.len());
        line[..p_len].copy_from_slice(&prefix[..p_len]);
        pos += p_len;
        let b_bytes = backend_label.as_bytes();
        let b_len = b_bytes.len().min(line.len().saturating_sub(pos));
        line[pos..pos + b_len].copy_from_slice(&b_bytes[..b_len]);
        pos += b_len;
        if let Ok(s) = core::str::from_utf8(&line[..pos]) {
            self.draw_str(text_x, text_y + 32, s, ACCENT_B, CARD_BG);
        }

        // Format resolution line: "Mode    : WxH BGRX8888"
        let mut mode_buf = [0u8; 48];
        let mode_len = format_mode_line(&mut mode_buf, w, h);
        if let Ok(s) = core::str::from_utf8(&mode_buf[..mode_len]) {
            self.draw_str(text_x, text_y + 48, s, TEXT_MUTED, CARD_BG);
        }

        // Color calibration strip below the banner card if space allows.
        let strip_y = card_y.saturating_add(card_h).saturating_add(16);
        if strip_y + 14 < h {
            let swatches = [ACCENT_A, ACCENT_B, ACCENT_C, ACCENT_D, 0xEF4444, 0xF8FAFC];
            let sw = 32u32;
            for (i, &color) in swatches.iter().enumerate() {
                let sx = card_x.saturating_add((i as u32) * (sw + 8));
                if sx + sw <= card_x + card_w {
                    self.fill_rect(sx, strip_y, sw, 10, color);
                }
            }
        }
    }
}

fn push_bytes(dst: &mut [u8], pos: &mut usize, src: &[u8]) {
    let n = src.len().min(dst.len().saturating_sub(*pos));
    dst[*pos..*pos + n].copy_from_slice(&src[..n]);
    *pos += n;
}

fn push_u32_dec(dst: &mut [u8], pos: &mut usize, mut val: u32) {
    let mut tmp = [0u8; 10];
    let mut idx = tmp.len();
    loop {
        idx -= 1;
        tmp[idx] = b'0' + (val % 10) as u8;
        val /= 10;
        if val == 0 {
            break;
        }
    }
    push_bytes(dst, pos, &tmp[idx..]);
}

fn format_mode_line(dst: &mut [u8], w: u32, h: u32) -> usize {
    let mut pos = 0usize;
    push_bytes(dst, &mut pos, b"Mode    : ");
    push_u32_dec(dst, &mut pos, w);
    push_bytes(dst, &mut pos, b"x");
    push_u32_dec(dst, &mut pos, h);
    push_bytes(dst, &mut pos, b" BGRX8888");
    pos
}
