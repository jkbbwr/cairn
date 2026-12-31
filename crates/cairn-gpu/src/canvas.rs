//! Software 2D framebuffer canvas with BGRX pixel packing, alpha compositing,
//! rounded rectangles, clipping, 8×8 and 8×16 Unicode bitmap text rendering,
//! mouse cursor sprite rendering, and multi-rectangle dirty tracking.

use crate::font::{
    FONT_HEIGHT, FONT_WIDTH, GLYPH_8X16_H, GLYPH_8X16_W, glyph, glyph_8x16,
};
use crate::proto::VirtioGpuRect;

/// Maximum number of disjoint damage rectangles tracked individually before coalescing.
pub const MAX_DIRTY_RECTS: usize = 8;

/// Width in pixels of the built-in diagonal arrow mouse cursor sprite.
pub const CURSOR_SPRITE_W: u32 = 12;
/// Height in pixels of the built-in diagonal arrow mouse cursor sprite.
pub const CURSOR_SPRITE_H: u32 = 18;

// 12×18 diagonal arrow cursor sprite: 0 = transparent, 1 = dark outline, 2 = white fill.
const CURSOR_SPRITE: [[u8; CURSOR_SPRITE_W as usize]; CURSOR_SPRITE_H as usize] = [
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0],
    [1, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1],
    [1, 2, 2, 2, 1, 2, 2, 1, 0, 0, 0, 0],
    [1, 2, 2, 1, 0, 1, 2, 2, 1, 0, 0, 0],
    [1, 2, 1, 0, 0, 1, 2, 2, 1, 0, 0, 0],
    [1, 1, 0, 0, 0, 0, 1, 2, 2, 1, 0, 0],
    [1, 0, 0, 0, 0, 0, 1, 2, 2, 1, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0],
];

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

/// Bit-exact division-free `(x + 127) / 255` for all `x ∈ 0..=65025` (max `255 * 255`).
#[inline]
const fn div255_round(x: u32) -> u32 {
    let t = x + 128;
    (t + (t >> 8)) >> 8
}

/// Fast division-free integer Porter-Duff "over" blend of `rgb` (`0x00RRGGBB`) with opacity
/// `alpha` over destination `dst` (`B8G8R8X8`), preserving BGRX alpha byte `0xFF`.
///
/// Exact match to `(src * alpha + dst * (255 - alpha) + 127) / 255` with zero integer division.
#[inline]
pub const fn blend_bgrx(dst: u32, rgb: u32, alpha: u8) -> u32 {
    if alpha == 0 {
        return dst;
    }
    if alpha == 255 {
        return rgb_to_bgrx(rgb);
    }
    let a = alpha as u32;
    let inv_a = 255 - a;
    let sr = ((rgb >> 16) & 0xFF) * a;
    let sg = ((rgb >> 8) & 0xFF) * a;
    let sb = (rgb & 0xFF) * a;
    blend_bgrx_premul(dst, sr, sg, sb, inv_a)
}

#[inline]
const fn blend_bgrx_premul(dst: u32, sr_a: u32, sg_a: u32, sb_a: u32, inv_a: u32) -> u32 {
    let r = div255_round(sr_a + ((dst >> 16) & 0xFF) * inv_a);
    let g = div255_round(sg_a + ((dst >> 8) & 0xFF) * inv_a);
    let b = div255_round(sb_a + (dst & 0xFF) * inv_a);
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

/// Simple unsigned integer pixel rectangle (`x, y, w, h`) for UI layout and pointer hit-testing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    /// Creates a new [`Rect`] at `(x, y)` with dimensions `(w, h)`.
    #[inline]
    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    /// Returns `true` if unsigned point `(px, py)` lies inside this non-empty rectangle.
    #[inline]
    pub const fn contains(self, px: u32, py: u32) -> bool {
        self.w > 0
            && self.h > 0
            && px >= self.x
            && py >= self.y
            && px < self.x.saturating_add(self.w)
            && py < self.y.saturating_add(self.h)
    }

    /// Returns `true` if signed point `(px, py)` lies inside this non-empty rectangle.
    #[inline]
    pub const fn contains_i32(self, px: i32, py: i32) -> bool {
        px >= 0 && py >= 0 && self.contains(px as u32, py as u32)
    }
}

/// Bounding rectangle of modified pixels tracked for incremental display flushes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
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

    /// Area in pixels of this rectangle.
    #[inline]
    pub const fn area(self) -> u64 {
        (self.width as u64) * (self.height as u64)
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

    /// Returns `true` iff `self` completely encloses `other`.
    #[inline]
    const fn contains_rect(self, other: Self) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.x.saturating_add(other.width) <= self.x.saturating_add(self.width)
            && other.y.saturating_add(other.height) <= self.y.saturating_add(self.height)
    }

    /// Returns `true` if `self` and `other` overlap or share a flush edge (same span).
    #[inline]
    const fn can_coalesce_with(self, other: Self) -> bool {
        let r0 = self.x.saturating_add(self.width);
        let b0 = self.y.saturating_add(self.height);
        let r1 = other.x.saturating_add(other.width);
        let b1 = other.y.saturating_add(other.height);

        // Strict intersection.
        if self.x < r1 && other.x < r0 && self.y < b1 && other.y < b0 {
            return true;
        }
        // Flush horizontal adjacency (e.g. consecutive characters on a line).
        if (r0 == other.x || r1 == self.x) && self.y == other.y && self.height == other.height {
            return true;
        }
        // Flush vertical adjacency (e.g. consecutive lines of equal width).
        if (b0 == other.y || b1 == self.y) && self.x == other.x && self.width == other.width {
            return true;
        }
        false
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

/// Persistent multi-rectangle dirty tracker shared between a display driver and [`Canvas`].
///
/// Tracks up to [`MAX_DIRTY_RECTS`] disjoint/coalesced damage rectangles alongside their
/// union bounding box so disjoint screen updates (e.g. top status bar + side drawer) only
/// transfer their individual sub-regions rather than the entire screen bounding box.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirtyTracker {
    union: Option<DirtyRect>,
    rects: [Option<DirtyRect>; MAX_DIRTY_RECTS],
    count: usize,
}

impl DirtyTracker {
    /// Creates an empty [`DirtyTracker`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            union: None,
            rects: [None; MAX_DIRTY_RECTS],
            count: 0,
        }
    }

    /// Creates a [`DirtyTracker`] initialized with a single full-frame dirty rectangle.
    #[inline]
    pub fn full(width: u32, height: u32) -> Self {
        let mut tracker = Self::new();
        if let Some(r) = DirtyRect::new(0, 0, width, height) {
            tracker.record(r);
        }
        tracker
    }

    /// Returns the union bounding rectangle of all pending damage, if any.
    #[inline]
    pub const fn union_rect(&self) -> Option<DirtyRect> {
        self.union
    }

    /// Returns the number of disjoint pending damage rectangles.
    #[inline]
    pub const fn rect_count(&self) -> usize {
        if self.count > 0 {
            self.count
        } else if self.union.is_some() {
            1
        } else {
            0
        }
    }

    /// Records a clipped non-empty damage rectangle, coalescing overlapping/adjacent rects.
    pub fn record(&mut self, mut rect: DirtyRect) {
        // Fast containment early-exit: avoids O(N) coalescing when a larger region (e.g. clear())
        // already covers subsequent sub-draws like individual glyphs or banner dots.
        for i in 0..self.count {
            if let Some(existing) = self.rects[i]
                && existing.contains_rect(rect)
            {
                return;
            }
        }
        self.union = Some(match self.union {
            Some(prev) => prev.union(rect),
            None => rect,
        });

        loop {
            let mut merged_any = false;
            let mut i = 0;
            while i < self.count {
                if let Some(existing) = self.rects[i] {
                    if existing.can_coalesce_with(rect) {
                        rect = existing.union(rect);
                        self.count -= 1;
                        self.rects[i] = self.rects[self.count];
                        self.rects[self.count] = None;
                        merged_any = true;
                        continue;
                    }
                }
                i += 1;
            }
            if !merged_any {
                break;
            }
        }

        if self.count < MAX_DIRTY_RECTS {
            self.rects[self.count] = Some(rect);
            self.count += 1;
        } else {
            let mut best_idx = 0usize;
            let mut best_growth = u64::MAX;
            for i in 0..MAX_DIRTY_RECTS {
                if let Some(existing) = self.rects[i] {
                    let growth = existing.union(rect).area().saturating_sub(existing.area());
                    if growth < best_growth {
                        best_growth = growth;
                        best_idx = i;
                    }
                }
            }
            if let Some(existing) = self.rects[best_idx] {
                self.rects[best_idx] = Some(existing.union(rect));
            }
        }
    }

    /// Drains all tracked damage rectangles into `out` and clears the tracker.
    pub fn take_rects(&mut self, out: &mut [DirtyRect; MAX_DIRTY_RECTS]) -> usize {
        if self.count > 0 {
            let n = self.count;
            for i in 0..n {
                if let Some(r) = self.rects[i].take() {
                    out[i] = r;
                }
            }
            self.count = 0;
            self.union = None;
            n
        } else if let Some(u) = self.union.take() {
            out[0] = u;
            1
        } else {
            0
        }
    }

    /// Clears all pending damage rectangles.
    #[inline]
    pub fn clear(&mut self) {
        self.union = None;
        self.rects = [None; MAX_DIRTY_RECTS];
        self.count = 0;
    }
}

enum DirtyStorage<'a> {
    Owned(DirtyTracker),
    SharedUnion(&'a mut Option<DirtyRect>, DirtyTracker),
    SharedTracker(&'a mut DirtyTracker),
}

impl DirtyStorage<'_> {
    #[inline]
    fn union_rect(&self) -> Option<DirtyRect> {
        match self {
            Self::Owned(t) => t.union_rect(),
            Self::SharedUnion(u, _) => **u,
            Self::SharedTracker(t) => t.union_rect(),
        }
    }

    #[inline]
    fn rect_count(&self) -> usize {
        match self {
            Self::Owned(t) => t.rect_count(),
            Self::SharedUnion(u, t) => {
                if t.count > 0 {
                    t.count
                } else if u.is_some() {
                    1
                } else {
                    0
                }
            }
            Self::SharedTracker(t) => t.rect_count(),
        }
    }

    #[inline]
    fn record(&mut self, rect: DirtyRect) {
        match self {
            Self::Owned(t) => t.record(rect),
            Self::SharedUnion(u, t) => {
                **u = Some(match **u {
                    Some(prev) => prev.union(rect),
                    None => rect,
                });
                t.record(rect);
            }
            Self::SharedTracker(t) => t.record(rect),
        }
    }

    #[inline]
    fn take_union(&mut self) -> Option<DirtyRect> {
        match self {
            Self::Owned(t) => {
                let u = t.union_rect();
                t.clear();
                u
            }
            Self::SharedUnion(u, t) => {
                t.clear();
                u.take()
            }
            Self::SharedTracker(t) => {
                let u = t.union_rect();
                t.clear();
                u
            }
        }
    }

    #[inline]
    fn take_rects(&mut self, out: &mut [DirtyRect; MAX_DIRTY_RECTS]) -> usize {
        match self {
            Self::Owned(t) => t.take_rects(out),
            Self::SharedUnion(u, t) => {
                let n = t.take_rects(out);
                if n > 0 {
                    **u = None;
                    n
                } else if let Some(rect) = u.take() {
                    out[0] = rect;
                    1
                } else {
                    0
                }
            }
            Self::SharedTracker(t) => t.take_rects(out),
        }
    }

    #[inline]
    fn clear(&mut self) {
        match self {
            Self::Owned(t) => t.clear(),
            Self::SharedUnion(u, t) => {
                **u = None;
                t.clear();
            }
            Self::SharedTracker(t) => t.clear(),
        }
    }
}

/// 2D BGRX/BGRA pixel canvas over a caller-owned `&mut [u32]` framebuffer with automatic
/// union and multi-rectangle (`MAX_DIRTY_RECTS`) dirty tracking.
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
            dirty: DirtyStorage::Owned(DirtyTracker::new()),
        }
    }

    /// Creates a [`Canvas`] that accumulates union dirty-rectangle updates into `dirty`.
    pub fn with_dirty_tracker(
        width: u32,
        height: u32,
        stride: u32,
        pixels: &'a mut [u32],
        dirty: &'a mut Option<DirtyRect>,
    ) -> Self {
        let (eff_w, eff_h, eff_stride) = Self::clamp_dims(width, height, stride, pixels.len());
        let mut tracker = DirtyTracker::new();
        if let Some(prev) = *dirty {
            tracker.record(prev);
        }
        Self {
            width: eff_w,
            height: eff_h,
            stride: eff_stride,
            pixels,
            dirty: DirtyStorage::SharedUnion(dirty, tracker),
        }
    }

    /// Creates a [`Canvas`] that accumulates multi-rectangle dirty updates directly into `tracker`.
    pub fn with_dirty_list(
        width: u32,
        height: u32,
        stride: u32,
        pixels: &'a mut [u32],
        tracker: &'a mut DirtyTracker,
    ) -> Self {
        let (eff_w, eff_h, eff_stride) = Self::clamp_dims(width, height, stride, pixels.len());
        Self {
            width: eff_w,
            height: eff_h,
            stride: eff_stride,
            pixels,
            dirty: DirtyStorage::SharedTracker(tracker),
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

    /// Returns the accumulated union dirty bounding rectangle, if any pixels were modified.
    #[inline]
    pub fn dirty_rect(&self) -> Option<DirtyRect> {
        self.dirty.union_rect()
    }

    /// Returns the number of tracked disjoint damage rectangles currently queued.
    #[inline]
    pub fn dirty_rect_count(&self) -> usize {
        self.dirty.rect_count()
    }

    /// Takes and clears the accumulated union dirty bounding rectangle (and clears the
    /// multi-rectangle damage list).
    #[inline]
    pub fn take_dirty_rect(&mut self) -> Option<DirtyRect> {
        self.dirty.take_union()
    }

    /// Alias for [`Self::take_dirty_rect`], returning the union bounding
    /// rectangle and clearing all damage state.
    #[inline]
    pub fn take_dirty(&mut self) -> Option<DirtyRect> {
        self.take_dirty_rect()
    }

    /// Drains up to [`MAX_DIRTY_RECTS`] individual damage rectangles into `out`, returning the
    /// count written and clearing all accumulated dirty state.
    pub fn take_dirty_rects(&mut self, out: &mut [DirtyRect; MAX_DIRTY_RECTS]) -> usize {
        self.dirty.take_rects(out)
    }

    /// Clears all accumulated dirty tracking without modifying pixels.
    #[inline]
    pub fn clear_dirty(&mut self) {
        self.dirty.clear();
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

    fn record_clipped_dirty(&mut self, x: u32, y: u32, w: u32, h: u32) {
        if let Some(rect) = DirtyRect::new(x, y, w, h) {
            self.dirty.record(rect);
        }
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

    /// Alpha-blends a single pixel at `(x, y)` in `0x00RRGGBB` color with opacity `alpha`
    /// (`0` = transparent no-op, `255` = opaque overwrite), keeping BGRX alpha byte `0xFF`.
    #[inline]
    pub fn blend_pixel(&mut self, x: u32, y: u32, rgb: u32, alpha: u8) {
        if alpha == 0 || x >= self.width || y >= self.height {
            return;
        }
        let idx = (y as usize) * (self.stride as usize) + (x as usize);
        self.pixels[idx] = blend_bgrx(self.pixels[idx], rgb, alpha);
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

    /// Alpha-blends rectangle `(x, y, w, h)` with `rgb` (`0x00RRGGBB`) and opacity `alpha`,
    /// clipping cleanly to canvas bounds.
    pub fn fill_rect_alpha(&mut self, x: u32, y: u32, w: u32, h: u32, rgb: u32, alpha: u8) {
        if alpha == 0 {
            return;
        }
        if alpha == 255 {
            self.fill_rect(x, y, w, h, rgb);
            return;
        }
        let Some((cx, cy, cw, ch)) = self.clip_rect(x, y, w, h) else {
            return;
        };
        let stride = self.stride as usize;
        let x0 = cx as usize;
        let x1 = x0 + (cw as usize);
        let a = alpha as u32;
        let inv_a = 255 - a;
        let sr_a = ((rgb >> 16) & 0xFF) * a;
        let sg_a = ((rgb >> 8) & 0xFF) * a;
        let sb_a = (rgb & 0xFF) * a;
        for row in cy..(cy + ch) {
            let row_start = (row as usize) * stride;
            for dst in &mut self.pixels[row_start + x0..row_start + x1] {
                *dst = blend_bgrx_premul(*dst, sr_a, sg_a, sb_a, inv_a);
            }
        }
        self.record_clipped_dirty(cx, cy, cw, ch);
    }

    /// Fills a rounded rectangle `(x, y, w, h)` with corner radius `radius` and opaque color
    /// `rgb` (`0x00RRGGBB`), clipped cleanly to canvas bounds.
    pub fn fill_rounded_rect(&mut self, x: u32, y: u32, w: u32, h: u32, radius: u32, rgb: u32) {
        self.fill_rounded_rect_alpha(x, y, w, h, radius, rgb, 255);
    }

    /// Fills a rounded rectangle `(x, y, w, h)` with corner radius `radius`, color `rgb`
    /// (`0x00RRGGBB`), and opacity `alpha`, clipped cleanly to canvas bounds.
    #[allow(clippy::too_many_arguments)]
    pub fn fill_rounded_rect_alpha(
        &mut self,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        radius: u32,
        rgb: u32,
        alpha: u8,
    ) {
        if alpha == 0 || w == 0 || h == 0 {
            return;
        }
        let r = radius.min(w / 2).min(h / 2);
        if r == 0 {
            self.fill_rect_alpha(x, y, w, h, rgb, alpha);
            return;
        }
        let Some((cx, cy, cw, ch)) = self.clip_rect(x, y, w, h) else {
            return;
        };

        let stride = self.stride as usize;
        let opaque_px = rgb_to_bgrx(rgb);
        let a = alpha as u32;
        let inv_a = 255 - a;
        let sr_a = ((rgb >> 16) & 0xFF) * a;
        let sg_a = ((rgb >> 8) & 0xFF) * a;
        let sb_a = (rgb & 0xFF) * a;
        for dy in 0..ch {
            let inset = rounded_row_inset(dy, h, r);
            let span_x0 = x.saturating_add(inset);
            let span_x1 = x.saturating_add(w - inset);
            if span_x0 >= self.width || span_x0 >= span_x1 {
                continue;
            }
            let rx0 = span_x0 as usize;
            let rx1 = span_x1.min(self.width) as usize;
            let row_start = ((cy + dy) as usize) * stride;
            if alpha == 255 {
                self.pixels[row_start + rx0..row_start + rx1].fill(opaque_px);
            } else {
                for dst in &mut self.pixels[row_start + rx0..row_start + rx1] {
                    *dst = blend_bgrx_premul(*dst, sr_a, sg_a, sb_a, inv_a);
                }
            }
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

    /// Draws an 8×16 Unicode character at `(x, y)` with foreground `fg` and optional
    /// opaque background `bg` (`None` renders transparently over existing pixels).
    pub fn draw_char_8x16(&mut self, x: u32, y: u32, ch: char, fg: u32, bg: Option<u32>) {
        let Some((cx, cy, cw, ch_h)) =
            self.clip_rect(x, y, GLYPH_8X16_W as u32, GLYPH_8X16_H as u32)
        else {
            return;
        };
        let bitmap = glyph_8x16(ch);
        let fg_px = rgb_to_bgrx(fg);
        let stride = self.stride as usize;

        match bg {
            Some(bg_rgb) => {
                let bg_px = rgb_to_bgrx(bg_rgb);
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
            None => {
                let mut wrote_any = false;
                for row in 0..(ch_h as usize) {
                    let bits = bitmap[row];
                    if bits == 0 {
                        continue;
                    }
                    let dst_row = ((cy as usize) + row) * stride + (cx as usize);
                    for col in 0..(cw as usize) {
                        if ((bits >> (7 - col)) & 1) != 0 {
                            self.pixels[dst_row + col] = fg_px;
                            wrote_any = true;
                        }
                    }
                }
                if wrote_any {
                    self.record_clipped_dirty(cx, cy, cw, ch_h);
                }
            }
        }
    }

    /// Draws a UTF-8 string starting at `(x, y)` using the 8×16 Unicode font.
    ///
    /// Supports `\n` line breaks (advancing `y` by 16 pixels so box-drawing rows connect
    /// seamlessly) and `\r` carriage returns. Returns the maximum horizontal pixel width
    /// spanned by the rendered text.
    pub fn draw_str_8x16(
        &mut self,
        x: u32,
        y: u32,
        text: &str,
        fg: u32,
        bg: Option<u32>,
    ) -> u32 {
        let mut cursor_x = x;
        let mut cursor_y = y;
        let mut max_w = 0u32;
        let line_step = GLYPH_8X16_H as u32;

        for ch in text.chars() {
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
                self.draw_char_8x16(cursor_x, cursor_y, ch, fg, bg);
            }
            cursor_x = cursor_x.saturating_add(GLYPH_8X16_W as u32);
            let line_w = cursor_x.saturating_sub(x);
            if line_w > max_w {
                max_w = line_w;
            }
        }
        max_w
    }

    /// Draws a UTF-8 string starting at `(x, y)` using the 8×16 Unicode font,
    /// clipping cleanly to `max_px` horizontal pixels.
    pub fn draw_str_8x16_clipped(
        &mut self,
        x: u32,
        y: u32,
        max_px: u32,
        text: &str,
        fg: u32,
        bg: Option<u32>,
    ) -> u32 {
        let max_chars = (max_px / (GLYPH_8X16_W as u32)) as usize;
        if max_chars == 0 || x >= self.width || y >= self.height {
            return 0;
        }
        let fg_px = rgb_to_bgrx(fg);
        let bg_px = bg.map(rgb_to_bgrx);
        let stride = self.stride as usize;
        let ch_h = (GLYPH_8X16_H as u32).min(self.height - y) as usize;
        let mut cx = x;
        for ch in text.chars().take(max_chars) {
            if cx >= self.width {
                break;
            }
            let cw = (GLYPH_8X16_W as u32).min(self.width - cx) as usize;
            let bitmap = glyph_8x16(ch);
            match bg_px {
                Some(bg_word) => {
                    for row in 0..ch_h {
                        let bits = bitmap[row];
                        let dst_row = ((y as usize) + row) * stride + (cx as usize);
                        for col in 0..cw {
                            let is_fg = ((bits >> (7 - col)) & 1) != 0;
                            self.pixels[dst_row + col] = if is_fg { fg_px } else { bg_word };
                        }
                    }
                }
                None => {
                    for row in 0..ch_h {
                        let bits = bitmap[row];
                        if bits == 0 {
                            continue;
                        }
                        let dst_row = ((y as usize) + row) * stride + (cx as usize);
                        for col in 0..cw {
                            if ((bits >> (7 - col)) & 1) != 0 {
                                self.pixels[dst_row + col] = fg_px;
                            }
                        }
                    }
                }
            }
            cx = cx.saturating_add(GLYPH_8X16_W as u32);
        }
        let total_w = cx.saturating_sub(x).min(self.width - x);
        if total_w > 0 && ch_h > 0 {
            self.record_clipped_dirty(x, y, total_w, ch_h as u32);
        }
        cx.saturating_sub(x)
    }

    /// Draws a bold 8×16 UTF-8 string (1px faux-bold emboldening).
    pub fn draw_str_8x16_bold(
        &mut self,
        x: u32,
        y: u32,
        max_px: u32,
        text: &str,
        fg: u32,
        bg: Option<u32>,
    ) -> u32 {
        let w = self.draw_str_8x16_clipped(x, y, max_px, text, fg, bg);
        if max_px > 1 {
            let _ = self.draw_str_8x16_clipped(
                x.saturating_add(1),
                y,
                max_px.saturating_sub(1),
                text,
                fg,
                None,
            );
        }
        w
    }

    /// Draws a UTF-8 string using the 8×16 bitmap font scaled uniformly by integer
    /// `scale` (`scale >= 1`, transparent background). Returns total horizontal pixel width
    /// advanced.
    pub fn draw_scaled_str_8x16(
        &mut self,
        x: u32,
        y: u32,
        text: &str,
        scale: u32,
        fg: u32,
    ) -> u32 {
        let scale = scale.max(1);
        let step = (GLYPH_8X16_W as u32).saturating_mul(scale);
        let mut cx = x;
        for ch in text.chars() {
            if cx >= self.width {
                break;
            }
            let bits = glyph_8x16(ch);
            for (row, &row_bits) in bits.iter().enumerate() {
                if row_bits == 0 {
                    continue;
                }
                let py = y.saturating_add((row as u32).saturating_mul(scale));
                if py >= self.height {
                    break;
                }
                for col in 0..(GLYPH_8X16_W as u32) {
                    if ((row_bits >> (7 - col)) & 1) != 0 {
                        self.fill_rect(
                            cx.saturating_add(col.saturating_mul(scale)),
                            py,
                            scale,
                            scale,
                            fg,
                        );
                    }
                }
            }
            cx = cx.saturating_add(step);
        }
        cx.saturating_sub(x)
    }

    /// Draws a rounded pill badge filling `rect` with background `bg` and centered
    /// 8×16 `text` in `fg` (faux-bold when `bold == true`).
    pub fn draw_pill(&mut self, rect: Rect, bg: u32, fg: u32, text: &str, bold: bool) {
        if rect.w == 0 || rect.h == 0 {
            return;
        }
        self.fill_rounded_rect(rect.x, rect.y, rect.w, rect.h, 5, bg);
        let max_w = rect.w.saturating_sub(4);
        let max_chars = (max_w / (GLYPH_8X16_W as u32)) as usize;
        let char_len = text.chars().count().min(max_chars);
        let tw = (char_len as u32).saturating_mul(GLYPH_8X16_W as u32);
        let tx = rect.x.saturating_add(rect.w.saturating_sub(tw) / 2);
        let ty = rect
            .y
            .saturating_add(rect.h.saturating_sub(GLYPH_8X16_H as u32) / 2);
        if bold {
            self.draw_str_8x16_bold(tx, ty, max_w, text, fg, None);
        } else {
            self.draw_str_8x16_clipped(tx, ty, max_w, text, fg, None);
        }
    }

    /// Draws an outlined rounded pill badge with a 1-pixel `border` around `rect`.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_pill_outlined(
        &mut self,
        rect: Rect,
        bg: u32,
        border: u32,
        fg: u32,
        text: &str,
        bold: bool,
    ) {
        self.draw_pill(rect, bg, fg, text, bold);
        self.draw_rect_outline(rect.x, rect.y, rect.w, rect.h, border);
    }

    /// Draws the 12×18 diagonal arrow mouse cursor sprite with its tip hotspot at
    /// `(x, y)` (white fill with 1-pixel dark outline), clipped cleanly to canvas bounds.
    pub fn draw_cursor_sprite(&mut self, x: u32, y: u32) {
        let Some((cx, cy, cw, ch)) = self.clip_rect(x, y, CURSOR_SPRITE_W, CURSOR_SPRITE_H) else {
            return;
        };
        let outline_px = rgb_to_bgrx(0x000000);
        let fill_px = rgb_to_bgrx(0xFFFFFF);
        let stride = self.stride as usize;

        for row in 0..(ch as usize) {
            let sprite_row = &CURSOR_SPRITE[row];
            let dst_row = ((cy as usize) + row) * stride + (cx as usize);
            for col in 0..(cw as usize) {
                match sprite_row[col] {
                    1 => self.pixels[dst_row + col] = outline_px,
                    2 => self.pixels[dst_row + col] = fill_px,
                    _ => {}
                }
            }
        }
        self.record_clipped_dirty(cx, cy, cw, ch);
    }

    /// Draws a Cairn OS desktop welcome backdrop onto the framebuffer using 8×16 typography.
    pub fn draw_cairn_banner(&mut self, backend_label: &str) {
        const BG_DARK: u32 = 0x0B1120;
        const BG_GRID: u32 = 0x111A2E;
        const CARD_BG: u32 = 0x131D33;
        const CARD_INNER: u32 = 0x0F172A;
        const BORDER: u32 = 0x24344D;
        const ACCENT_A: u32 = 0x38BDF8;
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

        // Subtle architectural dot grid across the desktop wallpaper.
        let mut gy = 56u32;
        while gy + 8 < h {
            let mut gx = 24u32;
            while gx + 8 < w {
                self.fill_rect(gx, gy, 2, 2, BG_GRID);
                gx += 32;
            }
            gy += 32;
        }

        // Centered modern welcome card.
        let card_w = 480u32.min(w.saturating_sub(32));
        let card_h = 196u32.min(h.saturating_sub(72));
        let card_x = (w.saturating_sub(card_w)) / 2;
        let card_y = 36u32 + (h.saturating_sub(36).saturating_sub(card_h)) / 2;

        // Soft drop shadow + rounded card body + subtle border.
        if card_x + 4 < w && card_y + 4 < h {
            self.fill_rounded_rect(card_x + 4, card_y + 4, card_w, card_h, 10, 0x060A14);
        }
        self.fill_rounded_rect(card_x, card_y, card_w, card_h, 10, CARD_BG);
        self.draw_rect_outline(card_x, card_y, card_w, card_h, BORDER);
        self.fill_rect(card_x + 12, card_y, card_w.saturating_sub(24), 2, ACCENT_A);

        // Balanced 4-stone Cairn emblem on the left.
        let icon_x = card_x + 24;
        let icon_y = card_y + 34;
        if card_w >= 160 && card_h >= 120 {
            self.fill_rounded_rect(icon_x + 14, icon_y, 16, 12, 4, ACCENT_A);
            self.fill_rounded_rect(icon_x + 8, icon_y + 16, 28, 14, 5, ACCENT_B);
            self.fill_rounded_rect(icon_x + 4, icon_y + 34, 36, 16, 6, ACCENT_C);
            self.fill_rounded_rect(icon_x, icon_y + 54, 44, 18, 6, ACCENT_D);
        }

        let text_x = card_x + 88;
        let text_w = card_w.saturating_sub(104);
        let text_y = card_y + 24;
        self.draw_str_8x16_bold(text_x, text_y, text_w, "CAIRN OS DESKTOP", TEXT_PRIMARY, None);
        self.draw_str_8x16_clipped(
            text_x,
            text_y + 24,
            text_w,
            "Capability-native microkernel compositor",
            TEXT_MUTED,
            None,
        );

        // Backend + Mode pill well
        if card_h >= 130 {
            let well_y = text_y + 52;
            let well_h = 46u32.min(card_y + card_h - well_y - 12);
            self.fill_rounded_rect(text_x, well_y, text_w, well_h, 6, CARD_INNER);

            let mut line = [0u8; 64];
            let prefix = b"Display : ";
            let mut pos = 0usize;
            let p_len = prefix.len().min(line.len());
            line[..p_len].copy_from_slice(&prefix[..p_len]);
            pos += p_len;
            let b_bytes = backend_label.as_bytes();
            let b_len = b_bytes.len().min(line.len().saturating_sub(pos));
            line[pos..pos + b_len].copy_from_slice(&b_bytes[..b_len]);
            pos += b_len;
            if let Ok(s) = core::str::from_utf8(&line[..pos]) {
                self.draw_str_8x16_clipped(text_x + 10, well_y + 5, text_w.saturating_sub(16), s, ACCENT_B, None);
            }

            let mut mode_buf = [0u8; 48];
            let mode_len = format_mode_line(&mut mode_buf, w, h);
            if let Ok(s) = core::str::from_utf8(&mode_buf[..mode_len]) {
                self.draw_str_8x16_clipped(text_x + 10, well_y + 24, text_w.saturating_sub(16), s, TEXT_MUTED, None);
            }
        }

        // Bottom quick-hint strip inside the welcome card
        if card_h >= 176 {
            let hint_y = card_y + card_h - 32;
            self.draw_str_8x16_clipped(
                card_x + 24,
                hint_y,
                card_w.saturating_sub(48),
                "Click [CAIRN] or press Alt+Space to open Apps",
                ACCENT_A,
                None,
            );
        }
    }
}

/// Computes the horizontal corner inset (in pixels) for row `dy` of a rounded rectangle
/// of height `h` and corner radius `r`, using exact integer pixel-center circle testing.
#[inline]
fn rounded_row_inset(dy: u32, h: u32, r: u32) -> u32 {
    if r == 0 {
        return 0;
    }
    let dist_edge = if dy < r {
        dy
    } else if dy >= h - r {
        h - 1 - dy
    } else {
        return 0;
    };
    if r == 1 {
        return if dist_edge == 0 { 1 } else { 0 };
    }
    let y_off = 2 * (r - dist_edge) - 1;
    let r2 = 4 * (r as u64) * (r as u64);
    let y2 = (y_off as u64) * (y_off as u64);
    let mut inset = 0u32;
    while inset < r {
        let x_off = 2 * (r - inset) - 1;
        if (x_off as u64) * (x_off as u64) + y2 <= r2 {
            break;
        }
        inset += 1;
    }
    inset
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn rect_hit_testing_handles_bounds_and_empty_rects() {
        let r = Rect::new(10, 20, 40, 24);
        assert!(r.contains(10, 20));
        assert!(r.contains(49, 43));
        assert!(!r.contains(9, 20));
        assert!(!r.contains(50, 20));
        assert!(!r.contains(10, 44));
        assert!(r.contains_i32(15, 25));
        assert!(!r.contains_i32(-1, 25));

        let empty = Rect::new(10, 20, 0, 24);
        assert!(!empty.contains(10, 20));
    }

    #[test]
    fn draw_pill_and_scaled_str_8x16_render_and_track_dirty() {
        let mut pixels = vec![0u32; 160 * 80];
        let mut canvas = Canvas::new(160, 80, 160, &mut pixels);
        canvas.clear(0x000B_1120);
        canvas.clear_dirty();

        let pill = Rect::new(12, 10, 72, 26);
        canvas.draw_pill(pill, 0x001A_2742, 0x00F8_FAFC, "PLAY", true);
        let dirty = canvas.take_dirty_rect().expect("pill marks dirty");
        assert_eq!(dirty, DirtyRect::new(12, 10, 72, 26).unwrap());
        // Center of pill contains either bg or fg pixel (not root clear color).
        let center_px = canvas.get_pixel(48, 23).unwrap();
        assert_ne!(center_px, rgb_to_bgrx(0x000B_1120));

        let adv = canvas.draw_scaled_str_8x16(8, 44, "12:34", 2, 0x0038_BDF8);
        assert_eq!(adv, 5 * 8 * 2);
        assert!(canvas.dirty_rect().is_some());
    }
}
