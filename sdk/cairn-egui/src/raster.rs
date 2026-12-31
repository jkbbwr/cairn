//! Pure-Rust CPU software rasterizer for `egui` meshes and font/image textures
//! targeting Cairn OS BGRX8888 (`0x00RRGGBB`) pixel buffers.

use std::collections::HashMap;

use egui::epaint::{Color32, ImageData, Mesh, Primitive, TextureId, Vertex};
use egui::{ClippedPrimitive, Rect, TexturesDelta};

struct Texture {
    width: usize,
    height: usize,
    /// Premultiplied sRGBA pixels (`Color32`).
    pixels: Vec<Color32>,
}

impl Texture {
    #[inline]
    fn sample(&self, u: f32, v: f32) -> Color32 {
        if self.width == 0 || self.height == 0 {
            return Color32::WHITE;
        }
        let fx = (u * self.width as f32 - 0.5).clamp(0.0, (self.width - 1) as f32);
        let fy = (v * self.height as f32 - 0.5).clamp(0.0, (self.height - 1) as f32);
        let x0 = fx as usize;
        let y0 = fy as usize;
        let x1 = (x0 + 1).min(self.width - 1);
        let y1 = (y0 + 1).min(self.height - 1);
        let tx = fx - x0 as f32;
        let ty = fy - y0 as f32;

        if tx < 1e-3 && ty < 1e-3 {
            return self.pixels[y0 * self.width + x0];
        }

        let c00 = self.pixels[y0 * self.width + x0];
        let c10 = self.pixels[y0 * self.width + x1];
        let c01 = self.pixels[y1 * self.width + x0];
        let c11 = self.pixels[y1 * self.width + x1];

        let w00 = (1.0 - tx) * (1.0 - ty);
        let w10 = tx * (1.0 - ty);
        let w01 = (1.0 - tx) * ty;
        let w11 = tx * ty;

        let r = (c00.r() as f32 * w00 + c10.r() as f32 * w10 + c01.r() as f32 * w01 + c11.r() as f32 * w11) as u8;
        let g = (c00.g() as f32 * w00 + c10.g() as f32 * w10 + c01.g() as f32 * w01 + c11.g() as f32 * w11) as u8;
        let b = (c00.b() as f32 * w00 + c10.b() as f32 * w10 + c01.b() as f32 * w01 + c11.b() as f32 * w11) as u8;
        let a = (c00.a() as f32 * w00 + c10.a() as f32 * w10 + c01.a() as f32 * w01 + c11.a() as f32 * w11) as u8;
        Color32::from_rgba_premultiplied(r, g, b, a)
    }

    #[inline]
    fn sample_nearest(&self, u: f32, v: f32) -> Color32 {
        if self.width == 0 || self.height == 0 {
            return Color32::WHITE;
        }
        let x = ((u * self.width as f32) as isize).clamp(0, (self.width - 1) as isize) as usize;
        let y = ((v * self.height as f32) as isize).clamp(0, (self.height - 1) as isize) as usize;
        self.pixels[y * self.width + x]
    }
}

/// Software rasterizer owning uploaded `egui` font/user textures.
pub struct SoftwareRasterizer {
    textures: HashMap<TextureId, Texture>,
}

impl Default for SoftwareRasterizer {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftwareRasterizer {
    pub fn new() -> Self {
        Self {
            textures: HashMap::new(),
        }
    }

    /// Applies `egui::TexturesDelta` uploads and frees.
    pub fn apply_textures_delta(&mut self, delta: &TexturesDelta) {
        for (id, image_delta) in &delta.set {
            let (w, h, src_pixels) = decode_image_data(&image_delta.image);
            if let Some([px, py]) = image_delta.pos {
                if let Some(tex) = self.textures.get_mut(id) {
                    for row in 0..h {
                        let dy = py + row;
                        if dy >= tex.height {
                            break;
                        }
                        let dst_off = dy * tex.width + px;
                        let copy_w = w.min(tex.width.saturating_sub(px));
                        tex.pixels[dst_off..dst_off + copy_w]
                            .copy_from_slice(&src_pixels[row * w..row * w + copy_w]);
                    }
                }
            } else {
                self.textures.insert(
                    *id,
                    Texture {
                        width: w,
                        height: h,
                        pixels: src_pixels,
                    },
                );
            }
        }
        for id in &delta.free {
            self.textures.remove(id);
        }
    }

    /// Clears `pixels` to `bg_bgrx` and rasterizes all `primitives` into `pixels`.
    pub fn paint(
        &self,
        pixels: &mut [u32],
        width: usize,
        height: usize,
        stride: usize,
        bg_bgrx: u32,
        primitives: &[ClippedPrimitive],
    ) {
        if width == 0 || height == 0 || stride < width {
            return;
        }
        for y in 0..height {
            let row_start = y * stride;
            pixels[row_start..row_start + width].fill(bg_bgrx);
        }

        for ClippedPrimitive {
            clip_rect,
            primitive,
        } in primitives
        {
            if let Primitive::Mesh(mesh) = primitive {
                self.paint_mesh(pixels, width, height, stride, *clip_rect, mesh);
            }
        }
    }

    fn paint_mesh(
        &self,
        pixels: &mut [u32],
        width: usize,
        height: usize,
        stride: usize,
        clip_rect: Rect,
        mesh: &Mesh,
    ) {
        let clip_x0 = (clip_rect.min.x.floor() as isize).clamp(0, width as isize) as usize;
        let clip_y0 = (clip_rect.min.y.floor() as isize).clamp(0, height as isize) as usize;
        let clip_x1 = (clip_rect.max.x.ceil() as isize).clamp(0, width as isize) as usize;
        let clip_y1 = (clip_rect.max.y.ceil() as isize).clamp(0, height as isize) as usize;
        if clip_x0 >= clip_x1 || clip_y0 >= clip_y1 {
            return;
        }

        let tex = self.textures.get(&mesh.texture_id);
        let indices = &mesh.indices;
        let verts = &mesh.vertices;
        let mut i = 0;

        while i + 2 < indices.len() {
            // Fast path: axis-aligned quad emitted as two adjacent triangles (6 indices)
            // with uniform vertex color (covers almost all panels, buttons, borders & glyphs).
            if i + 5 < indices.len()
                && let Some(quad) = detect_uniform_quad(verts, &indices[i..i + 6])
            {
                raster_quad(
                    pixels,
                    stride,
                    clip_x0,
                    clip_y0,
                    clip_x1,
                    clip_y1,
                    quad,
                    tex,
                );
                i += 6;
                continue;
            }

            let v0 = verts[indices[i] as usize];
            let v1 = verts[indices[i + 1] as usize];
            let v2 = verts[indices[i + 2] as usize];
            raster_triangle(
                pixels,
                stride,
                clip_x0,
                clip_y0,
                clip_x1,
                clip_y1,
                v0,
                v1,
                v2,
                tex,
            );
            i += 3;
        }
    }
}

fn decode_image_data(img: &ImageData) -> (usize, usize, Vec<Color32>) {
    match img {
        ImageData::Color(c) => (c.size[0], c.size[1], c.pixels.clone()),
        ImageData::Font(f) => {
            let pixels = f.srgba_pixels(None).collect();
            (f.size[0], f.size[1], pixels)
        }
    }
}

#[derive(Clone, Copy)]
struct UniformQuad {
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    u0: f32,
    v0: f32,
    u1: f32,
    v1: f32,
    color: Color32,
    textured: bool,
}

fn detect_uniform_quad(verts: &[Vertex], idx: &[u32]) -> Option<UniformQuad> {
    let a = verts[idx[0] as usize];
    let b = verts[idx[1] as usize];
    let c = verts[idx[2] as usize];
    let d = verts[idx[3] as usize];
    let e = verts[idx[4] as usize];
    let f = verts[idx[5] as usize];

    let col = a.color;
    if b.color != col || c.color != col || d.color != col || e.color != col || f.color != col {
        return None;
    }

    let pts = [a, b, c, d, e, f];
    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for p in pts {
        min_x = min_x.min(p.pos.x);
        max_x = max_x.max(p.pos.x);
        min_y = min_y.min(p.pos.y);
        max_y = max_y.max(p.pos.y);
    }
    if max_x <= min_x || max_y <= min_y {
        return None;
    }

    // Verify all 6 vertices lie strictly on the 4 rectangle corners.
    const EPS: f32 = 1e-3;
    let mut tl: Option<Vertex> = None;
    let mut br: Option<Vertex> = None;
    for p in pts {
        let on_l = (p.pos.x - min_x).abs() < EPS;
        let on_r = (p.pos.x - max_x).abs() < EPS;
        let on_t = (p.pos.y - min_y).abs() < EPS;
        let on_b = (p.pos.y - max_y).abs() < EPS;
        if !(on_l || on_r) || !(on_t || on_b) {
            return None;
        }
        if on_l && on_t {
            tl = Some(p);
        }
        if on_r && on_b {
            br = Some(p);
        }
    }
    let (tl, br) = (tl?, br?);
    let textured = (tl.uv.x - br.uv.x).abs() > 1e-6 || (tl.uv.y - br.uv.y).abs() > 1e-6;
    Some(UniformQuad {
        x0: min_x,
        y0: min_y,
        x1: max_x,
        y1: max_y,
        u0: tl.uv.x,
        v0: tl.uv.y,
        u1: br.uv.x,
        v1: br.uv.y,
        color: col,
        textured,
    })
}

#[allow(clippy::too_many_arguments)]
fn raster_quad(
    pixels: &mut [u32],
    stride: usize,
    clip_x0: usize,
    clip_y0: usize,
    clip_x1: usize,
    clip_y1: usize,
    q: UniformQuad,
    tex: Option<&Texture>,
) {
    let x0 = (q.x0.floor() as isize).max(clip_x0 as isize).min(clip_x1 as isize) as usize;
    let y0 = (q.y0.floor() as isize).max(clip_y0 as isize).min(clip_y1 as isize) as usize;
    let x1 = (q.x1.ceil() as isize).max(clip_x0 as isize).min(clip_x1 as isize) as usize;
    let y1 = (q.y1.ceil() as isize).max(clip_y0 as isize).min(clip_y1 as isize) as usize;
    if x0 >= x1 || y0 >= y1 {
        return;
    }

    if !q.textured {
        let col = match tex {
            Some(t) => mul_color(q.color, t.sample_nearest(q.u0, q.v0)),
            None => q.color,
        };
        if col.a() == 0 {
            return;
        }
        if col.a() == 255 {
            let bgrx = color_to_bgrx(col);
            for y in y0..y1 {
                let row = y * stride;
                pixels[row + x0..row + x1].fill(bgrx);
            }
        } else {
            for y in y0..y1 {
                let row = y * stride;
                for x in x0..x1 {
                    pixels[row + x] = blend_premul_bgrx(pixels[row + x], col);
                }
            }
        }
        return;
    }

    let Some(t) = tex else {
        return;
    };
    let inv_w = 1.0 / (q.x1 - q.x0);
    let inv_h = 1.0 / (q.y1 - q.y0);
    let du = q.u1 - q.u0;
    let dv = q.v1 - q.v0;

    for y in y0..y1 {
        let ty = ((y as f32 + 0.5) - q.y0) * inv_h;
        let v = q.v0 + dv * ty;
        let row = y * stride;
        for x in x0..x1 {
            let tx = ((x as f32 + 0.5) - q.x0) * inv_w;
            let u = q.u0 + du * tx;
            let tc = t.sample(u, v);
            let col = mul_color(q.color, tc);
            if col.a() != 0 {
                pixels[row + x] = blend_premul_bgrx(pixels[row + x], col);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn raster_triangle(
    pixels: &mut [u32],
    stride: usize,
    clip_x0: usize,
    clip_y0: usize,
    clip_x1: usize,
    clip_y1: usize,
    v0: Vertex,
    v1: Vertex,
    v2: Vertex,
    tex: Option<&Texture>,
) {
    let min_x = v0.pos.x.min(v1.pos.x).min(v2.pos.x);
    let max_x = v0.pos.x.max(v1.pos.x).max(v2.pos.x);
    let min_y = v0.pos.y.min(v1.pos.y).min(v2.pos.y);
    let max_y = v0.pos.y.max(v1.pos.y).max(v2.pos.y);

    let x0 = (min_x.floor() as isize).max(clip_x0 as isize).min(clip_x1 as isize) as usize;
    let y0 = (min_y.floor() as isize).max(clip_y0 as isize).min(clip_y1 as isize) as usize;
    let x1 = (max_x.ceil() as isize).max(clip_x0 as isize).min(clip_x1 as isize) as usize;
    let y1 = (max_y.ceil() as isize).max(clip_y0 as isize).min(clip_y1 as isize) as usize;
    if x0 >= x1 || y0 >= y1 {
        return;
    }

    let area = edge(v0.pos.x, v0.pos.y, v1.pos.x, v1.pos.y, v2.pos.x, v2.pos.y);
    if area.abs() < 1e-5 {
        return;
    }
    let inv_area = 1.0 / area;

    let uniform_col = v0.color == v1.color && v1.color == v2.color;
    let uniform_uv = (v0.uv.x - v1.uv.x).abs() < 1e-6
        && (v1.uv.x - v2.uv.x).abs() < 1e-6
        && (v0.uv.y - v1.uv.y).abs() < 1e-6
        && (v1.uv.y - v2.uv.y).abs() < 1e-6;
    let flat_color = if uniform_col && uniform_uv {
        Some(match tex {
            Some(t) => mul_color(v0.color, t.sample_nearest(v0.uv.x, v0.uv.y)),
            None => v0.color,
        })
    } else {
        None
    };

    for y in y0..y1 {
        let py = y as f32 + 0.5;
        let row = y * stride;
        for x in x0..x1 {
            let px = x as f32 + 0.5;
            let w0 = edge(v1.pos.x, v1.pos.y, v2.pos.x, v2.pos.y, px, py) * inv_area;
            let w1 = edge(v2.pos.x, v2.pos.y, v0.pos.x, v0.pos.y, px, py) * inv_area;
            let w2 = 1.0 - w0 - w1;
            if w0 < -1e-4 || w1 < -1e-4 || w2 < -1e-4 {
                continue;
            }

            let col = if let Some(fc) = flat_color {
                fc
            } else {
                let vc = if uniform_col {
                    v0.color
                } else {
                    Color32::from_rgba_premultiplied(
                        (v0.color.r() as f32 * w0 + v1.color.r() as f32 * w1 + v2.color.r() as f32 * w2) as u8,
                        (v0.color.g() as f32 * w0 + v1.color.g() as f32 * w1 + v2.color.g() as f32 * w2) as u8,
                        (v0.color.b() as f32 * w0 + v1.color.b() as f32 * w1 + v2.color.b() as f32 * w2) as u8,
                        (v0.color.a() as f32 * w0 + v1.color.a() as f32 * w1 + v2.color.a() as f32 * w2) as u8,
                    )
                };
                match tex {
                    Some(t) => {
                        let u = v0.uv.x * w0 + v1.uv.x * w1 + v2.uv.x * w2;
                        let v = v0.uv.y * w0 + v1.uv.y * w1 + v2.uv.y * w2;
                        mul_color(vc, t.sample(u, v))
                    }
                    None => vc,
                }
            };

            if col.a() != 0 {
                pixels[row + x] = blend_premul_bgrx(pixels[row + x], col);
            }
        }
    }
}

#[inline(always)]
fn edge(ax: f32, ay: f32, bx: f32, by: f32, px: f32, py: f32) -> f32 {
    (px - ax) * (by - ay) - (py - ay) * (bx - ax)
}

#[inline(always)]
fn mul_color(a: Color32, b: Color32) -> Color32 {
    if b == Color32::WHITE {
        return a;
    }
    if a == Color32::WHITE {
        return b;
    }
    Color32::from_rgba_premultiplied(
        ((a.r() as u32 * b.r() as u32 + 127) / 255) as u8,
        ((a.g() as u32 * b.g() as u32 + 127) / 255) as u8,
        ((a.b() as u32 * b.b() as u32 + 127) / 255) as u8,
        ((a.a() as u32 * b.a() as u32 + 127) / 255) as u8,
    )
}

#[inline(always)]
const fn color_to_bgrx(c: Color32) -> u32 {
    ((c.r() as u32) << 16) | ((c.g() as u32) << 8) | (c.b() as u32)
}

#[inline(always)]
fn blend_premul_bgrx(dst: u32, src: Color32) -> u32 {
    let sa = src.a() as u32;
    if sa == 255 {
        return color_to_bgrx(src);
    }
    let inv_a = 255 - sa;
    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;

    let out_r = (src.r() as u32 + (dr * inv_a + 127) / 255).min(255);
    let out_g = (src.g() as u32 + (dg * inv_a + 127) / 255).min(255);
    let out_b = (src.b() as u32 + (db * inv_a + 127) / 255).min(255);
    (out_r << 16) | (out_g << 8) | out_b
}

/// Computes the tightest changed bounding box `(dx, dy, dw, dh)` between `prev`
/// and `cur` for a tightly-packed `width x height` BGRX8888 surface.
///
/// - Uses slice equality (`prev_row == cur_row`) per row first so LLVM/NEON
///   skips unchanged scanlines at `memcmp` speed.
/// - Returns `None` when zero pixels differ (or when `width == 0 || height == 0`).
/// - Returns `Some((0, 0, width, height))` when `prev.len() != width * height`
///   (e.g. first frame or after a window resize).
pub fn diff_dirty_rect(
    prev: &[u32],
    cur: &[u32],
    width: u32,
    height: u32,
) -> Option<(u32, u32, u32, u32)> {
    if width == 0 || height == 0 {
        return None;
    }
    let w = width as usize;
    let h = height as usize;
    let expected = w.checked_mul(h)?;
    if cur.len() < expected {
        return None;
    }
    if prev.len() != expected {
        return Some((0, 0, width, height));
    }

    let mut min_y = usize::MAX;
    let mut max_y = 0usize;
    let mut min_x = w;
    let mut max_x_excl = 0usize;

    for y in 0..h {
        let row_start = y * w;
        let prev_row = &prev[row_start..row_start + w];
        let cur_row = &cur[row_start..row_start + w];
        if prev_row == cur_row {
            continue;
        }
        if min_y == usize::MAX {
            min_y = y;
        }
        max_y = y;
        update_row_x_bounds(prev_row, cur_row, &mut min_x, &mut max_x_excl);
    }

    if min_y == usize::MAX {
        return None;
    }
    Some((
        min_x as u32,
        min_y as u32,
        (max_x_excl - min_x) as u32,
        (max_y - min_y + 1) as u32,
    ))
}

#[inline]
fn update_row_x_bounds(prev_row: &[u32], cur_row: &[u32], min_x: &mut usize, max_x_excl: &mut usize) {
    let w = prev_row.len();
    if *min_x > 0
        && let Some(first_diff) = prev_row[..*min_x]
            .iter()
            .zip(&cur_row[..*min_x])
            .position(|(a, b)| a != b)
    {
        *min_x = first_diff;
    }
    if *max_x_excl < w
        && let Some(rel_last) = prev_row[*max_x_excl..w]
            .iter()
            .zip(&cur_row[*max_x_excl..w])
            .rposition(|(a, b)| a != b)
    {
        *max_x_excl += rel_last + 1;
    }
}

/// Shadow-buffer tracker that diffs each newly rendered frame against the last
/// presented frame, copies only changed scanlines into the shadow buffer, and
/// emits the tightest `(dx, dy, dw, dh)` dirty rectangle for `cairn_fb_present`.
#[derive(Default)]
pub struct DirtyTracker {
    prev_pixels: Vec<u32>,
    width: u32,
    height: u32,
}

impl DirtyTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Invalidates the shadow buffer (e.g. on window resize) so the next
    /// rendered frame always presents the full surface cleanly.
    pub fn invalidate(&mut self) {
        self.prev_pixels.clear();
        self.width = 0;
        self.height = 0;
    }

    /// Current tracked surface dimensions `(width, height)`.
    #[inline]
    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Compares `cur` (`width x height` with row stride `stride >= width`)
    /// against the previous frame, updates ONLY changed rows in the shadow
    /// buffer, and returns the tight dirty rectangle `Some((dx, dy, dw, dh))`,
    /// or `None` if zero pixels changed.
    pub fn diff_and_sync(
        &mut self,
        cur: &[u32],
        width: u32,
        height: u32,
        stride: u32,
    ) -> Option<(u32, u32, u32, u32)> {
        if width == 0 || height == 0 || stride < width {
            return None;
        }
        let w = width as usize;
        let h = height as usize;
        let s = stride as usize;
        let expected = w.checked_mul(h)?;
        let required_cur = (h - 1).checked_mul(s)?.checked_add(w)?;
        if cur.len() < required_cur {
            return None;
        }

        // First frame, invalidated tracker, or dimension change (including swapped WxH).
        if self.width != width || self.height != height || self.prev_pixels.len() != expected {
            self.prev_pixels.resize(expected, 0);
            if s == w {
                self.prev_pixels.copy_from_slice(&cur[..expected]);
            } else {
                for y in 0..h {
                    let src = &cur[y * s..y * s + w];
                    let dst = &mut self.prev_pixels[y * w..(y + 1) * w];
                    dst.copy_from_slice(src);
                }
            }
            self.width = width;
            self.height = height;
            return Some((0, 0, width, height));
        }

        let mut min_y = usize::MAX;
        let mut max_y = 0usize;
        let mut min_x = w;
        let mut max_x_excl = 0usize;

        for y in 0..h {
            let prev_row = &mut self.prev_pixels[y * w..(y + 1) * w];
            let cur_row = &cur[y * s..y * s + w];
            if prev_row == cur_row {
                continue;
            }
            if min_y == usize::MAX {
                min_y = y;
            }
            max_y = y;
            update_row_x_bounds(prev_row, cur_row, &mut min_x, &mut max_x_excl);
            // Copy only changed rows into the shadow buffer while hot in L1 cache.
            prev_row.copy_from_slice(cur_row);
        }

        if min_y == usize::MAX {
            return None;
        }
        Some((
            min_x as u32,
            min_y as u32,
            (max_x_excl - min_x) as u32,
            (max_y - min_y + 1) as u32,
        ))
    }
}
