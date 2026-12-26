//! Tiled Capability Compositor engine for `fb-svc`.
//!
//! Manages up to [`MAX_SURFACES`] (`8`) tiled client windows with:
//! - Unspoofable [`TrustTier`]-colored window borders and badges drawn strictly outside
//!   client-writable pixel bounds.
//! - Top system status bar with trusted-path `[SAK ADMIN]` indicator toggled by `Ctrl+]`.
//! - Zero-copy read-only `MemoryObject` dirty-rectangle blitting directly into the display
//!   [`Canvas`].
//! - Focus-gated keyboard & pointer routing (`Alt+Tab`, click-to-focus, `SET_FOCUS`).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::slice;

use cairn_abi::{CapId, Sqe, TrustTier, cap_rights, errno, opcode};
use cairn_gpu::Canvas;
use cairn_input::{InputEvent, KEY_TAB, VIRTIO_INPUT_ABS_MAX};
use cairn_rt::SystemRing;
use cairn_svc::fb::{FB_INPUT_EVENT_SIZE, FbInputEvent, encode_fb_input_events};

/// Maximum number of concurrent tiled surfaces managed by the compositor.
pub const MAX_SURFACES: usize = 8;

/// Maximum queued input events per surface before oldest events are dropped.
pub const MAX_INPUT_QUEUE: usize = 128;

/// Base CSpace slot index reserved by `fb-svc` for claimed client `MemoryObject` caps.
pub const SURFACE_CAP_SLOT_BASE: u32 = 64;

/// Height in pixels of the unspoofable top system bar.
pub const TOP_BAR_HEIGHT: u32 = 22;

/// Height in pixels of each tiled window's title bar.
pub const TITLE_BAR_HEIGHT: u32 = 18;

/// Width in pixels of each tiled window's TrustTier frame border.
pub const BORDER_THICKNESS: u32 = 3;

/// Gap in pixels between tiled windows and workspace edges.
pub const WINDOW_GAP: u32 = 4;

// Unspoofable TrustTier border palette (`0x00RRGGBB`).
pub const COLOR_BORDER_SYSTEM: u32 = 0x00D9_534F; // Amber/Red = System / Kernel
pub const COLOR_BORDER_USER: u32 = 0x003B_82F6; // Crisp Blue = User
pub const COLOR_BORDER_UNTRUSTED: u32 = 0x00F5_9E0B; // Orange/Slate = Untrusted / L2

// Desktop & chrome palette.
const COLOR_DESKTOP_BG: u32 = 0x000F_172A;
const COLOR_SURFACE_EMPTY: u32 = 0x000B_1120;
const COLOR_TOPBAR_BG: u32 = 0x0011_1827;
const COLOR_TOPBAR_SAK_BG: u32 = 0x007F_1D1D;
const COLOR_TOPBAR_SAK_PILL: u32 = 0x00DC_2626;
const COLOR_TOPBAR_ACCENT: u32 = 0x0038_BDF8;
const COLOR_TITLE_FOCUSED_BG: u32 = 0x001E_293B;
const COLOR_TITLE_UNFOCUSED_BG: u32 = 0x000F_172A;
const COLOR_TEXT_PRIMARY: u32 = 0x00F8_FAFC;
const COLOR_TEXT_MUTED: u32 = 0x0094_A3B8;

/// Returns the unspoofable border color and badge text for `tier`.
#[inline]
pub const fn trust_chrome(tier: TrustTier) -> (u32, &'static str) {
    match tier {
        TrustTier::Kernel | TrustTier::System => (COLOR_BORDER_SYSTEM, "[SYSTEM]"),
        TrustTier::User => (COLOR_BORDER_USER, "[USER]"),
        TrustTier::Untrusted => (COLOR_BORDER_UNTRUSTED, "[UNTRUSTED / L2]"),
    }
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

/// Single tiled compositor window backed by an optional zero-copy read-only `MemoryObject`.
pub struct SurfaceEntry {
    pub id: u32,
    pub title: String,
    pub trust_tier: TrustTier,
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub content_x: u32,
    pub content_y: u32,
    pub content_w: u32,
    pub content_h: u32,
    pub buf_w: u32,
    pub buf_h: u32,
    pub cap_pool_idx: Option<usize>,
    pub mem_cap: CapId,
    pub mapped_va: u64,
    pub mapped_len: u64,
    pub focused: bool,
    pub input_queue: VecDeque<FbInputEvent>,
}

impl SurfaceEntry {
    fn new(id: u32, title: &str, trust_tier: TrustTier, req_w: u32, req_h: u32) -> Self {
        Self {
            id,
            title: String::from(title),
            trust_tier,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            content_x: 0,
            content_y: 0,
            content_w: 0,
            content_h: 0,
            buf_w: req_w,
            buf_h: req_h,
            cap_pool_idx: None,
            mem_cap: CapId::INVALID,
            mapped_va: 0,
            mapped_len: 0,
            focused: false,
            input_queue: VecDeque::new(),
        }
    }

    #[inline]
    fn contains_point(&self, px: u32, py: u32) -> bool {
        px >= self.x
            && py >= self.y
            && px < self.x.saturating_add(self.w)
            && py < self.y.saturating_add(self.h)
    }

    fn push_input(&mut self, ev: FbInputEvent) {
        if self.input_queue.len() >= MAX_INPUT_QUEUE {
            let _ = self.input_queue.pop_front();
        }
        self.input_queue.push_back(ev);
    }
}

/// Tiled Capability Compositor state owned by `fb-svc`.
pub struct Compositor {
    surfaces: Vec<SurfaceEntry>,
    cap_slots_in_use: [bool; MAX_SURFACES],
    next_surface_id: u32,
    sak_active: bool,
    cursor_x: i32,
    cursor_y: i32,
    endpoint_cap: CapId,
}

impl Compositor {
    pub fn new(endpoint_cap: CapId, screen_w: u32, screen_h: u32) -> Self {
        Self {
            surfaces: Vec::with_capacity(MAX_SURFACES),
            cap_slots_in_use: [false; MAX_SURFACES],
            next_surface_id: 1,
            sak_active: false,
            cursor_x: (screen_w / 2) as i32,
            cursor_y: (screen_h / 2) as i32,
            endpoint_cap,
        }
    }

    #[inline]
    pub fn surface_count(&self) -> usize {
        self.surfaces.len()
    }

    #[inline]
    pub const fn sak_active(&self) -> bool {
        self.sak_active
    }

    pub fn focused_surface_id(&self) -> Option<u32> {
        self.surfaces.iter().find(|s| s.focused).map(|s| s.id)
    }

    fn alloc_cap_slot(&mut self) -> Option<(usize, CapId)> {
        for (i, used) in self.cap_slots_in_use.iter_mut().enumerate() {
            if !*used {
                *used = true;
                return Some((i, CapId(SURFACE_CAP_SLOT_BASE + i as u32)));
            }
        }
        None
    }

    fn release_cap_slot(&mut self, idx: usize) {
        if idx < self.cap_slots_in_use.len() {
            self.cap_slots_in_use[idx] = false;
        }
    }

    /// Creates a new tiled surface, focuses it, and re-tiles all surfaces.
    pub fn create_surface(
        &mut self,
        width: u32,
        height: u32,
        trust_tier: TrustTier,
        title: &str,
        screen_w: u32,
        screen_h: u32,
    ) -> Result<u32, i64> {
        if width == 0 || height == 0 || self.surfaces.len() >= MAX_SURFACES {
            return Err(errno::ERR_NOMEM);
        }
        let id = self.next_surface_id;
        self.next_surface_id = self.next_surface_id.wrapping_add(1).max(1);

        for s in &mut self.surfaces {
            s.focused = false;
        }
        let mut entry = SurfaceEntry::new(id, title, trust_tier, width, height);
        entry.focused = true;
        self.surfaces.push(entry);
        self.retile(screen_w, screen_h);
        Ok(id)
    }

    /// Claims an escrowed read-only `MemoryObject` capability via `OP_CAP_RECV`, maps it
    /// zero-copy read-only via `OP_MEM_MAP(va=0)`, and binds it to `surface_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_surface_mem(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        surface_id: u32,
        width: u32,
        height: u32,
        grant_id: u32,
        escrow_seq_token: u64,
    ) -> Result<(), i64> {
        if self.endpoint_cap == CapId::INVALID || grant_id == 0 || width == 0 || height == 0 {
            return Err(errno::ERR_INVAL);
        }
        let required_bytes = (width as u64)
            .checked_mul(height as u64)
            .and_then(|px| px.checked_mul(4))
            .ok_or(errno::ERR_INVAL)?;

        let pos = self
            .surfaces
            .iter()
            .position(|s| s.id == surface_id)
            .ok_or(errno::ERR_INVAL)?;

        // Allocate a fresh CSpace slot before releasing any existing mapping so errors leave
        // the prior surface intact.
        let (pool_idx, dst_cap) = self.alloc_cap_slot().ok_or(errno::ERR_NOMEM)?;

        // Step 1: Claim the client's read-only MemoryObject grant from kernel escrow.
        let recv_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_RECV,
            cap_or_grant: self.endpoint_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [
                grant_id as u64,
                dst_cap.raw() as u64,
                escrow_seq_token,
                0,
            ],
            ..Sqe::default()
        });
        match recv_cqe {
            Ok(c) if c.result >= 0 => {}
            Ok(c) => {
                self.release_cap_slot(pool_idx);
                return Err(c.result);
            }
            Err(e) => {
                self.release_cap_slot(pool_idx);
                return Err(e);
            }
        }

        // Step 2: Map the MemoryObject read-only at a kernel-chosen ASLR VA (`va = 0`).
        let map_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_MAP,
            cap_or_grant: dst_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [
                CapId::SELF_DOMAIN.raw() as u64,
                0,
                cap_rights::READ as u64,
                0,
            ],
            ..Sqe::default()
        });
        let (mapped_va, mapped_len) = match map_cqe {
            Ok(c) if c.result > 0 && c.aux64 != 0 => (c.aux64, c.result as u64),
            Ok(c) => {
                close_cap(sys, next_ud, dst_cap);
                self.release_cap_slot(pool_idx);
                return Err(if c.result < 0 { c.result } else { errno::ERR_INVAL });
            }
            Err(e) => {
                close_cap(sys, next_ud, dst_cap);
                self.release_cap_slot(pool_idx);
                return Err(e);
            }
        };

        if mapped_len < required_bytes {
            unmap_and_close(sys, next_ud, dst_cap, mapped_va, mapped_len);
            self.release_cap_slot(pool_idx);
            return Err(errno::ERR_INVAL);
        }

        // Release any previously attached MemoryObject cleanly.
        let prev = {
            let s = &mut self.surfaces[pos];
            let old = (s.cap_pool_idx, s.mem_cap, s.mapped_va, s.mapped_len);
            s.buf_w = width;
            s.buf_h = height;
            s.cap_pool_idx = Some(pool_idx);
            s.mem_cap = dst_cap;
            s.mapped_va = mapped_va;
            s.mapped_len = mapped_len;
            old
        };
        if prev.1 != CapId::INVALID || prev.2 != 0 {
            unmap_and_close(sys, next_ud, prev.1, prev.2, prev.3);
        }
        if let Some(old_idx) = prev.0 {
            self.release_cap_slot(old_idx);
        }

        Ok(())
    }

    /// Destroys `surface_id`, unmaps & closes its `MemoryObject`, reassigns focus if needed,
    /// and re-tiles the remaining windows.
    pub fn destroy_surface(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        surface_id: u32,
        screen_w: u32,
        screen_h: u32,
    ) -> Result<(), i64> {
        let pos = self
            .surfaces
            .iter()
            .position(|s| s.id == surface_id)
            .ok_or(errno::ERR_INVAL)?;
        let removed = self.surfaces.remove(pos);

        if removed.mem_cap != CapId::INVALID || removed.mapped_va != 0 {
            unmap_and_close(
                sys,
                next_ud,
                removed.mem_cap,
                removed.mapped_va,
                removed.mapped_len,
            );
        }
        if let Some(idx) = removed.cap_pool_idx {
            self.release_cap_slot(idx);
        }

        if removed.focused {
            if let Some(last) = self.surfaces.last_mut() {
                last.focused = true;
            }
        }
        self.retile(screen_w, screen_h);
        Ok(())
    }

    /// Unmaps and closes all attached surface `MemoryObject` capabilities (on `SHUTDOWN`).
    pub fn destroy_all(&mut self, sys: &mut SystemRing, next_ud: &mut u64) {
        for s in self.surfaces.drain(..) {
            if s.mem_cap != CapId::INVALID || s.mapped_va != 0 {
                unmap_and_close(sys, next_ud, s.mem_cap, s.mapped_va, s.mapped_len);
            }
        }
        self.cap_slots_in_use.fill(false);
    }

    /// Switches input focus to `surface_id`.
    pub fn set_focus(&mut self, surface_id: u32) -> Result<(), i64> {
        if !self.surfaces.iter().any(|s| s.id == surface_id) {
            return Err(errno::ERR_INVAL);
        }
        for s in &mut self.surfaces {
            s.focused = s.id == surface_id;
        }
        Ok(())
    }

    /// Cycles input focus to the next tiled window (`Alt+Tab`). Returns `true` if focus changed.
    pub fn focus_next(&mut self) -> bool {
        if self.surfaces.len() < 2 {
            return false;
        }
        let cur = self
            .surfaces
            .iter()
            .position(|s| s.focused)
            .unwrap_or(0);
        let next = (cur + 1) % self.surfaces.len();
        for (i, s) in self.surfaces.iter_mut().enumerate() {
            s.focused = i == next;
        }
        true
    }

    /// Recomputes tiling geometry for all windows:
    /// - 1 window: full workspace
    /// - 2 windows: crisp side-by-side split
    /// - 3–4 windows: 2×2 grid
    /// - 5–8 windows: 4×2 grid
    pub fn retile(&mut self, screen_w: u32, screen_h: u32) {
        let count = self.surfaces.len();
        if count == 0 {
            return;
        }

        let (cols, rows): (u32, u32) = match count {
            1 => (1, 1),
            2 => (2, 1),
            3 | 4 => (2, 2),
            _ => (4, 2),
        };

        let ws_x = WINDOW_GAP;
        let ws_y = TOP_BAR_HEIGHT.saturating_add(WINDOW_GAP);
        let ws_w = screen_w.saturating_sub(WINDOW_GAP * 2);
        let ws_h = screen_h.saturating_sub(ws_y.saturating_add(WINDOW_GAP));

        let total_gap_x = WINDOW_GAP.saturating_mul(cols.saturating_sub(1));
        let total_gap_y = WINDOW_GAP.saturating_mul(rows.saturating_sub(1));
        let tile_w = ws_w.saturating_sub(total_gap_x) / cols;
        let tile_h = ws_h.saturating_sub(total_gap_y) / rows;

        for (i, s) in self.surfaces.iter_mut().enumerate() {
            let col = (i as u32) % cols;
            let row = (i as u32) / cols;
            let x = ws_x.saturating_add(col.saturating_mul(tile_w.saturating_add(WINDOW_GAP)));
            let y = ws_y.saturating_add(row.saturating_mul(tile_h.saturating_add(WINDOW_GAP)));

            // Give any rounding remainder to the rightmost column / bottom row.
            let w = if col + 1 == cols {
                ws_x.saturating_add(ws_w).saturating_sub(x)
            } else {
                tile_w
            };
            let h = if row + 1 == rows {
                ws_y.saturating_add(ws_h).saturating_sub(y)
            } else {
                tile_h
            };

            s.x = x;
            s.y = y;
            s.w = w;
            s.h = h;
            s.content_x = x.saturating_add(BORDER_THICKNESS);
            s.content_y = y
                .saturating_add(BORDER_THICKNESS)
                .saturating_add(TITLE_BAR_HEIGHT);
            s.content_w = w.saturating_sub(BORDER_THICKNESS * 2);
            s.content_h = h.saturating_sub(BORDER_THICKNESS * 2 + TITLE_BAR_HEIGHT);
        }
    }

    /// Blits only `(dirty_x, dirty_y, dirty_w, dirty_h)` from `surface_id`'s zero-copy
    /// read-only `MemoryObject` inside its unspoofable TrustTier frame.
    pub fn present_surface_dirty(
        &self,
        canvas: &mut Canvas<'_>,
        surface_id: u32,
        dirty_x: u32,
        dirty_y: u32,
        dirty_w: u32,
        dirty_h: u32,
    ) -> Result<(), i64> {
        let surface = self
            .surfaces
            .iter()
            .find(|s| s.id == surface_id)
            .ok_or(errno::ERR_INVAL)?;
        blit_surface_region(canvas, surface, dirty_x, dirty_y, dirty_w, dirty_h);
        Ok(())
    }

    /// Draws the unspoofable top system bar (`Cairn OS` + focused window + `[SAK ADMIN]`).
    pub fn draw_top_bar(&self, canvas: &mut Canvas<'_>) {
        let w = canvas.width();
        if w == 0 || canvas.height() < TOP_BAR_HEIGHT {
            return;
        }
        let bg = if self.sak_active {
            COLOR_TOPBAR_SAK_BG
        } else {
            COLOR_TOPBAR_BG
        };
        let accent = if self.sak_active {
            COLOR_TOPBAR_SAK_PILL
        } else {
            COLOR_TOPBAR_ACCENT
        };

        canvas.fill_rect(0, 0, w, TOP_BAR_HEIGHT, bg);
        canvas.fill_rect(0, TOP_BAR_HEIGHT - 2, w, 2, accent);
        canvas.draw_str(8, 6, "Cairn OS", COLOR_TEXT_PRIMARY, bg);

        // Show focused surface badge and title.
        let mut cursor_x = 88u32;
        if let Some(focused) = self.surfaces.iter().find(|s| s.focused) {
            let (badge_color, badge_text) = trust_chrome(focused.trust_tier);
            canvas.draw_str(cursor_x, 6, badge_text, badge_color, bg);
            cursor_x = cursor_x.saturating_add((badge_text.len() as u32) * 8 + 8);
            if cursor_x + 16 < w {
                canvas.draw_str(cursor_x, 6, &focused.title, COLOR_TEXT_PRIMARY, bg);
            }
        } else {
            canvas.draw_str(cursor_x, 6, "Compositor Ready", COLOR_TEXT_MUTED, bg);
        }

        // Trusted-path SAK indicator on the right whenever Ctrl+] SAK is active.
        if self.sak_active {
            let label = "[SAK ADMIN]";
            let pill_w = (label.len() as u32) * 8 + 12;
            let pill_x = w.saturating_sub(pill_w + 6);
            canvas.fill_rect(pill_x, 2, pill_w, TOP_BAR_HEIGHT - 5, COLOR_TOPBAR_SAK_PILL);
            canvas.draw_str(
                pill_x + 6,
                6,
                label,
                COLOR_TEXT_PRIMARY,
                COLOR_TOPBAR_SAK_PILL,
            );
        }
    }

    /// Redraws the full compositor scene (top bar, workspace backdrop, every tiled window's
    /// unspoofable TrustTier chrome, and each attached surface's contents).
    pub fn redraw_all(&self, canvas: &mut Canvas<'_>, backend_label: &str) {
        if self.surfaces.is_empty() {
            canvas.draw_cairn_banner(backend_label);
            self.draw_top_bar(canvas);
            return;
        }

        let w = canvas.width();
        let h = canvas.height();
        canvas.fill_rect(0, TOP_BAR_HEIGHT, w, h.saturating_sub(TOP_BAR_HEIGHT), COLOR_DESKTOP_BG);
        self.draw_top_bar(canvas);

        for s in &self.surfaces {
            draw_window_chrome(canvas, s);
            if s.mapped_va != 0 {
                blit_surface_region(canvas, s, 0, 0, s.buf_w, s.buf_h);
            }
        }
    }

    /// Redraws only window borders/titlebars and the top bar (e.g., on focus switch).
    pub fn redraw_chrome(&self, canvas: &mut Canvas<'_>) {
        self.draw_top_bar(canvas);
        for s in &self.surfaces {
            draw_window_chrome(canvas, s);
        }
    }

    /// Handles a hardware [`InputEvent`] from `VirtioInputDriver`, routing events strictly to
    /// the focused surface. Returns `true` if compositor chrome/top-bar must be redrawn.
    pub fn handle_input_event(
        &mut self,
        ev: InputEvent,
        screen_w: u32,
        screen_h: u32,
    ) -> bool {
        match ev {
            InputEvent::SakToggle => {
                self.sak_active = !self.sak_active;
                true
            }
            InputEvent::Key {
                code: KEY_TAB,
                pressed: true,
                alt: true,
                ..
            } => self.focus_next(),
            InputEvent::Key {
                code,
                ascii,
                pressed,
                ctrl,
                shift,
                alt,
            } => {
                if let Some(focused) = self.surfaces.iter_mut().find(|s| s.focused) {
                    focused.push_input(FbInputEvent::key(code, ascii, pressed, ctrl, shift, alt));
                }
                false
            }
            InputEvent::PointerMove { x, y, abs } => {
                let max_x = screen_w.saturating_sub(1) as i32;
                let max_y = screen_h.saturating_sub(1) as i32;
                if abs {
                    let denom = (VIRTIO_INPUT_ABS_MAX as u64) + 1;
                    let sx = ((x.clamp(0, VIRTIO_INPUT_ABS_MAX) as u64) * (screen_w as u64)) / denom;
                    let sy = ((y.clamp(0, VIRTIO_INPUT_ABS_MAX) as u64) * (screen_h as u64)) / denom;
                    self.cursor_x = (sx as i32).clamp(0, max_x);
                    self.cursor_y = (sy as i32).clamp(0, max_y);
                } else {
                    self.cursor_x = self.cursor_x.saturating_add(x).clamp(0, max_x);
                    self.cursor_y = self.cursor_y.saturating_add(y).clamp(0, max_y);
                }

                if let Some(focused) = self.surfaces.iter_mut().find(|s| s.focused) {
                    let local_x = self.cursor_x - (focused.content_x as i32);
                    let local_y = self.cursor_y - (focused.content_y as i32);
                    focused.push_input(FbInputEvent::pointer_move(local_x, local_y, true));
                }
                false
            }
            InputEvent::PointerButton { button, pressed } => {
                let mut chrome_changed = false;
                if button == 0 && pressed {
                    let cx = self.cursor_x.max(0) as u32;
                    let cy = self.cursor_y.max(0) as u32;
                    if let Some(hit_idx) = self.surfaces.iter().position(|s| s.contains_point(cx, cy))
                    {
                        if !self.surfaces[hit_idx].focused {
                            for (i, s) in self.surfaces.iter_mut().enumerate() {
                                s.focused = i == hit_idx;
                            }
                            chrome_changed = true;
                        }
                    }
                }
                if let Some(focused) = self.surfaces.iter_mut().find(|s| s.focused) {
                    focused.push_input(FbInputEvent::pointer_button(button, pressed));
                }
                chrome_changed
            }
        }
    }

    /// Drains queued [`FbInputEvent`] records into `dst` ONLY if `surface_id` is currently
    /// focused, returning bytes written. Unfocused surfaces always receive `0` bytes.
    pub fn drain_focused_input(&mut self, surface_id: u32, dst: &mut [u8]) -> usize {
        let Some(surface) = self
            .surfaces
            .iter_mut()
            .find(|s| s.id == surface_id && s.focused)
        else {
            return 0;
        };
        if surface.input_queue.is_empty() || dst.len() < FB_INPUT_EVENT_SIZE {
            return 0;
        }
        let max_count = (dst.len() / FB_INPUT_EVENT_SIZE).min(surface.input_queue.len());
        let mut batch = Vec::with_capacity(max_count);
        for _ in 0..max_count {
            if let Some(ev) = surface.input_queue.pop_front() {
                batch.push(ev);
            }
        }
        encode_fb_input_events(&batch, dst)
    }
}

/// Draws a window's unspoofable TrustTier border and title bar (never overwrites client pixels).
fn draw_window_chrome(canvas: &mut Canvas<'_>, s: &SurfaceEntry) {
    if s.w < BORDER_THICKNESS * 2 || s.h < BORDER_THICKNESS * 2 + TITLE_BAR_HEIGHT {
        return;
    }
    let (border_color, badge) = trust_chrome(s.trust_tier);
    let title_bg = if s.focused {
        COLOR_TITLE_FOCUSED_BG
    } else {
        COLOR_TITLE_UNFOCUSED_BG
    };
    let title_fg = if s.focused {
        COLOR_TEXT_PRIMARY
    } else {
        COLOR_TEXT_MUTED
    };

    // Unspoofable 4-sided TrustTier border.
    canvas.fill_rect(s.x, s.y, s.w, BORDER_THICKNESS, border_color);
    canvas.fill_rect(
        s.x,
        s.y + s.h - BORDER_THICKNESS,
        s.w,
        BORDER_THICKNESS,
        border_color,
    );
    canvas.fill_rect(s.x, s.y, BORDER_THICKNESS, s.h, border_color);
    canvas.fill_rect(
        s.x + s.w - BORDER_THICKNESS,
        s.y,
        BORDER_THICKNESS,
        s.h,
        border_color,
    );

    // Title bar inside the TrustTier border.
    let tx = s.x + BORDER_THICKNESS;
    let ty = s.y + BORDER_THICKNESS;
    let tw = s.w - BORDER_THICKNESS * 2;
    canvas.fill_rect(tx, ty, tw, TITLE_BAR_HEIGHT, title_bg);
    if s.focused {
        canvas.fill_rect(tx, ty + TITLE_BAR_HEIGHT - 2, tw, 2, border_color);
    }

    // Trust badge + title text clipped inside title bar.
    let badge_x = tx + 6;
    let text_y = ty + 4;
    canvas.draw_str(badge_x, text_y, badge, border_color, title_bg);
    let title_x = badge_x.saturating_add((badge.len() as u32) * 8 + 8);
    let title_max_chars = (tx + tw).saturating_sub(title_x + 4) / 8;
    if title_max_chars > 0 && !s.title.is_empty() {
        let mut shown = 0u32;
        for ch in s.title.chars() {
            if shown >= title_max_chars {
                break;
            }
            canvas.draw_char(title_x + shown * 8, text_y, ch, title_fg, title_bg);
            shown += 1;
        }
    }

    // Fill empty content area when no MemoryObject is attached yet.
    if s.mapped_va == 0 && s.content_w > 0 && s.content_h > 0 {
        canvas.fill_rect(
            s.content_x,
            s.content_y,
            s.content_w,
            s.content_h,
            COLOR_SURFACE_EMPTY,
        );
    }
}

/// Blits a clipped dirty rectangle directly from a surface's zero-copy read-only `MemoryObject`
/// into the compositor's [`Canvas`] strictly within the surface's content bounds.
fn blit_surface_region(
    canvas: &mut Canvas<'_>,
    s: &SurfaceEntry,
    dirty_x: u32,
    dirty_y: u32,
    dirty_w: u32,
    dirty_h: u32,
) {
    if s.mapped_va == 0
        || s.buf_w == 0
        || s.buf_h == 0
        || s.content_w == 0
        || s.content_h == 0
    {
        return;
    }

    let Some(total_pixels) = (s.buf_w as usize).checked_mul(s.buf_h as usize) else {
        return;
    };
    let Some(total_bytes) = (total_pixels as u64).checked_mul(4) else {
        return;
    };
    if s.mapped_len < total_bytes {
        return;
    }

    let (rx, ry, rw, rh) = if dirty_w == 0 || dirty_h == 0 {
        (0, 0, s.buf_w, s.buf_h)
    } else {
        (dirty_x, dirty_y, dirty_w, dirty_h)
    };

    let max_w = s.buf_w.min(s.content_w);
    let max_h = s.buf_h.min(s.content_h);
    if rx >= max_w || ry >= max_h {
        return;
    }

    let copy_w = rw.min(max_w - rx);
    let copy_h = rh.min(max_h - ry);
    if copy_w == 0 || copy_h == 0 {
        return;
    }

    let dst_x = s.content_x.saturating_add(rx);
    let dst_y = s.content_y.saturating_add(ry);
    if dst_x >= canvas.width() || dst_y >= canvas.height() {
        return;
    }
    let clipped_w = copy_w.min(canvas.width() - dst_x) as usize;
    let clipped_h = copy_h.min(canvas.height() - dst_y) as usize;
    if clipped_w == 0 || clipped_h == 0 {
        return;
    }

    let src_stride = s.buf_w as usize;
    let dst_stride = canvas.stride() as usize;

    // SAFETY: `s.mapped_va` was mapped read-only via `OP_MEM_MAP` for at least `total_bytes`
    // (`total_pixels * 4`), is page-aligned (`>= align_of::<u32>()`), and remains valid until
    // `SURFACE_DESTROY` / re-attach / `SHUTDOWN`.
    let src_pixels = unsafe { slice::from_raw_parts(s.mapped_va as *const u32, total_pixels) };
    let dst_pixels = canvas.pixels_mut();

    for row in 0..clipped_h {
        let src_off = ((ry as usize) + row) * src_stride + (rx as usize);
        let dst_off = ((dst_y as usize) + row) * dst_stride + (dst_x as usize);
        dst_pixels[dst_off..dst_off + clipped_w]
            .copy_from_slice(&src_pixels[src_off..src_off + clipped_w]);
    }
    canvas.mark_dirty(dst_x, dst_y, clipped_w as u32, clipped_h as u32);
}

fn close_cap(sys: &mut SystemRing, next_ud: &mut u64, cap: CapId) {
    if cap == CapId::INVALID {
        return;
    }
    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_CLOSE,
        cap_or_grant: cap.raw(),
        user_data: bump_ud(next_ud),
        ..Sqe::default()
    });
}

fn unmap_and_close(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    cap: CapId,
    mapped_va: u64,
    mapped_len: u64,
) {
    if mapped_va != 0 && mapped_len != 0 {
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_MEM_UNMAP,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: bump_ud(next_ud),
            args: [mapped_va, mapped_len, 0, 0],
            ..Sqe::default()
        });
    }
    close_cap(sys, next_ud, cap);
}
