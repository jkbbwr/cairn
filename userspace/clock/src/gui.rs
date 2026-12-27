//! Native graphical Analog/Digital Clock & Stopwatch widget (`clock --gui`) over
//! `cairn.fb.v1` + `cairn-gpu`.
//!
//! Renders a responsive dark-slate pixel UI into a zero-copy `MemoryObject` surface:
//! - Crisp analog clock dial with subtle glowing outer halo, 60 minute ticks, 12 bold hour
//!   markers, thick hour hand, cyan minute hand, amber sweeping/ticking second hand, and
//!   layered center pin (pure `#![no_std]` fixed-point LUT math — zero `libm`).
//! - Scaled 2×/3× crisp digital readout (`HH:MM:SS` with optional AM/PM, or `MM:SS.cc` in
//!   Stopwatch mode), Gregorian UTC date pill, and live system uptime pill.
//! - Stopwatch mode with radial progress sweep arc around the dial perimeter.
//! - Interactive keyboard shortcuts (`m`, `Space`, `r`, `h`, `s`, `q`/`Esc`) AND clickable
//!   bottom control pills, honoring `cairn::lifecycle` (`Stop`/`Shutdown`/`Interrupt`).
//! - Zero busy-spinning: parks in `OP_WAIT_ANY` between input polls and 100 ms / 250 ms ticks.

use alloc::format;
use alloc::string::String;
use core::ptr::NonNull;
use core::slice;

use cairn::lifecycle::{self, LifecycleEvent, LifecycleState};
use cairn::prelude::*;
use cairn::std::{env, time};
use cairn_abi::{
    ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, TrustTier, cap_rights,
    opcode,
};
use cairn_gpu::{Canvas, glyph_8x16};
use cairn_rt::{SlabView, SystemRing};
use cairn_svc::fb::{FbInputEvent, FbServiceClient, fb_input_kind};

use crate::{UtcDateTime, format_uptime};

// Evdev keycodes for interactive controls.
const KEY_ESC: u32 = 1;
const KEY_Q: u32 = 16;
const KEY_R: u32 = 19;
const KEY_S: u32 = 31;
const KEY_H: u32 = 35;
const KEY_M: u32 = 50;
const KEY_SPACE: u32 = 57;

const DEFAULT_GUI_W: u32 = 560;
const DEFAULT_GUI_H: u32 = 480;
const MIN_GUI_W: u32 = 260;
const MIN_GUI_H: u32 = 240;
const MAX_GUI_W: u32 = 1280;
const MAX_GUI_H: u32 = 800;

/// Frame cadence when smooth second sweep or stopwatch is actively running (`100 ms` = 10 Hz).
const ACTIVE_FRAME_NS: u64 = 100_000_000;
/// Frame cadence when in 1 Hz step clock mode or paused stopwatch (`250 ms`).
const STEP_FRAME_NS: u64 = 250_000_000;
/// Maximum `OP_WAIT_ANY` sleep slice (`40 ms`) for crisp input responsiveness.
const INPUT_WAIT_SLICE_NS: u64 = 40_000_000;

// Dark observability slate palette (`0x00RRGGBB`) matching `top --gui` & `fb-svc`.
const BG_ROOT: u32 = 0x000B_1120;
const BG_CARD: u32 = 0x0011_1C33;
const BG_WELL: u32 = 0x0009_0F1D;
const BG_DIAL: u32 = 0x000D_162B;
const BG_DIAL_INNER: u32 = 0x0010_1D37;
const BORDER_CARD: u32 = 0x001E_293B;
const BORDER_DIAL: u32 = 0x002B_3E5A;
const ACCENT_CYAN: u32 = 0x0038_BDF8;
const ACCENT_TEAL: u32 = 0x0014_B8A6;
const ACCENT_AMBER: u32 = 0x00F5_9E0B;
const ACCENT_CORAL: u32 = 0x00FB_7185;
const ACCENT_GREEN: u32 = 0x0022_C55E;
const PILL_BG: u32 = 0x001A_2742;
const PILL_ACTIVE_TEAL: u32 = 0x000F_766E;
const PILL_ACTIVE_AMBER: u32 = 0x00B4_5309;
const PILL_ACTIVE_CYAN: u32 = 0x000E_7490;
const PILL_QUIT_BG: u32 = 0x003F_1D2E;
const TEXT_PRIMARY: u32 = 0x00F8_FAFC;
const TEXT_SECONDARY: u32 = 0x00CB_D5E1;
const TEXT_MUTED: u32 = 0x0094_A3B8;
const TEXT_DIM: u32 = 0x0064_748B;

/// Quarter-wave fixed-point sine LUT (`round(sin(deg) * 10_000)` for `deg = 0..=90`).
const SIN_Q: [i16; 91] = [
    0, 175, 349, 523, 698, 872, 1045, 1219, 1392, 1564, 1736, 1908, 2079, 2250, 2419, 2588, 2756,
    2924, 3090, 3256, 3420, 3584, 3746, 3907, 4067, 4226, 4384, 4540, 4695, 4848, 5000, 5150, 5299,
    5446, 5592, 5736, 5878, 6018, 6157, 6293, 6428, 6561, 6691, 6820, 6947, 7071, 7193, 7314, 7431,
    7547, 7660, 7771, 7880, 7986, 8090, 8192, 8290, 8387, 8480, 8572, 8660, 8746, 8829, 8910, 8988,
    9063, 9135, 9205, 9272, 9336, 9397, 9455, 9511, 9563, 9613, 9659, 9703, 9744, 9781, 9816, 9848,
    9877, 9903, 9925, 9945, 9962, 9976, 9986, 9994, 9998, 10000,
];

/// Fixed-point sine (`[-10000, 10000]`) for an integer angle in degrees.
#[inline]
pub(crate) const fn sin_deg(deg: i32) -> i32 {
    let d = deg.rem_euclid(360) as usize;
    if d <= 90 {
        SIN_Q[d] as i32
    } else if d <= 180 {
        SIN_Q[180 - d] as i32
    } else if d <= 270 {
        -(SIN_Q[d - 180] as i32)
    } else {
        -(SIN_Q[360 - d] as i32)
    }
}

/// Fixed-point cosine (`[-10000, 10000]`) for an integer angle in degrees.
#[inline]
pub(crate) const fn cos_deg(deg: i32) -> i32 {
    sin_deg(deg + 90)
}

/// Linearly interpolated fixed-point `(sin, cos)` in `[-10000, 10000]` for tenths of a degree
/// (`0..3600`, where `0` = 12 o'clock and `900` = 3 o'clock).
#[inline]
pub(crate) const fn sin_cos_tenths(angle_tenths: i32) -> (i32, i32) {
    let a = angle_tenths.rem_euclid(3600);
    let deg = a / 10;
    let frac = a % 10;
    let s0 = sin_deg(deg);
    let s1 = sin_deg(deg + 1);
    let c0 = cos_deg(deg);
    let c1 = cos_deg(deg + 1);
    (s0 + ((s1 - s0) * frac) / 10, c0 + ((c1 - c0) * frac) / 10)
}

/// Pure integer square root (floor) for circle/ring rasterization.
#[inline]
pub(crate) const fn isqrt(n: u32) -> u32 {
    if n < 2 {
        return n;
    }
    let mut x = 1u32 << ((32 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// Active display mode of the Clock widget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ClockMode {
    #[default]
    Clock,
    Stopwatch,
}

/// Interactive action emitted by keyboard or clickable bottom pill controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PillAction {
    ToggleMode,
    StopwatchToggle,
    StopwatchReset,
    Toggle24h,
    ToggleSweep,
    Quit,
}

#[derive(Clone, Copy, Debug, Default)]
struct PillHitBox {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    action: Option<PillAction>,
}

impl PillHitBox {
    #[inline]
    const fn contains(&self, px: u32, py: u32) -> bool {
        self.w > 0
            && self.h > 0
            && px >= self.x
            && py >= self.y
            && px < self.x.saturating_add(self.w)
            && py < self.y.saturating_add(self.h)
    }
}

const MAX_PILLS: usize = 6;

/// Complete stateful model for Cairn's graphical Clock & Stopwatch widget.
pub(crate) struct ClockWidgetState {
    pub(crate) mode: ClockMode,
    pub(crate) use_24h: bool,
    pub(crate) smooth_sweep: bool,
    /// Wall-clock UTC Unix seconds captured at `wall_base_mono_ns` (`0` if RTC unavailable).
    wall_base_secs: u64,
    wall_base_mono_ns: u64,
    /// Latest monotonic timestamp sampled from `time::now_ns()`.
    pub(crate) now_mono_ns: u64,
    /// Stopwatch accumulated elapsed nanoseconds while paused.
    sw_accum_ns: u64,
    /// Monotonic timestamp when stopwatch was last started (if running).
    sw_started_ns: Option<u64>,
    /// Clickable bottom pill hitboxes populated during the most recent `render()`.
    pills: [PillHitBox; MAX_PILLS],
    pill_count: usize,
}

impl ClockWidgetState {
    pub(crate) fn new(wall_base_secs: u64, now_mono_ns: u64) -> Self {
        Self {
            mode: ClockMode::Clock,
            use_24h: true,
            smooth_sweep: true,
            wall_base_secs,
            wall_base_mono_ns: now_mono_ns,
            now_mono_ns,
            sw_accum_ns: 0,
            sw_started_ns: None,
            pills: [PillHitBox::default(); MAX_PILLS],
            pill_count: 0,
        }
    }

    pub(crate) fn update_now(&mut self, now_mono_ns: u64) {
        self.now_mono_ns = now_mono_ns;
    }

    pub(crate) fn resync_wall_clock(&mut self, wall_secs: u64, now_mono_ns: u64) {
        if wall_secs > 0 {
            self.wall_base_secs = wall_secs;
            self.wall_base_mono_ns = now_mono_ns;
        }
        self.now_mono_ns = now_mono_ns;
    }

    /// Returns `(unix_secs, subsec_ms, has_rtc)` at `self.now_mono_ns`.
    pub(crate) fn current_wall_time(&self) -> (u64, u32, bool) {
        let delta_ns = self.now_mono_ns.saturating_sub(self.wall_base_mono_ns);
        let delta_s = delta_ns / 1_000_000_000;
        let subsec_ms = ((delta_ns % 1_000_000_000) / 1_000_000) as u32;
        if self.wall_base_secs > 0 {
            (self.wall_base_secs.saturating_add(delta_s), subsec_ms, true)
        } else {
            // Fall back to monotonic uptime clock when hardware RTC is unavailable.
            let secs = self.now_mono_ns / 1_000_000_000;
            let ms = ((self.now_mono_ns % 1_000_000_000) / 1_000_000) as u32;
            (secs, ms, false)
        }
    }

    /// Returns total elapsed stopwatch nanoseconds at `self.now_mono_ns`.
    pub(crate) fn stopwatch_elapsed_ns(&self) -> u64 {
        match self.sw_started_ns {
            Some(start) => self
                .sw_accum_ns
                .saturating_add(self.now_mono_ns.saturating_sub(start)),
            None => self.sw_accum_ns,
        }
    }

    #[inline]
    pub(crate) const fn stopwatch_running(&self) -> bool {
        self.sw_started_ns.is_some()
    }

    /// Desired frame refresh interval in nanoseconds (100 ms active sweep/stopwatch, 250 ms step).
    #[inline]
    pub(crate) const fn frame_interval_ns(&self) -> u64 {
        match self.mode {
            ClockMode::Clock => {
                if self.smooth_sweep {
                    ACTIVE_FRAME_NS
                } else {
                    STEP_FRAME_NS
                }
            }
            ClockMode::Stopwatch => {
                if self.sw_started_ns.is_some() {
                    ACTIVE_FRAME_NS
                } else {
                    STEP_FRAME_NS
                }
            }
        }
    }

    /// Applies an interactive control action, returning `true` if the application should exit.
    pub(crate) fn apply_action(&mut self, action: PillAction) -> bool {
        match action {
            PillAction::ToggleMode => {
                self.mode = match self.mode {
                    ClockMode::Clock => ClockMode::Stopwatch,
                    ClockMode::Stopwatch => ClockMode::Clock,
                };
                false
            }
            PillAction::StopwatchToggle => {
                if self.mode == ClockMode::Stopwatch {
                    if let Some(start) = self.sw_started_ns.take() {
                        self.sw_accum_ns = self
                            .sw_accum_ns
                            .saturating_add(self.now_mono_ns.saturating_sub(start));
                    } else {
                        self.sw_started_ns = Some(self.now_mono_ns);
                    }
                }
                false
            }
            PillAction::StopwatchReset => {
                self.sw_accum_ns = 0;
                if self.sw_started_ns.is_some() {
                    self.sw_started_ns = Some(self.now_mono_ns);
                }
                false
            }
            PillAction::Toggle24h => {
                self.use_24h = !self.use_24h;
                false
            }
            PillAction::ToggleSweep => {
                self.smooth_sweep = !self.smooth_sweep;
                false
            }
            PillAction::Quit => true,
        }
    }

    /// Handles a left mouse click at surface-local `(x, y)`.
    /// Returns `(needs_redraw, should_quit)`.
    pub(crate) fn handle_click(&mut self, x: i32, y: i32) -> (bool, bool) {
        if x < 0 || y < 0 {
            return (false, false);
        }
        let px = x as u32;
        let py = y as u32;
        for i in 0..self.pill_count {
            if self.pills[i].contains(px, py)
                && let Some(action) = self.pills[i].action
            {
                let quit = self.apply_action(action);
                return (true, quit);
            }
        }
        (false, false)
    }

    /// Handles a key press event. Returns `(needs_redraw, should_quit)`.
    pub(crate) fn handle_key(&mut self, code: u32, ascii: Option<u8>) -> (bool, bool) {
        if code == KEY_Q
            || code == KEY_ESC
            || ascii == Some(b'q')
            || ascii == Some(b'Q')
            || ascii == Some(0x03)
        {
            return (false, true);
        }
        if code == KEY_M || ascii == Some(b'm') || ascii == Some(b'M') {
            self.apply_action(PillAction::ToggleMode);
            return (true, false);
        }
        if code == KEY_SPACE || ascii == Some(b' ') {
            if self.mode == ClockMode::Stopwatch {
                self.apply_action(PillAction::StopwatchToggle);
                return (true, false);
            }
            return (false, false);
        }
        if code == KEY_R || ascii == Some(b'r') || ascii == Some(b'R') {
            if self.mode == ClockMode::Stopwatch {
                self.apply_action(PillAction::StopwatchReset);
                return (true, false);
            }
            return (false, false);
        }
        if code == KEY_H || ascii == Some(b'h') || ascii == Some(b'H') {
            self.apply_action(PillAction::Toggle24h);
            return (true, false);
        }
        if code == KEY_S || ascii == Some(b's') || ascii == Some(b'S') {
            self.apply_action(PillAction::ToggleSweep);
            return (true, false);
        }
        (false, false)
    }

    /// Formats stopwatch elapsed time as `"MM:SS.cc"` (or `"HH:MM:SS.c"` once >= 1 hour).
    pub(crate) fn format_stopwatch(&self) -> String {
        let total_cs = self.stopwatch_elapsed_ns() / 10_000_000;
        let cs = total_cs % 100;
        let total_s = total_cs / 100;
        let secs = total_s % 60;
        let mins = (total_s / 60) % 60;
        let hours = total_s / 3600;
        if hours > 0 {
            format!("{hours:02}:{mins:02}:{secs:02}.{}", cs / 10)
        } else {
            format!("{mins:02}:{secs:02}.{cs:02}")
        }
    }

    /// Renders the entire responsive Clock / Stopwatch UI onto `canvas`.
    pub(crate) fn render(&mut self, canvas: &mut Canvas<'_>) {
        let w = canvas.width();
        let h = canvas.height();
        self.pill_count = 0;

        canvas.clear(BG_ROOT);
        if w < 160 || h < 140 {
            return;
        }

        let pad = 10u32;
        let card_x = pad;
        let card_y = pad;
        let card_w = w.saturating_sub(pad * 2);
        let card_h = h.saturating_sub(pad * 2);

        // Outer slate card container.
        canvas.fill_rounded_rect(card_x, card_y, card_w, card_h, 8, BG_CARD);
        canvas.draw_rect_outline(card_x, card_y, card_w, card_h, BORDER_CARD);

        let mode_accent = match self.mode {
            ClockMode::Clock => ACCENT_TEAL,
            ClockMode::Stopwatch => ACCENT_AMBER,
        };
        canvas.fill_rect(card_x + 1, card_y + 1, card_w.saturating_sub(2), 3, mode_accent);

        // --- 1. Header Strip ---
        let hdr_y = card_y + 10;
        let hdr_h = 22u32;
        let left_x = card_x + 12;
        canvas.draw_str(left_x, hdr_y + 6, "CAIRN CLOCK", TEXT_PRIMARY, BG_CARD);

        let mode_tag = match self.mode {
            ClockMode::Clock => "CLOCK",
            ClockMode::Stopwatch => "STOPWATCH",
        };
        let mode_pill_bg = match self.mode {
            ClockMode::Clock => PILL_ACTIVE_TEAL,
            ClockMode::Stopwatch => PILL_ACTIVE_AMBER,
        };
        let mode_pill_w = (mode_tag.len() as u32) * 8 + 12;
        let mode_pill_x = left_x + 11 * 8 + 10;
        if mode_pill_x + mode_pill_w + 10 < card_x + card_w {
            canvas.fill_rounded_rect(mode_pill_x, hdr_y + 2, mode_pill_w, 16, 4, mode_pill_bg);
            canvas.draw_str(
                mode_pill_x + 6,
                hdr_y + 6,
                mode_tag,
                TEXT_PRIMARY,
                mode_pill_bg,
            );
        }

        // Right-aligned status tags (24H/12H + SWEEP/STEP in Clock mode, RUN/PAUSED in Stopwatch).
        let status_tag = match self.mode {
            ClockMode::Clock => {
                let fmt = if self.use_24h { "24H" } else { "12H" };
                let swp = if self.smooth_sweep { "10Hz" } else { "1Hz" };
                format!("{fmt} | {swp}")
            }
            ClockMode::Stopwatch => {
                if self.stopwatch_running() {
                    String::from("RUNNING")
                } else if self.stopwatch_elapsed_ns() > 0 {
                    String::from("PAUSED")
                } else {
                    String::from("READY")
                }
            }
        };
        let st_w = (status_tag.len() as u32) * 8;
        let st_x = (card_x + card_w).saturating_sub(st_w + 12);
        if st_x > mode_pill_x + mode_pill_w + 8 {
            let st_col = if self.mode == ClockMode::Stopwatch && self.stopwatch_running() {
                ACCENT_GREEN
            } else {
                TEXT_MUTED
            };
            canvas.draw_str(st_x, hdr_y + 6, &status_tag, st_col, BG_CARD);
        }

        canvas.fill_rect(
            card_x + 10,
            hdr_y + hdr_h + 2,
            card_w.saturating_sub(20),
            1,
            BORDER_CARD,
        );

        // --- 2. Bottom Control Pill Bar ---
        let footer_h = 34u32;
        let footer_y = (card_y + card_h).saturating_sub(footer_h + 6);
        self.render_control_pills(canvas, card_x + 10, footer_y, card_w.saturating_sub(20));

        // --- 3. Main Body (Responsive Landscape vs Portrait Layout) ---
        let body_x = card_x + 10;
        let body_y = hdr_y + hdr_h + 8;
        let body_w = card_w.saturating_sub(20);
        let body_h = footer_y.saturating_sub(body_y + 6);
        if body_w < 120 || body_h < 90 {
            return;
        }

        let (wall_secs, subsec_ms, has_rtc) = self.current_wall_time();
        let dt = UtcDateTime::from_unix_secs(wall_secs);
        let landscape = body_w >= body_h + 110 && body_w >= 460;

        if landscape {
            // Left half: analog dial. Right half: large digital readout + date + uptime.
            let dial_area_w = (body_w * 48) / 100;
            let dial_cx = (body_x + dial_area_w / 2) as i32;
            let dial_cy = (body_y + body_h / 2) as i32;
            let dial_r = (dial_area_w.min(body_h) / 2).saturating_sub(10).clamp(36, 150);

            self.render_dial(canvas, dial_cx, dial_cy, dial_r, &dt, subsec_ms);

            let info_x = body_x + dial_area_w + 8;
            let info_w = body_w.saturating_sub(dial_area_w + 8);
            self.render_digital_panel(canvas, info_x, body_y, info_w, body_h, &dt, has_rtc);
        } else {
            // Portrait / Square: dial centered on top (~58% height), digital panel underneath.
            let digital_h = if body_h >= 280 { 116u32 } else { 88u32 };
            let dial_area_h = body_h.saturating_sub(digital_h + 6);
            let dial_cx = (body_x + body_w / 2) as i32;
            let dial_cy = (body_y + dial_area_h / 2) as i32;
            let dial_r = (body_w.min(dial_area_h) / 2).saturating_sub(8).clamp(32, 140);

            if dial_area_h >= 72 {
                self.render_dial(canvas, dial_cx, dial_cy, dial_r, &dt, subsec_ms);
            }

            let info_y = body_y + dial_area_h + 4;
            let info_h = body_h.saturating_sub(dial_area_h + 4);
            self.render_digital_panel(canvas, body_x, info_y, body_w, info_h, &dt, has_rtc);
        }
    }

    fn render_dial(
        &self,
        canvas: &mut Canvas<'_>,
        cx: i32,
        cy: i32,
        radius: u32,
        dt: &UtcDateTime,
        subsec_ms: u32,
    ) {
        let r = radius as i32;
        let ring_accent = match self.mode {
            ClockMode::Clock => ACCENT_TEAL,
            ClockMode::Stopwatch => ACCENT_AMBER,
        };

        // Soft glowing outer halo (3 layered alpha rings).
        draw_circle_ring(canvas, cx, cy, r + 6, r + 2, ring_accent, 28);
        draw_circle_ring(canvas, cx, cy, r + 3, r, ring_accent, 75);
        // Dark dial body + subtle recessed inner disc + crisp outer bezel.
        fill_circle(canvas, cx, cy, r, BG_DIAL);
        if r > 20 {
            fill_circle(canvas, cx, cy, (r * 78) / 100, BG_DIAL_INNER);
        }
        draw_circle_ring(canvas, cx, cy, r, r - 2, BORDER_DIAL, 255);
        draw_circle_ring(canvas, cx, cy, r, r - 1, ring_accent, 140);

        // In Stopwatch mode, paint a glowing clockwise radial progress sweep around the rim!
        if self.mode == ClockMode::Stopwatch {
            let sw_ms = (self.stopwatch_elapsed_ns() / 1_000_000) % 60_000;
            let sweep_tenths = ((sw_ms * 3600) / 60_000) as i32;
            if sweep_tenths > 0 {
                let sweep_col = if self.stopwatch_running() {
                    ACCENT_AMBER
                } else {
                    ACCENT_CYAN
                };
                draw_radial_arc(
                    canvas,
                    cx,
                    cy,
                    r - 2,
                    (r - 7).max(4),
                    sweep_tenths,
                    sweep_col,
                    210,
                );
            }
        }

        // 60 minute ticks + 12 bold hour markers.
        let tick_outer = r - 5;
        for step in 0..60i32 {
            let deg = step * 6;
            let (s, c) = (sin_deg(deg), cos_deg(deg));
            let is_cardinal = step % 15 == 0;
            let is_hour = step % 5 == 0;

            let tick_len = if is_cardinal {
                (r / 6).clamp(8, 16)
            } else if is_hour {
                (r / 9).clamp(6, 12)
            } else {
                (r / 18).clamp(3, 6)
            };
            let tick_inner = (tick_outer - tick_len).max(4);
            let x0 = cx + (s * tick_inner) / 10_000;
            let y0 = cy - (c * tick_inner) / 10_000;
            let x1 = cx + (s * tick_outer) / 10_000;
            let y1 = cy - (c * tick_outer) / 10_000;

            if is_cardinal {
                let col = if self.mode == ClockMode::Stopwatch {
                    ACCENT_AMBER
                } else {
                    ACCENT_CYAN
                };
                draw_thick_line(canvas, x0, y0, x1, y1, 3, col);
            } else if is_hour {
                draw_thick_line(canvas, x0, y0, x1, y1, 2, TEXT_SECONDARY);
            } else {
                draw_thick_line(canvas, x0, y0, x1, y1, 1, TEXT_DIM);
            }
        }

        // Crisp cardinal numerals (12, 3, 6, 9) when dial has plenty of breathing room.
        if r >= 72 {
            let num_r = r - 25;
            let labels: [(&str, i32, i32); 4] = [
                ("12", cx - 8, cy - num_r - 4),
                ("3", cx + num_r - 3, cy - 4),
                ("6", cx - 4, cy + num_r - 4),
                ("9", cx - num_r - 4, cy - 4),
            ];
            for (txt, lx, ly) in labels {
                if lx >= 0 && ly >= 0 {
                    draw_transparent_str_8x8(canvas, lx as u32, ly as u32, txt, TEXT_MUTED);
                }
            }
        }

        // Dial hands.
        match self.mode {
            ClockMode::Clock => {
                // Angles in tenths of a degree (`0..3600`, clockwise from 12 o'clock).
                let sec_tenths = if self.smooth_sweep {
                    ((dt.second as i32) * 1000 + (subsec_ms as i32)) * 6 / 100
                } else {
                    (dt.second as i32) * 60
                };
                let min_tenths = (dt.minute as i32) * 60 + (dt.second as i32);
                let hour12 = (dt.hour % 12) as i32;
                let hour_tenths = hour12 * 300 + (dt.minute as i32) * 5;

                // Hour hand: thick slate-white.
                draw_dial_hand(
                    canvas,
                    cx,
                    cy,
                    hour_tenths,
                    (r * 52) / 100,
                    (r * 12) / 100,
                    5,
                    TEXT_PRIMARY,
                );
                // Minute hand: medium vibrant cyan.
                draw_dial_hand(
                    canvas,
                    cx,
                    cy,
                    min_tenths,
                    (r * 74) / 100,
                    (r * 14) / 100,
                    3,
                    ACCENT_CYAN,
                );
                // Second hand: slim amber needle with counterweight tail.
                draw_dial_hand(
                    canvas,
                    cx,
                    cy,
                    sec_tenths,
                    (r * 84) / 100,
                    (r * 20) / 100,
                    2,
                    ACCENT_AMBER,
                );
            }
            ClockMode::Stopwatch => {
                let sw_ms = self.stopwatch_elapsed_ns() / 1_000_000;
                let sec_ms = (sw_ms % 60_000) as i32;
                let min_sec = ((sw_ms / 1000) % 3600) as i32;
                let sec_tenths = (sec_ms * 3600) / 60_000;
                let min_tenths = min_sec; // 3600s = 360.0 deg

                // Sub-label inside lower half of dial.
                if r >= 54 {
                    let badge = if self.stopwatch_running() {
                        "RUN"
                    } else if sw_ms > 0 {
                        "PAUSE"
                    } else {
                        "00.00"
                    };
                    let bx = cx - ((badge.len() as i32) * 4);
                    let by = cy + (r / 3);
                    if bx >= 0 && by >= 0 {
                        draw_transparent_str_8x8(
                            canvas,
                            bx as u32,
                            by as u32,
                            badge,
                            if self.stopwatch_running() {
                                ACCENT_GREEN
                            } else {
                                TEXT_MUTED
                            },
                        );
                    }
                }

                // Minute accumulator hand (cyan).
                draw_dial_hand(
                    canvas,
                    cx,
                    cy,
                    min_tenths,
                    (r * 58) / 100,
                    (r * 12) / 100,
                    4,
                    ACCENT_CYAN,
                );
                // Active stopwatch sweeping hand (amber/coral).
                draw_dial_hand(
                    canvas,
                    cx,
                    cy,
                    sec_tenths,
                    (r * 84) / 100,
                    (r * 20) / 100,
                    2,
                    ACCENT_CORAL,
                );
            }
        }

        // Layered center hub pin.
        fill_circle(canvas, cx, cy, 6, ACCENT_AMBER);
        fill_circle(canvas, cx, cy, 3, BG_DIAL);
        fill_circle(canvas, cx, cy, 1, TEXT_PRIMARY);
    }

    #[allow(clippy::too_many_arguments)]
    fn render_digital_panel(
        &self,
        canvas: &mut Canvas<'_>,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        dt: &UtcDateTime,
        has_rtc: bool,
    ) {
        let (main_text, am_pm, main_col) = match self.mode {
            ClockMode::Clock => {
                let (hms, suffix) = dt.format_time(self.use_24h);
                (hms, suffix, TEXT_PRIMARY)
            }
            ClockMode::Stopwatch => {
                let sw = self.format_stopwatch();
                let col = if self.stopwatch_running() {
                    ACCENT_AMBER
                } else {
                    TEXT_PRIMARY
                };
                (sw, None, col)
            }
        };

        // Pick largest clean integer scale (3x, 2x, or 1x) that fits comfortably inside `w` & `h`.
        let char_count = main_text.len() as u32;
        let am_pm_extra = if am_pm.is_some() { 26u32 } else { 0u32 };
        let scale = if char_count * 24 + am_pm_extra + 16 <= w && h >= 112 {
            3u32
        } else if char_count * 16 + am_pm_extra + 12 <= w && h >= 76 {
            2u32
        } else {
            1u32
        };

        let glyph_w = 8 * scale;
        let glyph_h = 16 * scale;
        let time_w = char_count * glyph_w;
        let total_row_w = time_w + am_pm_extra;

        let well_h = (glyph_h + 16).min(h.saturating_sub(36).max(glyph_h + 8));
        let date_block_h = 44u32;
        let stack_h = well_h + 8 + date_block_h;
        let start_y = y + h.saturating_sub(stack_h) / 2;

        // Digital readout recessed well.
        let well_w = (total_row_w + 24).min(w);
        let well_x = x + w.saturating_sub(well_w) / 2;
        canvas.fill_rounded_rect(well_x, start_y, well_w, well_h, 6, BG_WELL);
        canvas.draw_rect_outline(well_x, start_y, well_w, well_h, BORDER_CARD);

        let text_x = well_x + well_w.saturating_sub(total_row_w) / 2;
        let text_y = start_y + well_h.saturating_sub(glyph_h) / 2;
        draw_scaled_str_8x16(canvas, text_x, text_y, &main_text, scale, main_col);

        if let Some(tag) = am_pm {
            let ax = text_x + time_w + 6;
            let ay = text_y + glyph_h.saturating_sub(14);
            if ax + 20 <= well_x + well_w {
                canvas.fill_rounded_rect(ax, ay, 22, 14, 3, PILL_ACTIVE_CYAN);
                canvas.draw_str(ax + 3, ay + 3, tag, TEXT_PRIMARY, PILL_ACTIVE_CYAN);
            }
        }

        // Date & Uptime rows underneath the digital well.
        let mut iy = start_y + well_h + 10;
        let date_line = match self.mode {
            ClockMode::Clock => {
                if has_rtc {
                    dt.format_date()
                } else {
                    String::from("RTC unavailable (uptime)")
                }
            }
            ClockMode::Stopwatch => {
                if has_rtc {
                    let (hms, _) = dt.format_time(self.use_24h);
                    format!("UTC {hms} | {}", dt.format_date())
                } else {
                    String::from("Space:Run/Pause  R:Reset")
                }
            }
        };
        if iy + 14 <= y + h {
            draw_centered_clipped_8x8(canvas, x, iy, w, &date_line, ACCENT_CYAN, BG_CARD);
            iy += 16;
        }

        if iy + 14 <= y + h {
            let up_line = format!("UP {}", format_uptime(self.now_mono_ns));
            let pill_w = ((up_line.len() as u32) * 8 + 16).min(w);
            let pill_x = x + w.saturating_sub(pill_w) / 2;
            canvas.fill_rounded_rect(pill_x, iy, pill_w, 16, 4, BG_WELL);
            draw_centered_clipped_8x8(canvas, pill_x, iy + 4, pill_w, &up_line, TEXT_MUTED, BG_WELL);
        }
    }

    fn render_control_pills(&mut self, canvas: &mut Canvas<'_>, x: u32, y: u32, max_w: u32) {
        let mut specs: [Option<(&'static str, u32, PillAction)>; MAX_PILLS] = [None; MAX_PILLS];
        let mut count = 0usize;

        match self.mode {
            ClockMode::Clock => {
                specs[count] = Some(("[M] Stopw", PILL_ACTIVE_TEAL, PillAction::ToggleMode));
                count += 1;
                let h_lbl = if self.use_24h { "[H] 24h" } else { "[H] 12h" };
                specs[count] = Some((h_lbl, PILL_BG, PillAction::Toggle24h));
                count += 1;
                let s_lbl = if self.smooth_sweep {
                    "[S] Sweep"
                } else {
                    "[S] Step"
                };
                specs[count] = Some((
                    s_lbl,
                    if self.smooth_sweep {
                        PILL_ACTIVE_CYAN
                    } else {
                        PILL_BG
                    },
                    PillAction::ToggleSweep,
                ));
                count += 1;
                specs[count] = Some(("[Q] Quit", PILL_QUIT_BG, PillAction::Quit));
                count += 1;
            }
            ClockMode::Stopwatch => {
                specs[count] = Some(("[M] Clock", PILL_ACTIVE_AMBER, PillAction::ToggleMode));
                count += 1;
                let run_lbl = if self.stopwatch_running() {
                    "[Spc] Pause"
                } else {
                    "[Spc] Start"
                };
                let run_bg = if self.stopwatch_running() {
                    PILL_ACTIVE_AMBER
                } else {
                    PILL_ACTIVE_TEAL
                };
                specs[count] = Some((run_lbl, run_bg, PillAction::StopwatchToggle));
                count += 1;
                specs[count] = Some(("[R] Reset", PILL_BG, PillAction::StopwatchReset));
                count += 1;
                specs[count] = Some(("[Q] Quit", PILL_QUIT_BG, PillAction::Quit));
                count += 1;
            }
        }

        let gap = 6u32;
        let pill_h = 24u32;
        let mut total_w = 0u32;
        let mut widths = [0u32; MAX_PILLS];
        for i in 0..count {
            if let Some((lbl, _, _)) = specs[i] {
                let pw = (lbl.len() as u32) * 8 + 14;
                widths[i] = pw;
                total_w = total_w.saturating_add(pw);
                if i + 1 < count {
                    total_w = total_w.saturating_add(gap);
                }
            }
        }

        // If pills exceed narrow tile width, shrink horizontal padding uniformly.
        let compact = total_w > max_w;
        if compact {
            total_w = 0;
            let each_w = max_w
                .saturating_sub(gap.saturating_mul((count as u32).saturating_sub(1)))
                / (count.max(1) as u32);
            for w_slot in widths.iter_mut().take(count) {
                *w_slot = each_w.max(24);
                total_w = total_w.saturating_add(*w_slot);
            }
            total_w = total_w.saturating_add(gap.saturating_mul((count as u32).saturating_sub(1)));
        }

        let mut cx = x + max_w.saturating_sub(total_w) / 2;
        let py = y + 4;
        self.pill_count = 0;
        for i in 0..count {
            let Some((lbl, bg, action)) = specs[i] else {
                continue;
            };
            let pw = widths[i];
            if cx + pw > x + max_w + 2 {
                break;
            }
            canvas.fill_rounded_rect(cx, py, pw, pill_h, 5, bg);
            canvas.draw_rect_outline(cx, py, pw, pill_h, BORDER_CARD);
            draw_centered_clipped_8x8(canvas, cx + 2, py + 8, pw.saturating_sub(4), lbl, TEXT_PRIMARY, bg);

            if self.pill_count < MAX_PILLS {
                self.pills[self.pill_count] = PillHitBox {
                    x: cx,
                    y: py,
                    w: pw,
                    h: pill_h,
                    action: Some(action),
                };
                self.pill_count += 1;
            }
            cx = cx.saturating_add(pw + gap);
        }
    }
}

// --- Pure `#![no_std]` integer geometry & scaled bitmap text primitives ---

fn fill_circle(canvas: &mut Canvas<'_>, cx: i32, cy: i32, radius: i32, rgb: u32) {
    if radius <= 0 {
        if cx >= 0 && cy >= 0 {
            canvas.put_pixel(cx as u32, cy as u32, rgb);
        }
        return;
    }
    let r2 = (radius as u32).saturating_mul(radius as u32);
    for dy in -radius..=radius {
        let py = cy + dy;
        if py < 0 || py >= canvas.height() as i32 {
            continue;
        }
        let dx = isqrt(r2.saturating_sub((dy * dy) as u32)) as i32;
        let x0 = (cx - dx).max(0);
        let x1 = (cx + dx).min(canvas.width() as i32 - 1);
        if x1 >= x0 {
            canvas.fill_rect(x0 as u32, py as u32, (x1 - x0 + 1) as u32, 1, rgb);
        }
    }
}

fn draw_circle_ring(
    canvas: &mut Canvas<'_>,
    cx: i32,
    cy: i32,
    r_outer: i32,
    r_inner: i32,
    rgb: u32,
    alpha: u8,
) {
    if r_outer <= 0 || alpha == 0 {
        return;
    }
    let ro2 = (r_outer as u32).saturating_mul(r_outer as u32);
    let ri = r_inner.max(0);
    let ri2 = (ri as u32).saturating_mul(ri as u32);
    let cw = canvas.width() as i32;
    let ch = canvas.height() as i32;

    for dy in -r_outer..=r_outer {
        let py = cy + dy;
        if py < 0 || py >= ch {
            continue;
        }
        let dy2 = (dy * dy) as u32;
        let dx_out = isqrt(ro2.saturating_sub(dy2)) as i32;
        if dy2 >= ri2 {
            let x0 = (cx - dx_out).max(0);
            let x1 = (cx + dx_out).min(cw - 1);
            if x1 >= x0 {
                canvas.fill_rect_alpha(x0 as u32, py as u32, (x1 - x0 + 1) as u32, 1, rgb, alpha);
            }
        } else {
            let dx_in = isqrt(ri2.saturating_sub(dy2)) as i32;
            // Left arc span: [cx - dx_out, cx - dx_in]
            let lx0 = (cx - dx_out).max(0);
            let lx1 = (cx - dx_in).min(cw - 1);
            if lx1 >= lx0 {
                canvas.fill_rect_alpha(
                    lx0 as u32,
                    py as u32,
                    (lx1 - lx0 + 1) as u32,
                    1,
                    rgb,
                    alpha,
                );
            }
            // Right arc span: [cx + dx_in, cx + dx_out]
            let rx0 = (cx + dx_in).max(0);
            let rx1 = (cx + dx_out).min(cw - 1);
            if rx1 >= rx0 {
                canvas.fill_rect_alpha(
                    rx0 as u32,
                    py as u32,
                    (rx1 - rx0 + 1) as u32,
                    1,
                    rgb,
                    alpha,
                );
            }
        }
    }
}

/// Draws a clockwise radial progress arc starting at 12 o'clock spanning `sweep_tenths`
/// (`0..=3600` tenths of a degree) between `r_inner` and `r_outer`.
#[allow(clippy::too_many_arguments)]
fn draw_radial_arc(
    canvas: &mut Canvas<'_>,
    cx: i32,
    cy: i32,
    r_outer: i32,
    r_inner: i32,
    sweep_tenths: i32,
    rgb: u32,
    alpha: u8,
) {
    let sweep = sweep_tenths.clamp(0, 3600);
    if sweep == 0 || r_outer <= r_inner {
        return;
    }
    let step_deg = 15; // 1.5° increments — dense enough for gap-free arc at any radius <= 150px
    let mut a = 0i32;
    while a <= sweep {
        let (s, c) = sin_cos_tenths(a);
        let x0 = cx + (s * r_inner) / 10_000;
        let y0 = cy - (c * r_inner) / 10_000;
        let x1 = cx + (s * r_outer) / 10_000;
        let y1 = cy - (c * r_outer) / 10_000;
        draw_thick_line_alpha(canvas, x0, y0, x1, y1, 2, rgb, alpha);
        a += step_deg;
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_dial_hand(
    canvas: &mut Canvas<'_>,
    cx: i32,
    cy: i32,
    angle_tenths: i32,
    tip_len: i32,
    tail_len: i32,
    thickness: i32,
    rgb: u32,
) {
    let (s, c) = sin_cos_tenths(angle_tenths);
    let x_tip = cx + (s * tip_len) / 10_000;
    let y_tip = cy - (c * tip_len) / 10_000;
    let x_tail = cx - (s * tail_len) / 10_000;
    let y_tail = cy + (c * tail_len) / 10_000;
    draw_thick_line(canvas, x_tail, y_tail, x_tip, y_tip, thickness, rgb);
}

fn draw_thick_line(
    canvas: &mut Canvas<'_>,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    thickness: i32,
    rgb: u32,
) {
    let dx = x1 - x0;
    let dy = y1 - y0;
    let steps = dx.abs().max(dy.abs());
    let brush_r = (thickness - 1) / 2;

    if steps == 0 {
        stamp_disc(canvas, x0, y0, brush_r, rgb);
        return;
    }

    for i in 0..=steps {
        let px = x0 + (dx * i) / steps;
        let py = y0 + (dy * i) / steps;
        stamp_disc(canvas, px, py, brush_r, rgb);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_thick_line_alpha(
    canvas: &mut Canvas<'_>,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    thickness: i32,
    rgb: u32,
    alpha: u8,
) {
    let dx = x1 - x0;
    let dy = y1 - y0;
    let steps = dx.abs().max(dy.abs());
    let brush_r = (thickness - 1) / 2;
    if steps == 0 {
        stamp_disc_alpha(canvas, x0, y0, brush_r, rgb, alpha);
        return;
    }
    for i in 0..=steps {
        let px = x0 + (dx * i) / steps;
        let py = y0 + (dy * i) / steps;
        stamp_disc_alpha(canvas, px, py, brush_r, rgb, alpha);
    }
}

#[inline]
fn stamp_disc(canvas: &mut Canvas<'_>, cx: i32, cy: i32, r: i32, rgb: u32) {
    if r <= 0 {
        if cx >= 0 && cy >= 0 {
            canvas.put_pixel(cx as u32, cy as u32, rgb);
        }
        return;
    }
    let r2 = r * r;
    for dy in -r..=r {
        for dx in -r..=r {
            if dx * dx + dy * dy <= r2 {
                let px = cx + dx;
                let py = cy + dy;
                if px >= 0 && py >= 0 {
                    canvas.put_pixel(px as u32, py as u32, rgb);
                }
            }
        }
    }
}

#[inline]
fn stamp_disc_alpha(canvas: &mut Canvas<'_>, cx: i32, cy: i32, r: i32, rgb: u32, alpha: u8) {
    if r <= 0 {
        if cx >= 0 && cy >= 0 {
            canvas.blend_pixel(cx as u32, cy as u32, rgb, alpha);
        }
        return;
    }
    let r2 = r * r;
    for dy in -r..=r {
        for dx in -r..=r {
            if dx * dx + dy * dy <= r2 {
                let px = cx + dx;
                let py = cy + dy;
                if px >= 0 && py >= 0 {
                    canvas.blend_pixel(px as u32, py as u32, rgb, alpha);
                }
            }
        }
    }
}

fn draw_scaled_str_8x16(
    canvas: &mut Canvas<'_>,
    x: u32,
    y: u32,
    text: &str,
    scale: u32,
    fg: u32,
) {
    let scale = scale.max(1);
    let step = 8 * scale;
    let mut cx = x;
    for ch in text.chars() {
        let bits = glyph_8x16(ch);
        for (row, &row_bits) in bits.iter().enumerate() {
            if row_bits == 0 {
                continue;
            }
            let py = y + (row as u32) * scale;
            for col in 0..8u32 {
                if ((row_bits >> (7 - col)) & 1) != 0 {
                    canvas.fill_rect(cx + col * scale, py, scale, scale, fg);
                }
            }
        }
        cx = cx.saturating_add(step);
    }
}

fn draw_transparent_str_8x8(canvas: &mut Canvas<'_>, x: u32, y: u32, text: &str, fg: u32) {
    let mut cx = x;
    for ch in text.chars() {
        let bits = cairn_gpu::glyph(ch);
        for (row, &row_bits) in bits.iter().enumerate() {
            if row_bits == 0 {
                continue;
            }
            for col in 0..8u32 {
                if ((row_bits >> (7 - col)) & 1) != 0 {
                    canvas.put_pixel(cx + col, y + (row as u32), fg);
                }
            }
        }
        cx = cx.saturating_add(8);
    }
}

fn draw_centered_clipped_8x8(
    canvas: &mut Canvas<'_>,
    x: u32,
    y: u32,
    max_px: u32,
    text: &str,
    fg: u32,
    bg: u32,
) {
    let max_chars = (max_px / 8) as usize;
    if max_chars == 0 {
        return;
    }
    let char_len = text.chars().count().min(max_chars);
    let text_w = (char_len as u32) * 8;
    let tx = x + max_px.saturating_sub(text_w) / 2;
    for (i, ch) in text.chars().take(max_chars).enumerate() {
        canvas.draw_char(tx + (i as u32) * 8, y, ch, fg, bg);
    }
}

// --- Zero-copy `MemoryObject` surface & `fb-svc` event loop ---

struct ClockSurface {
    width: u32,
    height: u32,
    cap: CapId,
    va: u64,
    len: u64,
}

impl ClockSurface {
    fn allocate(width: u32, height: u32) -> Option<Self> {
        let width = width.clamp(MIN_GUI_W, MAX_GUI_W);
        let height = height.clamp(MIN_GUI_H, MAX_GUI_H);
        let byte_len = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
        let pages = (byte_len as u64).div_ceil(PAGE_SIZE as u64).max(1);

        cairn::__rt::with_runtime(|rt| {
            let alloc_ud = rt.alloc_ud();
            let alloc_cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_MEM_ALLOC,
                    cap_or_grant: CapId::SELF_QUOTA.raw(),
                    user_data: alloc_ud,
                    args: [pages, 0, 0, 0],
                    ..Sqe::default()
                })
                .ok()?;
            if alloc_cqe.result < 0 {
                return None;
            }
            let cap = CapId(alloc_cqe.result as u32);
            let map_ud = rt.alloc_ud();
            let map_cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_MEM_MAP,
                    cap_or_grant: cap.raw(),
                    user_data: map_ud,
                    args: [
                        CapId::SELF_DOMAIN.raw() as u64,
                        0,
                        (cap_rights::READ | cap_rights::WRITE) as u64,
                        0,
                    ],
                    ..Sqe::default()
                })
                .ok()?;
            if map_cqe.result < (byte_len as i64) || map_cqe.aux64 == 0 {
                let close_ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_CLOSE,
                    cap_or_grant: cap.raw(),
                    user_data: close_ud,
                    ..Sqe::default()
                });
                return None;
            }
            Some(Self {
                width,
                height,
                cap,
                va: map_cqe.aux64,
                len: map_cqe.result as u64,
            })
        })
        .flatten()
    }

    fn pixels_mut(&mut self) -> &mut [u32] {
        let count = (self.width as usize) * (self.height as usize);
        unsafe { slice::from_raw_parts_mut(self.va as *mut u32, count) }
    }

    fn release(self) {
        let _ = cairn::__rt::with_runtime(|rt| {
            let unmap_ud = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: unmap_ud,
                args: [self.va, self.len, 0, 0],
                ..Sqe::default()
            });
            let close_ud = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: self.cap.raw(),
                user_data: close_ud,
                ..Sqe::default()
            });
        });
    }
}

fn connect_fb_from_env() -> Option<FbServiceClient> {
    let prod_va = env::var::<u64>("FB_PROD_VA")?;
    let cons_va = env::var::<u64>("FB_CONS_VA")?;
    let sq_va = env::var::<u64>("FB_SQ_VA")?;
    let cq_va = env::var::<u64>("FB_CQ_VA")?;
    let ring_len = env::var::<u64>("FB_RING_LEN")? as u32;
    let slab_va = env::var::<u64>("FB_SLAB_VA")?;
    let slab_slot = env::var::<u64>("FB_SLAB_SLOT")? as u16;
    let slab_gen = env::var::<u64>("FB_SLAB_GEN")? as u16;
    let slab_slot_size = env::var::<u64>("FB_SLAB_SLOT_SIZE")? as u32;
    let slab_slot_count = env::var::<u64>("FB_SLAB_SLOT_COUNT")? as u32;
    let doorbell = env::var::<CapId>("FB_DOORBELL_CAP").unwrap_or(CapId::INVALID);
    let endpoint = env::var::<CapId>("FB_ENDPOINT_CAP").unwrap_or(CapId::INVALID);

    if prod_va == 0
        || cons_va == 0
        || sq_va == 0
        || cq_va == 0
        || ring_len == 0
        || slab_va == 0
        || slab_slot_size == 0
        || slab_slot_count < 2
    {
        return None;
    }

    let ring = unsafe {
        RingProducer::new(
            NonNull::new(prod_va as *mut ProducerControl)?,
            NonNull::new(cons_va as *mut ConsumerControl)?,
            NonNull::new(sq_va as *mut Sqe)?,
            ring_len,
            NonNull::new(cq_va as *mut Cqe)?,
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            slab_va as *mut u8,
            slab_slot,
            slab_gen,
            slab_slot_size,
            slab_slot_count,
        )
    };
    Some(FbServiceClient::new(ring, slab, doorbell).with_endpoint(endpoint))
}

fn reattach_surface(
    fb: &mut FbServiceClient,
    surface_id: u32,
    surface: &mut ClockSurface,
    attach_seq: &mut u64,
    new_w: u32,
    new_h: u32,
) -> bool {
    let clamped_w = new_w.clamp(MIN_GUI_W, MAX_GUI_W);
    let clamped_h = new_h.clamp(MIN_GUI_H, MAX_GUI_H);
    if clamped_w == surface.width && clamped_h == surface.height {
        return false;
    }
    // Under a tight 4 MiB quota, try requested size first; if a simultaneous old+new surface
    // allocation exceeds quota, gracefully fall back to a proportionally fitted size.
    let new_surf = ClockSurface::allocate(clamped_w, clamped_h)
        .or_else(|| ClockSurface::allocate((clamped_w * 3) / 4, (clamped_h * 3) / 4));
    let Some(new_surf) = new_surf else {
        return false;
    };
    *attach_seq = attach_seq.wrapping_add(1);
    let token = 0x434C_4B57_0000_0000u64 | (*attach_seq << 16) | (surface_id as u64);
    let ok = cairn::__rt::with_runtime(|rt| {
        fb.surface_attach_mem(
            rt.sys,
            surface_id,
            new_surf.width,
            new_surf.height,
            new_surf.cap,
            token,
        )
        .is_ok()
    })
    .unwrap_or(false);
    if ok {
        let old = core::mem::replace(surface, new_surf);
        old.release();
        true
    } else {
        new_surf.release();
        false
    }
}

fn poll_lifecycle_exit() -> bool {
    while let Some(ev) = lifecycle::try_next() {
        match ev.event() {
            LifecycleEvent::Interrupt
            | LifecycleEvent::Stop { .. }
            | LifecycleEvent::Shutdown { .. } => {
                ev.ack(LifecycleState::Draining);
                return true;
            }
            _ => {
                ev.ack(LifecycleState::Running);
            }
        }
    }
    lifecycle::is_cancelled()
}

/// Entrypoint for `clock --gui`: connects to `fb-svc`, creates `"Cairn Clock"`,
/// and runs the zero-busy-spin `OP_WAIT_ANY` analog/digital clock & stopwatch loop.
pub(crate) fn run_gui() -> Result<()> {
    let mut fb = connect_fb_from_env()
        .ok_or(Error::NotAvailable("fb-svc channel (launch inside `just gui`)"))?;
    let mut attach_seq: u64 = 1;

    // Create compositor surface first and query assigned tile size so our very first
    // MemoryObject allocation matches the exact compositor tile geometry.
    let surface_id = cairn::__rt::try_with_runtime(|rt| {
        let sys_ring: &mut SystemRing = rt.sys;
        fb.surface_create(
            sys_ring,
            DEFAULT_GUI_W,
            DEFAULT_GUI_H,
            TrustTier::User,
            "Cairn Clock",
        )
        .map_err(Error::Errno)
    })?;

    let (init_w, init_h) =
        cairn::__rt::with_runtime(|rt| fb.surface_resize_info(rt.sys, surface_id))
            .and_then(core::result::Result::ok)
            .filter(|&(w, h)| w >= MIN_GUI_W && h >= MIN_GUI_H)
            .unwrap_or((DEFAULT_GUI_W, DEFAULT_GUI_H));

    let mut surface = ClockSurface::allocate(init_w, init_h)
        .or_else(|| ClockSurface::allocate(DEFAULT_GUI_W, DEFAULT_GUI_H))
        .ok_or(Error::NotAvailable("MemoryObject backing"))?;

    let attach_res = cairn::__rt::try_with_runtime(|rt| {
        let token = 0x434C_4B57_0000_0000u64 | (attach_seq << 16) | (surface_id as u64);
        fb.surface_attach_mem(
            rt.sys,
            surface_id,
            surface.width,
            surface.height,
            surface.cap,
            token,
        )
        .map_err(Error::Errno)
    });
    if let Err(e) = attach_res {
        let _ = cairn::__rt::with_runtime(|rt| {
            let _ = fb.surface_destroy(rt.sys, surface_id);
        });
        surface.release();
        return Err(e);
    }

    lifecycle::set_state(LifecycleState::Running);

    let init_mono = time::now_ns();
    let init_wall = time::wall_clock_unix_secs();
    let mut state = ClockWidgetState::new(init_wall, init_mono);
    let mut events = [FbInputEvent::default(); 16];
    let mut last_draw_ns = 0u64;
    let mut last_wall_sync_ns = init_mono;
    let mut last_rendered_sec = u64::MAX;
    let mut need_redraw = true;
    let mut tick_fallback = 0u32;

    loop {
        if poll_lifecycle_exit() {
            break;
        }

        let now_ns = time::now_ns();
        // Periodically re-sync wall clock every 60s (or once if RTC wasn't ready yet).
        if (state.wall_base_secs == 0 && now_ns.saturating_sub(last_wall_sync_ns) >= 5_000_000_000)
            || now_ns.saturating_sub(last_wall_sync_ns) >= 60_000_000_000
        {
            last_wall_sync_ns = now_ns;
            let wall = time::wall_clock_unix_secs();
            state.resync_wall_clock(wall, now_ns);
        } else {
            state.update_now(now_ns);
        }

        let interval_ns = state.frame_interval_ns();
        let active_high_rate = interval_ns <= ACTIVE_FRAME_NS;
        let (cur_wall_sec, _, _) = state.current_wall_time();
        let cur_up_sec = now_ns / 1_000_000_000;
        let sec_key = cur_wall_sec ^ cur_up_sec.rotate_left(32);

        let cadence_due = last_draw_ns == 0
            || now_ns.saturating_sub(last_draw_ns) >= interval_ns
            || (now_ns == 0 && tick_fallback.is_multiple_of(4));
        if cadence_due && (active_high_rate || sec_key != last_rendered_sec || now_ns == 0) {
            need_redraw = true;
        }

        if need_redraw {
            last_draw_ns = now_ns;
            last_rendered_sec = sec_key;
            let sw = surface.width;
            let sh = surface.height;
            {
                let mut canvas = Canvas::new(sw, sh, sw, surface.pixels_mut());
                state.render(&mut canvas);
            }
            let present_ok = cairn::__rt::with_runtime(|rt| {
                fb.surface_present(rt.sys, surface_id, 0, 0, sw, sh)
                    .is_ok()
            })
            .unwrap_or(false);
            if !present_ok {
                break;
            }
            need_redraw = false;
        }

        // Poll compositor input events; Err indicates window closed via [x] or Super+Q.
        let poll_res = cairn::__rt::with_runtime(|rt| {
            fb.poll_input(rt.sys, surface_id, &mut events)
        });
        let n = match poll_res {
            Some(Ok(count)) => count,
            Some(Err(_)) | None => break,
        };

        let mut should_exit = false;
        for ev in &events[..n] {
            match ev.kind {
                fb_input_kind::RESIZE => {
                    if ev.x > 0
                        && ev.y > 0
                        && reattach_surface(
                            &mut fb,
                            surface_id,
                            &mut surface,
                            &mut attach_seq,
                            ev.x as u32,
                            ev.y as u32,
                        )
                    {
                        need_redraw = true;
                    }
                }
                fb_input_kind::POINTER_BUTTON if ev.pressed() && ev.ascii_or_btn == 0 => {
                    let (redraw, quit) = state.handle_click(ev.x, ev.y);
                    need_redraw |= redraw;
                    if quit {
                        should_exit = true;
                        break;
                    }
                }
                fb_input_kind::KEY if ev.pressed() => {
                    let (redraw, quit) = state.handle_key(ev.code, ev.ascii());
                    need_redraw |= redraw;
                    if quit {
                        should_exit = true;
                        break;
                    }
                }
                _ => {}
            }
        }
        if should_exit {
            break;
        }

        if !need_redraw {
            tick_fallback = tick_fallback.wrapping_add(1);
            let elapsed = time::now_ns().saturating_sub(last_draw_ns);
            let wait_ns = state
                .frame_interval_ns()
                .saturating_sub(elapsed)
                .clamp(5_000_000, INPUT_WAIT_SLICE_NS);
            let _ = cairn::__rt::with_runtime(|rt| {
                let wait_ud = rt.alloc_ud();
                let _ = rt.sys.wait_any(
                    [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                    wait_ns,
                    wait_ud,
                );
            });
        }
    }

    let _ = cairn::__rt::with_runtime(|rt| {
        let _ = fb.surface_destroy(rt.sys, surface_id);
    });
    surface.release();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn fixed_point_trig_lut_unit_circle_and_cardinals() {
        assert_eq!((sin_deg(0), cos_deg(0)), (0, 10_000));
        assert_eq!((sin_deg(90), cos_deg(90)), (10_000, 0));
        assert_eq!((sin_deg(180), cos_deg(180)), (0, -10_000));
        assert_eq!((sin_deg(270), cos_deg(270)), (-10_000, 0));

        // Verify sin^2 + cos^2 == 10_000^2 within tight rounding margin for all 360 degrees.
        for deg in 0..360 {
            let s = sin_deg(deg) as i64;
            let c = cos_deg(deg) as i64;
            let norm2 = s * s + c * c;
            assert!(
                (norm2 - 100_000_000).abs() < 25_000,
                "deg={deg}: sin={s}, cos={c}, norm2={norm2}"
            );
        }

        // Midpoint interpolation at 45.0 deg.
        let (s45, c45) = sin_cos_tenths(450);
        assert_eq!(s45, 7071);
        assert_eq!(c45, 7071);

        assert_eq!(isqrt(0), 0);
        assert_eq!(isqrt(1), 1);
        assert_eq!(isqrt(100), 10);
        assert_eq!(isqrt(10_000), 100);
        assert_eq!(isqrt(99), 9);
    }

    #[test]
    fn stopwatch_modes_keybindings_and_clickable_pills() {
        // Sun 2026-12-27 09:31:10 UTC = 1_798_363_870.
        let mut st = ClockWidgetState::new(1_798_363_870, 1_000_000_000);
        assert_eq!(st.mode, ClockMode::Clock);
        assert!(st.use_24h);
        assert!(st.smooth_sweep);
        assert_eq!(st.frame_interval_ns(), ACTIVE_FRAME_NS);

        // Toggle 24h -> 12h and sweep -> 1 Hz step.
        assert_eq!(st.handle_key(KEY_H, Some(b'h')), (true, false));
        assert!(!st.use_24h);
        assert_eq!(st.handle_key(KEY_S, Some(b's')), (true, false));
        assert!(!st.smooth_sweep);
        assert_eq!(st.frame_interval_ns(), STEP_FRAME_NS);

        // Render in landscape (640x420) and portrait (360x520) and verify non-empty dirty rect.
        let mut buf_land = vec![0u32; 640 * 420];
        let mut canvas_land = Canvas::new(640, 420, 640, &mut buf_land);
        st.render(&mut canvas_land);
        assert!(canvas_land.dirty_rect().is_some());
        assert_eq!(st.pill_count, 4);

        // Click first pill ([M] Stopw) -> switches into Stopwatch mode!
        let p0 = st.pills[0];
        assert_eq!(
            st.handle_click((p0.x + 8) as i32, (p0.y + 8) as i32),
            (true, false)
        );
        assert_eq!(st.mode, ClockMode::Stopwatch);
        assert!(!st.stopwatch_running());
        assert_eq!(st.format_stopwatch(), "00:00.00");

        // Start stopwatch via Space, advance 12.34 s, pause via Space, verify MM:SS.cc.
        assert_eq!(st.handle_key(KEY_SPACE, Some(b' ')), (true, false));
        assert!(st.stopwatch_running());
        assert_eq!(st.frame_interval_ns(), ACTIVE_FRAME_NS);

        st.update_now(1_000_000_000 + 12_340_000_000);
        assert_eq!(st.format_stopwatch(), "00:12.34");

        // Render stopwatch in portrait mode (360x520) with active radial progress sweep.
        let mut buf_port = vec![0u32; 360 * 520];
        let mut canvas_port = Canvas::new(360, 520, 360, &mut buf_port);
        st.render(&mut canvas_port);
        assert!(canvas_port.dirty_rect().is_some());

        // Pause & verify elapsed freezes even as monotonic clock advances.
        assert_eq!(st.handle_key(KEY_SPACE, Some(b' ')), (true, false));
        assert!(!st.stopwatch_running());
        st.update_now(1_000_000_000 + 50_000_000_000);
        assert_eq!(st.format_stopwatch(), "00:12.34");

        // Reset via `r`.
        assert_eq!(st.handle_key(KEY_R, Some(b'r')), (true, false));
        assert_eq!(st.format_stopwatch(), "00:00.00");

        // Quit via `q` or `Esc`.
        assert_eq!(st.handle_key(KEY_Q, Some(b'q')), (false, true));
        assert_eq!(st.handle_key(KEY_ESC, Some(0x1B)), (false, true));
    }
}
