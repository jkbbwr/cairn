//! `cairn-egui`: Native `egui` software renderer and event-driven window loop
//! built on top of `cairn-window` (`cairn.fb.v1`) and Cairn's native Rust `std`.

pub mod input;
pub mod raster;

use std::io;
use std::thread;
use std::time::{Duration, Instant};

pub use cairn_window::{Window, WindowEvent, pack_bgrx};
pub use egui;
pub use raster::{DirtyTracker, SoftwareRasterizer, diff_dirty_rect};

use input::InputState;

/// Target frame interval (ms) while actively interacting or animating (~60 FPS).
pub const ACTIVE_SLEEP_MS: u64 = 16;
/// Intermediate idle polling interval (ms) after brief inactivity (~30 Hz).
pub const IDLE_MID_SLEEP_MS: u64 = 33;
/// Deep idle polling interval (ms) when completely at rest (~20 Hz, ~0% CPU).
pub const IDLE_DEEP_SLEEP_MS: u64 = 50;

const IDLE_MID_THRESHOLD: u32 = 8;
const IDLE_DEEP_THRESHOLD: u32 = 24;
const MAX_SCHEDULED_DELAY: Duration = Duration::from_secs(3600);

/// Runtime frame, idle-parking, and dirty-rect telemetry for `cairn-egui`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameStats {
    /// Total frames where `egui::Context::run` and software rasterization executed.
    pub frames_rendered: u64,
    /// Total idle event-loop ticks where `ctx.run`, rasterization, and `present` were skipped.
    pub frames_skipped_idle: u64,
    /// Total rendered frames where 0 pixels changed so `present` IPC was skipped completely.
    pub frames_skipped_unchanged: u64,
    /// Tight dirty rectangle `(x, y, w, h)` emitted on the most recent changed frame.
    pub last_dirty_rect: Option<(u32, u32, u32, u32)>,
}

/// Outcome of a single [`EguiAppRunner::step_buffer`] event-loop iteration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    /// Frame was rendered and pixels changed; caller should present `(x, y, w, h)`.
    Present { x: u32, y: u32, w: u32, h: u32 },
    /// Frame was rendered, but zero pixels changed; caller skips `present`.
    Unchanged,
    /// App is idle; `ctx.run`, rasterization, and `present` were all skipped.
    Idle { sleep_ms: u64 },
}

/// Returns `true` if a new `egui` frame should be rendered at `now`.
#[inline]
pub fn should_render_frame(
    needs_repaint: bool,
    next_repaint_at: Option<Instant>,
    now: Instant,
) -> bool {
    needs_repaint || next_repaint_at.is_some_and(|deadline| now >= deadline)
}

/// Translates `egui`'s requested `repaint_delay` into an optional wakeup deadline.
///
/// - `Duration::ZERO`: paces continuous animations at ~60 FPS (`frame_start + 16ms`).
/// - Finite delays `< 1 hour` (e.g. cursor blink or `request_repaint_after(250ms)`):
///   schedules an exact wakeup at `now + repaint_delay`.
/// - `Duration::MAX` (or `>= 1 hour`): returns `None` so the app parks at ~0% CPU
///   until an input or resize event arrives.
#[inline]
pub fn next_repaint_deadline(
    frame_start: Instant,
    now: Instant,
    repaint_delay: Duration,
) -> Option<Instant> {
    if repaint_delay.is_zero() {
        Some(frame_start + Duration::from_millis(ACTIVE_SLEEP_MS))
    } else if repaint_delay < MAX_SCHEDULED_DELAY {
        now.checked_add(repaint_delay)
    } else {
        None
    }
}

/// Computes the sleep slice in milliseconds for an idle event-loop iteration.
///
/// Smoothly backs off from [`ACTIVE_SLEEP_MS`] (16 ms) -> [`IDLE_MID_SLEEP_MS`] (33 ms)
/// -> [`IDLE_DEEP_SLEEP_MS`] (50 ms) as consecutive `idle_ticks` accumulate, while always
/// clamping to the remaining time until `next_repaint_at` so scheduled repaints (e.g.
/// `request_repaint_after(250ms)`) wake right on schedule.
#[inline]
pub fn compute_sleep_ms(
    next_repaint_at: Option<Instant>,
    now: Instant,
    idle_ticks: u32,
) -> u64 {
    let base_ms = if idle_ticks < IDLE_MID_THRESHOLD {
        ACTIVE_SLEEP_MS
    } else if idle_ticks < IDLE_DEEP_THRESHOLD {
        IDLE_MID_SLEEP_MS
    } else {
        IDLE_DEEP_SLEEP_MS
    };

    match next_repaint_at {
        Some(deadline) if now >= deadline => 0,
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(now);
            let rem_ms = remaining.as_millis().min(u64::MAX as u128) as u64;
            let rem_ms = if rem_ms == 0 && !remaining.is_zero() {
                1
            } else {
                rem_ms
            };
            base_ms.min(rem_ms)
        }
        None => base_ms,
    }
}

/// Event-driven idle-parking scheduler tracking repaint deadlines and idle backoff.
#[derive(Clone, Copy, Debug)]
pub struct IdleScheduler {
    needs_repaint: bool,
    next_repaint_at: Option<Instant>,
    idle_ticks: u32,
}

impl IdleScheduler {
    pub fn new(now: Instant) -> Self {
        Self {
            needs_repaint: true,
            next_repaint_at: Some(now),
            idle_ticks: 0,
        }
    }

    /// Marks the surface as needing an immediate repaint (startup, input, resize).
    #[inline]
    pub fn mark_needs_repaint(&mut self) {
        self.needs_repaint = true;
        self.idle_ticks = 0;
    }

    #[inline]
    pub fn needs_repaint(&self) -> bool {
        self.needs_repaint
    }

    #[inline]
    pub fn next_repaint_at(&self) -> Option<Instant> {
        self.next_repaint_at
    }

    #[inline]
    pub fn idle_ticks(&self) -> u32 {
        self.idle_ticks
    }

    #[inline]
    pub fn should_render(&self, now: Instant) -> bool {
        should_render_frame(self.needs_repaint, self.next_repaint_at, now)
    }

    /// Records completion of a rendered frame and arms the next wakeup from `repaint_delay`.
    pub fn on_frame_rendered(
        &mut self,
        frame_start: Instant,
        now: Instant,
        repaint_delay: Duration,
    ) {
        self.needs_repaint = false;
        self.idle_ticks = 0;
        self.next_repaint_at = next_repaint_deadline(frame_start, now, repaint_delay);
    }

    /// Records an idle iteration and returns the clamped sleep duration in milliseconds.
    pub fn on_idle_tick(&mut self, now: Instant) -> u64 {
        let sleep_ms = compute_sleep_ms(self.next_repaint_at, now, self.idle_ticks);
        self.idle_ticks = self.idle_ticks.saturating_add(1);
        sleep_ms
    }
}

/// Stateful `egui` application runner combining event-driven idle parking,
/// software rasterization, shadow-buffer dirty-rect blitting, and frame telemetry.
pub struct EguiAppRunner {
    ctx: egui::Context,
    raster: SoftwareRasterizer,
    input: InputState,
    dirty: DirtyTracker,
    scheduler: IdleScheduler,
    stats: FrameStats,
    bg_bgrx: u32,
    start: Instant,
}

impl EguiAppRunner {
    /// Creates a new runner sized to `(width, height)`.
    pub fn new(width: u32, height: u32) -> Self {
        let now = Instant::now();
        Self {
            ctx: egui::Context::default(),
            raster: SoftwareRasterizer::new(),
            input: InputState::new(width, height),
            dirty: DirtyTracker::new(),
            scheduler: IdleScheduler::new(now),
            stats: FrameStats::default(),
            bg_bgrx: pack_bgrx(15, 23, 42),
            start: now,
        }
    }

    /// Overrides the background clear color (packed BGRX8888 `0x00RRGGBB`).
    pub fn set_bg_bgrx(&mut self, bg_bgrx: u32) {
        self.bg_bgrx = bg_bgrx;
    }

    /// Feeds an incoming window event from `cairn-window` into the runner.
    pub fn push_event(&mut self, ev: WindowEvent) {
        if matches!(ev, WindowEvent::Resize { .. }) {
            self.dirty.invalidate();
        }
        self.input.push_window_event(ev);
        self.scheduler.mark_needs_repaint();
    }

    #[inline]
    pub fn close_requested(&self) -> bool {
        self.input.close_requested
    }

    #[inline]
    pub fn stats(&self) -> FrameStats {
        self.stats
    }

    #[inline]
    pub fn scheduler(&self) -> &IdleScheduler {
        &self.scheduler
    }

    #[inline]
    pub fn context(&self) -> &egui::Context {
        &self.ctx
    }

    /// Executes one event-loop tick against pixel buffer `pixels`.
    ///
    /// - When idle (no pending input/resize and before `next_repaint_at`), skips
    ///   `ctx.run`, rasterization, and `present` completely and returns
    ///   [`StepOutcome::Idle`].
    /// - When active, runs `egui`, rasterizes into `pixels`, diffs against the
    ///   shadow buffer, and returns either [`StepOutcome::Present`] with the
    ///   tight dirty rectangle or [`StepOutcome::Unchanged`] if 0 pixels changed.
    pub fn step_buffer<F>(
        &mut self,
        now: Instant,
        pixels: &mut [u32],
        width: u32,
        height: u32,
        stride: u32,
        mut update: F,
    ) -> StepOutcome
    where
        F: FnMut(&egui::Context),
    {
        if self.input.resized {
            self.input.resized = false;
            self.dirty.invalidate();
            self.scheduler.mark_needs_repaint();
        }
        if self.input.dirty {
            self.scheduler.mark_needs_repaint();
        }

        if !self.scheduler.should_render(now) {
            self.stats.frames_skipped_idle += 1;
            let sleep_ms = self.scheduler.on_idle_tick(now);
            return StepOutcome::Idle { sleep_ms };
        }

        self.input.dirty = false;
        let elapsed_secs = now.saturating_duration_since(self.start).as_secs_f64();
        let raw = self.input.take_raw_input(elapsed_secs);
        let full_output = self.ctx.run(raw, |c| update(c));
        self.raster.apply_textures_delta(&full_output.textures_delta);
        let clipped = self
            .ctx
            .tessellate(full_output.shapes, full_output.pixels_per_point);

        self.raster.paint(
            pixels,
            width as usize,
            height as usize,
            stride as usize,
            self.bg_bgrx,
            &clipped,
        );
        self.stats.frames_rendered += 1;

        let repaint_delay = full_output
            .viewport_output
            .values()
            .map(|v| v.repaint_delay)
            .min()
            .unwrap_or(Duration::MAX);
        self.scheduler
            .on_frame_rendered(now, Instant::now().max(now), repaint_delay);

        match self.dirty.diff_and_sync(pixels, width, height, stride) {
            Some((x, y, w, h)) => {
                self.stats.last_dirty_rect = Some((x, y, w, h));
                StepOutcome::Present { x, y, w, h }
            }
            None => {
                self.stats.frames_skipped_unchanged += 1;
                StepOutcome::Unchanged
            }
        }
    }
}

/// Runs an interactive `egui` application inside a Cairn OS `fb-svc` window and
/// returns its [`FrameStats`] telemetry upon window close.
///
/// The loop is event-driven with dirty-rect blitting:
/// - Completely skips `ctx.run`, rasterization, and `present` while idle,
///   backing off sleep intervals smoothly (16 ms -> 33 ms -> 50 ms) while
///   honoring `egui` scheduled repaint timers (`request_repaint_after`).
/// - Diffs each rendered frame against a shadow buffer and presents only the
///   tight changed bounding box `(dx, dy, dw, dh)` via `cairn_fb_present`
///   (skipping `present` entirely when 0 pixels changed).
pub fn run_app<F>(title: &str, width: u32, height: u32, mut update: F) -> io::Result<FrameStats>
where
    F: FnMut(&egui::Context),
{
    let mut win = Window::open(title, width, height, true)?;
    let mut runner = EguiAppRunner::new(win.width(), win.height());

    loop {
        while let Some(ev) = win.poll_event() {
            runner.push_event(ev);
        }
        if runner.close_requested() {
            break;
        }

        let w = win.width();
        let h = win.height();
        let stride = win.stride();
        match runner.step_buffer(
            Instant::now(),
            win.pixels_mut(),
            w,
            h,
            stride,
            &mut update,
        ) {
            StepOutcome::Present { x, y, w, h } => {
                let _ = win.present(x, y, w, h);
            }
            StepOutcome::Unchanged => {}
            StepOutcome::Idle { sleep_ms } => {
                if sleep_ms > 0 {
                    thread::sleep(Duration::from_millis(sleep_ms));
                }
            }
        }
    }

    Ok(runner.stats())
}

/// Runs an interactive `egui` application inside a Cairn OS `fb-svc` window.
pub fn run<F>(title: &str, width: u32, height: u32, update: F) -> io::Result<()>
where
    F: FnMut(&egui::Context),
{
    run_app(title, width, height, update).map(|_| ())
}

/// Renders `frames` headless `egui` frames into an offscreen BGRX8888 pixel buffer
/// (`width * height` pixels). Useful for host unit tests and headless QEMU smoke tests.
pub fn render_headless<F>(width: u32, height: u32, frames: usize, mut update: F) -> Vec<u32>
where
    F: FnMut(&egui::Context),
{
    let ctx = egui::Context::default();
    let mut raster = SoftwareRasterizer::new();
    let mut input = InputState::new(width, height);
    let bg_bgrx = pack_bgrx(15, 23, 42);
    let mut pixels = vec![bg_bgrx; (width as usize) * (height as usize)];

    for step in 0..frames.max(1) {
        let raw = input.take_raw_input(step as f64 * 0.016);
        let full_output = ctx.run(raw, |c| update(c));
        raster.apply_textures_delta(&full_output.textures_delta);
        let clipped = ctx.tessellate(full_output.shapes, full_output.pixels_per_point);
        raster.paint(
            &mut pixels,
            width as usize,
            height as usize,
            width as usize,
            bg_bgrx,
            &clipped,
        );
    }

    pixels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_egui_renders_widgets_and_text_into_bgrx() {
        let bg = pack_bgrx(15, 23, 42);
        let mut slider_val = 42.0f32;
        let pixels = render_headless(320, 240, 2, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.heading("Cairn OS egui");
                let _ = ui.button("Click me");
                ui.add(egui::Slider::new(&mut slider_val, 0.0..=100.0).text("Level"));
            });
        });

        assert_eq!(pixels.len(), 320 * 240);
        let non_bg = pixels.iter().filter(|&&p| p != bg).count();
        assert!(
            non_bg > 5_000,
            "expected substantial egui panel/text/widget pixels, got only {non_bg}"
        );
        let mut distinct = pixels.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert!(
            distinct.len() > 8,
            "expected anti-aliased glyphs & shaded widgets (>8 distinct colors), got {}",
            distinct.len()
        );
    }

    #[test]
    fn diff_dirty_rect_identical_frames_returns_none() {
        let a = vec![0x0011_2233u32; 64 * 48];
        let b = a.clone();
        assert_eq!(diff_dirty_rect(&a, &b, 64, 48), None);
    }

    #[test]
    fn diff_dirty_rect_single_pixel_change() {
        let prev = vec![0x0000_0000u32; 64 * 48];
        let mut cur = prev.clone();
        cur[17 * 64 + 41] = 0x00FF_00AA;
        assert_eq!(diff_dirty_rect(&prev, &cur, 64, 48), Some((41, 17, 1, 1)));
    }

    #[test]
    fn diff_dirty_rect_multi_row_tight_bounding_box() {
        let prev = vec![0x0010_2030u32; 80 * 60];
        let mut cur = prev.clone();
        // Change three sparse points across rows 5, 12, and 31.
        cur[5 * 80 + 25] = 0x00FF_FFFF;
        cur[12 * 80 + 10] = 0x00AA_BBCC;
        cur[12 * 80 + 50] = 0x00AA_BBCC;
        cur[31 * 80 + 30] = 0x0012_3456;

        // Expected X range: [10..=50] -> dx=10, dw=41.
        // Expected Y range: [5..=31]  -> dy=5,  dh=27.
        assert_eq!(diff_dirty_rect(&prev, &cur, 80, 60), Some((10, 5, 41, 27)));
    }

    #[test]
    fn diff_dirty_rect_full_screen_clear() {
        let prev = vec![0x0001_0203u32; 32 * 24];
        let cur = vec![0x00FE_DCBAu32; 32 * 24];
        assert_eq!(diff_dirty_rect(&prev, &cur, 32, 24), Some((0, 0, 32, 24)));
    }

    #[test]
    fn diff_dirty_rect_resize_dimension_mismatch_returns_full_surface() {
        let prev = vec![0u32; 32 * 24];
        let cur = vec![0u32; 64 * 48];
        assert_eq!(diff_dirty_rect(&prev, &cur, 64, 48), Some((0, 0, 64, 48)));
        // Empty shadow buffer (initial frame) also returns full surface.
        assert_eq!(diff_dirty_rect(&[], &cur, 64, 48), Some((0, 0, 64, 48)));
    }

    #[test]
    fn dirty_tracker_syncs_changed_rows_and_resets_on_resize() {
        let mut tracker = DirtyTracker::new();
        let mut frame = vec![0x000F_172Au32; 40 * 30];

        // First frame -> full surface dirty.
        assert_eq!(tracker.diff_and_sync(&frame, 40, 30, 40), Some((0, 0, 40, 30)));
        // Identical second frame -> skipped completely.
        assert_eq!(tracker.diff_and_sync(&frame, 40, 30, 40), None);

        // Mutate a 3x2 patch at (12, 8).
        for y in 8..10 {
            for x in 12..15 {
                frame[y * 40 + x] = 0x00FF_AA00;
            }
        }
        assert_eq!(tracker.diff_and_sync(&frame, 40, 30, 40), Some((12, 8, 3, 2)));
        // Subsequent identical frame -> None (changed rows were synced).
        assert_eq!(tracker.diff_and_sync(&frame, 40, 30, 40), None);

        // Swapped dimensions (same pixel count 1200) must still trigger full present.
        assert_eq!(tracker.diff_and_sync(&frame, 30, 40, 30), Some((0, 0, 30, 40)));
        assert_eq!(tracker.diff_and_sync(&frame, 30, 40, 30), None);

        // Explicit invalidate (WindowEvent::Resize) forces full present even at same WxH.
        tracker.invalidate();
        assert_eq!(tracker.diff_and_sync(&frame, 30, 40, 30), Some((0, 0, 30, 40)));
    }

    #[test]
    fn idle_scheduler_decisions_and_sleep_clamping() {
        let t0 = Instant::now();

        // Incoming input or dirty flag always wakes immediately even with no timer.
        assert!(should_render_frame(true, None, t0));
        assert!(should_render_frame(
            true,
            Some(t0 + Duration::from_secs(10)),
            t0
        ));
        // Clean with no scheduled repaint stays parked.
        assert!(!should_render_frame(false, None, t0));
        // Clean before deadline stays parked; at/after deadline wakes.
        let t250 = t0 + Duration::from_millis(250);
        assert!(!should_render_frame(false, Some(t250), t0));
        assert!(should_render_frame(false, Some(t250), t250));
        assert!(should_render_frame(
            false,
            Some(t250),
            t250 + Duration::from_millis(5)
        ));

        // Duration::ZERO schedules next ~60 FPS frame boundary (16 ms).
        let zero_dl = next_repaint_deadline(t0, t0, Duration::ZERO);
        assert_eq!(zero_dl, Some(t0 + Duration::from_millis(ACTIVE_SLEEP_MS)));
        assert_eq!(compute_sleep_ms(zero_dl, t0, 0), ACTIVE_SLEEP_MS);
        assert_eq!(
            compute_sleep_ms(zero_dl, t0 + Duration::from_millis(ACTIVE_SLEEP_MS), 0),
            0
        );

        // Duration::from_millis(250) (e.g. SAK elevation polling in cairn-files):
        // polls responsively and clamps the final slice to hit 250 ms cleanly.
        let dl_250 = next_repaint_deadline(t0, t0, Duration::from_millis(250));
        assert_eq!(dl_250, Some(t250));
        assert_eq!(compute_sleep_ms(dl_250, t0, 0), ACTIVE_SLEEP_MS);
        assert_eq!(
            compute_sleep_ms(dl_250, t0 + Duration::from_millis(242), 20),
            8
        );
        assert_eq!(compute_sleep_ms(dl_250, t250, 20), 0);

        // Duration::MAX parks completely (None deadline) and backs off 16 -> 33 -> 50 ms.
        let dl_max = next_repaint_deadline(t0, t0, Duration::MAX);
        assert_eq!(dl_max, None);
        assert_eq!(compute_sleep_ms(dl_max, t0, 0), ACTIVE_SLEEP_MS);
        assert_eq!(compute_sleep_ms(dl_max, t0, IDLE_MID_THRESHOLD), IDLE_MID_SLEEP_MS);
        assert_eq!(
            compute_sleep_ms(dl_max, t0, IDLE_DEEP_THRESHOLD),
            IDLE_DEEP_SLEEP_MS
        );

        // Stateful IdleScheduler: input wakes immediately and resets idle backoff.
        let mut sched = IdleScheduler::new(t0);
        assert!(sched.should_render(t0));
        sched.on_frame_rendered(t0, t0, Duration::MAX);
        assert!(!sched.should_render(t0));
        for _ in 0..IDLE_DEEP_THRESHOLD {
            let _ = sched.on_idle_tick(t0);
        }
        assert_eq!(sched.on_idle_tick(t0), IDLE_DEEP_SLEEP_MS);
        sched.mark_needs_repaint();
        assert!(sched.should_render(t0));
        assert_eq!(sched.idle_ticks(), 0);
    }

    #[test]
    fn headless_rasterizer_dirty_rect_skips_unchanged_and_tracks_tight_mutation() {
        let width = 320u32;
        let height = 240u32;
        let mut runner = EguiAppRunner::new(width, height);
        let mut pixels = vec![0u32; (width * height) as usize];
        let mut indicator_on = false;
        let mut t = Instant::now();

        let render_ui = |ctx: &egui::Context, on: bool| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.heading("Cairn Dirty-Rect Test");
                let color = if on {
                    egui::Color32::from_rgb(34, 197, 94)
                } else {
                    egui::Color32::from_rgb(239, 68, 68)
                };
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
                ui.painter().rect_filled(rect, 0.0, color);
            });
        };

        // Frame 1 (startup): renders and presents the full surface.
        let out1 = runner.step_buffer(t, &mut pixels, width, height, width, |ctx| {
            render_ui(ctx, indicator_on);
        });
        assert_eq!(
            out1,
            StepOutcome::Present {
                x: 0,
                y: 0,
                w: width,
                h: height,
            }
        );

        // Drain any initial egui layout stabilization repaint if requested.
        if let Some(dl) = runner.scheduler().next_repaint_at() {
            t = dl;
            let _ = runner.step_buffer(t, &mut pixels, width, height, width, |ctx| {
                render_ui(ctx, indicator_on);
            });
        }

        // Next tick with no input and no scheduled repaint -> Idle (skips ctx.run + raster + present).
        t += Duration::from_millis(20);
        let idle_out = runner.step_buffer(t, &mut pixels, width, height, width, |ctx| {
            render_ui(ctx, indicator_on);
        });
        assert!(matches!(idle_out, StepOutcome::Idle { sleep_ms } if sleep_ms > 0));
        assert!(runner.stats().frames_skipped_idle >= 1);

        // Trigger a repaint without visual changes -> raster runs, diff sees 0 changed pixels -> Unchanged.
        runner.push_event(WindowEvent::SakToggle);
        let unchanged_out = runner.step_buffer(t, &mut pixels, width, height, width, |ctx| {
            render_ui(ctx, indicator_on);
        });
        assert_eq!(unchanged_out, StepOutcome::Unchanged);
        assert!(runner.stats().frames_skipped_unchanged >= 1);

        // Now mutate ONLY the small 24x24 indicator square and wake via input -> tight dirty rect!
        indicator_on = true;
        runner.push_event(WindowEvent::SakToggle);
        let mutated_out = runner.step_buffer(t, &mut pixels, width, height, width, |ctx| {
            render_ui(ctx, indicator_on);
        });
        match mutated_out {
            StepOutcome::Present { x, y, w, h } => {
                assert!(w > 0 && h > 0, "expected non-empty dirty rect");
                assert!(
                    w < width && h < height,
                    "expected tight dirty rect smaller than {width}x{height}, got ({x}, {y}, {w}, {h})"
                );
                assert!(
                    w <= 32 && h <= 32,
                    "expected dirty rect tightly hugging 24x24 box, got ({x}, {y}, {w}, {h})"
                );
                assert_eq!(runner.stats().last_dirty_rect, Some((x, y, w, h)));
            }
            other => panic!("expected StepOutcome::Present for mutated frame, got {other:?}"),
        }

        // WindowEvent::Resize invalidates shadow buffer, wakes from idle, and presents full new surface.
        let (new_w, new_h) = (200u32, 160u32);
        let mut resized_pixels = vec![0u32; (new_w * new_h) as usize];
        runner.push_event(WindowEvent::Resize {
            width: new_w,
            height: new_h,
        });
        let resize_out =
            runner.step_buffer(t, &mut resized_pixels, new_w, new_h, new_w, |ctx| {
                render_ui(ctx, indicator_on);
            });
        assert_eq!(
            resize_out,
            StepOutcome::Present {
                x: 0,
                y: 0,
                w: new_w,
                h: new_h,
            }
        );
    }
}
