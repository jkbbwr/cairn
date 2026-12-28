//! Tiled Capability Compositor engine for `fb-svc`.
//!
//! Manages up to [`MAX_SURFACES`] (`16`) tiled client windows across 3 workspaces with:
//! - Unspoofable [`TrustTier`]-colored window borders and badges (client-requested tiers
//!   clamped to `>= TrustTier::User` unless authorized by a dedicated trusted channel).
//! - Unspoofable `32px` dark-slate top status bar with `[CAIRN]` badge, workspace pills
//!   `[1] [2] [3]`, window tabs, focused `TrustTier` pill, live CPU load mini-bars, RAM
//!   usage bar, live `HH:MM:SS` wall clock, and `[SAK]` trusted-path shield.
//! - Toggleable `260px` right-hand live Dashboard Drawer (`F12`, `Alt+D`, right status bar
//!   click, or `TOGGLE_DASHBOARD`) displaying per-CPU utilization bars, RAM/frame/trap/IRQ
//!   telemetry, clickable active surface list, and shortcut quick reference.
//! - Crisp 12×16 save-under mouse pointer sprite, click-to-focus, titlebar `[x]` close
//!   hit-testing, focus-gated 4 KiB capability clipboard, and `INPUT_EVENT_RESIZE` delivery
//!   whenever `retile()` changes a surface's tile dimensions.
//! - Trusted-path `Ctrl+]` Secure Attention Key (`SAK ADMIN`) suspending all input and
//!   clipboard delivery to non-admin (`User`/`Untrusted`) surfaces.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::slice;

use cairn_abi::{CapId, MAX_TELEMETRY_CPUS, Sqe, TrustTier, cap_rights, cqe_flags, errno, opcode};
use cairn_gpu::{CURSOR_SPRITE_H, CURSOR_SPRITE_W, Canvas};
use cairn_input::{
    InputEvent, KEY_1, KEY_2, KEY_3, KEY_C, KEY_D, KEY_ENTER, KEY_F, KEY_H, KEY_J, KEY_K, KEY_L,
    KEY_LEFTMETA, KEY_M, KEY_N, KEY_Q, KEY_RIGHTMETA, KEY_SPACE, KEY_T, KEY_TAB,
    VIRTIO_INPUT_ABS_MAX,
};
use cairn_rt::SystemRing;
use cairn_svc::fb::{
    FB_INPUT_EVENT_SIZE, FbInputEvent, FbLauncherEntry, MAX_CLIPBOARD_BYTES,
    encode_fb_input_events, fb_input_kind, fb_launcher_action, fb_spawn_app,
};

/// Maximum number of concurrent tiled surfaces managed by the compositor.
pub const MAX_SURFACES: usize = 64;

/// Maximum concurrent surfaces a single non-supervisor client slot may own.
const MAX_SURFACES_PER_CLIENT: usize = 4;

/// Surface slots reserved exclusively for privileged (`Kernel` / `System` / SAK) surfaces.
const RESERVED_ADMIN_SURFACES: usize = 4;

/// Number of virtual workspaces (`[1] [2] [3]`).
pub const WORKSPACE_COUNT: u8 = 3;

/// Maximum queued input events per surface before oldest events are dropped.
pub const MAX_INPUT_QUEUE: usize = 128;

/// Height in pixels of the unspoofable top system status bar (`36px`).
pub const TOP_BAR_HEIGHT: u32 = 36;

/// Width in pixels of the toggleable right-hand live Dashboard Drawer (`280px`).
pub const DASHBOARD_WIDTH: u32 = 280;

/// Height in pixels of each tiled window's title bar (`26px` for crisp 8×16 text).
pub const TITLE_BAR_HEIGHT: u32 = 26;

/// Width in pixels of each tiled window's TrustTier frame border.
pub const BORDER_THICKNESS: u32 = 2;

/// Gap in pixels between tiled windows and workspace edges.
pub const WINDOW_GAP: u32 = 8;

/// Linux evdev keycodes used by the compositor & Start Menu launcher.
const KEY_ESC: u16 = 1;
const KEY_A: u16 = 30;
const KEY_F1: u16 = 59;
const KEY_F12: u16 = 88;
const KEY_UP: u16 = 103;
const KEY_DOWN: u16 = 108;

/// Start Menu / App Launcher item descriptor (dynamically populated from `cairn-store` via
/// `fb_op::PUBLISH_LAUNCHER`, with a minimal built-in fallback before the first publish).
#[derive(Clone, Debug, PartialEq, Eq)]
struct LauncherEntry {
    badge: String,
    title: String,
    subtitle: String,
    accent: u32,
    action: LauncherAction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LauncherAction {
    Spawn(u32),
    SpawnName(String),
    ToggleDashboard,
}

/// Deterministic palette accent chosen when a published launcher entry omits `accent_rgb`.
fn accent_for_app_name(name: &str) -> u32 {
    match name {
        "term" => 0x000E_7490,
        "mixer" => 0x000F_766E,
        "tracker" => 0x007C_3AED,
        "clock" => 0x0004_7857,
        "top" | "monitor" => 0x00B4_5309,
        "" => 0x001D_4ED8,
        other => {
            const PALETTE: [u32; 6] = [
                0x000E_7490,
                0x007C_3AED,
                0x0004_7857,
                0x00B4_5309,
                0x0025_63EB,
                0x00BE_185D,
            ];
            let mut h = 2166136261u32;
            for &b in other.as_bytes() {
                h ^= b as u32;
                h = h.wrapping_mul(16777619);
            }
            PALETTE[(h as usize) % PALETTE.len()]
        }
    }
}

fn default_fallback_launcher_items() -> Vec<LauncherEntry> {
    alloc::vec![
        LauncherEntry {
            badge: String::from(">_"),
            title: String::from("Terminal"),
            subtitle: String::from("Interactive Cairn shell"),
            accent: 0x000E_7490,
            action: LauncherAction::Spawn(fb_spawn_app::TERM),
        },
        LauncherEntry {
            badge: String::from("♪ "),
            title: String::from("MIDI Tracker"),
            subtitle: String::from("4-ch synth & sequencer"),
            accent: 0x007C_3AED,
            action: LauncherAction::Spawn(fb_spawn_app::TRACKER),
        },
        LauncherEntry {
            badge: String::from("◷ "),
            title: String::from("Clock"),
            subtitle: String::from("Analog clock & stopwatch"),
            accent: 0x0004_7857,
            action: LauncherAction::Spawn(fb_spawn_app::CLOCK),
        },
        LauncherEntry {
            badge: String::from("▤ "),
            title: String::from("System Monitor"),
            subtitle: String::from("Live CPU, RAM & domains"),
            accent: 0x00B4_5309,
            action: LauncherAction::Spawn(fb_spawn_app::MONITOR),
        },
        LauncherEntry {
            badge: String::from("≡ "),
            title: String::from("System Dashboard"),
            subtitle: String::from("Toggle telemetry drawer"),
            accent: 0x001D_4ED8,
            action: LauncherAction::ToggleDashboard,
        },
    ]
}

const LAUNCHER_MENU_W: u32 = 276;
const LAUNCHER_HEADER_H: u32 = 34;
const LAUNCHER_ITEM_H: u32 = 44;
const LAUNCHER_FOOTER_H: u32 = 28;

// Unspoofable TrustTier chrome palette (`0x00RRGGBB`).
pub const COLOR_BORDER_KERNEL: u32 = 0x00EF_4444; // Crimson Red = Kernel
pub const COLOR_BORDER_SYSTEM: u32 = 0x00F5_9E0B; // Amber = System
pub const COLOR_BORDER_USER: u32 = 0x003B_82F6; // Crisp Blue = User
pub const COLOR_BORDER_UNTRUSTED: u32 = 0x00A8_55F7; // Purple = Untrusted / L2

// Distinct focused vs unfocused window border & launcher accents.
pub const COLOR_BORDER_FOCUSED: u32 = 0x0022_D3EE; // Bright cyan/teal accent
pub const COLOR_BORDER_UNFOCUSED: u32 = 0x0033_4155; // Subtle muted slate
const COLOR_LAUNCHER_TERM_BG: u32 = 0x000E_7490; // Deep teal pill for [+ Term]
const COLOR_LAUNCHER_MON_BG: u32 = 0x00B4_5309; // Deep amber pill for [+ Monitor]
const COLOR_LAUNCHER_CLOCK_BG: u32 = 0x0004_7857; // Deep emerald/teal pill for [+ Clock]

// Desktop, status bar, and dashboard palette.
const COLOR_DESKTOP_BG: u32 = 0x000B_1120;
const COLOR_SURFACE_EMPTY: u32 = 0x000F_172A;
const COLOR_TOPBAR_BG: u32 = 0x000F_172A;
const COLOR_TOPBAR_BORDER: u32 = 0x001E_293B;
const COLOR_TOPBAR_PILL_BG: u32 = 0x001E_293B;
const COLOR_TOPBAR_PILL_ACTIVE: u32 = 0x0002_84C7;
const COLOR_TOPBAR_SAK_BG: u32 = 0x007F_1D1D;
const COLOR_TOPBAR_SAK_PILL: u32 = 0x00DC_2626;
const COLOR_TOPBAR_ACCENT: u32 = 0x0038_BDF8;
const COLOR_DRAWER_BG: u32 = 0x000D_1526;
const COLOR_DRAWER_CARD: u32 = 0x0015_2036;
const COLOR_TITLE_FOCUSED_BG: u32 = 0x001E_293B;
const COLOR_TITLE_UNFOCUSED_BG: u32 = 0x000F_172A;
const COLOR_CLOSE_BTN_BG: u32 = 0x0033_4155;
const COLOR_CLOSE_BTN_FOCUSED: u32 = 0x0099_1B1B;
const COLOR_TEXT_PRIMARY: u32 = 0x00F8_FAFC;
const COLOR_TEXT_MUTED: u32 = 0x0094_A3B8;
const COLOR_METER_BG: u32 = 0x001E_293B;
const COLOR_METER_LOW: u32 = 0x0022_C55E;
const COLOR_METER_MED: u32 = 0x00F5_9E0B;
const COLOR_METER_HIGH: u32 = 0x00EF_4444;
const COLOR_SAK_READY_BG: u32 = 0x0016_4E63;

const CURSOR_W: usize = CURSOR_SPRITE_W as usize;
const CURSOR_H: usize = CURSOR_SPRITE_H as usize;

/// Returns the unspoofable border color, badge text, and short tag for `tier`.
#[inline]
pub const fn trust_chrome(tier: TrustTier) -> (u32, &'static str) {
    match tier {
        TrustTier::Kernel => (COLOR_BORDER_KERNEL, "[KERNEL]"),
        TrustTier::System => (COLOR_BORDER_SYSTEM, "[SYSTEM]"),
        TrustTier::User => (COLOR_BORDER_USER, "[USER]"),
        TrustTier::Untrusted => (COLOR_BORDER_UNTRUSTED, "[UNTRUSTED]"),
    }
}

#[inline]
const fn trust_short_tag(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::Kernel => "KRN",
        TrustTier::System => "SYS",
        TrustTier::User => "USR",
        TrustTier::Untrusted => "UNTR",
    }
}

/// Clamps `requested` so a client can never obtain a higher trust tier than `ceiling`
/// (lower discriminant = higher privilege: `Kernel=0 < System=1 < User=2 < Untrusted=3`).
#[inline]
pub const fn clamp_tier_to_ceiling(requested: TrustTier, ceiling: TrustTier) -> TrustTier {
    if (requested as u8) < (ceiling as u8) {
        ceiling
    } else {
        requested
    }
}

#[inline]
const fn meter_color(pct: u8) -> u32 {
    if pct >= 80 {
        COLOR_METER_HIGH
    } else if pct >= 50 {
        COLOR_METER_MED
    } else {
        COLOR_METER_LOW
    }
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

/// Live system metrics sampled from Ring-0's `SystemTelemetryPage` and `ClockVdsoPage`.
#[derive(Clone, Debug)]
pub struct LiveTelemetry {
    pub online_cpus: u32,
    pub cpu_util_pct: [u8; MAX_TELEMETRY_CPUS],
    pub total_frames: u64,
    pub free_frames: u64,
    pub slab_frames: u64,
    pub active_domains: u32,
    pub active_vcores: u32,
    pub running_vcores: u32,
    pub sqpoll_total_ops: u64,
    pub trap_total_count: u64,
    pub irq_ipi_count: u64,
    pub uptime_ns: u64,
    pub wall_unix_secs: u64,
}

impl Default for LiveTelemetry {
    fn default() -> Self {
        Self {
            online_cpus: 1,
            cpu_util_pct: [0; MAX_TELEMETRY_CPUS],
            total_frames: 0,
            free_frames: 0,
            slab_frames: 0,
            active_domains: 0,
            active_vcores: 0,
            running_vcores: 0,
            sqpoll_total_ops: 0,
            trap_total_count: 0,
            irq_ipi_count: 0,
            uptime_ns: 0,
            wall_unix_secs: 0,
        }
    }
}

impl LiveTelemetry {
    /// Returns `(used_mib, total_mib, used_pct)`.
    pub fn ram_mib(&self) -> (u64, u64, u8) {
        let total_frames = self.total_frames;
        let used_frames = total_frames.saturating_sub(self.free_frames);
        // 4 KiB per frame -> 256 frames per MiB.
        let total_mib = total_frames / 256;
        let used_mib = used_frames / 256;
        let pct = if total_frames > 0 {
            ((used_frames.saturating_mul(100)) / total_frames).min(100) as u8
        } else {
            0
        };
        (used_mib, total_mib, pct)
    }

    /// Returns `(hours, minutes, seconds)` for the live wall clock (falling back to uptime).
    pub fn clock_hms(&self) -> (u32, u32, u32) {
        let secs = if self.wall_unix_secs > 0 {
            self.wall_unix_secs
        } else {
            self.uptime_ns / 1_000_000_000
        };
        let day = (secs % 86_400) as u32;
        (day / 3600, (day % 3600) / 60, day % 60)
    }
}

/// Save-under overlay storing the pixels beneath the software mouse cursor sprite so moving
/// the cursor never leaves trails and only dirties two tiny 12×16 rects.
#[derive(Clone, Debug)]
struct CursorOverlay {
    drawn: bool,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    saved: [u32; CURSOR_W * CURSOR_H],
}

impl CursorOverlay {
    const fn new() -> Self {
        Self {
            drawn: false,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            saved: [0; CURSOR_W * CURSOR_H],
        }
    }

    fn restore(&mut self, canvas: &mut Canvas<'_>) {
        if !self.drawn {
            return;
        }
        let cw = canvas.width();
        let ch = canvas.height();
        let stride = canvas.stride() as usize;
        let pixels = canvas.pixels_mut();
        let max_w = self.w.min(cw.saturating_sub(self.x)) as usize;
        let max_h = self.h.min(ch.saturating_sub(self.y)) as usize;
        for row in 0..max_h {
            let dst_off = ((self.y as usize) + row) * stride + (self.x as usize);
            let src_off = row * CURSOR_W;
            pixels[dst_off..dst_off + max_w]
                .copy_from_slice(&self.saved[src_off..src_off + max_w]);
        }
        if max_w > 0 && max_h > 0 {
            canvas.mark_dirty(self.x, self.y, max_w as u32, max_h as u32);
        }
        self.drawn = false;
    }

    fn draw(&mut self, canvas: &mut Canvas<'_>, x: u32, y: u32) {
        let cw = canvas.width();
        let ch = canvas.height();
        if x >= cw || y >= ch {
            self.drawn = false;
            return;
        }
        let draw_w = CURSOR_SPRITE_W.min(cw - x) as usize;
        let draw_h = CURSOR_SPRITE_H.min(ch - y) as usize;
        let stride = canvas.stride() as usize;
        {
            let pixels = canvas.pixels();
            for row in 0..draw_h {
                let dst_off = ((y as usize) + row) * stride + (x as usize);
                let save_off = row * CURSOR_W;
                self.saved[save_off..save_off + draw_w]
                    .copy_from_slice(&pixels[dst_off..dst_off + draw_w]);
            }
        }
        canvas.draw_cursor_sprite(x, y);
        self.x = x;
        self.y = y;
        self.w = draw_w as u32;
        self.h = draw_h as u32;
        self.drawn = true;
    }
}

/// Directional focus navigation for `Super+H/J/K/L` tiled window cycling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusDirection {
    Left,
    Down,
    Up,
    Right,
}

/// Computes smooth tiling grid `(cols, rows)` for `count` visible surfaces up to 16:
/// `1×1`, `2×1`, `2×2`, `3×2`, `4×2`, `4×4`.
#[allow(dead_code)]
#[inline]
pub const fn tiling_grid(count: usize) -> (u32, u32) {
    match count {
        0 | 1 => (1, 1),
        2 => (2, 1),
        3 | 4 => (2, 2),
        5 | 6 => (3, 2),
        7 | 8 => (4, 2),
        _ => (4, 4),
    }
}

/// Action requested by [`Compositor::handle_input_event`] so `fb-svc` can perform redraws,
/// teardown a closed surface cleanly with `SystemRing` access, or enqueue a supervisor app spawn.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputOutcome {
    pub redraw_all: bool,
    pub redraw_chrome: bool,
    pub cursor_moved: bool,
    pub close_surface_id: Option<u32>,
    pub close_admin_surfaces: bool,
    pub spawn_window_requested: bool,
    pub spawn_app_kind: Option<u32>,
    pub spawn_app_name: Option<String>,
    pub spawned_surface_id: Option<u32>,
}

/// Clickable rectangle helper `(x, y, w, h)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HitRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl HitRect {
    #[inline]
    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    #[inline]
    pub const fn contains(&self, px: u32, py: u32) -> bool {
        px >= self.x
            && py >= self.y
            && px < self.x.saturating_add(self.w)
            && py < self.y.saturating_add(self.h)
    }
}

/// Single tiled compositor window backed by an optional zero-copy read-only `MemoryObject`.
pub struct SurfaceEntry {
    pub id: u32,
    pub owner_client: Option<usize>,
    pub title: String,
    pub trust_tier: TrustTier,
    pub workspace: u8,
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
    pub mem_cap: CapId,
    pub mem_cap_kind: i64,
    pub mem_cap_identity: u64,
    pub mapped_va: u64,
    pub mapped_len: u64,
    pub focused: bool,
    pub letterbox_dirty: bool,
    pub pending_resize: Option<(u32, u32)>,
    pub input_queue: VecDeque<FbInputEvent>,
}

impl SurfaceEntry {
    fn new(
        id: u32,
        owner_client: Option<usize>,
        title: &str,
        trust_tier: TrustTier,
        workspace: u8,
        req_w: u32,
        req_h: u32,
    ) -> Self {
        Self {
            id,
            owner_client,
            title: String::from(title),
            trust_tier,
            workspace,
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
            mem_cap: CapId::INVALID,
            mem_cap_kind: 0,
            mem_cap_identity: 0,
            mapped_va: 0,
            mapped_len: 0,
            focused: false,
            letterbox_dirty: true,
            pending_resize: None,
            input_queue: VecDeque::new(),
        }
    }

    #[inline]
    fn contains_point(&self, px: u32, py: u32) -> bool {
        self.w > 0
            && self.h > 0
            && px >= self.x
            && py >= self.y
            && px < self.x.saturating_add(self.w)
            && py < self.y.saturating_add(self.h)
    }

    /// Hit-box for the `[x]` close button in the top-right corner of the title bar.
    #[inline]
    fn close_button_rect(&self) -> HitRect {
        if self.w < BORDER_THICKNESS * 2 + 28 || self.h < BORDER_THICKNESS * 2 + TITLE_BAR_HEIGHT {
            return HitRect::default();
        }
        let tx = self.x + BORDER_THICKNESS;
        let ty = self.y + BORDER_THICKNESS;
        let tw = self.w - BORDER_THICKNESS * 2;
        HitRect::new(tx + tw - 26, ty + 3, 22, TITLE_BAR_HEIGHT.saturating_sub(6))
    }

    fn push_input(&mut self, ev: FbInputEvent) {
        if self.input_queue.len() >= MAX_INPUT_QUEUE {
            let _ = self.input_queue.pop_front();
        }
        self.input_queue.push_back(ev);
    }

    /// Returns `true` if this surface is a privileged admin surface (`Kernel` or `System`).
    #[inline]
    const fn is_admin_surface(&self) -> bool {
        matches!(self.trust_tier, TrustTier::Kernel | TrustTier::System)
    }
}

/// Tiled Capability Compositor state owned by `fb-svc`.
pub struct Compositor {
    surfaces: Vec<SurfaceEntry>,
    next_surface_id: u32,
    active_workspace: u8,
    monocle: [bool; WORKSPACE_COUNT as usize],
    sak_active: bool,
    dashboard_open: bool,
    launcher_open: bool,
    launcher_selected: usize,
    launcher_items: Vec<LauncherEntry>,
    privileged_channel: bool,
    super_left_held: bool,
    super_right_held: bool,
    spawn_requests: u64,
    cursor_x: i32,
    cursor_y: i32,
    cursor_overlay: CursorOverlay,
    clipboard: Vec<u8>,
    telemetry: LiveTelemetry,
    endpoint_cap: CapId,
}

impl Compositor {
    pub fn new(endpoint_cap: CapId, screen_w: u32, screen_h: u32) -> Self {
        Self {
            surfaces: Vec::with_capacity(MAX_SURFACES),
            next_surface_id: 1,
            active_workspace: 0,
            monocle: [false; WORKSPACE_COUNT as usize],
            sak_active: false,
            dashboard_open: false,
            launcher_open: false,
            launcher_selected: 0,
            launcher_items: default_fallback_launcher_items(),
            privileged_channel: false,
            super_left_held: false,
            super_right_held: false,
            spawn_requests: 0,
            cursor_x: (screen_w / 2) as i32,
            cursor_y: (screen_h / 2) as i32,
            cursor_overlay: CursorOverlay::new(),
            clipboard: Vec::new(),
            telemetry: LiveTelemetry::default(),
            endpoint_cap,
        }
    }

    #[inline]
    pub const fn is_monocle(&self) -> bool {
        self.monocle[self.active_workspace as usize]
    }

    #[inline]
    pub const fn super_held(&self) -> bool {
        self.super_left_held || self.super_right_held
    }

    #[inline]
    pub const fn spawn_requests(&self) -> u64 {
        self.spawn_requests
    }

    /// Enables or disables privileged `TrustTier` (`Kernel`/`System`) creation on this channel.
    #[allow(dead_code)]
    pub fn set_privileged_channel(&mut self, allow: bool) {
        self.privileged_channel = allow;
    }

    #[inline]
    pub fn surface_count(&self) -> usize {
        self.surfaces.len()
    }

    #[inline]
    pub const fn sak_active(&self) -> bool {
        self.sak_active
    }

    /// Returns the IDs of all privileged admin (`TrustTier::System` / `Kernel`) surfaces so
    /// leaving SAK immediately revokes and closes every SAK admin console window.
    pub fn admin_surface_ids(&self) -> Vec<u32> {
        self.surfaces
            .iter()
            .filter(|s| s.is_admin_surface())
            .map(|s| s.id)
            .collect()
    }

    /// Renders the full-screen graphical **CAIRN TOPPLED** fatal diagnostic screen directly
    /// onto `canvas` with multi-color pixel-art toppled stone cairn illustration, header bar,
    /// diagnostic metadata, and stack trace lines.
    pub fn render_topple_screen(&self, canvas: &mut Canvas<'_>, diag_text: &str) {
        let w = canvas.width();
        let h = canvas.height();

        // Deep obsidian-crimson backdrop with subtle horizontal scan gradient.
        let bg_top: u32 = 0x0016_080E;
        let bg_bot: u32 = 0x0009_0D1A;
        for row in 0..h {
            let t = (row as u64 * 255) / (h.max(1) as u64);
            let r = (((bg_top >> 16) & 0xFF) as u64 * (255 - t)
                + ((bg_bot >> 16) & 0xFF) as u64 * t)
                / 255;
            let g = (((bg_top >> 8) & 0xFF) as u64 * (255 - t)
                + ((bg_bot >> 8) & 0xFF) as u64 * t)
                / 255;
            let b = ((bg_top & 0xFF) as u64 * (255 - t) + (bg_bot & 0xFF) as u64 * t) / 255;
            let color = ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
            canvas.fill_rect(0, row, w, 1, color);
        }

        // Top crimson hazard header bar
        let hdr_h = 54u32.min(h / 5);
        canvas.fill_rect(0, 0, w, hdr_h, 0x0099_1B1B);
        canvas.fill_rect(0, hdr_h.saturating_sub(3), w, 3, 0x00EF_4444);
        canvas.fill_rounded_rect(18, 12, 186, 30, 6, 0x00DC_2626);
        canvas.draw_str_8x16_bold(30, 19, 170, "!! CAIRN TOPPLED !!", 0x00FF_FFFF, None);
        canvas.draw_str_8x16_bold(
            218,
            19,
            w.saturating_sub(236),
            "The stones have slipped - system halted safely",
            0x00FE_F08A,
            None,
        );

        // Multi-color pixel-art toppled stone cairn illustration card on the left/top
        let pad = 24u32;
        let card_y = hdr_h + 18;
        let art_w = 320u32.min(w.saturating_sub(pad * 2));
        let art_h = 186u32;
        let side_by_side = w >= 840;
        let art_x = pad;
        canvas.fill_rounded_rect(art_x, card_y, art_w, art_h, 10, 0x0010_1829);
        canvas.draw_rect_outline(art_x, card_y, art_w, art_h, 0x007F_1D1D);

        // Stacked slate base stones + glowing cyan rune strip + tumbling golden (x_x) top pebble!
        let cx = art_x + art_w / 2 - 20;
        let base_y = card_y + art_h - 32;
        // Ground wave
        canvas.fill_rect(art_x + 18, base_y + 12, art_w.saturating_sub(36), 3, 0x0025_63EB);
        // Bottom wide stone
        canvas.fill_rounded_rect(cx.saturating_sub(68), base_y - 26, 136, 36, 10, 0x0047_5569);
        canvas.fill_rounded_rect(cx.saturating_sub(64), base_y - 24, 128, 12, 6, 0x0064_748B);
        // Middle rune stone
        canvas.fill_rounded_rect(cx.saturating_sub(50), base_y - 62, 100, 34, 9, 0x0033_4155);
        canvas.draw_str_8x16_bold(cx.saturating_sub(22), base_y - 58, 56, "CAIRN", 0x00E0_F2FE, None);
        canvas.fill_rect(cx.saturating_sub(34), base_y - 36, 68, 3, 0x0038_BDF8);
        // Upper tilted stone
        canvas.fill_rounded_rect(cx.saturating_sub(30), base_y - 94, 68, 28, 8, 0x0064_748B);
        // Tumbling (x_x) amber top pebble off to the right!
        let px = cx + 48;
        let py = base_y - 108;
        canvas.fill_rounded_rect(px, py, 56, 40, 12, 0x00F5_9E0B);
        canvas.fill_rounded_rect(px + 4, py + 4, 48, 12, 6, 0x00FD_E047);
        canvas.draw_str_8x16_bold(px + 10, py + 8, 40, "x  x", 0x007F_1D1D, None);
        canvas.draw_str_8x16_bold(px + 24, py + 22, 16, "^", 0x001E_1B4B, None);
        // Impact sparks & *bonk!*
        canvas.draw_str_8x16_bold(px - 2, py.saturating_sub(20), 68, "*bonk!*", 0x00F8_7171, None);
        // Rolling small pebble on the right
        canvas.fill_rounded_rect(cx + 88, base_y - 14, 24, 20, 7, 0x0094_A3B8);
        canvas.fill_rounded_rect(cx + 116, base_y - 4, 14, 12, 4, 0x0064_748B);

        // Diagnostic & Stack Trace panel
        let (dx, dy, dw, dh) = if side_by_side {
            let x = art_x + art_w + 20;
            (x, card_y, w.saturating_sub(x + pad), h.saturating_sub(card_y + 52))
        } else {
            let y = card_y + art_h + 14;
            (pad, y, w.saturating_sub(pad * 2), h.saturating_sub(y + 44))
        };
        canvas.fill_rounded_rect(dx, dy, dw, dh, 10, 0x000D_1424);
        canvas.draw_rect_outline(dx, dy, dw, dh, 0x0033_4155);
        canvas.fill_rect(dx + 1, dy + 1, dw.saturating_sub(2), 28, 0x001E_293B);
        canvas.draw_str_8x16_bold(
            dx + 12,
            dy + 6,
            dw.saturating_sub(24),
            "DIAGNOSTICS & STACK TRACE",
            0x0038_BDF8,
            None,
        );

        let mut ty = dy + 38;
        let max_y = dy + dh.saturating_sub(18);
        let text_w = dw.saturating_sub(24);
        for line in diag_text.lines() {
            if ty + 16 > max_y {
                break;
            }
            let fg = if line.starts_with("Cause") || line.starts_with("Detail") {
                0x00FC_A5A5
            } else if line.starts_with("Stack") || line.trim_start().starts_with('#') {
                0x007D_D3FC
            } else if line.starts_with("Uptime") || line.starts_with("Where") {
                0x00FD_E047
            } else {
                0x00E2_E8F0
            };
            canvas.draw_str_8x16_clipped(dx + 12, ty, text_w, line, fg, None);
            ty += 19;
        }

        // Bottom recovery/exit instructions bar
        let foot_y = h.saturating_sub(36);
        canvas.fill_rect(0, foot_y, w, 36, 0x0011_1827);
        canvas.fill_rect(0, foot_y, w, 1, 0x007F_1D1D);
        canvas.draw_str_8x16_clipped(
            pad,
            foot_y + 10,
            w.saturating_sub(pad * 2),
            "Full Ring-0 registers & stack trace also printed on serial console. Press Ctrl+A X or close QEMU to exit.",
            0x0094_A3B8,
            None,
        );
    }

    #[inline]
    pub const fn dashboard_open(&self) -> bool {
        self.dashboard_open
    }

    #[inline]
    pub const fn active_workspace(&self) -> u8 {
        self.active_workspace
    }

    pub fn focused_surface_id(&self) -> Option<u32> {
        self.surfaces
            .iter()
            .find(|s| s.focused && s.workspace == self.active_workspace)
            .map(|s| s.id)
    }

    /// Updates the compositor's live telemetry snapshot used by the top bar and dashboard drawer.
    pub fn set_telemetry(&mut self, telemetry: LiveTelemetry) {
        self.telemetry = telemetry;
    }

    /// Returns the effective width of the dashboard drawer when open (0 when closed).
    #[inline]
    pub fn effective_drawer_width(&self, screen_w: u32) -> u32 {
        if !self.dashboard_open {
            0
        } else if screen_w <= DASHBOARD_WIDTH + 64 {
            screen_w / 2
        } else {
            DASHBOARD_WIDTH
        }
    }

    /// Restores pixels underneath the cursor before drawing directly onto `canvas`.
    pub fn begin_canvas_update(&mut self, canvas: &mut Canvas<'_>) {
        self.cursor_overlay.restore(canvas);
    }

    /// Draws the crisp mouse pointer sprite on top of `canvas` at `(cursor_x, cursor_y)`.
    pub fn finish_canvas_update(&mut self, canvas: &mut Canvas<'_>) {
        let cx = self.cursor_x.max(0) as u32;
        let cy = self.cursor_y.max(0) as u32;
        self.cursor_overlay.draw(canvas, cx, cy);
    }

    /// Updates only the mouse pointer overlay position on `canvas` (zero full-frame redraw).
    pub fn refresh_cursor(&mut self, canvas: &mut Canvas<'_>) {
        self.cursor_overlay.restore(canvas);
        let cx = self.cursor_x.max(0) as u32;
        let cy = self.cursor_y.max(0) as u32;
        self.cursor_overlay.draw(canvas, cx, cy);
    }

    /// Creates a new tiled surface on the active workspace, enforcing unspoofable `TrustTier`
    /// clamping (`>= TrustTier::User` unless `privileged_channel` is authorized), focuses it,
    /// and re-tiles all visible surfaces.
    #[allow(dead_code)]
    pub fn create_surface(
        &mut self,
        width: u32,
        height: u32,
        requested_tier: TrustTier,
        title: &str,
        screen_w: u32,
        screen_h: u32,
    ) -> Result<u32, i64> {
        let ceiling = if self.privileged_channel {
            TrustTier::Kernel
        } else {
            TrustTier::User
        };
        self.create_surface_for_client(
            None,
            ceiling,
            width,
            height,
            requested_tier,
            title,
            screen_w,
            screen_h,
        )
    }

    /// Creates a new tiled surface owned by `owner_client` (`None` = supervisor control channel,
    /// `Some(slot)` = isolated client slot `0..8`), clamping `requested_tier` to `max_trust_tier`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_surface_for_client(
        &mut self,
        owner_client: Option<usize>,
        max_trust_tier: TrustTier,
        width: u32,
        height: u32,
        requested_tier: TrustTier,
        title: &str,
        screen_w: u32,
        screen_h: u32,
    ) -> Result<u32, i64> {
        if width == 0 || height == 0 || self.surfaces.len() >= MAX_SURFACES {
            return Err(errno::ERR_NOMEM);
        }
        let tier = clamp_tier_to_ceiling(requested_tier, max_trust_tier);
        let is_admin = matches!(tier, TrustTier::Kernel | TrustTier::System);

        if owner_client.is_some() {
            if self.sak_active && !is_admin {
                return Err(errno::ERR_PERM);
            }
            let owned_count = self
                .surfaces
                .iter()
                .filter(|s| s.owner_client == owner_client)
                .count();
            if owned_count >= MAX_SURFACES_PER_CLIENT {
                return Err(errno::ERR_NOMEM);
            }
            if !is_admin
                && self.surfaces.len() >= MAX_SURFACES.saturating_sub(RESERVED_ADMIN_SURFACES)
            {
                return Err(errno::ERR_NOMEM);
            }
        }

        let id = self.next_surface_id;
        self.next_surface_id = self.next_surface_id.wrapping_add(1).max(1);

        let ws = self.active_workspace;
        let owned_count = owner_client
            .map(|slot| {
                self.surfaces
                    .iter()
                    .filter(|s| s.owner_client == Some(slot))
                    .count()
            })
            .unwrap_or(0);
        let has_focused = self.surfaces.iter().any(|s| s.workspace == ws && s.focused);
        let focused_same_owner = owner_client.is_some()
            && self
                .surfaces
                .iter()
                .any(|s| s.workspace == ws && s.focused && s.owner_client == owner_client);
        let should_focus = owner_client.is_none()
            || !has_focused
            || focused_same_owner
            || is_admin
            || (owned_count == 0 && !self.sak_active && tier != TrustTier::Untrusted);

        if should_focus {
            for s in &mut self.surfaces {
                if s.workspace == ws {
                    s.focused = false;
                }
            }
        }
        let mut entry = SurfaceEntry::new(id, owner_client, title, tier, ws, width, height);
        entry.focused = should_focus;
        self.surfaces.push(entry);
        self.retile(screen_w, screen_h);
        Ok(id)
    }

    /// Returns `true` if `owner` is allowed to operate on `surface_id` (supervisor `None`
    /// may inspect/destroy any surface; a client `Some(slot)` may only access its own).
    #[inline]
    pub fn check_surface_owner(&self, owner: Option<usize>, surface_id: u32) -> Result<usize, i64> {
        let pos = self
            .surfaces
            .iter()
            .position(|s| s.id == surface_id)
            .ok_or(errno::ERR_INVAL)?;
        if let Some(slot) = owner {
            if self.surfaces[pos].owner_client != Some(slot) {
                return Err(errno::ERR_PERM);
            }
        }
        Ok(pos)
    }

    /// Queries the current compositor tile content dimensions `(content_w, content_h)` for
    /// `surface_id`, verifying ownership when `owner` is `Some(slot)`.
    pub fn surface_content_size_for_client(
        &self,
        owner: Option<usize>,
        surface_id: u32,
    ) -> Result<(u32, u32), i64> {
        let pos = self.check_surface_owner(owner, surface_id)?;
        let s = &self.surfaces[pos];
        Ok((s.content_w, s.content_h))
    }

    /// Queries the current compositor tile content dimensions `(content_w, content_h)` for
    /// `surface_id`.
    #[allow(dead_code)]
    pub fn surface_content_size(&self, surface_id: u32) -> Result<(u32, u32), i64> {
        self.surface_content_size_for_client(None, surface_id)
    }

    /// Toggles or sets the right-hand live Dashboard Drawer (`mode`: `0`=toggle, `1`=open, `2`=close),
    /// re-tiling active workspace surfaces and queueing `INPUT_EVENT_RESIZE` notifications.
    pub fn set_dashboard_mode(&mut self, mode: u64, screen_w: u32, screen_h: u32) -> bool {
        let next = match mode {
            1 => true,
            2 => false,
            _ => !self.dashboard_open,
        };
        if next != self.dashboard_open {
            self.dashboard_open = next;
            self.retile(screen_w, screen_h);
        }
        self.dashboard_open
    }

    /// Switches the active workspace (`0..WORKSPACE_COUNT`), re-tiling windows on the target
    /// workspace and restoring focus if needed.
    pub fn switch_workspace(&mut self, ws: u8, screen_w: u32, screen_h: u32) -> bool {
        if ws >= WORKSPACE_COUNT || ws == self.active_workspace {
            return false;
        }
        self.active_workspace = ws;
        let has_focused = self
            .surfaces
            .iter()
            .any(|s| s.workspace == ws && s.focused);
        if !has_focused {
            if let Some(last) = self.surfaces.iter_mut().rev().find(|s| s.workspace == ws) {
                last.focused = true;
            }
        }
        self.retile(screen_w, screen_h);
        true
    }

    /// Claims an escrowed read-only `MemoryObject` capability via `OP_CAP_RECV` on
    /// `endpoint_cap`, maps it zero-copy read-only via `OP_MEM_MAP(va=0)`, and binds it
    /// to `surface_id` (enforcing per-client ownership when `owner` is `Some`).
    #[allow(clippy::too_many_arguments)]
    pub fn attach_surface_mem_for_client(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        owner: Option<usize>,
        endpoint_cap: CapId,
        surface_id: u32,
        width: u32,
        height: u32,
        grant_id: u32,
        escrow_seq_token: u64,
    ) -> Result<(), i64> {
        let ep = if endpoint_cap != CapId::INVALID {
            endpoint_cap
        } else {
            self.endpoint_cap
        };
        if ep == CapId::INVALID || grant_id == 0 || width == 0 || height == 0 {
            return Err(errno::ERR_INVAL);
        }
        let required_bytes = (width as u64)
            .checked_mul(height as u64)
            .and_then(|px| px.checked_mul(4))
            .ok_or(errno::ERR_INVAL)?;

        let pos = self.check_surface_owner(owner, surface_id)?;

        // Pass `dst_cap = 0` so the kernel auto-allocates a fresh CSpace slot for the
        // claimed surface `MemoryObject` (never colliding with dynamic client endpoints).
        let recv_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_RECV,
            cap_or_grant: ep.raw(),
            user_data: bump_ud(next_ud),
            args: [grant_id as u64, 0, escrow_seq_token, 0],
            ..Sqe::default()
        });
        let dst_cap = match recv_cqe {
            Ok(c) if c.result > 0 => CapId(c.result as u32),
            Ok(c) => {
                return Err(if c.result < 0 { c.result } else { errno::ERR_INVAL });
            }
            Err(e) => return Err(e),
        };

        let Some((cap_kind, cap_flags, cap_identity)) = inspect_cap(sys, next_ud, dst_cap) else {
            close_cap(sys, next_ud, dst_cap);
            return Err(errno::ERR_BADCAP);
        };
        if cap_kind <= 0 || (cap_flags & cqe_flags::REVOKED) != 0 {
            close_cap(sys, next_ud, dst_cap);
            return Err(errno::ERR_BADCAP);
        }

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
                return Err(if c.result < 0 { c.result } else { errno::ERR_INVAL });
            }
            Err(e) => {
                close_cap(sys, next_ud, dst_cap);
                return Err(e);
            }
        };

        if mapped_len < required_bytes {
            unmap_and_close(
                sys,
                next_ud,
                dst_cap,
                cap_kind,
                cap_identity,
                mapped_va,
                mapped_len,
            );
            return Err(errno::ERR_INVAL);
        }

        let prev = {
            let s = &mut self.surfaces[pos];
            let old = (
                s.mem_cap,
                s.mem_cap_kind,
                s.mem_cap_identity,
                s.mapped_va,
                s.mapped_len,
            );
            s.buf_w = width;
            s.buf_h = height;
            s.mem_cap = dst_cap;
            s.mem_cap_kind = cap_kind;
            s.mem_cap_identity = cap_identity;
            s.mapped_va = mapped_va;
            s.mapped_len = mapped_len;
            s.letterbox_dirty = true;
            old
        };
        if prev.0 != CapId::INVALID || prev.3 != 0 {
            unmap_and_close(sys, next_ud, prev.0, prev.1, prev.2, prev.3, prev.4);
        }

        Ok(())
    }

    /// Validates capability liveness for all attached surface `MemoryObject`s before blitting,
    /// clearing any revoked surface mapping metadata without touching stale/reused auto-VAs.
    pub fn validate_surfaces_mem(&mut self, sys: &mut SystemRing, next_ud: &mut u64) {
        for s in &mut self.surfaces {
            let _ = validate_surface_mem_entry(sys, next_ud, s);
        }
    }

    /// Validates capability liveness for `surface_id` (enforcing ownership) before a
    /// `SURFACE_PRESENT` blit. Returns `Err(ERR_BADCAP)` if an attached `MemoryObject` was
    /// revoked by its owner.
    pub fn validate_surface_mem_for_client(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        owner: Option<usize>,
        surface_id: u32,
    ) -> Result<(), i64> {
        let idx = self.check_surface_owner(owner, surface_id)?;
        let s = &mut self.surfaces[idx];
        if s.mapped_va == 0 {
            return Ok(());
        }
        if validate_surface_mem_entry(sys, next_ud, s) {
            Ok(())
        } else {
            Err(errno::ERR_BADCAP)
        }
    }

    /// Destroys `surface_id`, unmaps & closes its `MemoryObject`, reassigns focus if needed,
    /// and re-tiles the remaining windows. Returns the owning client slot (if any) when that
    /// client has zero remaining surfaces.
    pub fn destroy_surface_for_client(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        owner: Option<usize>,
        surface_id: u32,
        screen_w: u32,
        screen_h: u32,
    ) -> Result<Option<usize>, i64> {
        let pos = self.check_surface_owner(owner, surface_id)?;
        let removed = self.surfaces.remove(pos);

        if removed.mem_cap != CapId::INVALID || removed.mapped_va != 0 {
            unmap_and_close(
                sys,
                next_ud,
                removed.mem_cap,
                removed.mem_cap_kind,
                removed.mem_cap_identity,
                removed.mapped_va,
                removed.mapped_len,
            );
        }

        if removed.focused {
            if let Some(last) = self
                .surfaces
                .iter_mut()
                .rev()
                .find(|s| s.workspace == removed.workspace)
            {
                last.focused = true;
            }
        }
        self.retile(screen_w, screen_h);

        let last_for_owner = removed.owner_client.filter(|&slot| {
            !self
                .surfaces
                .iter()
                .any(|s| s.owner_client == Some(slot))
        });
        Ok(last_for_owner)
    }

    /// Destroys all surfaces owned by `client_slot` (on `DETACH_CLIENT`), unmapping their
    /// `MemoryObject`s, reassigning focus, and re-tiling remaining windows. Returns `true`
    /// if at least one surface was removed.
    pub fn destroy_client_surfaces(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        client_slot: usize,
        screen_w: u32,
        screen_h: u32,
    ) -> bool {
        let ids: Vec<u32> = self
            .surfaces
            .iter()
            .filter(|s| s.owner_client == Some(client_slot))
            .map(|s| s.id)
            .collect();
        if ids.is_empty() {
            return false;
        }
        for sid in ids {
            let _ = self.destroy_surface_for_client(sys, next_ud, None, sid, screen_w, screen_h);
        }
        true
    }

    /// Unmaps and closes all attached surface `MemoryObject` capabilities (on `SHUTDOWN`).
    pub fn destroy_all(&mut self, sys: &mut SystemRing, next_ud: &mut u64) {
        for s in self.surfaces.drain(..) {
            if s.mem_cap != CapId::INVALID || s.mapped_va != 0 {
                unmap_and_close(
                    sys,
                    next_ud,
                    s.mem_cap,
                    s.mem_cap_kind,
                    s.mem_cap_identity,
                    s.mapped_va,
                    s.mapped_len,
                );
            }
        }
    }

    /// Switches input focus to `surface_id` (and switches workspace if `surface_id` lives on
    /// another workspace). Returns `Ok(true)` if the workspace changed and a full redraw is needed.
    pub fn set_focus(
        &mut self,
        surface_id: u32,
        screen_w: u32,
        screen_h: u32,
    ) -> Result<bool, i64> {
        let target_ws = self
            .surfaces
            .iter()
            .find(|s| s.id == surface_id)
            .map(|s| s.workspace)
            .ok_or(errno::ERR_INVAL)?;
        let ws_changed = target_ws != self.active_workspace;
        self.active_workspace = target_ws;
        for s in &mut self.surfaces {
            if s.workspace == target_ws {
                s.focused = s.id == surface_id;
            }
        }
        if ws_changed {
            self.retile(screen_w, screen_h);
        }
        Ok(ws_changed)
    }

    /// Cycles input focus to the next tiled window on the active workspace (`Alt+Tab`).
    pub fn focus_next(&mut self) -> bool {
        let ws = self.active_workspace;
        let visible: Vec<usize> = self
            .surfaces
            .iter()
            .enumerate()
            .filter(|(_, s)| s.workspace == ws)
            .map(|(i, _)| i)
            .collect();
        if visible.len() < 2 {
            return false;
        }
        let cur_pos = visible
            .iter()
            .position(|&idx| self.surfaces[idx].focused)
            .unwrap_or(0);
        let next_idx = visible[(cur_pos + 1) % visible.len()];
        for &idx in &visible {
            self.surfaces[idx].focused = idx == next_idx;
        }
        true
    }

    /// Cycles input focus to the previous tiled window on the active workspace (`Alt+Shift+Tab`).
    pub fn focus_prev(&mut self) -> bool {
        let ws = self.active_workspace;
        let visible: Vec<usize> = self
            .surfaces
            .iter()
            .enumerate()
            .filter(|(_, s)| s.workspace == ws)
            .map(|(i, _)| i)
            .collect();
        if visible.len() < 2 {
            return false;
        }
        let cur_pos = visible
            .iter()
            .position(|&idx| self.surfaces[idx].focused)
            .unwrap_or(0);
        let prev_idx = visible[(cur_pos + visible.len() - 1) % visible.len()];
        for &idx in &visible {
            self.surfaces[idx].focused = idx == prev_idx;
        }
        true
    }

    /// Moves input focus across tiled windows in the active workspace (`Super+H/J/K/L`)
    /// matching the master-stack layout (H -> master, L -> stack, J/K -> cycle next/prev).
    pub fn focus_direction(&mut self, dir: FocusDirection) -> bool {
        let ws = self.active_workspace;
        let visible: Vec<usize> = self
            .surfaces
            .iter()
            .enumerate()
            .filter(|(_, s)| s.workspace == ws)
            .map(|(i, _)| i)
            .collect();
        let len = visible.len();
        if len < 2 {
            return false;
        }
        let cur_pos = visible
            .iter()
            .position(|&idx| self.surfaces[idx].focused)
            .unwrap_or(0);

        let target_pos = match dir {
            FocusDirection::Left => {
                if cur_pos == 0 {
                    len - 1
                } else {
                    0
                }
            }
            FocusDirection::Right => {
                if cur_pos == 0 {
                    1
                } else {
                    0
                }
            }
            FocusDirection::Down => (cur_pos + 1) % len,
            FocusDirection::Up => (cur_pos + len - 1) % len,
        };

        let next_idx = visible[target_pos];
        for &idx in &visible {
            self.surfaces[idx].focused = idx == next_idx;
        }
        true
    }

    /// Swaps the currently focused window on the active workspace with the workspace's
    /// master window (`Super+Space`). If the focused window is already master and >= 2
    /// windows exist, swaps it with the first stack window.
    pub fn swap_with_master(&mut self, screen_w: u32, screen_h: u32) -> bool {
        let ws = self.active_workspace;
        let visible: Vec<usize> = self
            .surfaces
            .iter()
            .enumerate()
            .filter(|(_, s)| s.workspace == ws)
            .map(|(i, _)| i)
            .collect();
        if visible.len() < 2 {
            return false;
        }
        let focused_pos = visible
            .iter()
            .position(|&idx| self.surfaces[idx].focused)
            .unwrap_or(0);
        let a = visible[0];
        let b = if focused_pos == 0 {
            visible[1]
        } else {
            visible[focused_pos]
        };
        self.surfaces.swap(a, b);
        self.retile(screen_w, screen_h);
        true
    }

    /// Toggles fullscreen/monocle mode for the active workspace (`Super+F`).
    pub fn toggle_monocle(&mut self, screen_w: u32, screen_h: u32) -> bool {
        let ws = self.active_workspace as usize;
        self.monocle[ws] = !self.monocle[ws];
        self.retile(screen_w, screen_h);
        self.monocle[ws]
    }

    /// Moves the currently focused surface to target workspace `target_ws` (`Super+Shift+1..3`)
    /// and switches to `target_ws`, re-tiling cleanly.
    pub fn move_focused_to_workspace(
        &mut self,
        target_ws: u8,
        screen_w: u32,
        screen_h: u32,
    ) -> bool {
        if target_ws >= WORKSPACE_COUNT || target_ws == self.active_workspace {
            return false;
        }
        let old_ws = self.active_workspace;
        let Some(pos) = self
            .surfaces
            .iter()
            .position(|s| s.workspace == old_ws && s.focused)
        else {
            return false;
        };
        for s in &mut self.surfaces {
            if s.workspace == target_ws {
                s.focused = false;
            }
        }
        self.surfaces[pos].workspace = target_ws;
        self.surfaces[pos].focused = true;
        // Restore focus on old_ws for when the user returns.
        if let Some(rem) = self
            .surfaces
            .iter_mut()
            .rev()
            .find(|s| s.workspace == old_ws)
        {
            rem.focused = true;
        }
        self.active_workspace = target_ws;
        self.retile(screen_w, screen_h);
        true
    }

    /// Writes `data` (up to `MAX_CLIPBOARD_BYTES`) into the compositor-owned capability
    /// clipboard, strictly gated to the currently focused surface on the active workspace
    /// (and blocked for non-admin surfaces when SAK is active).
    pub fn clipboard_set_for_client(
        &mut self,
        owner: Option<usize>,
        surface_id: u32,
        data: &[u8],
    ) -> Result<(), i64> {
        if data.len() > MAX_CLIPBOARD_BYTES {
            return Err(errno::ERR_INVAL);
        }
        let pos = self.check_surface_owner(owner, surface_id)?;
        let surface = &self.surfaces[pos];
        if !surface.focused || surface.workspace != self.active_workspace {
            return Err(errno::ERR_PERM);
        }
        if self.sak_active && !surface.is_admin_surface() {
            return Err(errno::ERR_PERM);
        }
        self.clipboard.clear();
        self.clipboard.extend_from_slice(data);
        Ok(())
    }

    /// Backwards-compatible wrapper for [`Self::clipboard_set_for_client`].
    #[allow(dead_code)]
    pub fn clipboard_set(&mut self, surface_id: u32, data: &[u8]) -> Result<(), i64> {
        self.clipboard_set_for_client(None, surface_id, data)
    }

    /// Reads the compositor-owned capability clipboard into `dst`, strictly gated to the
    /// currently focused surface on the active workspace (and blocked during SAK for non-admin).
    pub fn clipboard_get_for_client(
        &self,
        owner: Option<usize>,
        surface_id: u32,
        dst: &mut [u8],
    ) -> Result<usize, i64> {
        let pos = self.check_surface_owner(owner, surface_id)?;
        let surface = &self.surfaces[pos];
        if !surface.focused || surface.workspace != self.active_workspace {
            return Err(errno::ERR_PERM);
        }
        if self.sak_active && !surface.is_admin_surface() {
            return Err(errno::ERR_PERM);
        }
        let n = self.clipboard.len().min(dst.len());
        dst[..n].copy_from_slice(&self.clipboard[..n]);
        Ok(n)
    }

    /// Backwards-compatible wrapper for [`Self::clipboard_get_for_client`].
    #[allow(dead_code)]
    pub fn clipboard_get(&self, surface_id: u32, dst: &mut [u8]) -> Result<usize, i64> {
        self.clipboard_get_for_client(None, surface_id, dst)
    }

    /// Recomputes tiling geometry for all surfaces on the active workspace (reserving room
    /// for the `32px` top bar and the `260px` dashboard drawer when open), using:
    /// - Monocle (`Super+F`): focused window fills 100% of usable workspace area.
    /// - 1 window: full usable workspace area.
    /// - 2 windows: 50/50 vertical split with [`WINDOW_GAP`] (`6px`) gap.
    /// - 3+ windows: master-stack layout (55% left master + vertically stacked right column).
    ///
    /// Enqueues `INPUT_EVENT_RESIZE` (`kind = 5`) whenever a surface's content dimensions change.
    pub fn retile(&mut self, screen_w: u32, screen_h: u32) {
        let ws = self.active_workspace;
        let visible_indices: Vec<usize> = self
            .surfaces
            .iter()
            .enumerate()
            .filter(|(_, s)| s.workspace == ws)
            .map(|(i, _)| i)
            .collect();
        let count = visible_indices.len();
        if count == 0 {
            return;
        }

        let drawer_w = self.effective_drawer_width(screen_w);
        let avail_w = screen_w.saturating_sub(drawer_w);
        let ws_x = WINDOW_GAP;
        let ws_y = TOP_BAR_HEIGHT.saturating_add(WINDOW_GAP);
        let ws_w = avail_w.saturating_sub(WINDOW_GAP * 2);
        let ws_h = screen_h.saturating_sub(ws_y.saturating_add(WINDOW_GAP));

        let apply_rect = |s: &mut SurfaceEntry, x: u32, y: u32, w: u32, h: u32| {
            let old_cw = s.content_w;
            let old_ch = s.content_h;
            s.x = x;
            s.y = y;
            s.w = w;
            s.h = h;
            if w == 0 || h == 0 {
                s.content_x = 0;
                s.content_y = 0;
                s.content_w = 0;
                s.content_h = 0;
                return;
            }
            s.content_x = x.saturating_add(BORDER_THICKNESS);
            s.content_y = y
                .saturating_add(BORDER_THICKNESS)
                .saturating_add(TITLE_BAR_HEIGHT);
            s.content_w = w.saturating_sub(BORDER_THICKNESS * 2);
            s.content_h = h.saturating_sub(BORDER_THICKNESS * 2 + TITLE_BAR_HEIGHT);
            s.letterbox_dirty = true;
            if s.content_w > 0
                && s.content_h > 0
                && (old_cw != s.content_w || old_ch != s.content_h)
            {
                s.pending_resize = Some((s.content_w, s.content_h));
            }
        };

        // Fullscreen / monocle layout for active workspace.
        if self.monocle[ws as usize] {
            let focused_idx = visible_indices
                .iter()
                .copied()
                .find(|&idx| self.surfaces[idx].focused)
                .unwrap_or(visible_indices[0]);
            for &surf_idx in &visible_indices {
                if surf_idx == focused_idx {
                    apply_rect(&mut self.surfaces[surf_idx], ws_x, ws_y, ws_w, ws_h);
                } else {
                    apply_rect(&mut self.surfaces[surf_idx], 0, 0, 0, 0);
                }
            }
            return;
        }

        if count == 1 {
            apply_rect(&mut self.surfaces[visible_indices[0]], ws_x, ws_y, ws_w, ws_h);
        } else if count == 2 {
            // 50/50 vertical split with 6px gap.
            let left_w = ws_w.saturating_sub(WINDOW_GAP) / 2;
            let right_x = ws_x.saturating_add(left_w).saturating_add(WINDOW_GAP);
            let right_w = ws_x.saturating_add(ws_w).saturating_sub(right_x);
            apply_rect(&mut self.surfaces[visible_indices[0]], ws_x, ws_y, left_w, ws_h);
            apply_rect(
                &mut self.surfaces[visible_indices[1]],
                right_x,
                ws_y,
                right_w,
                ws_h,
            );
        } else {
            // 3+ windows: Master-stack layout (55% left master + stacked right column).
            let usable_inner_w = ws_w.saturating_sub(WINDOW_GAP);
            let master_w = (usable_inner_w.saturating_mul(55)) / 100;
            let stack_x = ws_x.saturating_add(master_w).saturating_add(WINDOW_GAP);
            let stack_w = ws_x.saturating_add(ws_w).saturating_sub(stack_x);
            apply_rect(
                &mut self.surfaces[visible_indices[0]],
                ws_x,
                ws_y,
                master_w,
                ws_h,
            );

            let stack_count = (count - 1) as u32;
            let total_gap_y = WINDOW_GAP.saturating_mul(stack_count.saturating_sub(1));
            let base_h = ws_h.saturating_sub(total_gap_y) / stack_count;
            for (stack_i, &surf_idx) in visible_indices[1..].iter().enumerate() {
                let si = stack_i as u32;
                let y = ws_y.saturating_add(si.saturating_mul(base_h.saturating_add(WINDOW_GAP)));
                let h = if si + 1 == stack_count {
                    ws_y.saturating_add(ws_h).saturating_sub(y)
                } else {
                    base_h
                };
                apply_rect(&mut self.surfaces[surf_idx], stack_x, y, stack_w, h);
            }
        }
    }

    /// Blits only `(dirty_x, dirty_y, dirty_w, dirty_h)` from `surface_id`'s zero-copy
    /// read-only `MemoryObject` inside its unspoofable TrustTier frame (preserving the
    /// mouse cursor overlay), enforcing per-client ownership when `owner` is `Some`.
    pub fn present_surface_dirty_for_client(
        &mut self,
        canvas: &mut Canvas<'_>,
        owner: Option<usize>,
        surface_id: u32,
        dirty_x: u32,
        dirty_y: u32,
        dirty_w: u32,
        dirty_h: u32,
    ) -> Result<(), i64> {
        let idx = self.check_surface_owner(owner, surface_id)?;
        if self.surfaces[idx].workspace != self.active_workspace || self.surfaces[idx].w == 0 {
            return Ok(());
        }
        let s = &self.surfaces[idx];
        let content_x = s.x.saturating_add(BORDER_THICKNESS);
        let content_y = s.y.saturating_add(BORDER_THICKNESS + TITLE_BAR_HEIGHT);
        let content_w = s.w.saturating_sub(BORDER_THICKNESS * 2);
        let content_h = s.h.saturating_sub(BORDER_THICKNESS * 2 + TITLE_BAR_HEIGHT);
        let cx = self.cursor_x.max(0) as u32;
        let cy = self.cursor_y.max(0) as u32;
        let cursor_overlaps = (self.launcher_open && !self.sak_active)
            || (cx < content_x.saturating_add(content_w)
                && cx.saturating_add(CURSOR_SPRITE_W) > content_x
                && cy < content_y.saturating_add(content_h)
                && cy.saturating_add(CURSOR_SPRITE_H) > content_y);

        if cursor_overlaps {
            self.begin_canvas_update(canvas);
        }
        blit_surface_region(canvas, &mut self.surfaces[idx], dirty_x, dirty_y, dirty_w, dirty_h);
        if self.launcher_open && !self.sak_active {
            self.draw_launcher_menu(canvas);
        }
        if cursor_overlaps {
            self.finish_canvas_update(canvas);
        }
        Ok(())
    }

    /// Updates the window title of `surface_id` (enforcing per-client ownership) and redraws
    /// only that surface's titlebar chrome and the top status bar tab.
    pub fn set_surface_title_for_client(
        &mut self,
        canvas: &mut Canvas<'_>,
        owner: Option<usize>,
        surface_id: u32,
        title: &str,
    ) -> Result<bool, i64> {
        let idx = self.check_surface_owner(owner, surface_id)?;
        let clean = title.trim();
        let new_title = if clean.is_empty() { "window" } else { clean };
        if self.surfaces[idx].title == new_title {
            return Ok(false);
        }
        self.surfaces[idx].title.clear();
        self.surfaces[idx].title.push_str(new_title);
        if self.surfaces[idx].workspace != self.active_workspace || self.surfaces[idx].w == 0 {
            return Ok(false);
        }
        self.begin_canvas_update(canvas);
        draw_window_chrome(canvas, &self.surfaces[idx]);
        self.draw_top_bar(canvas);
        if self.launcher_open && !self.sak_active {
            self.draw_launcher_menu(canvas);
        }
        self.finish_canvas_update(canvas);
        Ok(true)
    }

    /// Computes the horizontal start of the right-hand telemetry/clock/SAK zone in the top bar.
    fn top_bar_right_x(&self, w: u32) -> u32 {
        // Right elements: [CPU bars 46] + gap 6 + [RAM 96] + gap 6 + [HH:MM:SS 76] + gap 6 + [SAK 50] + pad 8
        let right_w = if w >= 640 { 296u32 } else { 156u32 };
        w.saturating_sub(right_w)
    }

    /// Hit rectangle for the top-left `[ CAIRN ▾ ]` Start Menu / App Launcher button.
    #[inline]
    pub const fn top_bar_start_button_rect() -> HitRect {
        HitRect::new(8, 5, 86, 26)
    }

    /// Hit rectangle for the top-right `[ Exit SAK ]` button shown while SAK Admin mode is active.
    #[inline]
    pub const fn top_bar_sak_exit_rect(screen_w: u32) -> HitRect {
        let btn_w = 104u32;
        HitRect::new(screen_w.saturating_sub(btn_w + 8), 5, btn_w, 26)
    }

    /// Replaces the Start Menu / App Launcher catalog with live entries published by `init`
    /// from `cairn-store` (`ui=gui`). Empty input restores the minimal built-in fallback.
    pub fn set_launcher_items(&mut self, entries: Vec<FbLauncherEntry>) {
        if entries.is_empty() {
            self.launcher_items = default_fallback_launcher_items();
        } else {
            self.launcher_items = entries
                .into_iter()
                .map(|e| {
                    let accent = if e.accent_rgb != 0 {
                        e.accent_rgb
                    } else {
                        accent_for_app_name(&e.name)
                    };
                    let action = if e.action == fb_launcher_action::TOGGLE_DASHBOARD {
                        LauncherAction::ToggleDashboard
                    } else {
                        LauncherAction::SpawnName(e.name)
                    };
                    LauncherEntry {
                        badge: e.icon,
                        title: e.label,
                        subtitle: e.desc,
                        accent,
                        action,
                    }
                })
                .collect();
        }
        if self.launcher_selected >= self.launcher_items.len() {
            self.launcher_selected = 0;
        }
    }

    /// Returns the number of entries currently in the Start Menu / App Launcher catalog.
    #[cfg(test)]
    #[inline]
    pub fn launcher_item_count(&self) -> usize {
        self.launcher_items.len()
    }

    /// Hit rectangle for the floating Start Menu / App Launcher dropdown when open.
    #[inline]
    pub fn launcher_menu_rect(&self) -> HitRect {
        let count = self.launcher_items.len() as u32;
        let menu_h = LAUNCHER_HEADER_H + count * LAUNCHER_ITEM_H + LAUNCHER_FOOTER_H + 10;
        HitRect::new(8, TOP_BAR_HEIGHT + 6, LAUNCHER_MENU_W, menu_h)
    }

    /// Hit rectangle for Start Menu / App Launcher item `idx` (`0..self.launcher_items.len()`).
    #[inline]
    pub fn launcher_item_rect(&self, idx: usize) -> HitRect {
        if idx >= self.launcher_items.len() {
            return HitRect::new(0, 0, 0, 0);
        }
        let menu = self.launcher_menu_rect();
        HitRect::new(
            menu.x + 8,
            menu.y + LAUNCHER_HEADER_H + 4 + (idx as u32) * LAUNCHER_ITEM_H,
            menu.w - 16,
            LAUNCHER_ITEM_H - 4,
        )
    }

    /// Returns `true` when the Start Menu / App Launcher dropdown is currently open.
    #[cfg(test)]
    #[inline]
    pub const fn is_launcher_open(&self) -> bool {
        self.launcher_open
    }

    /// Hit rectangle for the clickable `[+ Term]` button inside the Dashboard Drawer.
    #[inline]
    pub fn drawer_launcher_term_rect(&self, screen_w: u32) -> HitRect {
        let dw = self.effective_drawer_width(screen_w);
        if dw < 64 {
            return HitRect::default();
        }
        let dx = screen_w - dw;
        let pad_x = dx + 10;
        let inner_w = dw.saturating_sub(18);
        let btn_w = inner_w.saturating_sub(8) / 3;
        HitRect::new(pad_x, TOP_BAR_HEIGHT + 38, btn_w, 24)
    }

    /// Hit rectangle for the clickable `[+ Mon]` button inside the Dashboard Drawer.
    #[inline]
    pub fn drawer_launcher_monitor_rect(&self, screen_w: u32) -> HitRect {
        let dw = self.effective_drawer_width(screen_w);
        if dw < 64 {
            return HitRect::default();
        }
        let term = self.drawer_launcher_term_rect(screen_w);
        HitRect::new(term.x + term.w + 4, term.y, term.w, 24)
    }

    /// Hit rectangle for the clickable `[+ Clock]` button inside the Dashboard Drawer.
    #[inline]
    pub fn drawer_launcher_clock_rect(&self, screen_w: u32) -> HitRect {
        let dw = self.effective_drawer_width(screen_w);
        if dw < 64 {
            return HitRect::default();
        }
        let mon = self.drawer_launcher_monitor_rect(screen_w);
        let dx = screen_w - dw;
        let pad_x = dx + 10;
        let inner_w = dw.saturating_sub(18);
        let clk_x = mon.x + mon.w + 4;
        let clk_w = (pad_x + inner_w).saturating_sub(clk_x);
        HitRect::new(clk_x, mon.y, clk_w, 24)
    }

    /// Draws the floating `[ CAIRN ]` Start Menu / App Launcher dropdown when `launcher_open`.
    pub fn draw_launcher_menu(&self, canvas: &mut Canvas<'_>) {
        if !self.launcher_open || self.sak_active {
            return;
        }
        let menu = self.launcher_menu_rect();
        if canvas.width() < menu.x + menu.w + 4 || canvas.height() < menu.y + menu.h + 4 {
            return;
        }
        const MENU_SHADOW: u32 = 0x0004_0812;
        const MENU_BG: u32 = 0x0011_1A2E;
        const MENU_BORDER: u32 = 0x0038_BDF8;
        const MENU_ROW_HOVER: u32 = 0x001E_2D4A;
        const MENU_ROW_BG: u32 = 0x0015_2036;

        // Soft drop shadow + rounded menu container.
        canvas.fill_rounded_rect(menu.x + 4, menu.y + 4, menu.w, menu.h, 8, MENU_SHADOW);
        canvas.fill_rounded_rect(menu.x, menu.y, menu.w, menu.h, 8, MENU_BG);
        canvas.draw_rect_outline(menu.x, menu.y, menu.w, menu.h, MENU_BORDER);

        // Header bar.
        canvas.draw_str_8x16_bold(
            menu.x + 12,
            menu.y + 9,
            menu.w.saturating_sub(24),
            "APPLICATIONS",
            COLOR_TOPBAR_ACCENT,
            None,
        );
        canvas.fill_rect(
            menu.x + 8,
            menu.y + LAUNCHER_HEADER_H - 1,
            menu.w.saturating_sub(16),
            1,
            COLOR_TOPBAR_BORDER,
        );

        // Clickable / keyboard-selectable application rows.
        for (idx, item) in self.launcher_items.iter().enumerate() {
            let r = self.launcher_item_rect(idx);
            let selected = idx == self.launcher_selected;
            let row_bg = if selected { MENU_ROW_HOVER } else { MENU_ROW_BG };
            canvas.fill_rounded_rect(r.x, r.y, r.w, r.h, 6, row_bg);
            if selected {
                canvas.draw_rect_outline(r.x, r.y, r.w, r.h, COLOR_TOPBAR_ACCENT);
            }
            // Colored app icon pill on the left.
            let icon_x = r.x + 8;
            let icon_y = r.y + 6;
            canvas.fill_rounded_rect(icon_x, icon_y, 28, 28, 6, item.accent);
            canvas.draw_str_8x16_clipped(
                icon_x + 6,
                icon_y + 6,
                20,
                &item.badge,
                COLOR_TEXT_PRIMARY,
                None,
            );

            // Title + subtle subtitle.
            let tx = icon_x + 36;
            let tw = r.w.saturating_sub(48);
            canvas.draw_str_8x16_bold(tx, r.y + 4, tw, &item.title, COLOR_TEXT_PRIMARY, None);
            canvas.draw_str_8x16_clipped(tx, r.y + 21, tw, &item.subtitle, COLOR_TEXT_MUTED, None);
        }

        // Footer hotkey hint strip.
        let foot_y = menu.y + menu.h - LAUNCHER_FOOTER_H;
        canvas.fill_rect(
            menu.x + 8,
            foot_y,
            menu.w.saturating_sub(16),
            1,
            COLOR_TOPBAR_BORDER,
        );
        canvas.draw_str_8x16_clipped(
            menu.x + 12,
            foot_y + 6,
            menu.w.saturating_sub(24),
            "Alt+Space:Menu  Esc:Close",
            COLOR_TEXT_MUTED,
            None,
        );
    }

    fn activate_launcher_item(
        &mut self,
        idx: usize,
        screen_w: u32,
        screen_h: u32,
        out: &mut InputOutcome,
    ) {
        self.launcher_open = false;
        out.redraw_all = true;
        let Some(action) = self.launcher_items.get(idx).map(|i| i.action.clone()) else {
            return;
        };
        match action {
            LauncherAction::Spawn(kind) => {
                if !self.sak_active {
                    self.spawn_requests = self.spawn_requests.saturating_add(1);
                    out.spawn_window_requested = true;
                    out.spawn_app_kind = Some(kind);
                }
            }
            LauncherAction::SpawnName(name) => {
                if !self.sak_active && !name.is_empty() {
                    self.spawn_requests = self.spawn_requests.saturating_add(1);
                    out.spawn_window_requested = true;
                    out.spawn_app_kind = Some(fb_spawn_app::BY_NAME);
                    out.spawn_app_name = Some(name);
                }
            }
            LauncherAction::ToggleDashboard => {
                let _ = self.set_dashboard_mode(0, screen_w, screen_h);
            }
        }
    }

    /// Draws the unspoofable `36px` dark-slate top status bar with `[ CAIRN ▾ ]` Start Menu
    /// button, workspace pills `[1] [2] [3]`, crisp 8×16 window tabs, live CPU/RAM meters,
    /// `HH:MM:SS` clock, and `[SAK]` shield (or crimson SAK banner when active).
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
        canvas.fill_rect(0, TOP_BAR_HEIGHT - 1, w, 1, COLOR_TOPBAR_BORDER);

        if self.sak_active {
            // Unspoofable crimson SAK ADMIN trusted-path banner + clickable [ Exit SAK ] pill.
            let exit_rect = Self::top_bar_sak_exit_rect(w);
            let msg = "SAK ADMIN - UNTRUSTED INPUT SUSPENDED (Ctrl+] to exit)";
            let max_banner_w = exit_rect.x.saturating_sub(20);
            let pill_w = ((msg.len() as u32) * 8 + 24).min(max_banner_w);
            let pill_x = 10u32;
            if pill_w >= 48 {
                canvas.fill_rounded_rect(pill_x, 5, pill_w, 26, 5, COLOR_TOPBAR_SAK_PILL);
                canvas.draw_str_8x16_bold(
                    pill_x + 12,
                    10,
                    pill_w.saturating_sub(24),
                    msg,
                    COLOR_TEXT_PRIMARY,
                    None,
                );
            }
            if exit_rect.x > 0 && exit_rect.w > 0 {
                canvas.fill_rounded_rect(
                    exit_rect.x,
                    exit_rect.y,
                    exit_rect.w,
                    exit_rect.h,
                    5,
                    0x001E_293B,
                );
                canvas.draw_rect_outline(
                    exit_rect.x,
                    exit_rect.y,
                    exit_rect.w,
                    exit_rect.h,
                    COLOR_TEXT_PRIMARY,
                );
                canvas.draw_str_8x16_bold(
                    exit_rect.x + 12,
                    10,
                    exit_rect.w.saturating_sub(16),
                    "Exit SAK",
                    COLOR_TEXT_PRIMARY,
                    None,
                );
            }
            return;
        }

        // --- LEFT: [ CAIRN ▾ ] Start Menu button + workspace pills [1] [2] [3] ---
        let pill_y = 5u32;
        let pill_h = 26u32;
        let text_y = 10u32;

        let start_rect = Self::top_bar_start_button_rect();
        let start_bg = if self.launcher_open {
            COLOR_TOPBAR_ACCENT
        } else {
            COLOR_TOPBAR_PILL_ACTIVE
        };
        let start_fg = if self.launcher_open {
            COLOR_DESKTOP_BG
        } else {
            COLOR_TEXT_PRIMARY
        };
        canvas.fill_rounded_rect(start_rect.x, start_rect.y, start_rect.w, start_rect.h, 6, start_bg);
        canvas.draw_str_8x16_bold(
            start_rect.x + 10,
            text_y,
            start_rect.w.saturating_sub(14),
            if self.launcher_open { "CAIRN ▴" } else { "CAIRN ▾" },
            start_fg,
            None,
        );
        let mut x = start_rect.x + start_rect.w + 10;

        // Workspace pills [1] [2] [3] (26px each + 4px gap)
        for ws in 0..WORKSPACE_COUNT {
            let ws_w = 26u32;
            let active = ws == self.active_workspace;
            let has_win = self.surfaces.iter().any(|s| s.workspace == ws);
            let pbg = if active {
                COLOR_TOPBAR_ACCENT
            } else {
                COLOR_TOPBAR_PILL_BG
            };
            let pfg = if active {
                COLOR_DESKTOP_BG
            } else if has_win {
                COLOR_TEXT_PRIMARY
            } else {
                COLOR_TEXT_MUTED
            };
            canvas.fill_rounded_rect(x, pill_y, ws_w, pill_h, 5, pbg);
            let digit = (b'1' + ws) as char;
            canvas.draw_char_8x16(x + 9, text_y, digit, pfg, None);
            if has_win && !active {
                canvas.fill_rect(x + 9, pill_y + pill_h - 3, 8, 2, COLOR_TOPBAR_ACCENT);
            }
            x += ws_w + 4;
        }
        x += 6;

        let right_start = self.top_bar_right_x(w);
        if self.is_monocle() && x + 36 < right_start {
            canvas.fill_rounded_rect(x, pill_y, 32, pill_h, 5, COLOR_TOPBAR_PILL_BG);
            canvas.draw_str_8x16_bold(x + 8, text_y, 20, "FS", COLOR_BORDER_FOCUSED, None);
            x += 38;
        }

        // --- RIGHT: CPU mini-bars + RAM bar + HH:MM:SS clock + [SAK] shield ---
        let mut rx = w.saturating_sub(8);

        // [SAK] shield badge (50px)
        let sak_w = 50u32;
        rx = rx.saturating_sub(sak_w);
        canvas.fill_rounded_rect(rx, pill_y, sak_w, pill_h, 5, COLOR_SAK_READY_BG);
        canvas.draw_rect_outline(rx, pill_y, sak_w, pill_h, accent);
        canvas.draw_str_8x16_bold(rx + 12, text_y, sak_w.saturating_sub(14), "SAK", COLOR_TEXT_PRIMARY, None);

        // Live HH:MM:SS wall clock (76px)
        rx = rx.saturating_sub(6);
        let clock_w = 76u32;
        rx = rx.saturating_sub(clock_w);
        let (hh, mm, ss) = self.telemetry.clock_hms();
        let mut clock_buf = [0u8; 8];
        format_hms(&mut clock_buf, hh, mm, ss);
        if let Ok(cs) = core::str::from_utf8(&clock_buf) {
            canvas.fill_rounded_rect(rx, pill_y, clock_w, pill_h, 5, COLOR_TOPBAR_PILL_BG);
            canvas.draw_str_8x16_clipped(rx + 6, text_y, clock_w.saturating_sub(10), cs, COLOR_TEXT_PRIMARY, None);
        }

        if w >= 640 {
            // RAM usage mini-bar (96px)
            rx = rx.saturating_sub(6);
            let ram_w = 96u32;
            rx = rx.saturating_sub(ram_w);
            let (used_mib, total_mib, ram_pct) = self.telemetry.ram_mib();
            canvas.fill_rounded_rect(rx, pill_y, ram_w, pill_h, 5, COLOR_TOPBAR_PILL_BG);
            let mut ram_buf = [0u8; 16];
            let ram_len = format_ram_short(&mut ram_buf, used_mib, total_mib);
            if let Ok(rs) = core::str::from_utf8(&ram_buf[..ram_len]) {
                canvas.draw_str_8x16_clipped(
                    rx + 6,
                    pill_y + 2,
                    ram_w.saturating_sub(10),
                    rs,
                    COLOR_TEXT_MUTED,
                    None,
                );
            }
            let bar_x = rx + 6;
            let bar_y = pill_y + pill_h - 5;
            let bar_w = ram_w.saturating_sub(12);
            canvas.fill_rect(bar_x, bar_y, bar_w, 3, COLOR_DESKTOP_BG);
            let fill_w = (bar_w.saturating_mul(ram_pct as u32)) / 100;
            if fill_w > 0 {
                canvas.fill_rect(bar_x, bar_y, fill_w, 3, meter_color(ram_pct));
            }

            // Live CPU load mini-bars (46px)
            rx = rx.saturating_sub(6);
            let cpu_w = 46u32;
            rx = rx.saturating_sub(cpu_w);
            canvas.fill_rounded_rect(rx, pill_y, cpu_w, pill_h, 5, COLOR_TOPBAR_PILL_BG);
            let cpu_n = (self.telemetry.online_cpus as usize).clamp(1, 8);
            let slot_w = (cpu_w.saturating_sub(8)) / (cpu_n as u32);
            let bar_w = slot_w.saturating_sub(1).max(2);
            let max_bar_h = pill_h.saturating_sub(8);
            for i in 0..cpu_n {
                let pct = self.telemetry.cpu_util_pct[i];
                let bx = rx + 4 + (i as u32) * slot_w;
                let bh = ((max_bar_h.saturating_mul(pct as u32)) / 100).max(2);
                let by = pill_y + pill_h - 4 - bh;
                canvas.fill_rect(bx, pill_y + 4, bar_w, max_bar_h, COLOR_DESKTOP_BG);
                canvas.fill_rect(bx, by, bar_w, bh, meter_color(pct));
            }
        }

        // --- CENTER: Clean open window tab pills ---
        let avail_mid_end = right_start.saturating_sub(8);
        let ws_surfaces: Vec<&SurfaceEntry> = self
            .surfaces
            .iter()
            .filter(|s| s.workspace == self.active_workspace)
            .collect();

        if ws_surfaces.is_empty() {
            if x + 120 < avail_mid_end {
                canvas.draw_str_8x16_clipped(
                    x + 4,
                    text_y,
                    avail_mid_end.saturating_sub(x + 8),
                    "Desktop Ready",
                    COLOR_TEXT_MUTED,
                    None,
                );
            }
            return;
        }

        for s in &ws_surfaces {
            let tab_w = 132u32;
            if x + tab_w + 6 > avail_mid_end {
                break;
            }
            let (tier_color, _) = trust_chrome(s.trust_tier);
            let tbg = if s.focused {
                COLOR_TITLE_FOCUSED_BG
            } else {
                COLOR_TOPBAR_PILL_BG
            };
            canvas.fill_rounded_rect(x, pill_y, tab_w, pill_h, 5, tbg);
            canvas.fill_rect(x, pill_y + 4, 3, pill_h - 8, tier_color);
            if s.focused {
                canvas.fill_rect(x + 6, pill_y + pill_h - 2, tab_w - 12, 2, COLOR_TOPBAR_ACCENT);
            }
            canvas.draw_str_8x16_clipped(
                x + 10,
                text_y,
                tab_w.saturating_sub(14),
                &s.title,
                if s.focused {
                    COLOR_TEXT_PRIMARY
                } else {
                    COLOR_TEXT_MUTED
                },
                None,
            );
            x += tab_w + 6;
        }
    }

    /// Renders the toggleable right-hand live Dashboard Drawer (`260px` wide) when open.
    pub fn draw_dashboard_drawer(&self, canvas: &mut Canvas<'_>) {
        if !self.dashboard_open {
            return;
        }
        let sw = canvas.width();
        let sh = canvas.height();
        let dw = self.effective_drawer_width(sw);
        if dw < 64 || sh <= TOP_BAR_HEIGHT + 32 {
            return;
        }
        let dx = sw - dw;
        let dy = TOP_BAR_HEIGHT;
        let dh = sh - TOP_BAR_HEIGHT;
        let accent = if self.sak_active {
            COLOR_TOPBAR_SAK_PILL
        } else {
            COLOR_TOPBAR_ACCENT
        };

        canvas.fill_rect(dx, dy, dw, dh, COLOR_DRAWER_BG);
        canvas.fill_rect(dx, dy, 2, dh, accent);

        let pad_x = dx + 10;
        let inner_w = dw.saturating_sub(18);
        let mut y = dy + 8;

        // Header + [x] close button
        canvas.draw_str_8x16_bold(
            pad_x,
            y + 2,
            inner_w.saturating_sub(28),
            "SYSTEM DASHBOARD",
            accent,
            None,
        );
        let close_x = dx + dw - 28;
        canvas.fill_rounded_rect(close_x, y, 20, 20, 4, COLOR_CLOSE_BTN_BG);
        canvas.draw_char_8x16(close_x + 6, y + 2, 'x', COLOR_TEXT_PRIMARY, None);
        y += 24;
        canvas.fill_rect(pad_x, y, inner_w, 1, COLOR_TOPBAR_BORDER);

        // Quick-launch app buttons: [+ Term], [+ Mon], and [+ Clock]
        let term_btn = self.drawer_launcher_term_rect(sw);
        let mon_btn = self.drawer_launcher_monitor_rect(sw);
        let clk_btn = self.drawer_launcher_clock_rect(sw);
        canvas.fill_rounded_rect(
            term_btn.x,
            term_btn.y,
            term_btn.w,
            term_btn.h,
            5,
            COLOR_LAUNCHER_TERM_BG,
        );
        canvas.draw_str_8x16_clipped(
            term_btn.x + 8,
            term_btn.y + 4,
            term_btn.w.saturating_sub(10),
            "+ Term",
            COLOR_TEXT_PRIMARY,
            None,
        );
        canvas.fill_rounded_rect(
            mon_btn.x,
            mon_btn.y,
            mon_btn.w,
            mon_btn.h,
            5,
            COLOR_LAUNCHER_MON_BG,
        );
        canvas.draw_str_8x16_clipped(
            mon_btn.x + 8,
            mon_btn.y + 4,
            mon_btn.w.saturating_sub(10),
            "+ Mon",
            COLOR_TEXT_PRIMARY,
            None,
        );
        canvas.fill_rounded_rect(
            clk_btn.x,
            clk_btn.y,
            clk_btn.w,
            clk_btn.h,
            5,
            COLOR_LAUNCHER_CLOCK_BG,
        );
        canvas.draw_str_8x16_clipped(
            clk_btn.x + 6,
            clk_btn.y + 4,
            clk_btn.w.saturating_sub(8),
            "+ Clock",
            COLOR_TEXT_PRIMARY,
            None,
        );
        y = term_btn.y + term_btn.h + 10;

        // --- Section 1: Per-CPU Utilization Bars ---
        canvas.draw_str_8x16_bold(pad_x, y, inner_w, "CPU CORES", COLOR_TEXT_MUTED, None);
        y += 18;
        let cpu_n = (self.telemetry.online_cpus as usize).clamp(1, 8);
        for i in 0..cpu_n {
            if y + 18 > sh.saturating_sub(110) {
                break;
            }
            let pct = self.telemetry.cpu_util_pct[i];
            let mut lbl = [0u8; 12];
            let lbl_len = format_cpu_label(&mut lbl, i as u32);
            if let Ok(ls) = core::str::from_utf8(&lbl[..lbl_len]) {
                canvas.draw_str_8x16_clipped(pad_x, y, 40, ls, COLOR_TEXT_PRIMARY, None);
            }
            let bar_x = pad_x + 40;
            let bar_w = inner_w.saturating_sub(82);
            canvas.fill_rounded_rect(bar_x, y + 3, bar_w, 10, 3, COLOR_METER_BG);
            let fw = (bar_w.saturating_mul(pct as u32)) / 100;
            if fw > 0 {
                canvas.fill_rounded_rect(bar_x, y + 3, fw, 10, 3, meter_color(pct));
            }
            let mut pbuf = [0u8; 6];
            let plen = format_pct(&mut pbuf, pct);
            if let Ok(ps) = core::str::from_utf8(&pbuf[..plen]) {
                canvas.draw_str_8x16_clipped(
                    bar_x + bar_w + 6,
                    y,
                    36,
                    ps,
                    COLOR_TEXT_MUTED,
                    None,
                );
            }
            y += 18;
        }
        y += 6;

        // --- Section 2: RAM / Frames & Kernel Counters ---
        if y + 110 < sh {
            canvas.fill_rect(pad_x, y, inner_w, 1, COLOR_TOPBAR_BORDER);
            y += 6;
            canvas.draw_str_8x16_bold(pad_x, y, inner_w, "MEMORY & KERNEL", COLOR_TEXT_MUTED, None);
            y += 18;

            let (used_mib, total_mib, ram_pct) = self.telemetry.ram_mib();
            canvas.fill_rounded_rect(pad_x, y, inner_w, 10, 3, COLOR_METER_BG);
            let fw = (inner_w.saturating_mul(ram_pct as u32)) / 100;
            if fw > 0 {
                canvas.fill_rounded_rect(pad_x, y, fw, 10, 3, meter_color(ram_pct));
            }
            y += 14;

            let mut line = [0u8; 40];
            let len = format_kv_ratio(&mut line, b"RAM   : ", used_mib, total_mib, b" MiB");
            if let Ok(s) = core::str::from_utf8(&line[..len]) {
                canvas.draw_str_8x16_clipped(pad_x, y, inner_w, s, COLOR_TEXT_PRIMARY, None);
            }
            y += 17;

            let len = format_kv_u64(&mut line, b"FreeFr: ", self.telemetry.free_frames);
            if let Ok(s) = core::str::from_utf8(&line[..len]) {
                canvas.draw_str_8x16_clipped(pad_x, y, inner_w, s, COLOR_TEXT_MUTED, None);
            }
            y += 17;

            let len = format_kv_u64(&mut line, b"Traps : ", self.telemetry.trap_total_count);
            if let Ok(s) = core::str::from_utf8(&line[..len]) {
                canvas.draw_str_8x16_clipped(pad_x, y, inner_w, s, COLOR_TEXT_MUTED, None);
            }
            y += 17;

            let len = format_kv_u64(&mut line, b"IRQs  : ", self.telemetry.irq_ipi_count);
            if let Ok(s) = core::str::from_utf8(&line[..len]) {
                canvas.draw_str_8x16_clipped(pad_x, y, inner_w, s, COLOR_TEXT_MUTED, None);
            }
            y += 17;

            let len = format_kv_ratio(
                &mut line,
                b"Doms/V: ",
                self.telemetry.active_domains as u64,
                self.telemetry.active_vcores as u64,
                b"",
            );
            if let Ok(s) = core::str::from_utf8(&line[..len]) {
                canvas.draw_str_8x16_clipped(pad_x, y, inner_w, s, COLOR_TEXT_MUTED, None);
            }
            y += 20;
        }

        // --- Section 3: Active Surfaces (Click-to-Focus) ---
        let surf_list_start = self.drawer_surface_list_y(sh);
        let y = y.max(surf_list_start.saturating_sub(20));
        if y + 40 < sh {
            canvas.fill_rect(pad_x, y, inner_w, 1, COLOR_TOPBAR_BORDER);
            let mut sy = y + 6;
            canvas.draw_str_8x16_bold(pad_x, sy, inner_w, "WINDOWS", COLOR_TEXT_MUTED, None);
            sy += 18;
            if self.surfaces.is_empty() {
                canvas.draw_str_8x16_clipped(pad_x, sy, inner_w, "(no windows)", COLOR_TEXT_MUTED, None);
            } else {
                for s in &self.surfaces {
                    if sy + 22 > sh.saturating_sub(124) {
                        break;
                    }
                    let (tier_color, _) = trust_chrome(s.trust_tier);
                    let row_bg = if s.focused && s.workspace == self.active_workspace {
                        COLOR_TITLE_FOCUSED_BG
                    } else {
                        COLOR_DRAWER_CARD
                    };
                    canvas.fill_rounded_rect(pad_x, sy, inner_w, 20, 4, row_bg);
                    canvas.fill_rect(pad_x, sy + 2, 3, 16, tier_color);
                    let ws_ch = (b'1' + s.workspace) as char;
                    canvas.draw_char_8x16(pad_x + 8, sy + 2, ws_ch, COLOR_TEXT_MUTED, None);
                    canvas.draw_str_8x16_clipped(
                        pad_x + 22,
                        sy + 2,
                        32,
                        trust_short_tag(s.trust_tier),
                        tier_color,
                        None,
                    );
                    canvas.draw_str_8x16_clipped(
                        pad_x + 56,
                        sy + 2,
                        inner_w.saturating_sub(60),
                        &s.title,
                        COLOR_TEXT_PRIMARY,
                        None,
                    );
                    sy += 24;
                }
            }
        }

        // --- Section 4: Shortcut Quick Reference (pinned at bottom) ---
        let ref_h = 122u32;
        if sh > TOP_BAR_HEIGHT + ref_h + 140 {
            let mut ky = sh - ref_h;
            canvas.fill_rect(pad_x, ky, inner_w, 1, COLOR_TOPBAR_BORDER);
            ky += 6;
            canvas.draw_str_8x16_bold(pad_x, ky, inner_w, "SHORTCUTS", COLOR_TEXT_MUTED, None);
            ky += 18;
            const HINTS: [&str; 6] = [
                "Alt+Spc  App Launcher",
                "Sup+Ent  Terminal",
                "Sup+A/C  Tracker / Clk",
                "Sup+Q/F  Close / Full",
                "Sup+HJKL Focus Window",
                "Ctrl+]   SAK Admin",
            ];
            for hint in HINTS {
                canvas.draw_str_8x16_clipped(pad_x, ky, inner_w, hint, COLOR_TEXT_PRIMARY, None);
                ky += 16;
            }
        }
    }

    fn drawer_surface_list_y(&self, _screen_h: u32) -> u32 {
        let cpu_n = (self.telemetry.online_cpus as u32).clamp(1, 8);
        TOP_BAR_HEIGHT + 38 + 24 + 10 + 18 + cpu_n * 18 + 6 + 6 + 18 + 14 + 85 + 20 + 24
    }

    /// Redraws the full compositor scene (top bar, workspace backdrop, tiled windows,
    /// dashboard drawer, Start Menu overlay, and mouse cursor overlay).
    pub fn redraw_all(&mut self, canvas: &mut Canvas<'_>, backend_label: &str) {
        self.begin_canvas_update(canvas);

        let w = canvas.width();
        let h = canvas.height();
        let ws = self.active_workspace;
        let has_visible = self.surfaces.iter().any(|s| s.workspace == ws);

        if !has_visible {
            canvas.draw_cairn_banner(backend_label);
            self.draw_top_bar(canvas);
            self.draw_dashboard_drawer(canvas);
            self.draw_launcher_menu(canvas);
            self.finish_canvas_update(canvas);
            return;
        }

        let usable_w = w.saturating_sub(self.effective_drawer_width(w));
        canvas.fill_rect(
            0,
            TOP_BAR_HEIGHT,
            usable_w,
            h.saturating_sub(TOP_BAR_HEIGHT),
            COLOR_DESKTOP_BG,
        );
        self.draw_top_bar(canvas);

        for s in &mut self.surfaces {
            if s.workspace != ws || s.w == 0 || s.h == 0 {
                continue;
            }
            s.letterbox_dirty = true;
            draw_window_chrome(canvas, s);
            if s.mapped_va != 0 {
                blit_surface_region(canvas, s, 0, 0, s.buf_w, s.buf_h);
            }
        }
        self.draw_dashboard_drawer(canvas);
        self.draw_launcher_menu(canvas);
        self.finish_canvas_update(canvas);
    }

    /// Redraws only window borders/titlebars, top status bar, dashboard drawer, Start Menu, and cursor.
    pub fn redraw_chrome(&mut self, canvas: &mut Canvas<'_>) {
        self.begin_canvas_update(canvas);
        self.draw_top_bar(canvas);
        let ws = self.active_workspace;
        for s in &self.surfaces {
            if s.workspace == ws && s.w > 0 && s.h > 0 {
                draw_window_chrome(canvas, s);
            }
        }
        self.draw_dashboard_drawer(canvas);
        self.draw_launcher_menu(canvas);
        self.finish_canvas_update(canvas);
    }

    /// Redraws only the top status bar, dashboard drawer, and Start Menu (for periodic 500ms live metrics).
    pub fn redraw_live_widgets(&mut self, canvas: &mut Canvas<'_>) {
        self.begin_canvas_update(canvas);
        self.draw_top_bar(canvas);
        self.draw_dashboard_drawer(canvas);
        self.draw_launcher_menu(canvas);
        self.finish_canvas_update(canvas);
    }

    /// Handles a hardware [`InputEvent`] from `VirtioInputDriver`, enforcing SAK input
    /// suspension, hotkeys (`Ctrl+]`, `F12`, `Alt+D`, `Super+Enter`, `Alt+N`,
    /// `Super+H/J/K/L`, `Alt+1..3`, `Super+1..3`, `Alt+Tab`), click-to-focus, titlebar
    /// `[x]` close hit-testing, top-bar & dashboard clicks, and focus-gated delivery.
    pub fn handle_input_event(
        &mut self,
        ev: InputEvent,
        screen_w: u32,
        screen_h: u32,
    ) -> InputOutcome {
        let mut out = InputOutcome::default();
        match ev {
            InputEvent::SakToggle => {
                self.sak_active = !self.sak_active;
                if self.sak_active {
                    self.launcher_open = false;
                    // Focus an existing admin surface on the active workspace, or ask init to
                    // spawn a trusted-path [SYSTEM] SAK Admin Console so the user can type!
                    let ws = self.active_workspace;
                    if let Some(admin_id) = self
                        .surfaces
                        .iter()
                        .find(|s| s.workspace == ws && s.is_admin_surface())
                        .map(|s| s.id)
                    {
                        let _ = self.set_focus(admin_id, screen_w, screen_h);
                    } else {
                        self.spawn_requests = self.spawn_requests.saturating_add(1);
                        out.spawn_window_requested = true;
                        out.spawn_app_kind = Some(fb_spawn_app::SAK_ADMIN);
                    }
                } else {
                    // Leaving SAK MUST immediately close all System/Admin SAK terminals so an
                    // unprivileged desktop session can never retain a live admin console.
                    out.close_admin_surfaces = true;
                }
                out.redraw_chrome = true;
                out.redraw_all = true;
            }
            InputEvent::Key {
                code: KEY_LEFTMETA,
                pressed,
                ..
            } => {
                self.super_left_held = pressed;
            }
            InputEvent::Key {
                code: KEY_RIGHTMETA,
                pressed,
                ..
            } => {
                self.super_right_held = pressed;
            }
            InputEvent::Key {
                code: KEY_F1,
                pressed: true,
                ..
            }
            | InputEvent::Key {
                code: KEY_SPACE,
                pressed: true,
                alt: true,
                ..
            } => {
                if !self.sak_active {
                    self.launcher_open = !self.launcher_open;
                    self.launcher_selected = 0;
                    out.redraw_all = true;
                }
            }
            InputEvent::Key {
                code: KEY_ESC,
                pressed: true,
                ..
            } if self.launcher_open => {
                self.launcher_open = false;
                out.redraw_all = true;
            }
            InputEvent::Key {
                code: KEY_UP,
                pressed: true,
                ..
            } if self.launcher_open && !self.launcher_items.is_empty() => {
                self.launcher_selected = if self.launcher_selected == 0 {
                    self.launcher_items.len() - 1
                } else {
                    self.launcher_selected - 1
                };
                out.redraw_chrome = true;
            }
            InputEvent::Key {
                code: KEY_DOWN,
                pressed: true,
                ..
            } if self.launcher_open && !self.launcher_items.is_empty() => {
                self.launcher_selected =
                    (self.launcher_selected + 1) % self.launcher_items.len();
                out.redraw_chrome = true;
            }
            InputEvent::Key {
                code: KEY_ENTER,
                pressed: true,
                ..
            } if self.launcher_open && !self.super_held() => {
                let idx = self.launcher_selected;
                self.activate_launcher_item(idx, screen_w, screen_h, &mut out);
            }
            InputEvent::Key {
                code: KEY_F12,
                pressed: true,
                ..
            }
            | InputEvent::Key {
                code: KEY_D,
                pressed: true,
                alt: true,
                ..
            } => {
                self.launcher_open = false;
                let _ = self.set_dashboard_mode(0, screen_w, screen_h);
                out.redraw_all = true;
            }
            InputEvent::Key {
                code: KEY_ENTER,
                pressed: true,
                ..
            } if self.super_held() => {
                if !self.sak_active {
                    self.launcher_open = false;
                    self.spawn_requests = self.spawn_requests.saturating_add(1);
                    out.spawn_window_requested = true;
                    out.spawn_app_kind = Some(fb_spawn_app::TERM);
                }
            }
            InputEvent::Key {
                code: KEY_N,
                pressed: true,
                alt: true,
                ..
            } => {
                if !self.sak_active {
                    self.launcher_open = false;
                    self.spawn_requests = self.spawn_requests.saturating_add(1);
                    out.spawn_window_requested = true;
                    out.spawn_app_kind = Some(fb_spawn_app::TERM);
                }
            }
            InputEvent::Key {
                code: KEY_T | KEY_M,
                pressed: true,
                ..
            } if self.super_held() => {
                if !self.sak_active {
                    self.launcher_open = false;
                    self.spawn_requests = self.spawn_requests.saturating_add(1);
                    out.spawn_window_requested = true;
                    out.spawn_app_kind = Some(fb_spawn_app::MONITOR);
                }
            }
            InputEvent::Key {
                code: KEY_C,
                pressed: true,
                ..
            } if self.super_held() => {
                if !self.sak_active {
                    self.launcher_open = false;
                    self.spawn_requests = self.spawn_requests.saturating_add(1);
                    out.spawn_window_requested = true;
                    out.spawn_app_kind = Some(fb_spawn_app::CLOCK);
                }
            }
            InputEvent::Key {
                code: KEY_A,
                pressed: true,
                ..
            } if self.super_held() => {
                if !self.sak_active {
                    self.launcher_open = false;
                    self.spawn_requests = self.spawn_requests.saturating_add(1);
                    out.spawn_window_requested = true;
                    out.spawn_app_kind = Some(fb_spawn_app::TRACKER);
                }
            }
            InputEvent::Key {
                code: KEY_Q,
                pressed: true,
                ..
            } if self.super_held() => {
                if !self.sak_active {
                    out.close_surface_id = self.focused_surface_id();
                }
            }
            InputEvent::Key {
                code: KEY_SPACE,
                pressed: true,
                ..
            } if self.super_held() => {
                if self.swap_with_master(screen_w, screen_h) {
                    out.redraw_all = true;
                }
            }
            InputEvent::Key {
                code: KEY_F,
                pressed: true,
                ..
            } if self.super_held() => {
                let _ = self.toggle_monocle(screen_w, screen_h);
                out.redraw_all = true;
            }
            InputEvent::Key {
                code: KEY_H,
                pressed: true,
                ..
            } if self.super_held() => {
                if self.focus_direction(FocusDirection::Left) {
                    if self.is_monocle() {
                        self.retile(screen_w, screen_h);
                        out.redraw_all = true;
                    } else {
                        out.redraw_chrome = true;
                    }
                }
            }
            InputEvent::Key {
                code: KEY_J,
                pressed: true,
                ..
            } if self.super_held() => {
                if self.focus_direction(FocusDirection::Down) {
                    if self.is_monocle() {
                        self.retile(screen_w, screen_h);
                        out.redraw_all = true;
                    } else {
                        out.redraw_chrome = true;
                    }
                }
            }
            InputEvent::Key {
                code: KEY_K,
                pressed: true,
                ..
            } if self.super_held() => {
                if self.focus_direction(FocusDirection::Up) {
                    if self.is_monocle() {
                        self.retile(screen_w, screen_h);
                        out.redraw_all = true;
                    } else {
                        out.redraw_chrome = true;
                    }
                }
            }
            InputEvent::Key {
                code: KEY_L,
                pressed: true,
                ..
            } if self.super_held() => {
                if self.focus_direction(FocusDirection::Right) {
                    if self.is_monocle() {
                        self.retile(screen_w, screen_h);
                        out.redraw_all = true;
                    } else {
                        out.redraw_chrome = true;
                    }
                }
            }
            InputEvent::Key {
                code: KEY_1,
                pressed: true,
                shift,
                alt,
                ..
            } if alt || self.super_held() => {
                let changed = if shift && self.super_held() {
                    self.move_focused_to_workspace(0, screen_w, screen_h)
                } else {
                    self.switch_workspace(0, screen_w, screen_h)
                };
                if changed {
                    out.redraw_all = true;
                }
            }
            InputEvent::Key {
                code: KEY_2,
                pressed: true,
                shift,
                alt,
                ..
            } if alt || self.super_held() => {
                let changed = if shift && self.super_held() {
                    self.move_focused_to_workspace(1, screen_w, screen_h)
                } else {
                    self.switch_workspace(1, screen_w, screen_h)
                };
                if changed {
                    out.redraw_all = true;
                }
            }
            InputEvent::Key {
                code: KEY_3,
                pressed: true,
                shift,
                alt,
                ..
            } if alt || self.super_held() => {
                let changed = if shift && self.super_held() {
                    self.move_focused_to_workspace(2, screen_w, screen_h)
                } else {
                    self.switch_workspace(2, screen_w, screen_h)
                };
                if changed {
                    out.redraw_all = true;
                }
            }
            InputEvent::Key {
                code: KEY_TAB,
                pressed: true,
                alt: true,
                shift,
                ..
            } => {
                let changed = if shift {
                    self.focus_prev()
                } else {
                    self.focus_next()
                };
                if changed {
                    if self.is_monocle() {
                        self.retile(screen_w, screen_h);
                        out.redraw_all = true;
                    } else {
                        out.redraw_chrome = true;
                    }
                }
            }
            InputEvent::Key {
                code,
                ascii,
                pressed,
                ctrl,
                shift,
                alt,
            } => {
                let ws = self.active_workspace;
                let sak = self.sak_active;
                if let Some(focused) = self
                    .surfaces
                    .iter_mut()
                    .find(|s| s.focused && s.workspace == ws)
                {
                    if !sak || focused.is_admin_surface() {
                        focused.push_input(FbInputEvent::key(code, ascii, pressed, ctrl, shift, alt));
                    }
                }
            }
            InputEvent::PointerMove { x, y, abs } => {
                let max_x = screen_w.saturating_sub(1) as i32;
                let max_y = screen_h.saturating_sub(1) as i32;
                let old_x = self.cursor_x;
                let old_y = self.cursor_y;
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
                if self.cursor_x != old_x || self.cursor_y != old_y {
                    out.cursor_moved = true;
                }

                // Hover updates Start Menu selection when open, or forwards to surface under cursor.
                let cx = self.cursor_x.max(0) as u32;
                let cy = self.cursor_y.max(0) as u32;
                if self.launcher_open && !self.sak_active {
                    for idx in 0..self.launcher_items.len() {
                        if self.launcher_item_rect(idx).contains(cx, cy) {
                            if self.launcher_selected != idx {
                                self.launcher_selected = idx;
                                out.redraw_chrome = true;
                            }
                            break;
                        }
                    }
                    return out;
                }
                let ws = self.active_workspace;
                let sak = self.sak_active;
                if let Some(target) = self
                    .surfaces
                    .iter_mut()
                    .find(|s| s.workspace == ws && s.contains_point(cx, cy))
                {
                    if !sak || target.is_admin_surface() {
                        let (local_x, local_y) =
                            map_cursor_to_surface(target, self.cursor_x, self.cursor_y);
                        target.push_input(FbInputEvent::pointer_move(local_x, local_y, true));
                    }
                }
            }
            InputEvent::PointerButton { button, pressed } => {
                let cx = self.cursor_x.max(0) as u32;
                let cy = self.cursor_y.max(0) as u32;
                if button == 0 && pressed {
                    if self.handle_left_click(cx, cy, screen_w, screen_h, &mut out) {
                        return out;
                    }
                }
                let ws = self.active_workspace;
                let sak = self.sak_active;
                if let Some(focused) = self
                    .surfaces
                    .iter_mut()
                    .find(|s| s.focused && s.workspace == ws)
                {
                    if !sak || focused.is_admin_surface() {
                        let (local_x, local_y) =
                            map_cursor_to_surface(focused, self.cursor_x, self.cursor_y);
                        focused.push_input(FbInputEvent::pointer_button_at(
                            button, pressed, local_x, local_y,
                        ));
                    }
                }
            }
            InputEvent::PointerScroll { dy } => {
                // Scroll targets the surface under the cursor on the active workspace.
                let cx = self.cursor_x.max(0) as u32;
                let cy = self.cursor_y.max(0) as u32;
                let ws = self.active_workspace;
                let sak = self.sak_active;
                if let Some(target) = self
                    .surfaces
                    .iter_mut()
                    .find(|s| s.workspace == ws && s.contains_point(cx, cy))
                {
                    if !sak || target.is_admin_surface() {
                        target.push_input(FbInputEvent::pointer_scroll(dy));
                    }
                }
            }
        }
        out
    }

    /// Processes compositor-level left clicks (top bar pills, dashboard drawer, window `[x]`
    /// close button, click-to-focus). Returns `true` if the click was consumed by compositor
    /// chrome and must NOT be forwarded to the client surface.
    fn handle_left_click(
        &mut self,
        cx: u32,
        cy: u32,
        screen_w: u32,
        screen_h: u32,
        out: &mut InputOutcome,
    ) -> bool {
        // 0. Floating Start Menu / App Launcher dropdown when open
        if self.launcher_open && !self.sak_active {
            let start_rect = Self::top_bar_start_button_rect();
            if start_rect.contains(cx, cy) {
                self.launcher_open = false;
                out.redraw_all = true;
                return true;
            }
            if self.launcher_menu_rect().contains(cx, cy) {
                for idx in 0..self.launcher_items.len() {
                    if self.launcher_item_rect(idx).contains(cx, cy) {
                        self.activate_launcher_item(idx, screen_w, screen_h, out);
                        return true;
                    }
                }
                return true;
            }
            // Clicking anywhere outside closes the Start Menu cleanly.
            self.launcher_open = false;
            out.redraw_all = true;
            return true;
        }

        // 1. Top bar clicks
        if cy < TOP_BAR_HEIGHT {
            if self.sak_active {
                if Self::top_bar_sak_exit_rect(screen_w).contains(cx, cy) {
                    self.sak_active = false;
                    out.close_admin_surfaces = true;
                    out.redraw_chrome = true;
                    out.redraw_all = true;
                }
                return true;
            }
            // [ CAIRN ▾ ] Start Menu button
            if Self::top_bar_start_button_rect().contains(cx, cy) {
                self.launcher_open = !self.launcher_open;
                self.launcher_selected = 0;
                out.redraw_all = true;
                return true;
            }
            // Right telemetry/clock/SAK zone toggles Dashboard Drawer.
            let right_start = self.top_bar_right_x(screen_w);
            if cx >= right_start {
                let _ = self.set_dashboard_mode(0, screen_w, screen_h);
                out.redraw_all = true;
                return true;
            }
            // Workspace pills [1] [2] [3]
            let start_rect = Self::top_bar_start_button_rect();
            let mut wx = start_rect.x + start_rect.w + 10;
            for ws in 0..WORKSPACE_COUNT {
                if HitRect::new(wx, 5, 26, 26).contains(cx, cy) {
                    if self.switch_workspace(ws, screen_w, screen_h) {
                        out.redraw_all = true;
                    }
                    return true;
                }
                wx += 30;
            }
            // Open window tab pills starting after workspace pills
            let mut tx = wx + 6;
            if self.is_monocle() {
                tx += 38;
            }
            let active_ws = self.active_workspace;
            let avail_end = right_start.saturating_sub(8);
            let mut clicked_sid = None;
            for s in &self.surfaces {
                if s.workspace != active_ws {
                    continue;
                }
                let tab_w = 132u32;
                if tx + tab_w + 6 > avail_end {
                    break;
                }
                if HitRect::new(tx, 5, tab_w, 26).contains(cx, cy) {
                    clicked_sid = Some(s.id);
                    break;
                }
                tx += tab_w + 6;
            }
            if let Some(sid) = clicked_sid {
                if self.set_focus(sid, screen_w, screen_h).is_ok() {
                    if self.is_monocle() {
                        self.retile(screen_w, screen_h);
                        out.redraw_all = true;
                    } else {
                        out.redraw_chrome = true;
                    }
                }
            }
            return true;
        }

        // 2. Dashboard drawer clicks
        let dw = self.effective_drawer_width(screen_w);
        if dw > 0 && cx >= screen_w - dw {
            let dx = screen_w - dw;
            // Drawer close [x] button
            if HitRect::new(dx + dw - 28, TOP_BAR_HEIGHT + 8, 20, 20).contains(cx, cy) {
                let _ = self.set_dashboard_mode(2, screen_w, screen_h);
                out.redraw_all = true;
                return true;
            }
            // Drawer launcher buttons: [+ Term], [+ Mon], and [+ Clock]
            if !self.sak_active && self.drawer_launcher_term_rect(screen_w).contains(cx, cy) {
                self.spawn_requests = self.spawn_requests.saturating_add(1);
                out.spawn_window_requested = true;
                out.spawn_app_kind = Some(fb_spawn_app::TERM);
                return true;
            }
            if !self.sak_active && self.drawer_launcher_monitor_rect(screen_w).contains(cx, cy) {
                self.spawn_requests = self.spawn_requests.saturating_add(1);
                out.spawn_window_requested = true;
                out.spawn_app_kind = Some(fb_spawn_app::MONITOR);
                return true;
            }
            if !self.sak_active && self.drawer_launcher_clock_rect(screen_w).contains(cx, cy) {
                self.spawn_requests = self.spawn_requests.saturating_add(1);
                out.spawn_window_requested = true;
                out.spawn_app_kind = Some(fb_spawn_app::CLOCK);
                return true;
            }
            // Active surfaces list click-to-focus
            let list_y = self.drawer_surface_list_y(screen_h);
            let pad_x = dx + 10;
            let inner_w = dw.saturating_sub(18);
            let mut sy = list_y;
            let mut clicked_sid = None;
            for s in &self.surfaces {
                if sy + 22 > screen_h.saturating_sub(124) {
                    break;
                }
                if HitRect::new(pad_x, sy, inner_w, 20).contains(cx, cy) {
                    clicked_sid = Some(s.id);
                    break;
                }
                sy += 24;
            }
            if let Some(sid) = clicked_sid {
                if let Ok(ws_changed) = self.set_focus(sid, screen_w, screen_h) {
                    if ws_changed || self.is_monocle() {
                        if !ws_changed {
                            self.retile(screen_w, screen_h);
                        }
                        out.redraw_all = true;
                    } else {
                        out.redraw_chrome = true;
                    }
                }
            }
            return true;
        }

        // 3. Tiled surface hits on active workspace (titlebar [x] close button + click-to-focus)
        let ws = self.active_workspace;
        if let Some(hit_idx) = self
            .surfaces
            .iter()
            .position(|s| s.workspace == ws && s.contains_point(cx, cy))
        {
            if self.surfaces[hit_idx].close_button_rect().contains(cx, cy) {
                out.close_surface_id = Some(self.surfaces[hit_idx].id);
                return true;
            }
            if !self.surfaces[hit_idx].focused {
                for (i, s) in self.surfaces.iter_mut().enumerate() {
                    if s.workspace == ws {
                        s.focused = i == hit_idx;
                    }
                }
                out.redraw_chrome = true;
            }
            // Click inside titlebar is consumed by chrome; click inside content passes through.
            let content_y = self.surfaces[hit_idx].content_y;
            if cy < content_y {
                return true;
            }
        }
        false
    }

    /// Drains queued [`FbInputEvent`] records into `dst` for `surface_id`, enforcing per-client
    /// ownership (`owner`):
    /// - Returns `Err(ERR_INVAL)` if `surface_id` no longer exists (e.g. closed via `[x]`/`Super+Q`).
    /// - Returns `Err(ERR_PERM)` if `surface_id` belongs to another client slot.
    /// - Any pending `INPUT_EVENT_RESIZE` is always delivered promptly.
    /// - Keyboard events are strictly gated to the focused surface on the active workspace and
    ///   suspended for non-admin surfaces whenever SAK is active.
    /// - Hover (`POINTER_MOVE`) and scroll (`POINTER_SCROLL`) events targeted at the surface
    ///   under the cursor are delivered on the active workspace (also blocked during SAK).
    pub fn drain_client_input(
        &mut self,
        owner: Option<usize>,
        surface_id: u32,
        dst: &mut [u8],
    ) -> Result<usize, i64> {
        let pos = self.check_surface_owner(owner, surface_id)?;
        if dst.len() < FB_INPUT_EVENT_SIZE {
            return Ok(0);
        }
        let ws = self.active_workspace;
        let sak = self.sak_active;
        let surface = &mut self.surfaces[pos];

        let max_count = dst.len() / FB_INPUT_EVENT_SIZE;
        let mut batch = Vec::with_capacity(max_count.min(32));

        // Always deliver compositor-initiated geometry resize notifications.
        if let Some((nw, nh)) = surface.pending_resize.take() {
            batch.push(FbInputEvent::resize(nw, nh));
        }

        let on_active_ws = surface.workspace == ws;
        let allowed_by_sak = !sak || surface.is_admin_surface();
        if on_active_ws && allowed_by_sak {
            if surface.focused {
                while batch.len() < max_count {
                    let Some(ev) = surface.input_queue.pop_front() else {
                        break;
                    };
                    batch.push(ev);
                }
            } else {
                // Unfocused surface on active workspace: ONLY drain hover/scroll events;
                // never leak keyboard events to an unfocused client!
                let mut kept = VecDeque::new();
                while let Some(ev) = surface.input_queue.pop_front() {
                    let is_hover_or_scroll = ev.kind == fb_input_kind::POINTER_MOVE
                        || ev.kind == fb_input_kind::POINTER_SCROLL;
                    if is_hover_or_scroll && batch.len() < max_count {
                        batch.push(ev);
                    } else if !is_hover_or_scroll && ev.kind != fb_input_kind::KEY {
                        kept.push_back(ev);
                    }
                }
                surface.input_queue = kept;
            }
        }

        if batch.is_empty() {
            Ok(0)
        } else {
            Ok(encode_fb_input_events(&batch, dst))
        }
    }

    /// Backwards-compatible wrapper for [`Self::drain_client_input`].
    #[allow(dead_code)]
    pub fn drain_focused_input(&mut self, surface_id: u32, dst: &mut [u8]) -> usize {
        self.drain_client_input(None, surface_id, dst).unwrap_or(0)
    }
}

/// Draws a window's distinct focused vs unfocused border, unspoofable TrustTier pill badge,
/// title bar, and `[x]` close button.
fn draw_window_chrome(canvas: &mut Canvas<'_>, s: &SurfaceEntry) {
    if s.w < BORDER_THICKNESS * 2 || s.h < BORDER_THICKNESS * 2 + TITLE_BAR_HEIGHT {
        return;
    }
    let (tier_color, _) = trust_chrome(s.trust_tier);
    let short_tag = trust_short_tag(s.trust_tier);
    let border_color = if s.focused {
        COLOR_BORDER_FOCUSED
    } else {
        COLOR_BORDER_UNFOCUSED
    };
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

    // 4-sided window frame border (bright cyan/teal when focused, subtle slate when unfocused).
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

    // Title bar inside the border.
    let tx = s.x + BORDER_THICKNESS;
    let ty = s.y + BORDER_THICKNESS;
    let tw = s.w - BORDER_THICKNESS * 2;
    canvas.fill_rect(tx, ty, tw, TITLE_BAR_HEIGHT, title_bg);
    // Unspoofable TrustTier left stripe + focused bottom accent bar.
    canvas.fill_rect(tx, ty, 4, TITLE_BAR_HEIGHT, tier_color);
    if s.focused {
        canvas.fill_rect(tx, ty + TITLE_BAR_HEIGHT - 2, tw, 2, COLOR_BORDER_FOCUSED);
    }

    // Close [x] button on the right of the title bar.
    let close_rect = s.close_button_rect();
    if close_rect.w > 0 && close_rect.h > 0 {
        let cbg = if s.focused {
            COLOR_CLOSE_BTN_FOCUSED
        } else {
            COLOR_CLOSE_BTN_BG
        };
        canvas.fill_rounded_rect(close_rect.x, close_rect.y, close_rect.w, close_rect.h, 4, cbg);
        canvas.draw_char_8x16(
            close_rect.x + 7,
            close_rect.y + 2,
            'x',
            COLOR_TEXT_PRIMARY,
            None,
        );
    }

    // Unspoofable TrustTier colored pill badge + crisp 8×16 title text clipped before close button.
    let badge_x = tx + 10;
    let badge_w = (short_tag.len() as u32) * 8 + 12;
    let pill_y = ty + 3;
    let pill_h = TITLE_BAR_HEIGHT.saturating_sub(6);
    if badge_x + badge_w < tx + tw {
        canvas.fill_rounded_rect(badge_x, pill_y, badge_w, pill_h, 4, tier_color);
        canvas.draw_str_8x16_bold(badge_x + 6, ty + 5, badge_w.saturating_sub(8), short_tag, COLOR_DESKTOP_BG, None);
    }
    let text_y = ty + 5;
    let title_x = badge_x.saturating_add(badge_w + 10);
    let right_limit = if close_rect.w > 0 {
        close_rect.x.saturating_sub(6)
    } else {
        tx + tw - 6
    };
    let avail_w = right_limit.saturating_sub(title_x);
    if avail_w >= 8 && !s.title.is_empty() {
        if s.focused {
            canvas.draw_str_8x16_bold(title_x, text_y, avail_w, &s.title, title_fg, None);
        } else {
            canvas.draw_str_8x16_clipped(title_x, text_y, avail_w, &s.title, title_fg, None);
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


/// Computes the aspect-preserving destination rect `(fit_x, fit_y, fit_w, fit_h)` inside
/// `s`'s tiled content area used by both [`blit_surface_region`] and pointer coordinate mapping.
#[inline]
fn surface_fit_rect(s: &SurfaceEntry) -> (u32, u32, u32, u32) {
    if s.buf_w == 0
        || s.buf_h == 0
        || s.content_w == 0
        || s.content_h == 0
        || (s.buf_w == s.content_w && s.buf_h == s.content_h)
    {
        return (s.content_x, s.content_y, s.content_w, s.content_h);
    }
    let cw = s.content_w as u64;
    let ch = s.content_h as u64;
    let bw = s.buf_w as u64;
    let bh = s.buf_h as u64;

    let (fit_w, fit_h) = if cw * bh <= ch * bw {
        let w = cw.max(1);
        let h = ((w * bh) / bw).max(1).min(ch);
        (w as u32, h as u32)
    } else {
        let h = ch.max(1);
        let w = ((h * bw) / bh).max(1).min(cw);
        (w as u32, h as u32)
    };
    let pad_x = (s.content_w.saturating_sub(fit_w)) / 2;
    let pad_y = (s.content_h.saturating_sub(fit_h)) / 2;
    (
        s.content_x.saturating_add(pad_x),
        s.content_y.saturating_add(pad_y),
        fit_w,
        fit_h,
    )
}

/// Maps screen-space cursor `(cursor_x, cursor_y)` into `s`'s buffer-local pixel coordinates,
/// inverting any aspect-preserving scaling + letterboxing/pillarboxing performed by
/// [`blit_surface_region`].
#[inline]
fn map_cursor_to_surface(s: &SurfaceEntry, cursor_x: i32, cursor_y: i32) -> (i32, i32) {
    if s.mapped_va == 0
        || s.buf_w == 0
        || s.buf_h == 0
        || s.content_w == 0
        || s.content_h == 0
        || (s.buf_w == s.content_w && s.buf_h == s.content_h)
    {
        return (
            cursor_x - (s.content_x as i32),
            cursor_y - (s.content_y as i32),
        );
    }
    let (fit_x, fit_y, fit_w, fit_h) = surface_fit_rect(s);
    if fit_w == 0 || fit_h == 0 {
        return (0, 0);
    }
    let rel_x = (cursor_x - (fit_x as i32)) as i64;
    let rel_y = (cursor_y - (fit_y as i32)) as i64;
    // Floor-divide so negative coordinates outside the fitted box stay strictly negative.
    let bx = (rel_x * (s.buf_w as i64)).div_euclid(fit_w as i64) as i32;
    let by = (rel_y * (s.buf_h as i64)).div_euclid(fit_h as i64) as i32;
    (bx, by)
}

/// Blits a clipped dirty rectangle directly from a surface's zero-copy read-only `MemoryObject`
/// into the compositor's [`Canvas`] strictly within the surface's content bounds.
fn blit_surface_region(
    canvas: &mut Canvas<'_>,
    s: &mut SurfaceEntry,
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

    let src_stride = s.buf_w as usize;
    let dst_stride = canvas.stride() as usize;

    // SAFETY: `s.mapped_va` was mapped read-only via `OP_MEM_MAP` for at least `total_bytes`
    // (`total_pixels * 4`), is page-aligned (`>= align_of::<u32>()`), and remains valid until
    // `SURFACE_DESTROY` / re-attach / `SHUTDOWN`.
    let src_pixels = unsafe { slice::from_raw_parts(s.mapped_va as *const u32, total_pixels) };

    // Aspect-preserving scaled blit for fixed-size surfaces (e.g. DOOM 320x200 / 640x400) whose
    // pixel buffer dimensions do not match the compositor's tiled content rect.
    if s.buf_w != s.content_w || s.buf_h != s.content_h {
        let bw = s.buf_w as u64;
        let bh = s.buf_h as u64;
        let (fit_x, fit_y, fit_w, fit_h) = surface_fit_rect(s);
        let pad_x = fit_x.saturating_sub(s.content_x);
        let pad_y = fit_y.saturating_sub(s.content_y);

        // Clear letterbox / pillarbox bars once after layout/attach (avoid marking black
        // bars dirty on every subsequent frame of a 60 FPS fixed-size surface like DOOM).
        if s.letterbox_dirty {
            s.letterbox_dirty = false;
            if pad_y > 0 {
                canvas.fill_rect(s.content_x, s.content_y, s.content_w, pad_y, 0x0000_0000);
                let bot_y = fit_y.saturating_add(fit_h);
                let bot_h = s.content_y.saturating_add(s.content_h).saturating_sub(bot_y);
                if bot_h > 0 {
                    canvas.fill_rect(s.content_x, bot_y, s.content_w, bot_h, 0x0000_0000);
                }
            }
            if pad_x > 0 {
                canvas.fill_rect(s.content_x, fit_y, pad_x, fit_h, 0x0000_0000);
                let right_x = fit_x.saturating_add(fit_w);
                let right_w = s.content_x.saturating_add(s.content_w).saturating_sub(right_x);
                if right_w > 0 {
                    canvas.fill_rect(right_x, fit_y, right_w, fit_h, 0x0000_0000);
                }
            }
        }

        if fit_x >= canvas.width() || fit_y >= canvas.height() {
            return;
        }
        let clipped_w = fit_w.min(canvas.width() - fit_x) as usize;
        let clipped_h = fit_h.min(canvas.height() - fit_y) as usize;
        if clipped_w == 0 || clipped_h == 0 {
            return;
        }

        let dst_pixels = canvas.pixels_mut();
        let x_step_fp = ((bw << 16) / (fit_w as u64)).max(1);
        let y_step_fp = ((bh << 16) / (fit_h as u64)).max(1);
        let mut prev_src_y = usize::MAX;
        let mut prev_dst_off = 0usize;

        for dy in 0..clipped_h {
            let src_y = (((dy as u64) * y_step_fp) >> 16).min(bh - 1) as usize;
            let dst_off = ((fit_y as usize) + dy) * dst_stride + (fit_x as usize);
            if src_y == prev_src_y {
                // Fast row-duplication memcpy for upscaled rows.
                dst_pixels.copy_within(prev_dst_off..prev_dst_off + clipped_w, dst_off);
                continue;
            }
            let src_row = &src_pixels[src_y * src_stride..(src_y + 1) * src_stride];
            let dst_row = &mut dst_pixels[dst_off..dst_off + clipped_w];
            let mut x_acc = 0u64;
            for px in dst_row.iter_mut() {
                let sx = (x_acc >> 16) as usize;
                *px = src_row[sx.min(src_stride - 1)];
                x_acc += x_step_fp;
            }
            prev_src_y = src_y;
            prev_dst_off = dst_off;
        }
        canvas.mark_dirty(fit_x, fit_y, clipped_w as u32, clipped_h as u32);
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

    let dst_pixels = canvas.pixels_mut();

    for row in 0..clipped_h {
        let src_off = ((ry as usize) + row) * src_stride + (rx as usize);
        let dst_off = ((dst_y as usize) + row) * dst_stride + (dst_x as usize);
        dst_pixels[dst_off..dst_off + clipped_w]
            .copy_from_slice(&src_pixels[src_off..src_off + clipped_w]);
    }
    canvas.mark_dirty(dst_x, dst_y, clipped_w as u32, clipped_h as u32);
}

fn inspect_cap(sys: &mut SystemRing, next_ud: &mut u64, cap: CapId) -> Option<(i64, u32, u64)> {
    if cap == CapId::INVALID {
        return None;
    }
    let cqe = sys
        .submit_sync(Sqe {
            opcode: opcode::OP_CAP_INSPECT,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: bump_ud(next_ud),
            args: [cap.raw() as u64, 0, 0, 0],
            ..Sqe::default()
        })
        .ok()?;
    if cqe.result < 0 {
        None
    } else {
        Some((cqe.result, cqe.flags, cqe.aux64))
    }
}

fn cap_is_live(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    cap: CapId,
    expected_kind: i64,
    expected_identity: u64,
) -> bool {
    let Some((kind, flags, identity)) = inspect_cap(sys, next_ud, cap) else {
        return false;
    };
    if kind <= 0 || (flags & cqe_flags::REVOKED) != 0 {
        return false;
    }
    expected_kind == 0 || (kind == expected_kind && identity == expected_identity)
}

fn validate_surface_mem_entry(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    s: &mut SurfaceEntry,
) -> bool {
    if s.mapped_va == 0 {
        return false;
    }
    if s.mem_cap == CapId::INVALID {
        return true;
    }
    if cap_is_live(sys, next_ud, s.mem_cap, s.mem_cap_kind, s.mem_cap_identity) {
        return true;
    }
    s.mem_cap = CapId::INVALID;
    s.mem_cap_kind = 0;
    s.mem_cap_identity = 0;
    s.mapped_va = 0;
    s.mapped_len = 0;
    false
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
    cap_kind: i64,
    cap_identity: u64,
    mapped_va: u64,
    mapped_len: u64,
) {
    if cap == CapId::INVALID {
        return;
    }
    let Some((kind, flags, identity)) = inspect_cap(sys, next_ud, cap) else {
        return;
    };
    let matches_identity =
        kind > 0 && (cap_kind == 0 || (kind == cap_kind && identity == cap_identity));
    if !matches_identity {
        // Capability was already revoked (slot empty or reused by another object): never unmap
        // a potentially reused auto-VA and never close a reused CSpace slot.
        return;
    }
    if (flags & cqe_flags::REVOKED) == 0 && mapped_va != 0 && mapped_len != 0 {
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

// --- Zero-allocation formatting helpers for live status bar & dashboard ---

fn push_bytes(dst: &mut [u8], pos: &mut usize, src: &[u8]) {
    let n = src.len().min(dst.len().saturating_sub(*pos));
    dst[*pos..*pos + n].copy_from_slice(&src[..n]);
    *pos += n;
}

fn push_u64(dst: &mut [u8], pos: &mut usize, mut val: u64) {
    let mut tmp = [0u8; 20];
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

fn format_hms(dst: &mut [u8; 8], hh: u32, mm: u32, ss: u32) {
    dst[0] = b'0' + ((hh / 10) % 10) as u8;
    dst[1] = b'0' + (hh % 10) as u8;
    dst[2] = b':';
    dst[3] = b'0' + ((mm / 10) % 10) as u8;
    dst[4] = b'0' + (mm % 10) as u8;
    dst[5] = b':';
    dst[6] = b'0' + ((ss / 10) % 10) as u8;
    dst[7] = b'0' + (ss % 10) as u8;
}

fn format_ram_short(dst: &mut [u8], used_mib: u64, total_mib: u64) -> usize {
    let mut pos = 0usize;
    push_u64(dst, &mut pos, used_mib);
    push_bytes(dst, &mut pos, b"/");
    push_u64(dst, &mut pos, total_mib);
    push_bytes(dst, &mut pos, b"M");
    pos
}

fn format_cpu_label(dst: &mut [u8], cpu_id: u32) -> usize {
    let mut pos = 0usize;
    push_bytes(dst, &mut pos, b"CPU");
    push_u64(dst, &mut pos, cpu_id as u64);
    pos
}

fn format_pct(dst: &mut [u8], pct: u8) -> usize {
    let mut pos = 0usize;
    push_u64(dst, &mut pos, pct as u64);
    push_bytes(dst, &mut pos, b"%");
    pos
}

fn format_kv_u64(dst: &mut [u8], prefix: &[u8], val: u64) -> usize {
    let mut pos = 0usize;
    push_bytes(dst, &mut pos, prefix);
    push_u64(dst, &mut pos, val);
    pos
}

fn format_kv_ratio(dst: &mut [u8], prefix: &[u8], a: u64, b: u64, suffix: &[u8]) -> usize {
    let mut pos = 0usize;
    push_bytes(dst, &mut pos, prefix);
    push_u64(dst, &mut pos, a);
    push_bytes(dst, &mut pos, b"/");
    push_u64(dst, &mut pos, b);
    push_bytes(dst, &mut pos, suffix);
    pos
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use cairn_svc::fb::{INPUT_EVENT_RESIZE, decode_fb_input_events};

    #[test]
    fn trust_tier_clamped_on_surface_create() {
        let mut comp = Compositor::new(CapId::INVALID, 800, 600);
        assert_eq!(comp.surface_count(), 0);

        // Unprivileged client requesting Kernel or System is clamped to User.
        let s1 = comp
            .create_surface(400, 300, TrustTier::Kernel, "spoof", 800, 600)
            .unwrap();
        let s2 = comp
            .create_surface(400, 300, TrustTier::System, "spoof2", 800, 600)
            .unwrap();
        let s3 = comp
            .create_surface(400, 300, TrustTier::Untrusted, "sandbox", 800, 600)
            .unwrap();
        // Authorized System-tier client channel is clamped to System (never Kernel).
        let s4 = comp
            .create_surface_for_client(
                Some(1),
                TrustTier::System,
                400,
                300,
                TrustTier::Kernel,
                "monitor",
                800,
                600,
            )
            .unwrap();
        assert_eq!(comp.surfaces[0].trust_tier, TrustTier::User);
        assert_eq!(comp.surfaces[1].trust_tier, TrustTier::User);
        assert_eq!(comp.surfaces[2].trust_tier, TrustTier::Untrusted);
        assert_eq!(comp.surfaces[3].trust_tier, TrustTier::System);
        assert_eq!(comp.surface_count(), 4);
        assert_eq!(s1, 1);
        assert_eq!(s2, 2);
        assert_eq!(s3, 3);
        assert_eq!(s4, 4);
    }

    #[test]
    fn clipboard_focus_gated_and_sak_suspends_untrusted_input() {
        let mut comp = Compositor::new(CapId::INVALID, 800, 600);
        let s1 = comp
            .create_surface(400, 300, TrustTier::User, "term-1", 800, 600)
            .unwrap();
        let s2 = comp
            .create_surface(400, 300, TrustTier::Untrusted, "sandbox", 800, 600)
            .unwrap();

        // s2 is focused; s1 cannot read/write clipboard.
        assert_eq!(comp.clipboard_set(s1, b"nope"), Err(errno::ERR_PERM));
        comp.clipboard_set(s2, b"hello").unwrap();
        let mut out = [0u8; 32];
        assert_eq!(comp.clipboard_get(s1, &mut out), Err(errno::ERR_PERM));
        assert_eq!(comp.clipboard_get(s2, &mut out), Ok(5));
        assert_eq!(&out[..5], b"hello");

        // Drain initial resize events from create_surface retile.
        let mut ev_raw = [0u8; 64];
        let _ = comp.drain_focused_input(s2, &mut ev_raw);

        // Normal key delivery reaches focused s2.
        let _ = comp.handle_input_event(
            InputEvent::Key {
                code: 30,
                ascii: Some(b'a'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            800,
            600,
        );
        let n = comp.drain_focused_input(s2, &mut ev_raw);
        assert_eq!(n, FB_INPUT_EVENT_SIZE);

        // Activate SAK (Ctrl+]): input & clipboard to non-admin s2 must be suspended!
        let outcome = comp.handle_input_event(InputEvent::SakToggle, 800, 600);
        assert!(outcome.redraw_chrome);
        assert!(comp.sak_active());
        assert_eq!(comp.clipboard_get(s2, &mut out), Err(errno::ERR_PERM));
        let _ = comp.handle_input_event(
            InputEvent::Key {
                code: 30,
                ascii: Some(b'b'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            800,
            600,
        );
        assert_eq!(comp.drain_focused_input(s2, &mut ev_raw), 0);
    }

    #[test]
    fn dashboard_toggle_retiles_and_emits_resize_event() {
        let mut comp = Compositor::new(CapId::INVALID, 1024, 768);
        let s1 = comp
            .create_surface(640, 400, TrustTier::User, "term", 1024, 768)
            .unwrap();
        let (w_before, h_before) = comp.surface_content_size(s1).unwrap();
        let mut raw = [0u8; 64];
        let _ = comp.drain_focused_input(s1, &mut raw);

        // Toggle dashboard open via Alt+D -> shrinks workspace width by DASHBOARD_WIDTH.
        let out = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_D,
                ascii: Some(b'd'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: true,
            },
            1024,
            768,
        );
        assert!(out.redraw_all);
        assert!(comp.dashboard_open());
        let (w_after, h_after) = comp.surface_content_size(s1).unwrap();
        assert_eq!(w_after, w_before - DASHBOARD_WIDTH);
        assert_eq!(h_after, h_before);

        // Surface receives INPUT_EVENT_RESIZE with new dimensions!
        let n = comp.drain_focused_input(s1, &mut raw);
        let mut decoded = [FbInputEvent::default(); 4];
        let count = decode_fb_input_events(&raw[..n], &mut decoded);
        assert_eq!(count, 1);
        assert_eq!(decoded[0].kind, INPUT_EVENT_RESIZE);
        assert_eq!((decoded[0].x as u32, decoded[0].y as u32), (w_after, h_after));

        // Render full scene + cursor overlay without panicking.
        let mut pixels = vec![0u32; 1024 * 768];
        let mut canvas = Canvas::new(1024, 768, 1024, &mut pixels);
        comp.redraw_all(&mut canvas, "test-backend");
        assert!(canvas.dirty_rect().is_some());
    }

    #[test]
    fn titlebar_close_button_and_workspace_switch() {
        let mut comp = Compositor::new(CapId::INVALID, 800, 600);
        let s1 = comp
            .create_surface(400, 300, TrustTier::User, "win1", 800, 600)
            .unwrap();
        let close_rect = comp.surfaces[0].close_button_rect();
        comp.cursor_x = (close_rect.x + 4) as i32;
        comp.cursor_y = (close_rect.y + 4) as i32;
        let out = comp.handle_input_event(
            InputEvent::PointerButton {
                button: 0,
                pressed: true,
            },
            800,
            600,
        );
        assert_eq!(out.close_surface_id, Some(s1));

        // Alt+2 switches to workspace 1 (displayed as [2]).
        let ws_out = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_2,
                ascii: Some(b'2'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: true,
            },
            800,
            600,
        );
        assert!(ws_out.redraw_all);
        assert_eq!(comp.active_workspace(), 1);
    }

    #[test]
    fn hidpi_surface_tiling_grids_and_capacity() {
        assert_eq!(MAX_SURFACES, 64);
        assert_eq!(tiling_grid(1), (1, 1));
        assert_eq!(tiling_grid(2), (2, 1));
        assert_eq!(tiling_grid(3), (2, 2));
        assert_eq!(tiling_grid(4), (2, 2));

        // 2560x1440 HiDPI framebuffer fits smoothly inside 16 MiB (14.06 MiB) and tiles 16 windows
        // per workspace with roomy non-overlapping content regions, up to MAX_SURFACES (64) total.
        let screen_w = 2560u32;
        let screen_h = 1440u32;
        let mut comp = Compositor::new(CapId::INVALID, screen_w, screen_h);

        for i in 1..=16 {
            let sid = comp
                .create_surface(600, 300, TrustTier::User, "hidpi-win", screen_w, screen_h)
                .expect("create 16 tiled surfaces on workspace 0");
            assert_eq!(sid, i as u32);
        }

        // Verify all 16 tiles have valid non-zero content regions and stay within bounds.
        for s in &comp.surfaces {
            assert!(s.y >= TOP_BAR_HEIGHT);
            assert!(s.x + s.w <= screen_w);
            assert!(s.y + s.h <= screen_h);
            assert!(s.content_w > 500, "unexpected narrow HiDPI tile: {}", s.content_w);
            assert!(s.content_h > 40, "unexpected short HiDPI tile: {}", s.content_h);
        }
        // Verify pairwise non-overlap across the master-stack layout.
        for i in 0..comp.surfaces.len() {
            for j in (i + 1)..comp.surfaces.len() {
                let a = &comp.surfaces[i];
                let b = &comp.surfaces[j];
                let overlap_x = a.x < b.x + b.w && b.x < a.x + a.w;
                let overlap_y = a.y < b.y + b.h && b.y < a.y + a.h;
                assert!(!(overlap_x && overlap_y), "tiles {i} and {j} overlap");
            }
        }

        // Continue filling up to MAX_SURFACES (64), then verify overflow returns ERR_NOMEM.
        for i in 17..=MAX_SURFACES {
            let sid = comp
                .create_surface(600, 300, TrustTier::User, "hidpi-win", screen_w, screen_h)
                .expect("create up to MAX_SURFACES surfaces");
            assert_eq!(sid, i as u32);
        }
        assert_eq!(
            comp.create_surface(600, 300, TrustTier::User, "overflow", screen_w, screen_h),
            Err(errno::ERR_NOMEM)
        );
        assert_eq!(comp.surface_count(), MAX_SURFACES);
    }

    #[test]
    fn master_stack_tiling_geometry_for_1_2_3_4_surfaces() {
        let screen_w = 1280u32;
        let screen_h = 800u32;
        let ws_w = screen_w - WINDOW_GAP * 2;
        let ws_h = screen_h - TOP_BAR_HEIGHT - WINDOW_GAP * 2;
        let mut comp = Compositor::new(CapId::INVALID, screen_w, screen_h);

        // 1 surface -> full usable workspace.
        let _s1 = comp
            .create_surface(640, 400, TrustTier::User, "term-1", screen_w, screen_h)
            .unwrap();
        assert_eq!(comp.surfaces[0].x, WINDOW_GAP);
        assert_eq!(comp.surfaces[0].y, TOP_BAR_HEIGHT + WINDOW_GAP);
        assert_eq!(comp.surfaces[0].w, ws_w);
        assert_eq!(comp.surfaces[0].h, ws_h);

        // 2 surfaces -> 50/50 vertical split with WINDOW_GAP (6px) gap.
        let _s2 = comp
            .create_surface(640, 400, TrustTier::System, "monitor", screen_w, screen_h)
            .unwrap();
        let left_w = (ws_w - WINDOW_GAP) / 2;
        assert_eq!(comp.surfaces[0].w, left_w);
        assert_eq!(comp.surfaces[1].x, WINDOW_GAP + left_w + WINDOW_GAP);
        assert_eq!(comp.surfaces[1].w, ws_w - left_w - WINDOW_GAP);
        assert_eq!(comp.surfaces[0].h, ws_h);
        assert_eq!(comp.surfaces[1].h, ws_h);

        // 3 surfaces -> 55% left master + 2 stacked on right.
        let _s3 = comp
            .create_surface(640, 400, TrustTier::User, "term-2", screen_w, screen_h)
            .unwrap();
        let master_w = ((ws_w - WINDOW_GAP) * 55) / 100;
        let stack_x = WINDOW_GAP + master_w + WINDOW_GAP;
        assert_eq!(comp.surfaces[0].w, master_w);
        assert_eq!(comp.surfaces[0].h, ws_h);
        assert_eq!(comp.surfaces[1].x, stack_x);
        assert_eq!(comp.surfaces[2].x, stack_x);
        assert_eq!(
            comp.surfaces[1].y + comp.surfaces[1].h + WINDOW_GAP,
            comp.surfaces[2].y
        );
        assert_eq!(
            comp.surfaces[2].y + comp.surfaces[2].h,
            TOP_BAR_HEIGHT + WINDOW_GAP + ws_h
        );

        // 4 surfaces -> 55% left master + 3 stacked on right (non-overlapping).
        let _s4 = comp
            .create_surface(640, 400, TrustTier::User, "term-3", screen_w, screen_h)
            .unwrap();
        assert_eq!(comp.surfaces[0].w, master_w);
        assert_eq!(comp.surfaces[1].x, stack_x);
        assert_eq!(comp.surfaces[2].x, stack_x);
        assert_eq!(comp.surfaces[3].x, stack_x);
        assert_eq!(
            comp.surfaces[1].y + comp.surfaces[1].h + WINDOW_GAP,
            comp.surfaces[2].y
        );
        assert_eq!(
            comp.surfaces[2].y + comp.surfaces[2].h + WINDOW_GAP,
            comp.surfaces[3].y
        );
    }

    #[test]
    fn super_hotkeys_launcher_pills_swap_monocle_and_client_isolation() {
        let screen_w = 1280u32;
        let screen_h = 800u32;
        let mut comp = Compositor::new(CapId::INVALID, screen_w, screen_h);

        // Client 0 (User tier) cannot spoof System; Client 1 (System tier) gets System chrome.
        let s1 = comp
            .create_surface_for_client(
                Some(0),
                TrustTier::User,
                640,
                400,
                TrustTier::System,
                "term-1",
                screen_w,
                screen_h,
            )
            .unwrap();
        let s2 = comp
            .create_surface_for_client(
                Some(1),
                TrustTier::System,
                640,
                400,
                TrustTier::System,
                "Cairn System Monitor",
                screen_w,
                screen_h,
            )
            .unwrap();
        let s3 = comp
            .create_surface_for_client(
                Some(2),
                TrustTier::User,
                640,
                400,
                TrustTier::User,
                "term-2",
                screen_w,
                screen_h,
            )
            .unwrap();
        assert_eq!(comp.surfaces[0].trust_tier, TrustTier::User);
        assert_eq!(comp.surfaces[1].trust_tier, TrustTier::System);
        assert_eq!(comp.focused_surface_id(), Some(s3));

        // Cross-client isolation: client 0 cannot access client 1's surface!
        let mut raw = [0u8; 64];
        assert_eq!(comp.drain_client_input(Some(0), s2, &mut raw), Err(errno::ERR_PERM));
        assert_eq!(
            comp.surface_content_size_for_client(Some(0), s2),
            Err(errno::ERR_PERM)
        );
        // Drain initial resize events.
        let _ = comp.drain_client_input(Some(0), s1, &mut raw);
        let _ = comp.drain_client_input(Some(1), s2, &mut raw);
        let _ = comp.drain_client_input(Some(2), s3, &mut raw);

        // Hover & scroll over unfocused master s1 delivers ONLY to s1, while key goes ONLY to focused s3!
        let s1_cx = comp.surfaces[0].content_x + 20;
        let s1_cy = comp.surfaces[0].content_y + 20;
        comp.cursor_x = s1_cx as i32;
        comp.cursor_y = s1_cy as i32;
        let _ = comp.handle_input_event(InputEvent::PointerScroll { dy: 2 }, screen_w, screen_h);
        let _ = comp.handle_input_event(
            InputEvent::Key {
                code: 30,
                ascii: Some(b'a'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        let n1 = comp.drain_client_input(Some(0), s1, &mut raw).unwrap();
        let mut evs = [FbInputEvent::default(); 4];
        assert_eq!(decode_fb_input_events(&raw[..n1], &mut evs), 1);
        assert_eq!(evs[0].kind, fb_input_kind::POINTER_SCROLL);
        assert_eq!(evs[0].y, 2);

        let n3 = comp.drain_client_input(Some(2), s3, &mut raw).unwrap();
        assert_eq!(decode_fb_input_events(&raw[..n3], &mut evs), 1);
        assert_eq!(evs[0].kind, fb_input_kind::KEY);
        assert_eq!(evs[0].ascii(), Some(b'a'));

        // Left-clicking inside unfocused s1 focuses s1 and delivers local click coordinates!
        let click_out = comp.handle_input_event(
            InputEvent::PointerButton {
                button: 0,
                pressed: true,
            },
            screen_w,
            screen_h,
        );
        assert!(click_out.redraw_chrome);
        assert_eq!(comp.focused_surface_id(), Some(s1));
        let n1_click = comp.drain_client_input(Some(0), s1, &mut raw).unwrap();
        assert_eq!(decode_fb_input_events(&raw[..n1_click], &mut evs), 1);
        assert_eq!(evs[0].kind, fb_input_kind::POINTER_BUTTON);
        assert_eq!((evs[0].x, evs[0].y), (20, 20));

        // Top-left [ CAIRN ▾ ] Start Menu / App Launcher click + item selection.
        let start_btn = Compositor::top_bar_start_button_rect();
        comp.cursor_x = (start_btn.x + 12) as i32;
        comp.cursor_y = (start_btn.y + 10) as i32;
        let out_open = comp.handle_input_event(
            InputEvent::PointerButton {
                button: 0,
                pressed: true,
            },
            screen_w,
            screen_h,
        );
        assert!(out_open.redraw_all);
        assert!(comp.is_launcher_open());

        // Click item 0 (Terminal), then re-open and click item 1 (MIDI Tracker), item 2 (Clock), item 3 (Monitor).
        let expected_items = [
            (0usize, fb_spawn_app::TERM),
            (1usize, fb_spawn_app::TRACKER),
            (2usize, fb_spawn_app::CLOCK),
            (3usize, fb_spawn_app::MONITOR),
        ];
        for (idx, expected_kind) in expected_items {
            if !comp.is_launcher_open() {
                comp.cursor_x = (start_btn.x + 12) as i32;
                comp.cursor_y = (start_btn.y + 10) as i32;
                let _ = comp.handle_input_event(
                    InputEvent::PointerButton {
                        button: 0,
                        pressed: true,
                    },
                    screen_w,
                    screen_h,
                );
            }
            let item_rect = comp.launcher_item_rect(idx);
            comp.cursor_x = (item_rect.x + 20) as i32;
            comp.cursor_y = (item_rect.y + 12) as i32;
            let out_item = comp.handle_input_event(
                InputEvent::PointerButton {
                    button: 0,
                    pressed: true,
                },
                screen_w,
                screen_h,
            );
            assert_eq!(out_item.spawn_app_kind, Some(expected_kind));
            assert!(!comp.is_launcher_open());
        }

        // Open dashboard drawer and click drawer's [+ Term], [+ Mon], and [+ Clock] pills too.
        comp.set_dashboard_mode(1, screen_w, screen_h);
        let d_term = comp.drawer_launcher_term_rect(screen_w);
        comp.cursor_x = (d_term.x + 6) as i32;
        comp.cursor_y = (d_term.y + 6) as i32;
        let out_dt = comp.handle_input_event(
            InputEvent::PointerButton {
                button: 0,
                pressed: true,
            },
            screen_w,
            screen_h,
        );
        assert_eq!(out_dt.spawn_app_kind, Some(fb_spawn_app::TERM));
        let d_mon = comp.drawer_launcher_monitor_rect(screen_w);
        comp.cursor_x = (d_mon.x + 6) as i32;
        comp.cursor_y = (d_mon.y + 6) as i32;
        let out_dm = comp.handle_input_event(
            InputEvent::PointerButton {
                button: 0,
                pressed: true,
            },
            screen_w,
            screen_h,
        );
        assert_eq!(out_dm.spawn_app_kind, Some(fb_spawn_app::MONITOR));
        let d_clk = comp.drawer_launcher_clock_rect(screen_w);
        comp.cursor_x = (d_clk.x + 6) as i32;
        comp.cursor_y = (d_clk.y + 6) as i32;
        let out_dc = comp.handle_input_event(
            InputEvent::PointerButton {
                button: 0,
                pressed: true,
            },
            screen_w,
            screen_h,
        );
        assert_eq!(out_dc.spawn_app_kind, Some(fb_spawn_app::CLOCK));
        comp.set_dashboard_mode(2, screen_w, screen_h);

        // Hold Super: Super+Enter -> TERM, Super+M -> MONITOR, Super+C -> CLOCK, Super+L -> s2,
        // Super+Space -> swap s2 to master, Super+F -> monocle fullscreen, Super+Q -> close focused s2.
        let _ = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_LEFTMETA,
                ascii: None,
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        let se = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_ENTER,
                ascii: Some(b'\n'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        assert_eq!(se.spawn_app_kind, Some(fb_spawn_app::TERM));

        let sm = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_M,
                ascii: Some(b'm'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        assert_eq!(sm.spawn_app_kind, Some(fb_spawn_app::MONITOR));

        let sc = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_C,
                ascii: Some(b'c'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        assert_eq!(sc.spawn_app_kind, Some(fb_spawn_app::CLOCK));

        // Focus right (s1 -> s2) then swap-with-master (Super+Space).
        let _ = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_L,
                ascii: Some(b'l'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        assert_eq!(comp.focused_surface_id(), Some(s2));
        let swp = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_SPACE,
                ascii: Some(b' '),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        assert!(swp.redraw_all);
        assert_eq!(comp.surfaces[0].id, s2);

        // Toggle monocle (Super+F) -> s2 fills full usable width, others hidden (w == 0).
        let mono = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_F,
                ascii: Some(b'f'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        assert!(mono.redraw_all);
        assert!(comp.is_monocle());
        assert_eq!(comp.surfaces[0].w, screen_w - WINDOW_GAP * 2);
        assert_eq!(comp.surfaces[1].w, 0);

        // Super+Q requests closing the focused surface s2.
        let sq = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_Q,
                ascii: Some(b'q'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        assert_eq!(sq.close_surface_id, Some(s2));

        // SAK suppresses Super+Enter / Super+M / Alt+N app spawning, focuses an existing admin
        // surface if present, and exits cleanly when clicking [Exit SAK].
        let _ = comp.handle_input_event(InputEvent::SakToggle, screen_w, screen_h);
        assert!(comp.sak_active());
        let sak_spawn = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_ENTER,
                ascii: Some(b'\n'),
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        assert_eq!(sak_spawn.spawn_app_kind, None);

        let exit_rect = Compositor::top_bar_sak_exit_rect(screen_w);
        let _ = comp.handle_input_event(
            InputEvent::PointerMove {
                x: (((exit_rect.x + 8) as u64 * 32_767) / screen_w as u64) as i32,
                y: (((exit_rect.y + 8) as u64 * 32_767) / screen_h as u64) as i32,
                abs: true,
            },
            screen_w,
            screen_h,
        );
        let sak_exit = comp.handle_input_event(
            InputEvent::PointerButton {
                button: 0,
                pressed: true,
            },
            screen_w,
            screen_h,
        );
        assert!(!comp.sak_active());
        assert!(sak_exit.redraw_all);
        assert!(sak_exit.close_admin_surfaces);
    }

    #[test]
    fn launcher_overlay_stays_on_top_of_dirty_surface_present_and_sak_spawns_admin_term() {
        let (screen_w, screen_h) = (800u32, 600u32);
        let mut comp = Compositor::new(CapId::INVALID, screen_w, screen_h);
        let sid = comp
            .create_surface(640, 400, TrustTier::User, "term", screen_w, screen_h)
            .expect("create surface");
        let mut surface_px = alloc::vec![0x00FF_00FFu32; 640 * 400];
        comp.surfaces[0].mapped_va = surface_px.as_mut_ptr() as u64;
        comp.surfaces[0].mapped_len = (surface_px.len() * 4) as u64;
        comp.surfaces[0].buf_w = 640;
        comp.surfaces[0].buf_h = 400;

        let mut fb = alloc::vec![0u32; (screen_w * screen_h) as usize];
        let mut canvas = Canvas::new(screen_w, screen_h, screen_w, &mut fb);

        // Open Start Menu via F1 and render full scene.
        let _ = comp.handle_input_event(
            InputEvent::Key {
                code: KEY_F1,
                ascii: None,
                pressed: true,
                ctrl: false,
                shift: false,
                alt: false,
            },
            screen_w,
            screen_h,
        );
        assert!(comp.launcher_open);
        comp.redraw_all(&mut canvas, "test");

        // Present a bright magenta dirty update from the terminal underneath the Start Menu.
        comp.present_surface_dirty_for_client(&mut canvas, None, sid, 0, 0, 640, 400)
            .expect("present dirty");

        // A pixel inside the Start Menu overlay MUST NOT be overwritten by the client's magenta.
        let menu = comp.launcher_menu_rect();
        let sample_x = (menu.x + 20) as usize;
        let sample_y = (menu.y + 20) as usize;
        let px = fb[sample_y * (screen_w as usize) + sample_x];
        assert_ne!(px, 0x00FF_00FF, "client surface overwrote Start Menu overlay");

        // Pressing SAK (Ctrl+]) with only User surfaces open must request a trusted SAK_ADMIN term.
        let sak_on = comp.handle_input_event(InputEvent::SakToggle, screen_w, screen_h);
        assert!(comp.sak_active());
        assert!(!comp.launcher_open);
        assert_eq!(sak_on.spawn_app_kind, Some(fb_spawn_app::SAK_ADMIN));

        // Pressing SAK again to exit MUST signal immediate revocation of all admin surfaces.
        let sak_off = comp.handle_input_event(InputEvent::SakToggle, screen_w, screen_h);
        assert!(!comp.sak_active());
        assert!(sak_off.close_admin_surfaces);
    }

    #[test]
    fn fixed_size_surface_scales_aspect_preserving_into_tiled_window() {
        let (screen_w, screen_h) = (1024u32, 768u32);
        let mut comp = Compositor::new(CapId::INVALID, screen_w, screen_h);
        let sid = comp
            .create_surface(320, 200, TrustTier::User, "DOOM", screen_w, screen_h)
            .expect("create fixed-size surface");
        let mut surface_px = alloc::vec![0x0012_3456u32; 320 * 200];
        comp.surfaces[0].mapped_va = surface_px.as_mut_ptr() as u64;
        comp.surfaces[0].mapped_len = (surface_px.len() * 4) as u64;
        comp.surfaces[0].buf_w = 320;
        comp.surfaces[0].buf_h = 200;

        let mut fb = alloc::vec![0x00AA_AAAAu32; (screen_w * screen_h) as usize];
        {
            let mut canvas = Canvas::new(screen_w, screen_h, screen_w, &mut fb);
            comp.present_surface_dirty_for_client(&mut canvas, None, sid, 0, 0, 320, 200)
                .expect("present scaled surface");
        }

        let s = &comp.surfaces[0];
        // Center of content rect MUST contain the scaled DOOM pixel (0x0012_3456).
        let mid_x = (s.content_x + s.content_w / 2) as usize;
        let mid_y = (s.content_y + s.content_h / 2) as usize;
        assert_eq!(fb[mid_y * (screen_w as usize) + mid_x], 0x0012_3456);

        // Top-most row of content rect is letterboxed black (since 1004x686 is taller than 16:10).
        let top_y = s.content_y as usize;
        assert_eq!(fb[top_y * (screen_w as usize) + mid_x] & 0x00FF_FFFF, 0x0000_0000);

        // Dynamic title updates enforce ownership and update the surface title cleanly.
        {
            let mut canvas = Canvas::new(screen_w, screen_h, screen_w, &mut fb);
            assert_eq!(
                comp.set_surface_title_for_client(&mut canvas, None, sid, "DOOM - 35 FPS"),
                Ok(true)
            );
            assert_eq!(comp.surfaces[0].title, "DOOM - 35 FPS");
            assert_eq!(
                comp.set_surface_title_for_client(&mut canvas, None, sid, "DOOM - 35 FPS"),
                Ok(false)
            );
        }

        // Pointer mapping on a scaled/letterboxed surface must invert the exact fit rect:
        // center of content rect -> center of 320x200 buffer (160, 100), and top-left of
        // the fitted rect -> (0, 0).
        let s = &comp.surfaces[0];
        let (fit_x, fit_y, fit_w, fit_h) = surface_fit_rect(s);
        assert_eq!(map_cursor_to_surface(s, fit_x as i32, fit_y as i32), (0, 0));
        let (cx, cy) = map_cursor_to_surface(
            s,
            (fit_x + fit_w / 2) as i32,
            (fit_y + fit_h / 2) as i32,
        );
        assert!((cx - 160).abs() <= 1, "expected ~160, got {cx}");
        assert!((cy - 100).abs() <= 1, "expected ~100, got {cy}");
    }
}
