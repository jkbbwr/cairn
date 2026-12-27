#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Cairn OS native graphical Volume Mixer (`mixer`) over `cairn.fb.v1` + `cairn.audio.v1`.
//!
//! Zero-Slint native pixel UI built directly on `cairn::gui` + `cairn-gpu`:
//! - Master volume draggable slider (`0..=100%`), `-5` / `+5` step pills, `MUTE` toggle,
//!   and `CHIME` audio test button.
//! - Live auto-refreshing list of active playback & capture streams (`tracker`, `doom`,
//!   `play`, `synth`, etc.) with per-stream draggable volume sliders, `MUTE`, and `PAUSE`
//!   toggles (authorized via `audio_rights::MIXER_CTRL`, never holding `CAPTURE`).
//! - Hardware Intel HDA / IOMMU / mixed-frame status bar.
//! - Zero busy-spinning: parks cleanly in `GuiWindow::wait_timeout_ns` (`OP_WAIT_ANY`).

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::NonNull;

use cairn::gui::{Canvas, FbInputEvent, GuiWindow, GuiWindowConfig, Rect, fb_input_kind};
use cairn::prelude::*;
use cairn::std::{env, time};
use cairn_abi::{iommu_kind, opcode};
use cairn_audio::{AudioStreamDir, StreamId, StreamInfo};
use cairn_rt::{CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, SlabView, Sqe};
use cairn_svc::audio::{AudioInfo, AudioServiceClient, audio_backend, audio_tone_kind};
use cairn_svc::fb::fb_input_mod;

const DEFAULT_SLAB_SLOTS: u32 = 16;

const USAGE: &str = "\
usage: mixer [--gui | --cli | --help]

Cairn OS native Volume Mixer (cairn.fb.v1 + cairn.audio.v1).
Auto-enters GUI mode when launched under fb-svc (FB_GRANT_ID / FB_PROD_VA).

GUI Controls:
  Click/Drag  Adjust master or per-stream volume slider
  Scroll      Nudge volume +/-5% over Master or a stream row
  Up / Down   Select Master or an active stream
  Left / Right  Adjust selected volume +/-5%
  m / Space   Toggle mute on selected target
  p           Toggle pause on selected stream
  t           Play test chime
  q / Esc     Quit";

/// Dedicated virtual address for the direct `audio-svc` SPSC ring mapping.
const AUDIO_RING_VA: u64 = 0x0000_0000_0E80_0000;

const DEFAULT_GUI_W: u32 = 560;
const DEFAULT_GUI_H: u32 = 440;
const MIN_GUI_W: u32 = 320;
const MIN_GUI_H: u32 = 260;
const MAX_GUI_W: u32 = 1280;
const MAX_GUI_H: u32 = 800;

/// Refresh interval for live `audio-svc` streams & telemetry (`250 ms`).
const REFRESH_INTERVAL_NS: u64 = 250_000_000;
/// Idle park slice when no drag is active (`120 ms` — wakes immediately on input doorbell).
const IDLE_WAIT_NS: u64 = 120_000_000;
/// Responsive park slice while dragging a slider (`20 ms`).
const DRAG_WAIT_NS: u64 = 20_000_000;

// Evdev keycodes.
const KEY_ESC: u32 = 1;
const KEY_MINUS: u32 = 12;
const KEY_EQUAL: u32 = 13;
const KEY_TAB: u32 = 15;
const KEY_Q: u32 = 16;
const KEY_R: u32 = 19;
const KEY_T: u32 = 20;
const KEY_P: u32 = 25;
const KEY_M: u32 = 50;
const KEY_SPACE: u32 = 57;
const KEY_UP: u32 = 103;
const KEY_LEFT: u32 = 105;
const KEY_RIGHT: u32 = 106;
const KEY_DOWN: u32 = 108;

// Dark observability slate palette (`0x00RRGGBB`) matching `clock`, `top`, `tracker`, and `fb-svc`.
const BG_ROOT: u32 = 0x000B_1120;
const BG_HEADER: u32 = 0x000F_172A;
const BG_CARD: u32 = 0x0011_1C33;
const BG_ROW: u32 = 0x000D_162B;
const BG_ROW_SEL: u32 = 0x0015_2442;
const BG_TRACK: u32 = 0x0008_0E1C;
const BORDER_CARD: u32 = 0x001E_293B;
const BORDER_SEL: u32 = 0x0038_BDF8;
const ACCENT_CYAN: u32 = 0x0038_BDF8;
const ACCENT_TEAL: u32 = 0x0014_B8A6;
const ACCENT_GREEN: u32 = 0x0022_C55E;
const ACCENT_AMBER: u32 = 0x00F5_9E0B;
const ACCENT_CORAL: u32 = 0x00FB_7185;
const PILL_BG: u32 = 0x001A_2742;
const PILL_MUTE_ON: u32 = 0x0099_1B1B;
const PILL_PAUSE_ON: u32 = 0x00B4_5309;
const PILL_CHIME_BG: u32 = 0x000E_7490;
const PILL_PLAY_BG: u32 = 0x000F_766E;
const PILL_CAP_BG: u32 = 0x0092_400E;
const TEXT_PRIMARY: u32 = 0x00F8_FAFC;
const TEXT_SECONDARY: u32 = 0x00CB_D5E1;
const TEXT_MUTED: u32 = 0x0094_A3B8;
const TEXT_DIM: u32 = 0x0064_748B;

/// Which slider is currently being dragged by the left mouse button.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DragTarget {
    Master,
    Stream(StreamId),
}

/// Which target is currently selected for keyboard control (`0` = Master, `1+` = stream index).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectedTarget {
    Master,
    Stream(StreamId),
}

/// Computed clickable/draggable hit geometry for one stream row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StreamRowLayout {
    stream_id: StreamId,
    row_rect: Rect,
    slider_rect: Rect,
    btn_mute: Rect,
    btn_pause: Rect,
}

/// Complete responsive pixel layout for the mixer window.
#[derive(Clone, Debug)]
struct MixerLayout {
    header_rect: Rect,
    master_card: Rect,
    master_slider: Rect,
    btn_vol_down: Rect,
    btn_vol_up: Rect,
    btn_master_mute: Rect,
    btn_chime: Rect,
    streams_card: Rect,
    stream_rows: Vec<StreamRowLayout>,
    footer_rect: Rect,
}

impl MixerLayout {
    fn compute(w: u32, h: u32, streams: &[StreamInfo]) -> Self {
        let pad = if w < 380 { 8 } else { 12 };
        let inner_w = w.saturating_sub(pad * 2);

        let header_h = 34u32;
        let footer_h = 24u32;
        let header_rect = Rect::new(0, 0, w, header_h);
        let footer_rect = Rect::new(0, h.saturating_sub(footer_h), w, footer_h);

        let master_y = header_h + 8;
        let master_h = if h < 310 { 104 } else { 124 };
        let master_card = Rect::new(pad, master_y, inner_w, master_h);

        // Master slider inside the master card.
        let m_inner_x = master_card.x + 12;
        let m_inner_w = master_card.w.saturating_sub(24);
        let slider_y = master_card.y + 34;
        let slider_h = 22u32;
        let master_slider = Rect::new(m_inner_x, slider_y, m_inner_w, slider_h);

        // Master action buttons row.
        let btn_y = slider_y + slider_h + 12;
        let btn_h = 24u32;
        let gap = 6u32;
        let compact = m_inner_w < 320;
        let step_w = if compact { 34 } else { 42 };
        let mute_w = if compact { 76 } else { 92 };
        let chime_w = if compact { 68 } else { 88 };

        let btn_vol_down = Rect::new(m_inner_x, btn_y, step_w, btn_h);
        let btn_vol_up = Rect::new(btn_vol_down.x + btn_vol_down.w + gap, btn_y, step_w, btn_h);
        let btn_master_mute = Rect::new(btn_vol_up.x + btn_vol_up.w + gap, btn_y, mute_w, btn_h);
        let chime_x = (m_inner_x + m_inner_w)
            .saturating_sub(chime_w)
            .max(btn_master_mute.x + btn_master_mute.w + gap);
        let actual_chime_w = (m_inner_x + m_inner_w).saturating_sub(chime_x);
        let btn_chime = Rect::new(chime_x, btn_y, actual_chime_w, btn_h);

        // Active streams card fills remaining space above footer.
        let streams_y = master_card.y + master_card.h + 10;
        let streams_bottom = footer_rect.y.saturating_sub(8);
        let streams_h = streams_bottom.saturating_sub(streams_y);
        let streams_card = Rect::new(pad, streams_y, inner_w, streams_h);

        let mut stream_rows = Vec::new();
        let row_x = streams_card.x + 10;
        let row_w = streams_card.w.saturating_sub(20);
        let row_h = 54u32;
        let row_gap = 6u32;
        let mut cur_y = streams_card.y + 30;
        let max_y = streams_card.y + streams_card.h.saturating_sub(8);

        for s in streams {
            if cur_y + row_h > max_y {
                break;
            }
            let row_rect = Rect::new(row_x, cur_y, row_w, row_h);
            let ctrl_y = cur_y + 26;
            let ctrl_h = 20u32;
            let b_w = if row_w < 320 { 44 } else { 54 };
            let btn_pause = Rect::new(
                row_x + row_w.saturating_sub(8 + b_w),
                ctrl_y,
                b_w,
                ctrl_h,
            );
            let btn_mute = Rect::new(
                btn_pause.x.saturating_sub(gap + b_w),
                ctrl_y,
                b_w,
                ctrl_h,
            );
            let slider_x = row_x + 8;
            let slider_w = btn_mute.x.saturating_sub(slider_x + 10);
            let slider_rect = Rect::new(slider_x, ctrl_y + 2, slider_w, 16);

            stream_rows.push(StreamRowLayout {
                stream_id: s.id,
                row_rect,
                slider_rect,
                btn_mute,
                btn_pause,
            });
            cur_y += row_h + row_gap;
        }

        Self {
            header_rect,
            master_card,
            master_slider,
            btn_vol_down,
            btn_vol_up,
            btn_master_mute,
            btn_chime,
            streams_card,
            stream_rows,
            footer_rect,
        }
    }
}

/// Maps a horizontal pointer X coordinate inside `slider` to a volume percentage `0..=100`.
#[inline]
fn slider_x_to_volume(slider: Rect, px: i32) -> u8 {
    if slider.w <= 1 {
        return 0;
    }
    let rel = (px - slider.x as i32).clamp(0, slider.w as i32) as u32;
    (((rel * 100) + (slider.w / 2)) / slider.w).min(100) as u8
}

/// Live mixer state mirrored from `audio-svc`.
struct MixerUiState {
    connected: bool,
    info: AudioInfo,
    streams: Vec<StreamInfo>,
    selected: SelectedTarget,
    dragging: Option<DragTarget>,
    pointer_x: i32,
    pointer_y: i32,
    status_msg: String,
    dirty: bool,
}

impl MixerUiState {
    fn new(connected: bool) -> Self {
        Self {
            connected,
            info: AudioInfo {
                sample_rate: 48_000,
                channels: 2,
                master_volume: 85,
                ..AudioInfo::default()
            },
            streams: Vec::new(),
            selected: SelectedTarget::Master,
            dragging: None,
            pointer_x: 0,
            pointer_y: 0,
            status_msg: if connected {
                String::from("Connected to audio-svc")
            } else {
                String::from("audio-svc channel unavailable")
            },
            dirty: true,
        }
    }

    fn select_next(&mut self) {
        if self.streams.is_empty() {
            self.selected = SelectedTarget::Master;
            return;
        }
        self.selected = match self.selected {
            SelectedTarget::Master => SelectedTarget::Stream(self.streams[0].id),
            SelectedTarget::Stream(id) => {
                match self.streams.iter().position(|s| s.id == id) {
                    Some(idx) if idx + 1 < self.streams.len() => {
                        SelectedTarget::Stream(self.streams[idx + 1].id)
                    }
                    _ => SelectedTarget::Master,
                }
            }
        };
        self.dirty = true;
    }

    fn select_prev(&mut self) {
        if self.streams.is_empty() {
            self.selected = SelectedTarget::Master;
            return;
        }
        self.selected = match self.selected {
            SelectedTarget::Master => SelectedTarget::Stream(self.streams[self.streams.len() - 1].id),
            SelectedTarget::Stream(id) => {
                match self.streams.iter().position(|s| s.id == id) {
                    Some(idx) if idx > 0 => SelectedTarget::Stream(self.streams[idx - 1].id),
                    _ => SelectedTarget::Master,
                }
            }
        };
        self.dirty = true;
    }

    fn reconcile_selection(&mut self) {
        if let SelectedTarget::Stream(id) = self.selected
            && !self.streams.iter().any(|s| s.id == id)
        {
            self.selected = SelectedTarget::Master;
        }
    }
}

fn backend_name(kind: u32) -> &'static str {
    match kind {
        audio_backend::INTEL_HDA => "INTEL HDA",
        _ => "SOFTWARE",
    }
}

fn iommu_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "SMMUv3",
        iommu_kind::INTEL_VTD => "VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V IOMMU",
        _ => "identity",
    }
}

fn draw_slider(canvas: &mut Canvas<'_>, rect: Rect, volume: u8, muted: bool, accent: u32) {
    if rect.w < 12 || rect.h < 8 {
        return;
    }
    let r = (rect.h / 2).min(6);
    canvas.fill_rounded_rect(rect.x, rect.y, rect.w, rect.h, r, BG_TRACK);
    canvas.draw_rect_outline(rect.x, rect.y, rect.w, rect.h, BORDER_CARD);

    let pct = volume.min(100) as u32;
    let fill_w = ((rect.w.saturating_sub(2)) * pct) / 100;
    let fill_color = if muted {
        0x0047_5569
    } else if volume > 85 {
        ACCENT_AMBER
    } else {
        accent
    };
    if fill_w > 0 {
        canvas.fill_rounded_rect(
            rect.x + 1,
            rect.y + 1,
            fill_w,
            rect.h.saturating_sub(2),
            r.saturating_sub(1),
            fill_color,
        );
    }

    // Subtle 25/50/75% tick marks.
    for tick in [25u32, 50, 75] {
        let tx = rect.x + (rect.w * tick) / 100;
        canvas.fill_rect(tx, rect.y + 3, 1, rect.h.saturating_sub(6), 0x001E_293B);
    }

    // Slider thumb knob.
    let knob_w = 10u32;
    let max_travel = rect.w.saturating_sub(knob_w);
    let knob_x = rect.x + (max_travel * pct) / 100;
    let knob_color = if muted { TEXT_MUTED } else { TEXT_PRIMARY };
    canvas.fill_rounded_rect(knob_x, rect.y, knob_w, rect.h, 4, knob_color);
    canvas.fill_rect(knob_x + 4, rect.y + 4, 2, rect.h.saturating_sub(8), BG_HEADER);
}

fn render_mixer(canvas: &mut Canvas<'_>, state: &MixerUiState, layout: &MixerLayout) {
    let w = canvas.width();
    let h = canvas.height();
    canvas.clear(BG_ROOT);

    // 1. Header bar.
    canvas.fill_rect(
        layout.header_rect.x,
        layout.header_rect.y,
        layout.header_rect.w,
        layout.header_rect.h,
        BG_HEADER,
    );
    canvas.fill_rect(0, layout.header_rect.h.saturating_sub(1), w, 1, BORDER_CARD);
    canvas.draw_str_8x16_bold(12, 9, w.saturating_sub(140), "VOLUME MIXER", TEXT_PRIMARY, None);

    let (badge_bg, badge_fg, badge_txt) = if !state.connected {
        (PILL_MUTE_ON, TEXT_PRIMARY, "OFFLINE")
    } else if state.info.backend_kind == audio_backend::INTEL_HDA {
        (PILL_PLAY_BG, TEXT_PRIMARY, "INTEL HDA")
    } else {
        (PILL_BG, ACCENT_CYAN, "SW MIXER")
    };
    let badge_w = ((badge_txt.len() as u32) * 8 + 16).min(w.saturating_sub(140));
    let badge_rect = Rect::new(w.saturating_sub(badge_w + 10), 6, badge_w, 22);
    canvas.draw_pill(badge_rect, badge_bg, badge_fg, badge_txt, true);

    if w >= 420 && state.connected {
        let fmt_txt = format!(
            "{} kHz {}ch",
            state.info.sample_rate / 1000,
            state.info.channels
        );
        let fx = badge_rect.x.saturating_sub((fmt_txt.len() as u32) * 8 + 12);
        canvas.draw_str_8x16(fx, 9, &fmt_txt, TEXT_MUTED, None);
    }

    // 2. Master Output Card.
    let mc = layout.master_card;
    let master_sel = state.selected == SelectedTarget::Master;
    canvas.fill_rounded_rect(mc.x, mc.y, mc.w, mc.h, 8, BG_CARD);
    canvas.draw_rect_outline(
        mc.x,
        mc.y,
        mc.w,
        mc.h,
        if master_sel { BORDER_SEL } else { BORDER_CARD },
    );

    canvas.draw_str_8x16_bold(
        mc.x + 12,
        mc.y + 10,
        mc.w.saturating_sub(120),
        "MASTER OUTPUT",
        TEXT_PRIMARY,
        None,
    );
    let master_val_str = if state.info.master_muted {
        format!("MUTED ({}%)", state.info.master_volume)
    } else {
        format!("{}%", state.info.master_volume)
    };
    let mv_color = if state.info.master_muted {
        ACCENT_CORAL
    } else {
        ACCENT_CYAN
    };
    let mv_w = (master_val_str.len() as u32) * 8 + 2;
    let mv_x = (mc.x + mc.w).saturating_sub(mv_w + 12);
    canvas.draw_str_8x16_bold(mv_x, mc.y + 10, mv_w, &master_val_str, mv_color, None);

    draw_slider(
        canvas,
        layout.master_slider,
        state.info.master_volume,
        state.info.master_muted,
        ACCENT_CYAN,
    );

    canvas.draw_pill_outlined(layout.btn_vol_down, PILL_BG, BORDER_CARD, TEXT_PRIMARY, "-5", true);
    canvas.draw_pill_outlined(layout.btn_vol_up, PILL_BG, BORDER_CARD, TEXT_PRIMARY, "+5", true);
    if state.info.master_muted {
        canvas.draw_pill(layout.btn_master_mute, PILL_MUTE_ON, TEXT_PRIMARY, "UNMUTE", true);
    } else {
        canvas.draw_pill_outlined(
            layout.btn_master_mute,
            PILL_BG,
            BORDER_CARD,
            TEXT_SECONDARY,
            "MUTE",
            true,
        );
    }
    if layout.btn_chime.w >= 44 {
        canvas.draw_pill(layout.btn_chime, PILL_CHIME_BG, TEXT_PRIMARY, "CHIME", true);
    }

    // Hardware telemetry subline inside master card when room permits.
    let sub_y = layout.btn_vol_down.y + layout.btn_vol_down.h + 8;
    if sub_y + 16 <= mc.y + mc.h {
        let hw_line = if state.connected {
            format!(
                "{} | IOMMU: {} | Mixed: {}f | P:{} C:{}",
                backend_name(state.info.backend_kind),
                iommu_name(state.info.iommu_kind),
                state.info.frames_mixed,
                state.info.open_playback,
                state.info.open_capture
            )
        } else {
            state.status_msg.clone()
        };
        canvas.draw_str_8x16_clipped(
            mc.x + 12,
            sub_y,
            mc.w.saturating_sub(24),
            &hw_line,
            TEXT_DIM,
            None,
        );
    }

    // 3. Active Streams Card.
    let sc = layout.streams_card;
    if sc.h >= 36 {
        canvas.fill_rounded_rect(sc.x, sc.y, sc.w, sc.h, 8, BG_CARD);
        canvas.draw_rect_outline(sc.x, sc.y, sc.w, sc.h, BORDER_CARD);

        let hdr = format!("ACTIVE STREAMS ({})", state.streams.len());
        canvas.draw_str_8x16_bold(
            sc.x + 12,
            sc.y + 8,
            sc.w.saturating_sub(24),
            &hdr,
            TEXT_SECONDARY,
            None,
        );

        if state.streams.is_empty() {
            if sc.h >= 68 {
                let msg = if state.connected {
                    "No active streams — launch Tracker, Doom, or click CHIME"
                } else {
                    "Waiting for audio-svc..."
                };
                canvas.draw_str_8x16_clipped(
                    sc.x + 14,
                    sc.y + 38,
                    sc.w.saturating_sub(28),
                    msg,
                    TEXT_DIM,
                    None,
                );
            }
        } else {
            for row in &layout.stream_rows {
                let Some(s) = state.streams.iter().find(|st| st.id == row.stream_id) else {
                    continue;
                };
                let selected = state.selected == SelectedTarget::Stream(s.id);
                let rr = row.row_rect;
                canvas.fill_rounded_rect(
                    rr.x,
                    rr.y,
                    rr.w,
                    rr.h,
                    6,
                    if selected { BG_ROW_SEL } else { BG_ROW },
                );
                canvas.draw_rect_outline(
                    rr.x,
                    rr.y,
                    rr.w,
                    rr.h,
                    if selected { BORDER_SEL } else { BORDER_CARD },
                );

                // Top line of row: direction badge + activity dot + label + format + volume %.
                let (dir_bg, dir_txt) = match s.dir {
                    AudioStreamDir::Playback => (PILL_PLAY_BG, "PLAY"),
                    AudioStreamDir::Capture => (PILL_CAP_BG, "CAP"),
                };
                let dir_rect = Rect::new(rr.x + 8, rr.y + 5, 42, 16);
                canvas.draw_pill(dir_rect, dir_bg, TEXT_PRIMARY, dir_txt, true);

                // Live activity LED dot.
                let active_dot = if s.muted {
                    ACCENT_CORAL
                } else if s.paused {
                    ACCENT_AMBER
                } else if s.buffered_frames > 0 {
                    ACCENT_GREEN
                } else {
                    TEXT_DIM
                };
                canvas.fill_rounded_rect(dir_rect.x + dir_rect.w + 7, rr.y + 10, 6, 6, 3, active_dot);

                let vol_txt = if s.muted {
                    String::from("MUTE")
                } else if s.paused {
                    String::from("PAUS")
                } else {
                    format!("{}%", s.volume)
                };
                let vol_w = (vol_txt.len() as u32) * 8 + 2;
                let vol_x = (rr.x + rr.w).saturating_sub(vol_w + 10);
                let vol_color = if s.muted {
                    ACCENT_CORAL
                } else if s.paused {
                    ACCENT_AMBER
                } else {
                    TEXT_PRIMARY
                };
                canvas.draw_str_8x16_bold(vol_x, rr.y + 5, vol_w, &vol_txt, vol_color, None);

                let label_x = dir_rect.x + dir_rect.w + 18;
                let label_text = if rr.w >= 380 {
                    format!(
                        "#{} {} ({}k {}ch)",
                        s.id,
                        if s.label.is_empty() { "stream" } else { s.label.as_str() },
                        s.format.sample_rate / 1000,
                        s.format.channels
                    )
                } else {
                    format!(
                        "#{} {}",
                        s.id,
                        if s.label.is_empty() { "stream" } else { s.label.as_str() }
                    )
                };
                let label_max_w = vol_x.saturating_sub(label_x + 8);
                canvas.draw_str_8x16_clipped(
                    label_x,
                    rr.y + 5,
                    label_max_w,
                    &label_text,
                    TEXT_PRIMARY,
                    None,
                );

                // Bottom line of row: per-stream volume slider + MUTE + PAUSE pills.
                let accent = match s.dir {
                    AudioStreamDir::Playback => ACCENT_TEAL,
                    AudioStreamDir::Capture => ACCENT_AMBER,
                };
                draw_slider(canvas, row.slider_rect, s.volume, s.muted, accent);

                canvas.draw_pill_outlined(
                    row.btn_mute,
                    if s.muted { PILL_MUTE_ON } else { PILL_BG },
                    BORDER_CARD,
                    if s.muted { TEXT_PRIMARY } else { TEXT_SECONDARY },
                    "MUTE",
                    s.muted,
                );
                canvas.draw_pill_outlined(
                    row.btn_pause,
                    if s.paused { PILL_PAUSE_ON } else { PILL_BG },
                    BORDER_CARD,
                    if s.paused { TEXT_PRIMARY } else { TEXT_SECONDARY },
                    if s.paused { "PLAY" } else { "PAUS" },
                    s.paused,
                );
            }
        }
    }

    // 4. Footer status / keybinding bar.
    canvas.fill_rect(
        layout.footer_rect.x,
        layout.footer_rect.y,
        layout.footer_rect.w,
        layout.footer_rect.h,
        BG_HEADER,
    );
    canvas.fill_rect(0, layout.footer_rect.y, w, 1, BORDER_CARD);
    let hint = if w >= 460 {
        "Up/Dn: Target | Lt/Rt: Vol | M: Mute | P: Pause | T: Chime | Q: Quit"
    } else {
        "Arrows: Vol | M: Mute | T: Chime | Q: Quit"
    };
    canvas.draw_str_8x16_clipped(
        10,
        layout.footer_rect.y + 4,
        w.saturating_sub(20),
        hint,
        TEXT_DIM,
        None,
    );
    let _ = h;
}

#[cfg(not(test))]
fn connect_audio(fb_ep_cap: CapId) -> Option<AudioServiceClient> {
    let grant_id = env::var::<u64>("AUDIO_GRANT_ID").unwrap_or(0);
    let seq_tok = env::var::<u64>("AUDIO_SEQ_TOKEN").unwrap_or(0);
    if grant_id == 0 {
        return None;
    }
    let recv_ep = if env::var::<u64>("FB_GRANT_ID").is_some_and(|v| v > 0) {
        CapId::BOOTSTRAP_ENDPOINT
    } else {
        fb_ep_cap
    };

    cairn::__rt::with_runtime(|rt| {
        let ud_recv = rt.alloc_ud();
        let recv = rt
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_CAP_RECV,
                cap_or_grant: recv_ep.raw(),
                user_data: ud_recv,
                args: [grant_id, 0, seq_tok, 0],
                ..Sqe::default()
            })
            .ok()?;
        if recv.result <= 0 {
            return None;
        }
        let audio_ep_cap = CapId(recv.result as u32);
        let ud_ring = rt.alloc_ud();
        let ring = rt
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_RING_CREATE,
                flags: 0,
                cap_or_grant: audio_ep_cap.raw(),
                user_data: ud_ring,
                // role=1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
                args: [AUDIO_RING_VA, 1, 0, 0],
                ..Sqe::default()
            })
            .ok()?;
        if ring.result < 0 {
            return None;
        }
        let db_cap = CapId(ring.result as u32);
        let slab_slot = (ring.aux32 & 0xFFFF) as u16;
        let slab_gen = (ring.aux32 >> 16) as u16;
        let ring_len = (ring.aux64 & 0xFFFF_FFFF) as u32;
        let slot_size = (ring.aux64 >> 32) as u32;
        if ring_len < 16 || slot_size < PAGE_SIZE as u32 {
            return None;
        }
        let prod = unsafe {
            RingProducer::new(
                NonNull::new(AUDIO_RING_VA as *mut ProducerControl)?,
                NonNull::new((AUDIO_RING_VA + PAGE_SIZE as u64) as *mut ConsumerControl)?,
                NonNull::new((AUDIO_RING_VA + 64) as *mut Sqe)?,
                ring_len,
                NonNull::new((AUDIO_RING_VA + PAGE_SIZE as u64 + 64) as *mut Cqe)?,
                ring_len,
            )
        };
        let slab = unsafe {
            SlabView::new(
                (AUDIO_RING_VA + (2 * PAGE_SIZE) as u64) as *mut u8,
                slab_slot,
                slab_gen,
                slot_size,
                DEFAULT_SLAB_SLOTS,
            )
        };
        Some(AudioServiceClient::new(prod, slab, db_cap))
    })
    .flatten()
}

#[cfg(not(test))]
fn refresh_audio_state(audio: &mut Option<AudioServiceClient>, state: &mut MixerUiState) {
    let Some(client) = audio.as_mut() else {
        return;
    };
    let fetched = cairn::__rt::with_runtime(|rt| {
        let info = client.info(rt.sys).ok();
        let streams = client.list_streams(rt.sys).ok();
        (info, streams)
    });
    if let Some((info_opt, streams_opt)) = fetched {
        if let Some(info) = info_opt {
            if info != state.info {
                state.info = info;
                state.dirty = true;
            }
        }
        if let Some(streams) = streams_opt {
            if streams != state.streams {
                state.streams = streams;
                state.reconcile_selection();
                state.dirty = true;
            }
        }
    }
}

#[cfg(not(test))]
fn apply_master(
    audio: &mut Option<AudioServiceClient>,
    state: &mut MixerUiState,
    vol: u8,
    muted: bool,
) {
    let vol = vol.min(100);
    if state.info.master_volume == vol && state.info.master_muted == muted {
        return;
    }
    state.info.master_volume = vol;
    state.info.master_muted = muted;
    state.dirty = true;
    if let Some(client) = audio.as_mut() {
        let _ = cairn::__rt::with_runtime(|rt| client.set_mixer(rt.sys, vol, muted));
    }
}

#[cfg(not(test))]
fn apply_stream(
    audio: &mut Option<AudioServiceClient>,
    state: &mut MixerUiState,
    sid: StreamId,
    vol: Option<u8>,
    muted: Option<bool>,
    paused: Option<bool>,
) {
    if let Some(s) = state.streams.iter_mut().find(|st| st.id == sid) {
        if let Some(v) = vol {
            s.volume = v.min(100);
        }
        if let Some(m) = muted {
            s.muted = m;
        }
        if let Some(p) = paused {
            s.paused = p;
        }
        state.dirty = true;
    }
    if let Some(client) = audio.as_mut() {
        let _ = cairn::__rt::with_runtime(|rt| {
            client.control_stream(rt.sys, sid, vol.map(|v| v.min(100)), muted, paused)
        });
    }
}

#[cfg(not(test))]
fn play_test_chime(audio: &mut Option<AudioServiceClient>, state: &mut MixerUiState) {
    if let Some(client) = audio.as_mut() {
        let _ = cairn::__rt::with_runtime(|rt| {
            client.play_tone(rt.sys, 523, 350, 85, audio_tone_kind::CHIME)
        });
        state.dirty = true;
    }
}

#[cfg(not(test))]
fn nudge_selected(audio: &mut Option<AudioServiceClient>, state: &mut MixerUiState, delta: i32) {
    match state.selected {
        SelectedTarget::Master => {
            let next = (state.info.master_volume as i32 + delta).clamp(0, 100) as u8;
            let muted = state.info.master_muted;
            apply_master(audio, state, next, muted);
        }
        SelectedTarget::Stream(sid) => {
            if let Some(cur) = state.streams.iter().find(|s| s.id == sid).map(|s| s.volume) {
                let next = (cur as i32 + delta).clamp(0, 100) as u8;
                apply_stream(audio, state, sid, Some(next), None, None);
            }
        }
    }
}

#[cfg(not(test))]
fn toggle_selected_mute(audio: &mut Option<AudioServiceClient>, state: &mut MixerUiState) {
    match state.selected {
        SelectedTarget::Master => {
            let vol = state.info.master_volume;
            let muted = !state.info.master_muted;
            apply_master(audio, state, vol, muted);
        }
        SelectedTarget::Stream(sid) => {
            if let Some(cur) = state.streams.iter().find(|s| s.id == sid).map(|s| s.muted) {
                apply_stream(audio, state, sid, None, Some(!cur), None);
            }
        }
    }
}

#[cfg(not(test))]
fn run_gui() -> Result<()> {
    let mut win = GuiWindow::open(
        GuiWindowConfig::new("Volume Mixer", DEFAULT_GUI_W, DEFAULT_GUI_H)
            .with_min_size(MIN_GUI_W, MIN_GUI_H)
            .with_max_size(MAX_GUI_W, MAX_GUI_H)
            .with_token_tag(0x4D58_5200),
    )?;

    let mut audio = connect_audio(win.endpoint_cap());
    let mut state = MixerUiState::new(audio.is_some());
    refresh_audio_state(&mut audio, &mut state);

    let mut events = [FbInputEvent::default(); 32];
    let mut next_refresh_ns = time::now_ns().saturating_add(REFRESH_INTERVAL_NS);

    loop {
        if win.handle_lifecycle() {
            break;
        }

        let (w, h) = win.size();
        let mut layout = MixerLayout::compute(w, h, &state.streams);

        let mut quit = false;
        let mut resized = false;
        match win.poll_events(&mut events) {
            Ok(n) => {
                for ev in &events[..n] {
                    match ev.kind {
                        fb_input_kind::RESIZE => {
                            if ev.x > 0 && ev.y > 0 && win.resize(ev.x as u32, ev.y as u32) {
                                resized = true;
                                state.dirty = true;
                            }
                        }
                        fb_input_kind::KEY => {
                            if (ev.flags & fb_input_mod::PRESSED) == 0 {
                                continue;
                            }
                            match ev.code {
                                KEY_ESC | KEY_Q => quit = true,
                                KEY_TAB | KEY_DOWN => state.select_next(),
                                KEY_UP => state.select_prev(),
                                KEY_LEFT | KEY_MINUS => nudge_selected(&mut audio, &mut state, -5),
                                KEY_RIGHT | KEY_EQUAL => nudge_selected(&mut audio, &mut state, 5),
                                KEY_M | KEY_SPACE => toggle_selected_mute(&mut audio, &mut state),
                                KEY_P => {
                                    if let SelectedTarget::Stream(sid) = state.selected
                                        && let Some(cur) = state
                                            .streams
                                            .iter()
                                            .find(|s| s.id == sid)
                                            .map(|s| s.paused)
                                    {
                                        apply_stream(&mut audio, &mut state, sid, None, None, Some(!cur));
                                    }
                                }
                                KEY_T => {
                                    play_test_chime(&mut audio, &mut state);
                                    refresh_audio_state(&mut audio, &mut state);
                                }
                                KEY_R => {
                                    refresh_audio_state(&mut audio, &mut state);
                                    state.dirty = true;
                                }
                                _ => {}
                            }
                        }
                        fb_input_kind::POINTER_MOVE => {
                            if (ev.flags & fb_input_mod::ABS) != 0 {
                                state.pointer_x = ev.x;
                                state.pointer_y = ev.y;
                            } else {
                                state.pointer_x =
                                    (state.pointer_x + ev.x).clamp(0, w.saturating_sub(1) as i32);
                                state.pointer_y =
                                    (state.pointer_y + ev.y).clamp(0, h.saturating_sub(1) as i32);
                            }
                            if let Some(drag) = state.dragging {
                                match drag {
                                    DragTarget::Master => {
                                        let v = slider_x_to_volume(layout.master_slider, state.pointer_x);
                                        let muted = state.info.master_muted;
                                        apply_master(&mut audio, &mut state, v, muted);
                                    }
                                    DragTarget::Stream(sid) => {
                                        if let Some(row) =
                                            layout.stream_rows.iter().find(|r| r.stream_id == sid)
                                        {
                                            let v = slider_x_to_volume(row.slider_rect, state.pointer_x);
                                            apply_stream(&mut audio, &mut state, sid, Some(v), None, None);
                                        }
                                    }
                                }
                            }
                        }
                        fb_input_kind::POINTER_BUTTON => {
                            let pressed = (ev.flags & fb_input_mod::PRESSED) != 0;
                            if (ev.flags & fb_input_mod::ABS) != 0 || ev.x != 0 || ev.y != 0 {
                                state.pointer_x = ev.x;
                                state.pointer_y = ev.y;
                            }
                            if !pressed {
                                state.dragging = None;
                                continue;
                            }
                            if ev.ascii_or_btn != 0 {
                                continue;
                            }
                            let (px, py) = (state.pointer_x, state.pointer_y);
                            if layout.master_slider.contains_i32(px, py) {
                                state.selected = SelectedTarget::Master;
                                state.dragging = Some(DragTarget::Master);
                                let v = slider_x_to_volume(layout.master_slider, px);
                                let muted = state.info.master_muted;
                                apply_master(&mut audio, &mut state, v, muted);
                            } else if layout.btn_vol_down.contains_i32(px, py) {
                                state.selected = SelectedTarget::Master;
                                let v = state.info.master_volume.saturating_sub(5);
                                let muted = state.info.master_muted;
                                apply_master(&mut audio, &mut state, v, muted);
                            } else if layout.btn_vol_up.contains_i32(px, py) {
                                state.selected = SelectedTarget::Master;
                                let v = (state.info.master_volume + 5).min(100);
                                let muted = state.info.master_muted;
                                apply_master(&mut audio, &mut state, v, muted);
                            } else if layout.btn_master_mute.contains_i32(px, py) {
                                state.selected = SelectedTarget::Master;
                                let vol = state.info.master_volume;
                                let muted = !state.info.master_muted;
                                apply_master(&mut audio, &mut state, vol, muted);
                            } else if layout.btn_chime.contains_i32(px, py) {
                                play_test_chime(&mut audio, &mut state);
                                refresh_audio_state(&mut audio, &mut state);
                            } else if layout.master_card.contains_i32(px, py) {
                                state.selected = SelectedTarget::Master;
                                state.dirty = true;
                            } else {
                                for row in &layout.stream_rows {
                                    if !row.row_rect.contains_i32(px, py) {
                                        continue;
                                    }
                                    let sid = row.stream_id;
                                    state.selected = SelectedTarget::Stream(sid);
                                    state.dirty = true;
                                    if row.slider_rect.contains_i32(px, py) {
                                        state.dragging = Some(DragTarget::Stream(sid));
                                        let v = slider_x_to_volume(row.slider_rect, px);
                                        apply_stream(&mut audio, &mut state, sid, Some(v), None, None);
                                    } else if row.btn_mute.contains_i32(px, py) {
                                        if let Some(cur) =
                                            state.streams.iter().find(|s| s.id == sid).map(|s| s.muted)
                                        {
                                            apply_stream(
                                                &mut audio,
                                                &mut state,
                                                sid,
                                                None,
                                                Some(!cur),
                                                None,
                                            );
                                        }
                                    } else if row.btn_pause.contains_i32(px, py) {
                                        if let Some(cur) = state
                                            .streams
                                            .iter()
                                            .find(|s| s.id == sid)
                                            .map(|s| s.paused)
                                        {
                                            apply_stream(
                                                &mut audio,
                                                &mut state,
                                                sid,
                                                None,
                                                None,
                                                Some(!cur),
                                            );
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                        fb_input_kind::POINTER_SCROLL => {
                            let delta = if ev.y > 0 { 5 } else if ev.y < 0 { -5 } else { 0 };
                            if delta == 0 {
                                continue;
                            }
                            let (px, py) = (state.pointer_x, state.pointer_y);
                            if layout.master_card.contains_i32(px, py) {
                                state.selected = SelectedTarget::Master;
                                nudge_selected(&mut audio, &mut state, delta);
                            } else if let Some(row) = layout
                                .stream_rows
                                .iter()
                                .find(|r| r.row_rect.contains_i32(px, py))
                            {
                                state.selected = SelectedTarget::Stream(row.stream_id);
                                nudge_selected(&mut audio, &mut state, delta);
                            } else {
                                nudge_selected(&mut audio, &mut state, delta);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Err(_) => break,
        }
        if quit {
            break;
        }

        let now = time::now_ns();
        if now >= next_refresh_ns {
            refresh_audio_state(&mut audio, &mut state);
            next_refresh_ns = now.saturating_add(REFRESH_INTERVAL_NS);
        }

        if state.dirty || resized {
            let (cw, ch) = win.size();
            layout = MixerLayout::compute(cw, ch, &state.streams);
            let mut canvas = win.canvas();
            render_mixer(&mut canvas, &state, &layout);
            if !win.present() {
                break;
            }
            state.dirty = false;
        }

        let wait_ns = if state.dragging.is_some() {
            DRAG_WAIT_NS
        } else {
            next_refresh_ns
                .saturating_sub(time::now_ns())
                .clamp(10_000_000, IDLE_WAIT_NS)
        };
        win.wait_timeout_ns(wait_ns);
    }

    win.close();
    Ok(())
}

#[cfg(not(test))]
#[cairn::main(heap = "512K")]
fn main() -> Result<()> {
    let mut force_gui = false;
    let mut force_cli = false;

    for arg in env::args() {
        match arg.as_str() {
            "--gui" => force_gui = true,
            "--cli" | "--once" => force_cli = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => {}
        }
    }

    if !force_cli && (force_gui || GuiWindow::has_fb_env()) {
        return run_gui();
    }

    // CLI fallback when launched without a framebuffer.
    println!("Cairn Volume Mixer — launch from the CAIRN Start Menu or run `audio info` / `audio vol <0..100>` in shell.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_audio::PcmFormat;

    fn sample_streams() -> Vec<StreamInfo> {
        alloc::vec![
            StreamInfo {
                id: 1,
                dir: AudioStreamDir::Playback,
                format: PcmFormat::NATIVE,
                volume: 85,
                muted: false,
                paused: false,
                buffered_frames: 1024,
                label: String::from("tracker"),
            },
            StreamInfo {
                id: 2,
                dir: AudioStreamDir::Playback,
                format: PcmFormat {
                    sample_rate: 11_025,
                    channels: 1,
                    sample_fmt: cairn_audio::SampleFormat::U8,
                },
                volume: 60,
                muted: true,
                paused: false,
                buffered_frames: 0,
                label: String::from("doom-sfx"),
            },
        ]
    }

    #[test]
    fn slider_x_maps_endpoints_and_midpoint() {
        let r = Rect::new(20, 40, 200, 20);
        assert_eq!(slider_x_to_volume(r, 0), 0);
        assert_eq!(slider_x_to_volume(r, 20), 0);
        assert_eq!(slider_x_to_volume(r, 120), 50);
        assert_eq!(slider_x_to_volume(r, 220), 100);
        assert_eq!(slider_x_to_volume(r, 999), 100);
    }

    #[test]
    fn layout_and_render_stay_within_bounds_across_window_sizes() {
        let streams = sample_streams();
        for (w, h) in [(320u32, 260u32), (560, 440), (1024, 640)] {
            let layout = MixerLayout::compute(w, h, &streams);
            assert!(layout.master_card.x + layout.master_card.w <= w);
            assert!(layout.master_slider.x + layout.master_slider.w <= w);
            assert!(layout.btn_chime.x + layout.btn_chime.w <= w);
            assert!(layout.streams_card.y + layout.streams_card.h <= h);
            for row in &layout.stream_rows {
                assert!(row.row_rect.x + row.row_rect.w <= w);
                assert!(row.row_rect.y + row.row_rect.h <= h);
                assert!(row.btn_pause.x + row.btn_pause.w <= w);
            }

            let mut pixels = alloc::vec![0u32; (w * h) as usize];
            let mut canvas = Canvas::new(w, h, w, &mut pixels);
            let mut state = MixerUiState::new(true);
            state.streams = streams.clone();
            render_mixer(&mut canvas, &state, &layout);
            assert!(pixels.iter().any(|&px| px != 0));
        }
    }

    #[test]
    fn target_selection_cycles_cleanly() {
        let mut state = MixerUiState::new(true);
        state.streams = sample_streams();
        assert_eq!(state.selected, SelectedTarget::Master);
        state.select_next();
        assert_eq!(state.selected, SelectedTarget::Stream(1));
        state.select_next();
        assert_eq!(state.selected, SelectedTarget::Stream(2));
        state.select_next();
        assert_eq!(state.selected, SelectedTarget::Master);
        state.select_prev();
        assert_eq!(state.selected, SelectedTarget::Stream(2));
    }
}
