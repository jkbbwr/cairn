#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Cairn OS native 4-Channel MIDI / Chiptune Pattern Tracker (`tracker`).
//!
//! Renders a crisp 8×16 dark-slate tracker UI into a zero-copy `MemoryObject` surface over
//! `cairn.fb.v1` and streams real-time 48 kHz stereo S16LE audio straight to `audio-svc`
//! (`cairn.audio.v1`, attenuated to `audio_rights::PLAY`) -> Intel HDA hardware!

extern crate alloc;

mod synth;

use alloc::format;
use core::ptr::NonNull;

use cairn::gui::{Canvas, FbInputEvent, GuiWindow, GuiWindowConfig, Rect, fb_input_kind};
use cairn::prelude::*;
use cairn::std::{env, time};
use cairn_abi::{ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, opcode};
use cairn_audio::{AudioStreamDir, PcmFormat, StreamId};
use cairn_rt::SlabView;
use cairn_svc::audio::{AudioServiceClient, audio_rights};

use crate::synth::{
    DEMO_SONG_NAMES, MIDI_MAX, MIDI_MIN, NOTE_EMPTY, NUM_CHANNELS, NUM_PATTERNS, PATTERN_ROWS,
    TrackerCell, TrackerEngine, format_note_label,
};

const AUDIO_RING_VA: u64 = 0x0000_0000_0D00_0000;
const DEFAULT_SLAB_SLOTS: u32 = 16;

const DEFAULT_W: u32 = 760;
const DEFAULT_H: u32 = 540;
const MIN_W: u32 = 300;
const MIN_H: u32 = 260;
const MAX_W: u32 = 1600;
const MAX_H: u32 = 1200;

/// Exact 16.000 ms slice at 48,000 Hz stereo S16LE: 768 frames = 3,072 bytes (1.000x realtime!).
const AUDIO_CHUNK_BYTES: usize = 768 * 4;
const AUDIO_PUMP_NS: u64 = 16_000_000;
const IDLE_WAIT_NS: u64 = 35_000_000;

// Evdev keycodes
const KEY_ESC: u32 = 1;
const KEY_BACKSPACE: u32 = 14;
const KEY_TAB: u32 = 15;
const KEY_LBRACKET: u32 = 26;
const KEY_RBRACKET: u32 = 27;
const KEY_MINUS: u32 = 12;
const KEY_SPACE: u32 = 57;
const KEY_UP: u32 = 103;
const KEY_LEFT: u32 = 105;
const KEY_RIGHT: u32 = 106;
const KEY_DOWN: u32 = 108;
const KEY_DELETE: u32 = 111;

// Dark-slate Cairn Tracker palette
const BG_ROOT: u32 = 0x000B_1120;
const BG_BAR: u32 = 0x0011_1A2E;
const BG_CARD: u32 = 0x0014_2038;
const BG_ROW_EVEN: u32 = 0x000D_1526;
const BG_ROW_ODD: u32 = 0x0010_192D;
const BG_ROW_BEAT: u32 = 0x0016_233C;
const BG_ROW_PLAY: u32 = 0x0012_3848;
const BG_CURSOR: u32 = 0x0002_84C7;
const BORDER_SUBTLE: u32 = 0x0024_344D;
const TEXT_PRIMARY: u32 = 0x00F8_FAFC;
const TEXT_MUTED: u32 = 0x0094_A3B8;
const TEXT_DIM: u32 = 0x0047_5569;
const ACCENT_GREEN: u32 = 0x0022_C55E;
const ACCENT_RED: u32 = 0x00EF_4444;
const ACCENT_AMBER: u32 = 0x00F5_9E0B;
const ACCENT_CYAN: u32 = 0x0038_BDF8;
const ACCENT_PURPLE: u32 = 0x00A8_55F7;

const CH_COLORS: [u32; NUM_CHANNELS] = [ACCENT_CYAN, ACCENT_GREEN, ACCENT_AMBER, 0x00FB_7185];
const CH_NAMES: [&str; NUM_CHANNELS] = ["CH1 LEAD", "CH2 ARP ", "CH3 BASS", "CH4 DRUM"];
const CH_NAMES_SHORT: [&str; NUM_CHANNELS] = ["CH1", "CH2", "CH3", "CH4"];

fn connect_audio(fb_ep_cap: CapId) -> Option<(AudioServiceClient, StreamId)> {
    let grant_id = env::var::<u64>("AUDIO_GRANT_ID").unwrap_or(0);
    let seq_tok = env::var::<u64>("AUDIO_SEQ_TOKEN").unwrap_or(0);
    if grant_id == 0 {
        return None;
    }
    // Under unified PROC-first launch, `AUDIO_GRANT_ID` is escrowed on `BOOTSTRAP_ENDPOINT`;
    // under legacy FB-bootstrap launch, `fb_ep_cap` equals `BOOTSTRAP_ENDPOINT`.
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
        let mut client = AudioServiceClient::new(prod, slab, db_cap);
        let sid = client
            .open_stream(
                rt.sys,
                AudioStreamDir::Playback,
                PcmFormat::NATIVE,
                95,
                "tracker",
                audio_rights::PLAY,
            )
            .ok()?;
        Some((client, sid))
    })
    .flatten()
}

struct UiLayout {
    toolbar_h: u32,
    btn_play: Rect,
    btn_bpm_down: Rect,
    bpm_label_x: u32,
    bpm_label_y: u32,
    bpm_label_w: u32,
    btn_bpm_up: Rect,
    btn_oct_down: Rect,
    oct_label_x: u32,
    oct_label_y: u32,
    oct_label_w: u32,
    btn_oct_up: Rect,
    btn_pat: Rect,
    btn_song: Rect,
    btn_clear: Rect,
    audio_badge: Rect,
    ch_header_y: u32,
    ch_header_h: u32,
    ch_wave: [Rect; NUM_CHANNELS],
    ch_mute: [Rect; NUM_CHANNELS],
    grid_rect: Rect,
    grid_row_h: u32,
    grid_col_w: u32,
    grid_step_w: u32,
    visible_rows: usize,
    piano_keys: [(Rect, u8, bool); 13], // 1 octave C..C+1 (white + black keys)
}

impl UiLayout {
    fn compute(w: u32, h: u32) -> Self {
        let pad = if w < 460 { 6u32 } else { 10u32 };
        let compact_bar = w < 680;
        let th = 26u32;
        let ty1 = 8u32;

        let (
            toolbar_h,
            btn_play,
            btn_bpm_down,
            bpm_label_x,
            bpm_label_y,
            bpm_label_w,
            btn_bpm_up,
            btn_oct_down,
            oct_label_x,
            oct_label_y,
            oct_label_w,
            btn_oct_up,
            btn_pat,
            btn_song,
            btn_clear,
            audio_badge,
        ) = if !compact_bar {
            // Single-row wide transport toolbar
            let mut x = pad;
            let btn_play = Rect::new(x, ty1, 78, th);
            x += 86;
            let btn_bpm_down = Rect::new(x, ty1, 24, th);
            x += 28;
            let bpm_label_x = x;
            let bpm_label_w = 58;
            x += bpm_label_w + 4;
            let btn_bpm_up = Rect::new(x, ty1, 24, th);
            x += 32;
            let btn_oct_down = Rect::new(x, ty1, 24, th);
            x += 28;
            let oct_label_x = x;
            let oct_label_w = 24;
            x += oct_label_w + 4;
            let btn_oct_up = Rect::new(x, ty1, 24, th);
            x += 32;
            let btn_pat = Rect::new(x, ty1, 44, th);
            x += 50;
            let badge_w = 88u32;
            let clear_w = 46u32;
            let right_reserve = clear_w + 8 + badge_w + pad;
            let song_w = w.saturating_sub(x + right_reserve + 8).clamp(88, 160);
            let btn_song = Rect::new(x, ty1, song_w, th);
            x += song_w + 6;
            let btn_clear = Rect::new(x, ty1, clear_w, th);
            let audio_badge = Rect::new(w.saturating_sub(badge_w + pad), ty1, badge_w, th);
            (
                44u32,
                btn_play,
                btn_bpm_down,
                bpm_label_x,
                ty1 + 5,
                bpm_label_w,
                btn_bpm_up,
                btn_oct_down,
                oct_label_x,
                ty1 + 5,
                oct_label_w,
                btn_oct_up,
                btn_pat,
                btn_song,
                btn_clear,
                audio_badge,
            )
        } else {
            // Two-row responsive transport toolbar for half-screen / narrow tiles
            let ty2 = ty1 + th + 6;
            let mut x1 = pad;
            let play_w = if w < 380 { 66 } else { 76 };
            let btn_play = Rect::new(x1, ty1, play_w, th);
            x1 += play_w + 6;
            let btn_bpm_down = Rect::new(x1, ty1, 22, th);
            x1 += 25;
            let bpm_label_x = x1;
            let bpm_label_w = if w < 380 { 48 } else { 56 };
            x1 += bpm_label_w + 3;
            let btn_bpm_up = Rect::new(x1, ty1, 22, th);
            x1 += 28;
            let btn_oct_down = Rect::new(x1, ty1, 22, th);
            x1 += 25;
            let oct_label_x = x1;
            let oct_label_w = 22;
            x1 += oct_label_w + 3;
            let btn_oct_up = Rect::new(x1, ty1, 22, th);

            let mut x2 = pad;
            let btn_pat = Rect::new(x2, ty2, 38, th);
            x2 += 44;
            let clear_w = 40u32;
            let badge_w = if w < 380 { 52 } else { 76 };
            let right_reserve = clear_w + 6 + badge_w + pad;
            let song_w = w.saturating_sub(x2 + right_reserve + 6).max(70);
            let btn_song = Rect::new(x2, ty2, song_w, th);
            x2 += song_w + 6;
            let btn_clear = Rect::new(x2, ty2, clear_w, th);
            let audio_badge = Rect::new(w.saturating_sub(badge_w + pad), ty2, badge_w, th);
            (
                ty2 + th + 8,
                btn_play,
                btn_bpm_down,
                bpm_label_x,
                ty1 + 5,
                bpm_label_w,
                btn_bpm_up,
                btn_oct_down,
                oct_label_x,
                ty1 + 5,
                oct_label_w,
                btn_oct_up,
                btn_pat,
                btn_song,
                btn_clear,
                audio_badge,
            )
        };

        // Channel header strip (adapts cleanly to narrow tiles with zero pill overlap)
        let ch_header_y = toolbar_h + 6;
        let ch_header_h = 52u32;
        let step_w = if w < 440 { 26u32 } else { 38u32 };
        let grid_w = w.saturating_sub(pad * 2);
        let col_w = (grid_w.saturating_sub(step_w) / (NUM_CHANNELS as u32)).max(48);
        let mut ch_wave = [Rect::default(); NUM_CHANNELS];
        let mut ch_mute = [Rect::default(); NUM_CHANNELS];
        for c in 0..NUM_CHANNELS {
            let cx = pad + step_w + (c as u32) * col_w + 2;
            let cw = col_w.saturating_sub(4);
            let pill_gap = 4u32;
            let pill_w = (cw.saturating_sub(8 + pill_gap) / 2).clamp(24, 42);
            let py = ch_header_y + 22;
            ch_wave[c] = Rect::new(cx + 4, py, pill_w, 20);
            ch_mute[c] = Rect::new(cx + cw.saturating_sub(pill_w + 4), py, pill_w, 20);
        }

        // Bottom piano bar + help strip (scales height on shorter tiles)
        let piano_h = if h < 420 { 44u32 } else { 58u32 };
        let footer_h = 20u32;
        let piano_y = h.saturating_sub(piano_h + footer_h + 4);
        let grid_y = ch_header_y + ch_header_h + 6;
        let grid_h = piano_y.saturating_sub(grid_y + 6).max(60);
        let row_h = if grid_h < 180 { 18u32 } else { 20u32 };
        let visible_rows = ((grid_h / row_h) as usize).clamp(3, PATTERN_ROWS);

        // 8 white keys (C D E F G A B C) + 5 black keys (C# D# F# G# A#)
        let white_w = (w.saturating_sub(pad * 2) / 8).clamp(26, 76);
        let piano_total_w = white_w * 8;
        let px0 = (w.saturating_sub(piano_total_w)) / 2;
        let black_w = (white_w * 3) / 5;
        let black_h = (piano_h * 3) / 5;

        // Order: black keys first in hit-testing priority (rendered on top of white keys).
        let piano_keys = [
            // 5 black keys (semi offsets: 1, 3, 6, 8, 10)
            (Rect::new(px0 + white_w - black_w / 2, piano_y, black_w, black_h), 1, true),
            (Rect::new(px0 + white_w * 2 - black_w / 2, piano_y, black_w, black_h), 3, true),
            (Rect::new(px0 + white_w * 4 - black_w / 2, piano_y, black_w, black_h), 6, true),
            (Rect::new(px0 + white_w * 5 - black_w / 2, piano_y, black_w, black_h), 8, true),
            (Rect::new(px0 + white_w * 6 - black_w / 2, piano_y, black_w, black_h), 10, true),
            // 8 white keys (semi offsets: 0, 2, 4, 5, 7, 9, 11, 12)
            (Rect::new(px0, piano_y, white_w - 2, piano_h), 0, false),
            (Rect::new(px0 + white_w, piano_y, white_w - 2, piano_h), 2, false),
            (Rect::new(px0 + white_w * 2, piano_y, white_w - 2, piano_h), 4, false),
            (Rect::new(px0 + white_w * 3, piano_y, white_w - 2, piano_h), 5, false),
            (Rect::new(px0 + white_w * 4, piano_y, white_w - 2, piano_h), 7, false),
            (Rect::new(px0 + white_w * 5, piano_y, white_w - 2, piano_h), 9, false),
            (Rect::new(px0 + white_w * 6, piano_y, white_w - 2, piano_h), 11, false),
            (Rect::new(px0 + white_w * 7, piano_y, white_w - 2, piano_h), 12, false),
        ];

        Self {
            toolbar_h,
            btn_play,
            btn_bpm_down,
            bpm_label_x,
            bpm_label_y,
            bpm_label_w,
            btn_bpm_up,
            btn_oct_down,
            oct_label_x,
            oct_label_y,
            oct_label_w,
            btn_oct_up,
            btn_pat,
            btn_song,
            btn_clear,
            audio_badge,
            ch_header_y,
            ch_header_h,
            ch_wave,
            ch_mute,
            grid_rect: Rect::new(pad, grid_y, grid_w, grid_h),
            grid_row_h: row_h,
            grid_col_w: col_w,
            grid_step_w: step_w,
            visible_rows,
            piano_keys,
        }
    }
}

struct TrackerUiState {
    engine: TrackerEngine,
    cursor_row: usize,
    cursor_ch: usize,
    scroll_row: usize,
    octave: u8,
    last_piano_semi: Option<u8>,
    audio_connected: bool,
}

impl TrackerUiState {
    fn new(audio_connected: bool) -> Self {
        Self {
            engine: TrackerEngine::new(),
            cursor_row: 0,
            cursor_ch: 0,
            scroll_row: 0,
            octave: 4,
            last_piano_semi: None,
            audio_connected,
        }
    }

    fn ensure_cursor_visible(&mut self, visible_rows: usize) {
        if self.cursor_row < self.scroll_row {
            self.scroll_row = self.cursor_row;
        } else if self.cursor_row >= self.scroll_row + visible_rows {
            self.scroll_row = self.cursor_row + 1 - visible_rows;
        }
        self.scroll_row = self.scroll_row.min(PATTERN_ROWS.saturating_sub(visible_rows));
    }

    fn enter_note_semi(&mut self, semi: u8) {
        let base_midi = ((self.octave + 1) as u16) * 12 + (semi as u16);
        let midi = (base_midi.clamp(MIDI_MIN as u16, MIDI_MAX as u16)) as u8;
        self.engine.set_cell(self.cursor_row, self.cursor_ch, TrackerCell::note(midi, 88));
        self.engine.audition_note(self.cursor_ch, midi);
        self.cursor_row = (self.cursor_row + 1) % PATTERN_ROWS;
        self.last_piano_semi = Some(semi);
    }

    fn render(&self, canvas: &mut Canvas<'_>, layout: &UiLayout) {
        let w = canvas.width();
        let h = canvas.height();
        canvas.clear(BG_ROOT);

        // --- 1. Top Transport Bar (1-row wide or 2-row compact) ---
        canvas.fill_rect(0, 0, w, layout.toolbar_h, BG_BAR);
        canvas.fill_rect(0, layout.toolbar_h.saturating_sub(1), w, 1, BORDER_SUBTLE);

        let play_bg = if self.engine.playing { ACCENT_RED } else { ACCENT_GREEN };
        let play_lbl = if self.engine.playing { "STOP" } else { "PLAY" };
        canvas.draw_pill(layout.btn_play, play_bg, BG_ROOT, play_lbl, true);

        canvas.draw_pill(layout.btn_bpm_down, BG_CARD, TEXT_PRIMARY, "-", true);
        let bpm_txt = if layout.bpm_label_w < 54 {
            format!("{}b", self.engine.bpm)
        } else {
            format!("{} BPM", self.engine.bpm)
        };
        canvas.draw_str_8x16_bold(
            layout.bpm_label_x,
            layout.bpm_label_y,
            layout.bpm_label_w,
            &bpm_txt,
            TEXT_PRIMARY,
            None,
        );
        canvas.draw_pill(layout.btn_bpm_up, BG_CARD, TEXT_PRIMARY, "+", true);

        canvas.draw_pill(layout.btn_oct_down, BG_CARD, TEXT_PRIMARY, "-", true);
        let oct_txt = format!("O{}", self.octave);
        canvas.draw_str_8x16_bold(
            layout.oct_label_x,
            layout.oct_label_y,
            layout.oct_label_w,
            &oct_txt,
            ACCENT_CYAN,
            None,
        );
        canvas.draw_pill(layout.btn_oct_up, BG_CARD, TEXT_PRIMARY, "+", true);

        let pat_txt = format!("P{}", self.engine.pattern_idx);
        canvas.draw_pill(layout.btn_pat, 0x001E_3A5F, ACCENT_CYAN, &pat_txt, true);

        let song_name = DEMO_SONG_NAMES[self.engine.song_preset % DEMO_SONG_NAMES.len()];
        canvas.draw_pill(layout.btn_song, 0x002E_1065, TEXT_PRIMARY, song_name, false);
        canvas.draw_pill(layout.btn_clear, 0x003F_1D2E, TEXT_PRIMARY, "CLR", false);

        // Audio status badge (always visible, compact label on narrow tiles)
        let (abg, afg, albl) = if self.audio_connected {
            if layout.audio_badge.w < 72 {
                (0x0006_4E3B, ACCENT_GREEN, "HDA")
            } else {
                (0x0006_4E3B, ACCENT_GREEN, "HDA 48k")
            }
        } else {
            (0x0033_4155, TEXT_MUTED, "MUTE")
        };
        canvas.draw_pill(layout.audio_badge, abg, afg, albl, false);

        // --- 2. Channel Header Strip with Wave Selector, Mute & Live VU Meters ---
        for c in 0..NUM_CHANNELS {
            let cx = layout.grid_rect.x + layout.grid_step_w + (c as u32) * layout.grid_col_w + 2;
            let cw = layout.grid_col_w.saturating_sub(4);
            let col_accent = CH_COLORS[c];
            let card_bg = if c == self.cursor_ch { 0x0019_2742 } else { BG_CARD };
            canvas.fill_rounded_rect(cx, layout.ch_header_y, cw, layout.ch_header_h, 5, card_bg);
            canvas.fill_rect(cx + 3, layout.ch_header_y, cw.saturating_sub(6), 2, col_accent);

            let ch_lbl = if cw < 86 { CH_NAMES_SHORT[c] } else { CH_NAMES[c] };
            canvas.draw_str_8x16_bold(
                cx + 6,
                layout.ch_header_y + 4,
                cw.saturating_sub(10),
                ch_lbl,
                if self.engine.muted[c] { TEXT_DIM } else { col_accent },
                None,
            );

            // Wave pill
            canvas.draw_pill(
                layout.ch_wave[c],
                0x000F_172A,
                col_accent,
                self.engine.waveforms[c].label(),
                false,
            );

            // Mute pill
            let (mbg, mfg, mlbl) = if self.engine.muted[c] {
                (ACCENT_RED, TEXT_PRIMARY, if layout.ch_mute[c].w < 36 { "M" } else { "MUTE" })
            } else {
                (0x001E_293B, TEXT_MUTED, "ON")
            };
            canvas.draw_pill(layout.ch_mute[c], mbg, mfg, mlbl, false);

            // Live VU meter bar along bottom of channel card
            let vu_x = cx + 4;
            let vu_y = layout.ch_header_y + layout.ch_header_h.saturating_sub(7);
            let vu_w = cw.saturating_sub(8);
            canvas.fill_rect(vu_x, vu_y, vu_w, 4, BG_ROOT);
            let fill = (vu_w * (self.engine.vu_level[c] as u32)) / 100;
            if fill > 0 {
                canvas.fill_rect(vu_x, vu_y, fill, 4, col_accent);
            }
        }

        // --- 3. Pattern Editor Grid ---
        let gr = layout.grid_rect;
        canvas.fill_rounded_rect(gr.x, gr.y, gr.w, gr.h, 6, BG_ROW_EVEN);
        canvas.draw_rect_outline(gr.x, gr.y, gr.w, gr.h, BORDER_SUBTLE);

        let pat = self.engine.current_pattern();
        for vis in 0..layout.visible_rows {
            let row = self.scroll_row + vis;
            if row >= PATTERN_ROWS {
                break;
            }
            let ry = gr.y + 2 + (vis as u32) * layout.grid_row_h;
            let is_play = self.engine.playing && row == self.engine.play_row;
            let is_beat = row % 4 == 0;
            let row_bg = if is_play {
                BG_ROW_PLAY
            } else if is_beat {
                BG_ROW_BEAT
            } else if row % 2 == 0 {
                BG_ROW_EVEN
            } else {
                BG_ROW_ODD
            };
            canvas.fill_rect(gr.x + 1, ry, gr.w.saturating_sub(2), layout.grid_row_h - 1, row_bg);

            // Step hex index (`00..1F`)
            let step_txt = format!("{:02X}", row);
            let step_fg = if is_play {
                ACCENT_GREEN
            } else if is_beat {
                ACCENT_CYAN
            } else {
                TEXT_MUTED
            };
            let step_pad_x = if layout.grid_step_w < 32 { 6 } else { 10 };
            canvas.draw_str_8x16_bold(
                gr.x + step_pad_x,
                ry + 1,
                layout.grid_step_w.saturating_sub(step_pad_x),
                &step_txt,
                step_fg,
                None,
            );
            if is_play {
                canvas.fill_rect(gr.x + 2, ry + 2, 3, layout.grid_row_h - 4, ACCENT_GREEN);
            }

            // 4 channel cells
            for c in 0..NUM_CHANNELS {
                let cx = gr.x + layout.grid_step_w + (c as u32) * layout.grid_col_w + 2;
                let cw = layout.grid_col_w.saturating_sub(4);
                let is_cur = row == self.cursor_row && c == self.cursor_ch;
                if is_cur {
                    canvas.fill_rounded_rect(cx, ry + 1, cw, layout.grid_row_h - 3, 4, BG_CURSOR);
                }

                let cell = pat[row][c];
                let lbl = format_note_label(cell.note, self.engine.waveforms[c]);
                let note_str = core::str::from_utf8(&lbl).unwrap_or("---");
                let text = if cw < 72 {
                    String::from(note_str)
                } else if cell.note == NOTE_EMPTY {
                    format!("{note_str} --")
                } else if cell.note == 255 {
                    format!("{note_str} OFF")
                } else {
                    format!("{note_str} {:02}", cell.vol.min(99))
                };
                let fg = if is_cur {
                    TEXT_PRIMARY
                } else if cell.note == NOTE_EMPTY {
                    TEXT_DIM
                } else if self.engine.muted[c] {
                    TEXT_MUTED
                } else {
                    CH_COLORS[c]
                };
                let text_pad = if cw < 86 { 4 } else { 10 };
                canvas.draw_str_8x16_clipped(
                    cx + text_pad,
                    ry + 1,
                    cw.saturating_sub(text_pad + 2),
                    &text,
                    fg,
                    None,
                );
            }
        }

        // --- 4. Interactive On-Screen Mini Piano Keyboard ---
        const WHITE_LABELS: [&str; 8] = ["C", "D", "E", "F", "G", "A", "B", "C+"];
        // Draw white keys first (indices 5..13), then black keys on top (indices 0..5).
        for (wi, &(r, semi, _)) in layout.piano_keys[5..13].iter().enumerate() {
            let active = self.last_piano_semi == Some(semi);
            let kbg = if active { ACCENT_CYAN } else { 0x00E2_E8F0 };
            canvas.fill_rounded_rect(r.x, r.y, r.w, r.h, 4, kbg);
            canvas.draw_rect_outline(r.x, r.y, r.w, r.h, 0x0047_5569);
            canvas.draw_str_8x16_bold(
                r.x + r.w / 2 - 4,
                r.y + r.h.saturating_sub(20),
                20,
                WHITE_LABELS[wi],
                BG_ROOT,
                None,
            );
        }
        for &(r, semi, _) in &layout.piano_keys[0..5] {
            let active = self.last_piano_semi == Some(semi);
            let kbg = if active { ACCENT_PURPLE } else { 0x001E_293B };
            canvas.fill_rounded_rect(r.x, r.y, r.w, r.h, 3, kbg);
            canvas.draw_rect_outline(r.x, r.y, r.w, r.h, 0x000F_172A);
        }

        // --- 5. Bottom Help Strip ---
        let hy = h.saturating_sub(18);
        let help = if w < 560 {
            "Space:Play  Arrows:Move  ZSXDCV:Notes  W:Wave  M:Mute  S:Song"
        } else {
            "Space:Play  Arrows:Move  ZSXDCVGBHNJM:Notes  Bksp:Clr  W:Wave  M:Mute  S:Song  Esc:Quit"
        };
        canvas.draw_str_8x16_clipped(8, hy, w.saturating_sub(16), help, TEXT_MUTED, None);
    }
}

/// Maps classic QWERTY tracker keyboard layout (`Z S X D C V G B H N J M` + `Q 2 W 3 E R 5 T 6 Y 7 U`)
/// to semitone offsets (`0..=23`).
fn ascii_to_piano_semi(ch: u8) -> Option<u8> {
    match ch.to_ascii_lowercase() {
        b'z' => Some(0),  // C
        b's' => Some(1),  // C#
        b'x' => Some(2),  // D
        b'd' => Some(3),  // D#
        b'c' => Some(4),  // E
        b'v' => Some(5),  // F
        b'g' => Some(6),  // F#
        b'b' => Some(7),  // G
        b'h' => Some(8),  // G#
        b'n' => Some(9),  // A
        b'j' => Some(10), // A#
        b'm' => Some(11), // B
        b'q' => Some(12), // C+1
        b'2' => Some(13),
        b'w' => Some(14),
        b'3' => Some(15),
        b'e' => Some(16),
        b'r' => Some(17),
        b'5' => Some(18),
        b't' => Some(19),
        b'6' => Some(20),
        b'y' => Some(21),
        b'7' => Some(22),
        b'u' => Some(23),
        _ => None,
    }
}

#[cfg_attr(not(test), cairn::main)]
fn main() -> Result<()> {
    let args = env::args();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        cairn::println!(
            "usage: tracker [--gui]\n\nCairn OS 4-Channel MIDI / Chiptune Tracker (cairn.fb.v1 + cairn.audio.v1).\nLaunch from the CAIRN Start Menu or type `tracker` inside GUI term."
        );
        return Ok(());
    }

    if !GuiWindow::has_fb_env() {
        cairn::println!("tracker: requires Cairn graphical desktop (launch via [CAIRN] -> MIDI Tracker)");
        return Ok(());
    }

    let cfg = GuiWindowConfig::new("Cairn MIDI Tracker", DEFAULT_W, DEFAULT_H)
        .with_min_size(MIN_W, MIN_H)
        .with_max_size(MAX_W, MAX_H)
        .with_token_tag(0x5452_4B52);
    let mut win = match GuiWindow::open(cfg) {
        Ok(w) => w,
        Err(_) => return Ok(()),
    };

    let mut audio = connect_audio(win.endpoint_cap());
    let mut state = TrackerUiState::new(audio.is_some());

    let mut layout = UiLayout::compute(win.width(), win.height());
    let mut dirty = true;
    let mut pcm_buf = [0u8; AUDIO_CHUNK_BYTES];
    let mut events = [FbInputEvent::default(); 32];
    let mut next_audio_ns = time::now_ns();
    let mut last_rendered_play_row = usize::MAX;
    let mut prev_audible = false;
    let mut running = true;

    while running {
        if win.handle_lifecycle() {
            break;
        }

        // 1. Poll compositor input & resize events.
        let Ok(n_ev) = win.poll_events(&mut events) else {
            break;
        };

        for ev in &events[..n_ev] {
            match ev.kind {
                fb_input_kind::RESIZE => {
                    if ev.x > 0 && ev.y > 0 && win.resize(ev.x as u32, ev.y as u32) {
                        layout = UiLayout::compute(win.width(), win.height());
                        state.ensure_cursor_visible(layout.visible_rows);
                        dirty = true;
                    }
                }
                fb_input_kind::KEY if ev.pressed() => {
                    dirty = true;
                    state.last_piano_semi = None;
                    match ev.code as u32 {
                        KEY_ESC => running = false,
                        KEY_SPACE => state.engine.toggle_play(),
                        KEY_UP => {
                            state.cursor_row = if state.cursor_row == 0 {
                                PATTERN_ROWS - 1
                            } else {
                                state.cursor_row - 1
                            };
                            state.ensure_cursor_visible(layout.visible_rows);
                        }
                        KEY_DOWN => {
                            state.cursor_row = (state.cursor_row + 1) % PATTERN_ROWS;
                            state.ensure_cursor_visible(layout.visible_rows);
                        }
                        KEY_LEFT => {
                            state.cursor_ch = if state.cursor_ch == 0 {
                                NUM_CHANNELS - 1
                            } else {
                                state.cursor_ch - 1
                            };
                        }
                        KEY_RIGHT => {
                            state.cursor_ch = (state.cursor_ch + 1) % NUM_CHANNELS;
                        }
                        KEY_BACKSPACE | KEY_DELETE => {
                            state.engine.set_cell(
                                state.cursor_row,
                                state.cursor_ch,
                                TrackerCell::EMPTY,
                            );
                        }
                        KEY_MINUS => {
                            state.engine.set_cell(
                                state.cursor_row,
                                state.cursor_ch,
                                TrackerCell::off(),
                            );
                            state.cursor_row = (state.cursor_row + 1) % PATTERN_ROWS;
                        }
                        KEY_TAB => {
                            state.engine.pattern_idx = (state.engine.pattern_idx + 1) % NUM_PATTERNS;
                        }
                        KEY_LBRACKET => {
                            state.engine.bpm = state.engine.bpm.saturating_sub(4).max(60);
                        }
                        KEY_RBRACKET => {
                            state.engine.bpm = state.engine.bpm.saturating_add(4).min(220);
                        }
                        _ => {
                            let ch = ev.ascii_or_btn;
                            if ch == b'M' {
                                state.engine.muted[state.cursor_ch] =
                                    !state.engine.muted[state.cursor_ch];
                            } else if ch == b'W' {
                                state.engine.waveforms[state.cursor_ch] =
                                    state.engine.waveforms[state.cursor_ch].next();
                            } else if ch == b'S' {
                                let next_song = (state.engine.song_preset + 1) % DEMO_SONG_NAMES.len();
                                state.engine.load_demo_song(next_song);
                            } else if ch == b'<' || ch == b',' {
                                state.octave = state.octave.saturating_sub(1).max(2);
                            } else if ch == b'>' || ch == b'.' {
                                state.octave = (state.octave + 1).min(6);
                            } else if let Some(semi) = ascii_to_piano_semi(ch) {
                                state.enter_note_semi(semi);
                                state.ensure_cursor_visible(layout.visible_rows);
                            }
                        }
                    }
                }
                fb_input_kind::POINTER_BUTTON if ev.pressed() && ev.ascii_or_btn == 0 => {
                    let px = ev.x.max(0) as u32;
                    let py = ev.y.max(0) as u32;
                    dirty = true;
                    state.last_piano_semi = None;

                    if layout.btn_play.contains(px, py) {
                        state.engine.toggle_play();
                    } else if layout.btn_bpm_down.contains(px, py) {
                        state.engine.bpm = state.engine.bpm.saturating_sub(4).max(60);
                    } else if layout.btn_bpm_up.contains(px, py) {
                        state.engine.bpm = state.engine.bpm.saturating_add(4).min(220);
                    } else if layout.btn_oct_down.contains(px, py) {
                        state.octave = state.octave.saturating_sub(1).max(2);
                    } else if layout.btn_oct_up.contains(px, py) {
                        state.octave = (state.octave + 1).min(6);
                    } else if layout.btn_pat.contains(px, py) {
                        state.engine.pattern_idx = (state.engine.pattern_idx + 1) % NUM_PATTERNS;
                    } else if layout.btn_song.contains(px, py) {
                        let next_song = (state.engine.song_preset + 1) % DEMO_SONG_NAMES.len();
                        state.engine.load_demo_song(next_song);
                    } else if layout.btn_clear.contains(px, py) {
                        state.engine.clear_current_pattern();
                    } else if layout.grid_rect.contains(px, py) {
                        let rel_y = py.saturating_sub(layout.grid_rect.y + 2);
                        let vis = (rel_y / layout.grid_row_h) as usize;
                        let row = (state.scroll_row + vis).min(PATTERN_ROWS - 1);
                        state.cursor_row = row;
                        let rel_x = px.saturating_sub(layout.grid_rect.x + layout.grid_step_w);
                        let ch = ((rel_x / layout.grid_col_w.max(1)) as usize).min(NUM_CHANNELS - 1);
                        state.cursor_ch = ch;
                    } else {
                        let mut handled = false;
                        for c in 0..NUM_CHANNELS {
                            if layout.ch_wave[c].contains(px, py) {
                                state.engine.waveforms[c] = state.engine.waveforms[c].next();
                                handled = true;
                                break;
                            }
                            if layout.ch_mute[c].contains(px, py) {
                                state.engine.muted[c] = !state.engine.muted[c];
                                handled = true;
                                break;
                            }
                        }
                        if !handled {
                            for &(kr, semi, _) in &layout.piano_keys {
                                if kr.contains(px, py) {
                                    state.enter_note_semi(semi);
                                    state.ensure_cursor_visible(layout.visible_rows);
                                    break;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // 2. Real-time sample-accurate audio synthesis pump -> direct SPSC ring into `audio-svc`.
        let now = time::now_ns();
        let audible = state.engine.is_audible();
        if audible != prev_audible {
            if let Some((ref mut aclient, asid)) = audio {
                let _ = cairn::__rt::with_runtime(|rt| {
                    // Pause immediately flushes queued mixer frames so Play/Pause stays in sync.
                    let _ = aclient.control_stream(rt.sys, asid, None, None, Some(!audible));
                });
            }
            prev_audible = audible;
            if audible {
                // Pre-fill two 16 ms slices (32 ms) immediately on play/note trigger so the
                // pump keeps a 16 ms cushion ahead of HDA DMA consumption.
                next_audio_ns = now.saturating_sub(AUDIO_PUMP_NS);
            }
        }
        if audible {
            if now >= next_audio_ns {
                // Catch up at most 2 slices (32 ms) if a frame redraw ran long, without phase drift.
                if now.saturating_sub(next_audio_ns) > AUDIO_PUMP_NS * 4 {
                    next_audio_ns = now;
                }
                let mut pumped = 0u32;
                while now >= next_audio_ns && pumped < 2 {
                    let n = state.engine.render_pcm(&mut pcm_buf);
                    if n > 0
                        && let Some((ref mut aclient, asid)) = audio
                    {
                        let _ = cairn::__rt::with_runtime(|rt| {
                            let _ = aclient.write_stream(rt.sys, asid, &pcm_buf[..n]);
                        });
                    }
                    next_audio_ns = next_audio_ns.saturating_add(AUDIO_PUMP_NS);
                    pumped += 1;
                }
                if state.engine.play_row != last_rendered_play_row {
                    last_rendered_play_row = state.engine.play_row;
                    if state.engine.playing {
                        // Auto-follow playhead if outside visible window
                        if state.engine.play_row < state.scroll_row
                            || state.engine.play_row >= state.scroll_row + layout.visible_rows
                        {
                            state.scroll_row = state
                                .engine
                                .play_row
                                .min(PATTERN_ROWS.saturating_sub(layout.visible_rows));
                        }
                    }
                    dirty = true;
                }
            }
        } else {
            next_audio_ns = now;
        }

        // 3. Redraw & present pixel surface when dirty.
        if dirty {
            dirty = false;
            {
                let mut canvas = win.canvas();
                state.render(&mut canvas, &layout);
            }
            if !win.present() {
                break;
            }
        }

        // 4. Park cleanly until next audio pump or input poll (zero busy-spinning!).
        if state.engine.is_audible() {
            let sleep_ns = next_audio_ns.saturating_sub(time::now_ns()).min(AUDIO_PUMP_NS);
            if sleep_ns > 0 {
                win.wait_timeout_ns(sleep_ns);
            }
        } else {
            win.wait_timeout_ns(IDLE_WAIT_NS);
        }
    }

    // Clean teardown
    if let Some((mut aclient, asid)) = audio {
        let _ = cairn::__rt::with_runtime(|rt| {
            let _ = aclient.close_stream(rt.sys, asid);
        });
    }
    Ok(())
}

#[cfg(test)]
mod ui_tests {
    use super::*;

    fn assert_in_bounds(r: Rect, w: u32, h: u32, label: &str) {
        assert!(
            r.x + r.w <= w && r.y + r.h <= h,
            "{label} ({:?}) exceeds viewport {w}x{h}",
            r
        );
    }

    #[test]
    fn responsive_layout_fits_all_controls_in_narrow_and_wide_tiles() {
        for &(w, h) in &[(360u32, 320u32), (480, 560), (640, 480), (760, 540), (1200, 760)] {
            let l = UiLayout::compute(w, h);
            assert_in_bounds(l.btn_play, w, h, "btn_play");
            assert_in_bounds(l.btn_bpm_down, w, h, "btn_bpm_down");
            assert_in_bounds(l.btn_bpm_up, w, h, "btn_bpm_up");
            assert_in_bounds(l.btn_oct_down, w, h, "btn_oct_down");
            assert_in_bounds(l.btn_oct_up, w, h, "btn_oct_up");
            assert_in_bounds(l.btn_pat, w, h, "btn_pat");
            assert_in_bounds(l.btn_song, w, h, "btn_song");
            assert_in_bounds(l.btn_clear, w, h, "btn_clear");
            assert_in_bounds(l.audio_badge, w, h, "audio_badge");
            assert_in_bounds(l.grid_rect, w, h, "grid_rect");
            for c in 0..NUM_CHANNELS {
                assert_in_bounds(l.ch_wave[c], w, h, "ch_wave");
                assert_in_bounds(l.ch_mute[c], w, h, "ch_mute");
                assert!(
                    l.ch_wave[c].x + l.ch_wave[c].w <= l.ch_mute[c].x,
                    "channel {c} wave/mute pills overlap at {w}x{h}"
                );
            }
            for &(kr, _, _) in &l.piano_keys {
                assert_in_bounds(kr, w, h, "piano_key");
            }
        }
    }
}
