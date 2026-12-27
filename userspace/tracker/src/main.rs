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
use core::slice;

use cairn::lifecycle::{self, LifecycleEvent, LifecycleState};
use cairn::prelude::*;
use cairn::std::{env, time};
use cairn_abi::{
    ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, TrustTier, cap_rights,
    opcode,
};
use cairn_audio::{AudioStreamDir, PcmFormat, StreamId};
use cairn_gpu::Canvas;
use cairn_rt::SlabView;
use cairn_svc::audio::{AudioServiceClient, audio_rights};
use cairn_svc::fb::{FbInputEvent, FbServiceClient, fb_input_kind};

use crate::synth::{
    DEMO_SONG_NAMES, MIDI_MAX, MIDI_MIN, NOTE_EMPTY, NUM_CHANNELS, NUM_PATTERNS, PATTERN_ROWS,
    TrackerCell, TrackerEngine, format_note_label,
};

const AUDIO_RING_VA: u64 = 0x0000_0000_0D00_0000;
const AUDIO_EP_CAP: CapId = CapId(40);
const DEFAULT_SLAB_SLOTS: u32 = 16;

const DEFAULT_W: u32 = 760;
const DEFAULT_H: u32 = 540;
const MIN_W: u32 = 520;
const MIN_H: u32 = 380;
const MAX_W: u32 = 1280;
const MAX_H: u32 = 800;

/// 1024 stereo S16LE frames = 4096 bytes (~21.3 ms per audio pump slice).
const AUDIO_CHUNK_BYTES: usize = 4096;
const AUDIO_PUMP_NS: u64 = 16_000_000; // pump every ~16 ms while active (ahead of 85 ms HDA ring)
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

#[derive(Clone, Copy, Default)]
struct Rect {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
}

impl Rect {
    const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }
    const fn contains(self, px: u32, py: u32) -> bool {
        px >= self.x && py >= self.y && px < self.x + self.w && py < self.y + self.h
    }
}

struct TrackerSurface {
    width: u32,
    height: u32,
    cap: CapId,
    va: u64,
    len: u64,
}

impl TrackerSurface {
    fn allocate(width: u32, height: u32) -> Option<Self> {
        let width = width.clamp(MIN_W, MAX_W);
        let height = height.clamp(MIN_H, MAX_H);
        let byte_len = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
        let pages = (byte_len as u64).div_ceil(PAGE_SIZE as u64).max(1);

        cairn::__rt::with_runtime(|rt| {
            let ud = rt.alloc_ud();
            let alloc = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_MEM_ALLOC,
                    cap_or_grant: CapId::SELF_QUOTA.raw(),
                    user_data: ud,
                    args: [pages, 0, 0, 0],
                    ..Sqe::default()
                })
                .ok()?;
            if alloc.result < 0 {
                return None;
            }
            let cap = CapId(alloc.result as u32);
            let map_ud = rt.alloc_ud();
            let map = rt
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
            if map.result < 0 || map.aux64 == 0 {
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
                va: map.aux64,
                len: pages * (PAGE_SIZE as u64),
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
            let ud1 = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_MEM_UNMAP,
                cap_or_grant: CapId::SELF_DOMAIN.raw(),
                user_data: ud1,
                args: [self.va, self.len, 0, 0],
                ..Sqe::default()
            });
            let ud2 = rt.alloc_ud();
            let _ = rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: self.cap.raw(),
                user_data: ud2,
                ..Sqe::default()
            });
        });
    }
}

fn connect_fb() -> Option<(FbServiceClient, CapId)> {
    let prod_va = env::var::<u64>("FB_PROD_VA")?;
    let cons_va = env::var::<u64>("FB_CONS_VA")?;
    let sq_va = env::var::<u64>("FB_SQ_VA")?;
    let cq_va = env::var::<u64>("FB_CQ_VA")?;
    let ring_len = env::var::<u64>("FB_RING_LEN")? as u32;
    let slab_va = env::var::<u64>("FB_SLAB_VA")?;
    let slab_slot = env::var::<u64>("FB_SLAB_SLOT")? as u16;
    let slab_gen = env::var::<u64>("FB_SLAB_GEN")? as u16;
    let slot_size = env::var::<u64>("FB_SLAB_SLOT_SIZE")? as u32;
    let slot_count = env::var::<u64>("FB_SLAB_SLOT_COUNT")? as u32;
    let db_cap = env::var::<CapId>("FB_DOORBELL_CAP").unwrap_or(CapId::INVALID);
    let ep_cap = env::var::<CapId>("FB_ENDPOINT_CAP").unwrap_or(CapId::INVALID);

    let prod = unsafe {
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
            slot_size,
            slot_count,
        )
    };
    Some((
        FbServiceClient::new(prod, slab, db_cap).with_endpoint(ep_cap),
        ep_cap,
    ))
}

fn connect_audio(fb_ep_cap: CapId) -> Option<(AudioServiceClient, StreamId)> {
    let grant_id = env::var::<u64>("AUDIO_GRANT_ID").unwrap_or(0);
    let seq_tok = env::var::<u64>("AUDIO_SEQ_TOKEN").unwrap_or(0);
    if grant_id == 0 {
        return None;
    }

    cairn::__rt::with_runtime(|rt| {
        let ud_recv = rt.alloc_ud();
        let recv = rt
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_CAP_RECV,
                cap_or_grant: fb_ep_cap.raw(),
                user_data: ud_recv,
                args: [grant_id, AUDIO_EP_CAP.raw() as u64, seq_tok, 0],
                ..Sqe::default()
            })
            .ok()?;
        if recv.result < 0 {
            return None;
        }
        let ud_ring = rt.alloc_ud();
        let ring = rt
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_RING_CREATE,
                flags: 0,
                cap_or_grant: AUDIO_EP_CAP.raw(),
                user_data: ud_ring,
                args: [AUDIO_RING_VA, 0, 0, 0],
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
    btn_play: Rect,
    btn_bpm_down: Rect,
    btn_bpm_up: Rect,
    btn_oct_down: Rect,
    btn_oct_up: Rect,
    btn_pat: Rect,
    btn_song: Rect,
    btn_clear: Rect,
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
        // Top transport toolbar (y=8..38)
        let ty = 10u32;
        let th = 28u32;
        let btn_play = Rect::new(12, ty, 82, th);
        let btn_bpm_down = Rect::new(104, ty, 24, th);
        let btn_bpm_up = Rect::new(192, ty, 24, th);
        let btn_oct_down = Rect::new(226, ty, 24, th);
        let btn_oct_up = Rect::new(294, ty, 24, th);
        let btn_pat = Rect::new(328, ty, 52, th);
        let btn_song = Rect::new(388, ty, 128, th);
        let btn_clear = Rect::new(524, ty, 52, th);

        // Channel header strip (y=48..106)
        let pad = 12u32;
        let step_w = 42u32;
        let grid_w = w.saturating_sub(pad * 2);
        let col_w = grid_w.saturating_sub(step_w) / (NUM_CHANNELS as u32);
        let mut ch_wave = [Rect::default(); NUM_CHANNELS];
        let mut ch_mute = [Rect::default(); NUM_CHANNELS];
        for c in 0..NUM_CHANNELS {
            let cx = pad + step_w + (c as u32) * col_w + 3;
            let cw = col_w.saturating_sub(6);
            ch_wave[c] = Rect::new(cx + 6, 74, 42, 22);
            ch_mute[c] = Rect::new(cx + cw.saturating_sub(48), 74, 42, 22);
        }

        // Bottom piano bar (height 68px) + help strip (22px)
        let piano_h = 64u32;
        let footer_h = 24u32;
        let piano_y = h.saturating_sub(piano_h + footer_h + 6);
        let grid_y = 114u32;
        let grid_h = piano_y.saturating_sub(grid_y + 8).max(80);
        let row_h = 20u32;
        let visible_rows = ((grid_h / row_h) as usize).clamp(4, PATTERN_ROWS);

        // 8 white keys (C D E F G A B C) + 5 black keys (C# D# F# G# A#)
        let white_w = (w.saturating_sub(pad * 2) / 8).clamp(36, 76);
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
            btn_play,
            btn_bpm_down,
            btn_bpm_up,
            btn_oct_down,
            btn_oct_up,
            btn_pat,
            btn_song,
            btn_clear,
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

        // --- 1. Top Transport Bar ---
        canvas.fill_rect(0, 0, w, 46, BG_BAR);
        canvas.fill_rect(0, 45, w, 1, BORDER_SUBTLE);

        let play_bg = if self.engine.playing { ACCENT_RED } else { ACCENT_GREEN };
        let play_lbl = if self.engine.playing { "■ STOP" } else { "▶ PLAY" };
        draw_pill(canvas, layout.btn_play, play_bg, BG_ROOT, play_lbl, true);

        draw_pill(canvas, layout.btn_bpm_down, BG_CARD, TEXT_PRIMARY, "-", true);
        let bpm_txt = format!("{} BPM", self.engine.bpm);
        canvas.draw_str_8x16_bold(132, 16, 58, &bpm_txt, TEXT_PRIMARY, None);
        draw_pill(canvas, layout.btn_bpm_up, BG_CARD, TEXT_PRIMARY, "+", true);

        draw_pill(canvas, layout.btn_oct_down, BG_CARD, TEXT_PRIMARY, "-", true);
        let oct_txt = format!("O{}", self.octave);
        canvas.draw_str_8x16_bold(260, 16, 30, &oct_txt, ACCENT_CYAN, None);
        draw_pill(canvas, layout.btn_oct_up, BG_CARD, TEXT_PRIMARY, "+", true);

        let pat_txt = format!("P{}", self.engine.pattern_idx);
        draw_pill(canvas, layout.btn_pat, 0x001E_3A5F, ACCENT_CYAN, &pat_txt, true);

        let song_name = DEMO_SONG_NAMES[self.engine.song_preset % DEMO_SONG_NAMES.len()];
        draw_pill(canvas, layout.btn_song, 0x002E_1065, TEXT_PRIMARY, song_name, false);
        draw_pill(canvas, layout.btn_clear, 0x003F_1D2E, TEXT_PRIMARY, "CLR", false);

        // Audio status badge on right of toolbar
        if w >= 660 {
            let badge_w = 96u32;
            let bx = w.saturating_sub(badge_w + 12);
            let (abg, afg, albl) = if self.audio_connected {
                (0x0006_4E3B, ACCENT_GREEN, "HDA 48kHz")
            } else {
                (0x0033_4155, TEXT_MUTED, "NO AUDIO")
            };
            draw_pill(canvas, Rect::new(bx, 10, badge_w, 28), abg, afg, albl, false);
        }

        // --- 2. Channel Header Strip with Wave Selector, Mute & Live VU Meters ---
        for c in 0..NUM_CHANNELS {
            let cx = layout.grid_rect.x + layout.grid_step_w + (c as u32) * layout.grid_col_w + 3;
            let cw = layout.grid_col_w.saturating_sub(6);
            let col_accent = CH_COLORS[c];
            let card_bg = if c == self.cursor_ch { 0x0019_2742 } else { BG_CARD };
            canvas.fill_rounded_rect(cx, 52, cw, 54, 6, card_bg);
            canvas.fill_rect(cx + 4, 52, cw.saturating_sub(8), 2, col_accent);

            canvas.draw_str_8x16_bold(
                cx + 8,
                56,
                cw.saturating_sub(14),
                CH_NAMES[c],
                if self.engine.muted[c] { TEXT_DIM } else { col_accent },
                None,
            );

            // Wave pill
            draw_pill(
                canvas,
                layout.ch_wave[c],
                0x000F_172A,
                col_accent,
                self.engine.waveforms[c].label(),
                false,
            );

            // Mute pill
            let (mbg, mfg, mlbl) = if self.engine.muted[c] {
                (ACCENT_RED, TEXT_PRIMARY, "MUTE")
            } else {
                (0x001E_293B, TEXT_MUTED, "ON")
            };
            draw_pill(canvas, layout.ch_mute[c], mbg, mfg, mlbl, false);

            // Live VU meter bar along bottom of channel card
            let vu_x = cx + 6;
            let vu_y = 99u32;
            let vu_w = cw.saturating_sub(12);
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
            canvas.draw_str_8x16_bold(gr.x + 10, ry + 2, 28, &step_txt, step_fg, None);
            if is_play {
                canvas.fill_rect(gr.x + 2, ry + 2, 4, layout.grid_row_h - 4, ACCENT_GREEN);
            }

            // 4 channel cells
            for c in 0..NUM_CHANNELS {
                let cx = gr.x + layout.grid_step_w + (c as u32) * layout.grid_col_w + 3;
                let cw = layout.grid_col_w.saturating_sub(6);
                let is_cur = row == self.cursor_row && c == self.cursor_ch;
                if is_cur {
                    canvas.fill_rounded_rect(cx, ry + 1, cw, layout.grid_row_h - 3, 4, BG_CURSOR);
                }

                let cell = pat[row][c];
                let lbl = format_note_label(cell.note, self.engine.waveforms[c]);
                let note_str = core::str::from_utf8(&lbl).unwrap_or("---");
                let text = if cell.note == NOTE_EMPTY {
                    format!("{note_str}  --")
                } else if cell.note == 255 {
                    format!("{note_str} OFF")
                } else {
                    format!("{note_str}  {:02}", cell.vol.min(99))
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
                canvas.draw_str_8x16_clipped(cx + 12, ry + 2, cw.saturating_sub(16), &text, fg, None);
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
        let hy = h.saturating_sub(22);
        canvas.draw_str_8x16_clipped(
            12,
            hy,
            w.saturating_sub(24),
            "Space:Play  Arrows:Move  ZSXDCVGBHNJM:Notes  Bksp:Clr  W:Wave  M:Mute  S:Song  Esc:Quit",
            TEXT_MUTED,
            None,
        );
    }
}

fn draw_pill(canvas: &mut Canvas<'_>, r: Rect, bg: u32, fg: u32, text: &str, bold: bool) {
    canvas.fill_rounded_rect(r.x, r.y, r.w, r.h, 5, bg);
    let tw = (text.chars().count() as u32) * 8;
    let tx = r.x + r.w.saturating_sub(tw) / 2;
    let ty = r.y + r.h.saturating_sub(16) / 2;
    if bold {
        canvas.draw_str_8x16_bold(tx, ty, r.w.saturating_sub(4), text, fg, None);
    } else {
        canvas.draw_str_8x16_clipped(tx, ty, r.w.saturating_sub(4), text, fg, None);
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

    let Some((mut fb, fb_ep_cap)) = connect_fb() else {
        cairn::println!("tracker: requires Cairn graphical desktop (launch via [CAIRN] -> MIDI Tracker)");
        return Ok(());
    };

    let mut audio = connect_audio(fb_ep_cap);
    let mut state = TrackerUiState::new(audio.is_some());
    let mut attach_seq: u64 = 1;

    let surface_id = cairn::__rt::with_runtime(|rt| {
        fb.surface_create(
            rt.sys,
            DEFAULT_W,
            DEFAULT_H,
            TrustTier::User,
            "Cairn MIDI Tracker",
        )
        .ok()
    })
    .flatten();
    let Some(surface_id) = surface_id else {
        return Ok(());
    };

    let (init_w, init_h) = cairn::__rt::with_runtime(|rt| fb.surface_resize_info(rt.sys, surface_id))
        .and_then(core::result::Result::ok)
        .filter(|&(w, h)| w >= MIN_W && h >= MIN_H)
        .unwrap_or((DEFAULT_W, DEFAULT_H));

    let Some(mut surface) = TrackerSurface::allocate(init_w, init_h)
        .or_else(|| TrackerSurface::allocate(DEFAULT_W, DEFAULT_H))
    else {
        let _ = cairn::__rt::with_runtime(|rt| {
            let _ = fb.surface_destroy(rt.sys, surface_id);
        });
        return Ok(());
    };

    let attached_ok = cairn::__rt::with_runtime(|rt| {
        let token = 0x5452_4B52_0000_0000u64 | (attach_seq << 16) | (surface_id as u64);
        fb.surface_attach_mem(
            rt.sys,
            surface_id,
            surface.width,
            surface.height,
            surface.cap,
            token,
        )
        .is_ok()
    })
    .unwrap_or(false);
    if !attached_ok {
        let _ = cairn::__rt::with_runtime(|rt| {
            let _ = fb.surface_destroy(rt.sys, surface_id);
        });
        surface.release();
        return Ok(());
    }

    lifecycle::set_state(LifecycleState::Running);

    let mut layout = UiLayout::compute(surface.width, surface.height);
    let mut dirty = true;
    let mut pcm_buf = [0u8; AUDIO_CHUNK_BYTES];
    let mut events = [FbInputEvent::default(); 32];
    let mut next_audio_ns = time::now_ns();
    let mut last_rendered_play_row = usize::MAX;
    let mut running = true;

    while running {
        while let Some(rec) = lifecycle::try_next() {
            if matches!(
                rec.event(),
                LifecycleEvent::Stop { .. }
                    | LifecycleEvent::Shutdown { .. }
                    | LifecycleEvent::Interrupt
            ) {
                lifecycle::set_state(LifecycleState::Draining);
                running = false;
                break;
            }
        }
        if !running {
            break;
        }

        // 1. Poll compositor input & resize events.
        let n_ev = cairn::__rt::with_runtime(|rt| {
            fb.poll_input(rt.sys, surface_id, &mut events).unwrap_or(0)
        })
        .unwrap_or(0);

        for ev in &events[..n_ev] {
            match ev.kind {
                fb_input_kind::RESIZE => {
                    let nw = (ev.x as u32).clamp(MIN_W, MAX_W);
                    let nh = (ev.y as u32).clamp(MIN_H, MAX_H);
                    if nw != surface.width || nh != surface.height {
                        if let Some(new_surf) = TrackerSurface::allocate(nw, nh) {
                            attach_seq = attach_seq.wrapping_add(1);
                            let token =
                                0x5452_4B52_0000_0000u64 | (attach_seq << 16) | (surface_id as u64);
                            let attached = cairn::__rt::with_runtime(|rt| {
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
                            if attached {
                                let old = core::mem::replace(&mut surface, new_surf);
                                old.release();
                                layout = UiLayout::compute(surface.width, surface.height);
                                state.ensure_cursor_visible(layout.visible_rows);
                                dirty = true;
                            } else {
                                new_surf.release();
                            }
                        }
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

        // 2. Real-time audio synthesis pump -> direct SPSC ring into `audio-svc` -> Intel HDA!
        let now = time::now_ns();
        if state.engine.is_audible() {
            if now >= next_audio_ns {
                let n = state.engine.render_pcm(&mut pcm_buf);
                if n > 0
                    && let Some((ref mut aclient, asid)) = audio
                {
                    let _ = cairn::__rt::with_runtime(|rt| {
                        let _ = aclient.write_stream(rt.sys, asid, &pcm_buf[..n]);
                    });
                }
                next_audio_ns = now.saturating_add(AUDIO_PUMP_NS);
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
            let w = surface.width;
            let h = surface.height;
            {
                let mut canvas = Canvas::new(w, h, w, surface.pixels_mut());
                state.render(&mut canvas, &layout);
            }
            let _ = cairn::__rt::with_runtime(|rt| {
                let _ = fb.surface_present(rt.sys, surface_id, 0, 0, w, h);
            });
        }

        // 4. Park cleanly until next audio pump or input poll (zero busy-spinning!).
        let sleep_ns = if state.engine.is_audible() {
            next_audio_ns.saturating_sub(time::now_ns()).clamp(2_000_000, AUDIO_PUMP_NS)
        } else {
            IDLE_WAIT_NS
        };
        let _ = cairn::__rt::with_runtime(|rt| {
            let ud = rt.alloc_ud();
            let _ = rt.sys.wait_any(
                [CapId::SELF_SYSTEM_RING, CapId::INVALID, CapId::INVALID],
                sleep_ns,
                ud,
            );
        });
    }

    // Clean teardown
    if let Some((mut aclient, asid)) = audio {
        let _ = cairn::__rt::with_runtime(|rt| {
            let _ = aclient.close_stream(rt.sys, asid);
        });
    }
    let _ = cairn::__rt::with_runtime(|rt| {
        let _ = fb.surface_destroy(rt.sys, surface_id);
    });
    surface.release();
    Ok(())
}
