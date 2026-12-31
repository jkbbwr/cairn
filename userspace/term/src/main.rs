#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Cairn OS pure VT100/ANSI graphical terminal emulator (`term`).
//!
//! Renders an ANSI/VT100 terminal grid (`grid.rs`) into a zero-copy `MemoryObject` pixel
//! surface over `cairn.fb.v1` and bridges keyboard input, window resize (`SIGWINCH`), and
//! live byte output directly to a capability-scoped `pty-svc` (`cairn.pty.v1`) master handle.
//!
//! Shell execution runs in `cairn-sh` / `sh` on the slave side of the PTY.

extern crate alloc;

mod grid;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ptr::NonNull;

use cairn::gui::{
    Canvas, FbInputEvent, GuiWindow, GuiWindowConfig, MAX_CLIPBOARD_BYTES, SurfaceMemory,
    fb_input_kind,
};
use cairn::prelude::*;
use cairn::std::{env, time};
use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, TrustTier, opcode,
};
use cairn_rt::SlabView;
use cairn_svc::pty::PtyClient;

use crate::grid::{CELL_H, CELL_W, TERM_COLS, TERM_PIXEL_H, TERM_PIXEL_W, TERM_ROWS, TermGrid};

// Evdev keycodes used for VT100 escape sequence translation, clipboard, & scrollback.
const KEY_BACKSPACE: u32 = 14;
const KEY_TAB: u32 = 15;
const KEY_ENTER: u32 = 28;
const KEY_C: u32 = 46;
const KEY_V: u32 = 47;
const KEY_KPENTER: u32 = 96;
const KEY_HOME: u32 = 102;
const KEY_UP: u32 = 103;
const KEY_PAGEUP: u32 = 104;
const KEY_LEFT: u32 = 105;
const KEY_RIGHT: u32 = 106;
const KEY_END: u32 = 107;
const KEY_DOWN: u32 = 108;
const KEY_PAGEDOWN: u32 = 109;
const KEY_INSERT: u32 = 110;
const KEY_DELETE: u32 = 111;

const DOUBLE_CLICK_NS: u64 = 400_000_000;
const PASTE_CHUNK_BYTES: usize = 256;

const MAX_SURFACE_W: u32 = 1920;
const MAX_SURFACE_H: u32 = 1200;

const PTY_RING_VA: u64 = 0x0000_0000_0D40_0000;
const DEFAULT_PTY_SLAB_SLOTS: u32 = 16;

/// Pixel buffer backing standalone / `--demo` rendering (`SurfaceMemory` or heap fallback).
enum DemoSurface {
    MemoryObject(SurfaceMemory),
    Heap { width: u32, height: u32, pixels: Vec<u32> },
}

impl DemoSurface {
    fn allocate(width: u32, height: u32) -> Self {
        let width = width.max(CELL_W);
        let height = height.max(CELL_H);
        if let Some(mem) = SurfaceMemory::allocate(width, height) {
            return Self::MemoryObject(mem);
        }
        Self::Heap {
            width,
            height,
            pixels: vec![0u32; (width as usize) * (height as usize)],
        }
    }

    fn size(&self) -> (u32, u32) {
        match self {
            Self::MemoryObject(m) => m.size(),
            Self::Heap { width, height, .. } => (*width, *height),
        }
    }

    fn pixels(&self) -> &[u32] {
        match self {
            Self::MemoryObject(m) => m.pixels(),
            Self::Heap { pixels, .. } => pixels,
        }
    }

    fn pixels_mut(&mut self) -> &mut [u32] {
        match self {
            Self::MemoryObject(m) => m.pixels_mut(),
            Self::Heap { pixels, .. } => pixels,
        }
    }

    fn backing_name(&self) -> &'static str {
        match self {
            Self::MemoryObject(_) => "MemoryObject (zero-copy)",
            Self::Heap { .. } => "heap-fallback",
        }
    }
}

struct PtyMasterChannel {
    client: PtyClient,
    pty_id: u32,
    master_token: u64,
}

fn connect_pty_master() -> Option<PtyMasterChannel> {
    let grant_id = env::var::<u64>("PTY_GRANT_ID").filter(|&v| v > 0)?;
    let seq_tok = env::var::<i64>("PTY_SEQ_TOKEN")
        .map(|v| v as u64)
        .unwrap_or(0);
    let pty_id = env::var::<u64>("PTY_ID").filter(|&v| v > 0)? as u32;
    let master_token = env::var::<i64>("PTY_MASTER_TOKEN")
        .map(|v| v as u64)
        .filter(|&v| v != 0)?;

    cairn::__rt::with_runtime(|rt| {
        let ud_recv = rt.alloc_ud();
        let recv = rt
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_CAP_RECV,
                cap_or_grant: CapId::BOOTSTRAP_ENDPOINT.raw(),
                user_data: ud_recv,
                args: [grant_id, 0, seq_tok, 0],
                ..Sqe::default()
            })
            .ok()?;
        if recv.result <= 0 {
            return None;
        }
        let pty_ep_cap = CapId(recv.result as u32);
        let ud_ring = rt.alloc_ud();
        let ring_cqe = rt
            .sys
            .submit_sync(Sqe {
                opcode: opcode::OP_RING_CREATE,
                flags: 0,
                cap_or_grant: pty_ep_cap.raw(),
                user_data: ud_ring,
                // role=1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
                args: [PTY_RING_VA, 1, 0, 0],
                ..Sqe::default()
            })
            .ok()?;
        if ring_cqe.result < 0 {
            return None;
        }
        let db_cap = CapId(ring_cqe.result as u32);
        let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
        let slab_gen = (ring_cqe.aux32 >> 16) as u16;
        let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
        let slot_size = (ring_cqe.aux64 >> 32) as u32;
        if ring_len < 2 || !ring_len.is_power_of_two() || slot_size < PAGE_SIZE as u32 {
            return None;
        }
        let ring = unsafe {
            RingProducer::new(
                NonNull::new(PTY_RING_VA as usize as *mut ProducerControl)?,
                NonNull::new((PTY_RING_VA + PAGE_SIZE as u64) as usize as *mut ConsumerControl)?,
                NonNull::new((PTY_RING_VA + 64) as usize as *mut Sqe)?,
                ring_len,
                NonNull::new((PTY_RING_VA + PAGE_SIZE as u64 + 64) as usize as *mut Cqe)?,
                ring_len,
            )
        };
        let slab = unsafe {
            SlabView::new(
                (PTY_RING_VA + (2 * PAGE_SIZE) as u64) as usize as *mut u8,
                slab_slot,
                slab_gen,
                slot_size,
                DEFAULT_PTY_SLAB_SLOTS,
            )
        };
        Some(PtyMasterChannel {
            client: PtyClient::new(ring, slab, db_cap),
            pty_id,
            master_token,
        })
    })
    .flatten()
}

/// Translates a pressed [`FbInputEvent`] keyboard event into VT100/ANSI input bytes
/// suitable for writing into a `pty-svc` master stream.
fn encode_key_to_vt100(ev: &FbInputEvent, out: &mut [u8; 8]) -> usize {
    match ev.code {
        KEY_UP => {
            out[..3].copy_from_slice(b"\x1b[A");
            return 3;
        }
        KEY_DOWN => {
            out[..3].copy_from_slice(b"\x1b[B");
            return 3;
        }
        KEY_RIGHT => {
            if ev.ctrl() {
                out[..6].copy_from_slice(b"\x1b[1;5C");
                return 6;
            }
            out[..3].copy_from_slice(b"\x1b[C");
            return 3;
        }
        KEY_LEFT => {
            if ev.ctrl() {
                out[..6].copy_from_slice(b"\x1b[1;5D");
                return 6;
            }
            out[..3].copy_from_slice(b"\x1b[D");
            return 3;
        }
        KEY_HOME => {
            out[..3].copy_from_slice(b"\x1b[H");
            return 3;
        }
        KEY_END => {
            out[..3].copy_from_slice(b"\x1b[F");
            return 3;
        }
        KEY_INSERT => {
            out[..4].copy_from_slice(b"\x1b[2~");
            return 4;
        }
        KEY_DELETE => {
            out[..4].copy_from_slice(b"\x1b[3~");
            return 4;
        }
        KEY_BACKSPACE => {
            if ev.alt() {
                out[..2].copy_from_slice(&[0x1B, 0x7F]);
                return 2;
            }
            out[0] = 0x7F;
            return 1;
        }
        KEY_TAB => {
            out[0] = b'\t';
            return 1;
        }
        KEY_ENTER | KEY_KPENTER => {
            out[0] = b'\r';
            return 1;
        }
        _ => {}
    }

    if let Some(ch) = ev.ascii() {
        if ev.alt() && (0x20..=0x7E).contains(&ch) {
            out[0] = 0x1B;
            out[1] = ch;
            return 2;
        }
        if ch == b'\n' {
            out[0] = b'\r';
            return 1;
        }
        out[0] = ch;
        return 1;
    }
    0
}

struct PointerSelection {
    dragging: bool,
    drag_moved: bool,
    drag_start: (usize, usize),
    last_click_ns: Option<u64>,
    last_click_cell: (usize, usize),
}

impl PointerSelection {
    const fn new() -> Self {
        Self {
            dragging: false,
            drag_moved: false,
            drag_start: (0, 0),
            last_click_ns: None,
            last_click_cell: (0, 0),
        }
    }

    fn reset_drag(&mut self) {
        self.dragging = false;
        self.drag_moved = false;
    }

    fn handle_button(&mut self, grid: &mut TermGrid, ev: &FbInputEvent, now_ns: u64) {
        if ev.ascii_or_btn != 0 {
            return;
        }
        let cell = grid.pixel_to_cell(ev.x, ev.y);
        if ev.pressed() {
            let is_double = self
                .last_click_ns
                .is_some_and(|prev| now_ns.saturating_sub(prev) <= DOUBLE_CLICK_NS)
                && self.last_click_cell == cell;
            if is_double {
                grid.select_word_at(cell.0, cell.1);
                self.dragging = false;
                self.drag_moved = false;
                self.last_click_ns = None;
            } else {
                self.last_click_ns = Some(now_ns);
                self.last_click_cell = cell;
                self.dragging = true;
                self.drag_moved = false;
                self.drag_start = cell;
                grid.start_selection(cell.0, cell.1);
            }
        } else if self.dragging {
            self.dragging = false;
            if self.drag_moved || cell != self.drag_start {
                grid.update_selection(cell.0, cell.1);
            } else {
                grid.clear_selection();
            }
            self.drag_moved = false;
        }
    }

    fn handle_move(&mut self, grid: &mut TermGrid, ev: &FbInputEvent) {
        if !self.dragging {
            return;
        }
        let cell = grid.pixel_to_cell(ev.x, ev.y);
        if cell != self.drag_start {
            self.drag_moved = true;
        }
        grid.update_selection(cell.0, cell.1);
    }
}

/// Converts clipboard `\n` / `\r\n` newlines to `\r` for PTY input.
fn normalize_paste_bytes(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let mut prev_cr = false;
    for &b in src {
        if b == b'\n' {
            if !prev_cr {
                out.push(b'\r');
            }
            prev_cr = false;
        } else {
            out.push(b);
            prev_cr = b == b'\r';
        }
    }
    out
}

fn write_paste_to_pty(ch: &mut PtyMasterChannel, raw: &[u8]) {
    let payload = normalize_paste_bytes(raw);
    let mut offset = 0usize;
    let mut retries = 0u32;
    while offset < payload.len() {
        let end = (offset + PASTE_CHUNK_BYTES).min(payload.len());
        let res = cairn::__rt::with_runtime(|rt| {
            ch.client
                .master_write(rt.sys, ch.pty_id, ch.master_token, &payload[offset..end])
        });
        match res {
            Some(Ok(n)) if n > 0 => {
                offset += n;
                retries = 0;
            }
            Some(Ok(_)) | Some(Err(cairn_abi::errno::ERR_AGAIN)) => {
                retries = retries.saturating_add(1);
                if retries >= 50 {
                    break;
                }
                time::sleep_ms(4);
            }
            _ => break,
        }
    }
}

fn sync_grid_to_window(
    win: &mut GuiWindow,
    grid: &mut TermGrid,
    pty: Option<&mut PtyMasterChannel>,
) {
    let (actual_w, actual_h) = win.size();
    grid.resize(actual_w, actual_h);
    grid.mark_all_dirty();
    {
        let mut canvas = win.canvas();
        canvas.clear(crate::grid::DEFAULT_BG);
    }
    let _ = win.present();
    let new_cols = (actual_w / CELL_W).max(1) as u16;
    let new_rows = (actual_h / CELL_H).max(1) as u16;
    if let Some(ch) = pty {
        let _ = cairn::__rt::with_runtime(|rt| {
            let _ = ch
                .client
                .resize(rt.sys, ch.pty_id, ch.master_token, new_cols, new_rows);
        });
    }
}

fn handle_resize_event(
    win: &mut GuiWindow,
    grid: &mut TermGrid,
    pty: Option<&mut PtyMasterChannel>,
    new_w_px: u32,
    new_h_px: u32,
) {
    if win.resize(new_w_px, new_h_px) {
        sync_grid_to_window(win, grid, pty);
    }
}

fn run_interactive(grid: &mut TermGrid, title: &str, sak_mode: bool) -> Result<()> {
    let mut cfg = GuiWindowConfig::new(title, TERM_PIXEL_W, TERM_PIXEL_H)
        .with_min_size(CELL_W, CELL_H)
        .with_max_size(MAX_SURFACE_W, MAX_SURFACE_H)
        .with_token_tag(0x5445_524D);
    if sak_mode {
        cfg = cfg.with_tier(TrustTier::System);
    }
    let mut win = GuiWindow::open(cfg)?;
    let mut pty = connect_pty_master();

    // Fit terminal cell grid to the compositor-assigned tile dimensions immediately, paint the
    // full surface background (avoiding unpainted black regions outside 80x25), and sync the
    // initial PTY geometry (`cols x rows`).
    sync_grid_to_window(&mut win, grid, pty.as_mut());

    if pty.is_none() {
        grid.write_str(
            "\x1b[1;33mterm: no pty-svc channel attached (launch from Cairn GUI supervisor)\x1b[0m\r\n",
        );
    }

    let mut events = [FbInputEvent::default(); 32];
    let mut rx_buf = [0u8; 2048];
    let mut clip_buf = [0u8; MAX_CLIPBOARD_BYTES];
    let mut pointer_sel = PointerSelection::new();
    let mut idle_ticks: u32 = 0;

    loop {
        if win.handle_lifecycle() {
            break;
        }

        let mut had_activity = false;

        // 1. Drain output bytes from the slave process via `pty-svc`.
        if let Some(ch) = pty.as_mut() {
            let mut slave_eof = false;
            for _ in 0..8 {
                let read_res = cairn::__rt::with_runtime(|rt| {
                    ch.client
                        .master_read(rt.sys, ch.pty_id, ch.master_token, &mut rx_buf)
                });
                match read_res {
                    Some(Ok(n)) if n > 0 => {
                        had_activity = true;
                        if let Ok(s) = core::str::from_utf8(&rx_buf[..n]) {
                            grid.write_str(s);
                        } else {
                            let lossy = String::from_utf8_lossy(&rx_buf[..n]);
                            grid.write_str(&lossy);
                        }
                        let reply = grid.take_responses();
                        if !reply.is_empty() {
                            let _ = cairn::__rt::with_runtime(|rt| {
                                let _ = ch.client.master_write(
                                    rt.sys,
                                    ch.pty_id,
                                    ch.master_token,
                                    &reply,
                                );
                            });
                        }
                    }
                    Some(Err(e)) if e == cairn_abi::errno::ERR_AGAIN => break,
                    Some(Ok(_)) | Some(Err(_)) | None => {
                        slave_eof = true;
                        break;
                    }
                }
            }
            if !had_activity && (idle_ticks & 15) == 0 {
                let state_res = cairn::__rt::with_runtime(|rt| {
                    ch.client.get_state(rt.sys, ch.pty_id, ch.master_token)
                });
                if let Some(Ok(st)) = state_res
                    && st.slave_closed
                {
                    slave_eof = true;
                }
            }
            if slave_eof {
                break;
            }
        }

        // 2. Render dirty terminal cells & present to `fb-svc`.
        let dirty = {
            let mut canvas = win.canvas();
            grid.render_to_canvas(&mut canvas)
        };
        if let Some(r) = dirty {
            let _ = win.present_dirty(r);
        }

        // 3. Poll compositor keyboard, scroll, and resize events.
        let Ok(n) = win.poll_events(&mut events) else {
            // Surface was closed by compositor chrome ([x] button or Super+Q).
            break;
        };
        if n > 0 {
            had_activity = true;
        }

        for ev in &events[..n] {
            if ev.kind == fb_input_kind::RESIZE {
                if ev.x > 0 && ev.y > 0 {
                    pointer_sel.reset_drag();
                    handle_resize_event(&mut win, grid, pty.as_mut(), ev.x as u32, ev.y as u32);
                }
                continue;
            }
            if ev.kind == fb_input_kind::POINTER_BUTTON {
                pointer_sel.handle_button(grid, ev, time::now_ns());
                continue;
            }
            if ev.kind == fb_input_kind::POINTER_MOVE {
                pointer_sel.handle_move(grid, ev);
                continue;
            }
            if ev.kind == fb_input_kind::POINTER_SCROLL {
                pointer_sel.reset_drag();
                grid.clear_selection();
                if ev.y > 0 {
                    grid.scroll_up((ev.y as usize).saturating_mul(3).max(1));
                } else if ev.y < 0 {
                    grid.scroll_down((ev.y.unsigned_abs() as usize).saturating_mul(3).max(1));
                }
                continue;
            }
            if ev.kind != fb_input_kind::KEY || !ev.pressed() {
                continue;
            }
            if ev.ctrl() && ev.shift() && ev.code == KEY_C {
                if grid.has_selection() {
                    let text = grid.selected_text();
                    if !text.is_empty() {
                        let bytes = text.as_bytes();
                        let len = bytes.len().min(MAX_CLIPBOARD_BYTES);
                        let _ = win.clipboard_set(&bytes[..len]);
                    }
                }
                continue;
            }
            if ev.ctrl() && ev.shift() && ev.code == KEY_V {
                pointer_sel.reset_drag();
                grid.clear_selection();
                grid.scroll_reset();
                if let Ok(len) = win.clipboard_get(&mut clip_buf)
                    && len > 0
                    && let Some(ch) = pty.as_mut()
                {
                    write_paste_to_pty(ch, &clip_buf[..len]);
                }
                continue;
            }
            if ev.code == KEY_PAGEUP {
                pointer_sel.reset_drag();
                grid.clear_selection();
                grid.scroll_up(5);
                continue;
            }
            if ev.code == KEY_PAGEDOWN {
                pointer_sel.reset_drag();
                grid.clear_selection();
                grid.scroll_down(5);
                continue;
            }

            let mut seq = [0u8; 8];
            let len = encode_key_to_vt100(ev, &mut seq);
            if len > 0 {
                pointer_sel.reset_drag();
                grid.clear_selection();
                grid.scroll_reset();
                if let Some(ch) = pty.as_mut() {
                    let _ = cairn::__rt::with_runtime(|rt| {
                        if len == 1 && seq[0] == 0x03 {
                            let _ = ch.client.post_interrupt(rt.sys, ch.pty_id, ch.master_token);
                        }
                        let _ = ch.client.master_write(
                            rt.sys,
                            ch.pty_id,
                            ch.master_token,
                            &seq[..len],
                        );
                    });
                }
            }
        }

        if had_activity {
            idle_ticks = 0;
        } else {
            idle_ticks = idle_ticks.saturating_add(1);
            let sleep_ms = if idle_ticks < 20 {
                8
            } else if idle_ticks < 80 {
                20
            } else {
                45
            };
            time::sleep_ms(sleep_ms);
        }
    }

    if let Some(mut ch) = pty {
        let _ = cairn::__rt::with_runtime(|rt| {
            let _ = ch.client.close(rt.sys, ch.pty_id, ch.master_token);
        });
    }
    Ok(())
}

fn write_demo_session(grid: &mut TermGrid) {
    grid.write_str("\x1b[1;36mCAIRN OS // Graphical Terminal Emulator (term)\x1b[0m\r\n");
    grid.write_str(
        "\x1b[90m------------------------------------------------------------------------\x1b[0m\r\n",
    );
    grid.write_str("Surface  : \x1b[32m80x25 cells\x1b[0m (\x1b[33m640x400 BGRX8888\x1b[0m)\r\n");
    grid.write_str(
        "Protocol : \x1b[34mcairn.fb.v1\x1b[0m + \x1b[34mcairn.pty.v1\x1b[0m (pure VT100 PTY frontend)\r\n",
    );
    grid.write_str(
        "Security : \x1b[1;31m[SYSTEM]\x1b[0m \x1b[1;34m[USER]\x1b[0m \x1b[1;35m[UNTRUSTED / L2]\x1b[0m  SAK: Ctrl+]\r\n\r\n",
    );

    for i in 1..=22u32 {
        let color = 31 + (i % 6);
        grid.write_str(&format!(
            "\x1b[{color}m[term]\x1b[0m capability stream line {i:02}: SPSC ring + MemoryObject OK\r\n"
        ));
    }
    grid.write_str("\x1b[1;32mcairn\x1b[0m \x1b[1;36m▸\x1b[0m ");
}

fn fnv1a_pixels(pixels: &[u32]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &px in pixels {
        for b in px.to_le_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    h
}

#[cfg(not(test))]
#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    let mut force_demo = false;
    let mut sak_mode = false;
    let mut title = String::from("term");

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" => force_demo = true,
            "--sak" => sak_mode = true,
            "--help" | "-h" => {
                println!("Usage: term [--demo] [--sak] [--title <name>]");
                println!(
                    "  Pure VT100/ANSI graphical terminal emulator over cairn.fb.v1 + cairn.pty.v1."
                );
                return Ok(());
            }
            "--title" => {
                if let Some(t) = args.get(i + 1) {
                    title = t.clone();
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let mut grid = TermGrid::new();

    if !force_demo && GuiWindow::has_fb_env() {
        return run_interactive(&mut grid, &title, sak_mode);
    }

    // Standalone / --demo verification mode: render initial ANSI frame + incremental dirty update.
    let mut surface = DemoSurface::allocate(TERM_PIXEL_W, TERM_PIXEL_H);
    write_demo_session(&mut grid);
    let (surf_w, surf_h) = surface.size();
    let initial_dirty = {
        let mut canvas = Canvas::new(surf_w, surf_h, surf_w, surface.pixels_mut());
        grid.render_to_canvas(&mut canvas)
    };

    grid.write_str("uname -a");
    let incr_dirty = {
        let mut canvas = Canvas::new(surf_w, surf_h, surf_w, surface.pixels_mut());
        grid.render_to_canvas(&mut canvas)
    };

    let checksum = fnv1a_pixels(surface.pixels());
    let (cur_col, cur_row) = grid.cursor();
    let backing = surface.backing_name();
    let sb_len = grid.scrollback_len();

    println!(
        "term: {}x{} cells ({}x{} px BGRX8888) backing={}",
        TERM_COLS, TERM_ROWS, TERM_PIXEL_W, TERM_PIXEL_H, backing
    );
    if let Some(r) = initial_dirty {
        println!(
            "term: frame0 dirty=({}, {}, {}x{}) scrollback={} lines",
            r.x, r.y, r.width, r.height, sb_len
        );
    }
    if let Some(r) = incr_dirty {
        println!(
            "term: frame1 dirty=({}, {}, {}x{}) cursor=({}, {}) checksum=0x{:016x}",
            r.x, r.y, r.width, r.height, cur_col, cur_row, checksum
        );
    } else {
        println!(
            "term: cursor=({}, {}) checksum=0x{:016x}",
            cur_col, cur_row, checksum
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_vt100_arrows_ctrl_alt_and_ascii_keys() {
        let mut buf = [0u8; 8];
        let up = FbInputEvent::key(KEY_UP as u16, None, true, false, false, false);
        let n = encode_key_to_vt100(&up, &mut buf);
        assert_eq!(&buf[..n], b"\x1b[A");

        let ctrl_left = FbInputEvent::key(KEY_LEFT as u16, None, true, true, false, false);
        let n = encode_key_to_vt100(&ctrl_left, &mut buf);
        assert_eq!(&buf[..n], b"\x1b[1;5D");

        let alt_b = FbInputEvent::key(48, Some(b'b'), true, false, false, true);
        let n = encode_key_to_vt100(&alt_b, &mut buf);
        assert_eq!(&buf[..n], b"\x1bb");

        let enter = FbInputEvent::key(KEY_ENTER as u16, Some(b'\n'), true, false, false, false);
        let n = encode_key_to_vt100(&enter, &mut buf);
        assert_eq!(&buf[..n], b"\r");

        let bs = FbInputEvent::key(KEY_BACKSPACE as u16, Some(0x08), true, false, false, false);
        let n = encode_key_to_vt100(&bs, &mut buf);
        assert_eq!(&buf[..n], b"\x7f");
    }

    #[test]
    fn normalizes_paste_newlines_and_pointer_selection_gestures() {
        assert_eq!(
            normalize_paste_bytes(b"echo hi\nls -la\r\npwd\n"),
            b"echo hi\rls -la\rpwd\r"
        );

        let mut grid = TermGrid::with_size(30, 5);
        grid.write_str("echo hello_world test\r\n");
        let mut sel = PointerSelection::new();

        // Drag from col 5 to col 15 ("hello_world")
        sel.handle_button(
            &mut grid,
            &FbInputEvent::pointer_button_at(0, true, (5 * CELL_W) as i32, 0),
            1_000_000,
        );
        sel.handle_move(
            &mut grid,
            &FbInputEvent::pointer_move((15 * CELL_W) as i32, 0, true),
        );
        sel.handle_button(
            &mut grid,
            &FbInputEvent::pointer_button_at(0, false, (15 * CELL_W) as i32, 0),
            1_050_000,
        );
        assert!(grid.has_selection());
        assert_eq!(grid.selected_text(), "hello_world");

        // Single click without drag clears selection
        sel.handle_button(
            &mut grid,
            &FbInputEvent::pointer_button_at(0, true, (2 * CELL_W) as i32, 0),
            1_000_000_000,
        );
        sel.handle_button(
            &mut grid,
            &FbInputEvent::pointer_button_at(0, false, (2 * CELL_W) as i32, 0),
            1_010_000_000,
        );
        assert!(!grid.has_selection());

        // Double-click selects word and release preserves it
        sel.handle_button(
            &mut grid,
            &FbInputEvent::pointer_button_at(0, true, (7 * CELL_W) as i32, 0),
            2_000_000_000,
        );
        sel.handle_button(
            &mut grid,
            &FbInputEvent::pointer_button_at(0, false, (7 * CELL_W) as i32, 0),
            2_050_000_000,
        );
        sel.handle_button(
            &mut grid,
            &FbInputEvent::pointer_button_at(0, true, (7 * CELL_W) as i32, 0),
            2_200_000_000,
        );
        sel.handle_button(
            &mut grid,
            &FbInputEvent::pointer_button_at(0, false, (7 * CELL_W) as i32, 0),
            2_250_000_000,
        );
        assert!(grid.has_selection());
        assert_eq!(grid.selected_text(), "hello_world");
    }
}
