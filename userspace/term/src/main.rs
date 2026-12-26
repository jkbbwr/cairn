#![no_std]
#![no_main]

//! Cairn OS standalone graphical terminal emulator (`term`).
//!
//! Renders an 80×25 (`640×400`) ANSI-colored terminal grid (`TermGrid`) into its own
//! `MemoryObject` pixel surface using `cairn_gpu::Canvas`:
//! - **Interactive mode**: when connected to `fb-svc` (`cairn.fb.v1`) via launch properties,
//!   creates a tiled `TrustTier::User` compositor surface, transfers its `MemoryObject`
//!   read-only (`READ | MAP`) via `OP_CAP_SEND`, presents incremental dirty rectangles via
//!   `SURFACE_PRESENT`, and handles focused keyboard/scrollback input via `POLL_INPUT`.
//! - **Standalone / `--demo` mode**: allocates a `MemoryObject` (falling back to a heap
//!   pixel buffer when unavailable), renders a full ANSI-colored Cairn terminal session +
//!   incremental dirty-rect update, and reports surface geometry, backing, dirty rect,
//!   scrollback depth, and deterministic FNV-1a pixel checksum to stdout.

extern crate alloc;

mod grid;

use core::ptr::NonNull;
use core::slice;

use cairn::prelude::*;
use cairn::std::{env, time};
use cairn_abi::{
    ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, cap_rights, opcode,
};
use cairn_gpu::Canvas;
use cairn_rt::{SlabView, SystemRing};
use cairn_svc::fb::{FbInputEvent, FbServiceClient, fb_input_kind};

use crate::grid::{TERM_COLS, TERM_PIXEL_H, TERM_PIXEL_W, TERM_ROWS, TermGrid, fnv1a_pixels};

const SURFACE_PIXEL_COUNT: usize = (TERM_PIXEL_W as usize) * (TERM_PIXEL_H as usize);
const SURFACE_BYTE_LEN: usize = SURFACE_PIXEL_COUNT * 4;
const SURFACE_PAGES: u64 = (SURFACE_BYTE_LEN as u64).div_ceil(PAGE_SIZE as u64);

// Evdev keycodes for scrollback navigation & interactive exit.
const KEY_ESC: u32 = 1;
const KEY_PAGEUP: u32 = 104;
const KEY_PAGEDOWN: u32 = 109;

/// Pixel buffer backing the graphical terminal (`MemoryObject` zero-copy or heap fallback).
enum SurfaceBuffer {
    MemoryObject { cap: CapId, va: u64, len: u64 },
    Heap(Vec<u32>),
}

impl SurfaceBuffer {
    /// Allocates a `MemoryObject` via `OP_MEM_ALLOC` + `OP_MEM_MAP(va=0)` RW, falling back
    /// cleanly to a heap `Vec<u32>` if `OP_MEM_ALLOC` is unavailable.
    fn allocate() -> Self {
        let mem_res = cairn::__rt::with_runtime(|rt| {
            let alloc_ud = rt.alloc_ud();
            let alloc_cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_MEM_ALLOC,
                    cap_or_grant: CapId::SELF_QUOTA.raw(),
                    user_data: alloc_ud,
                    args: [SURFACE_PAGES, 0, 0, 0],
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
            if map_cqe.result < (SURFACE_BYTE_LEN as i64) || map_cqe.aux64 == 0 {
                let close_ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_CLOSE,
                    cap_or_grant: cap.raw(),
                    user_data: close_ud,
                    ..Sqe::default()
                });
                return None;
            }
            Some((cap, map_cqe.aux64, map_cqe.result as u64))
        })
        .flatten();

        match mem_res {
            Some((cap, va, len)) => Self::MemoryObject { cap, va, len },
            None => Self::Heap(vec![0u32; SURFACE_PIXEL_COUNT]),
        }
    }

    fn backing_name(&self) -> &'static str {
        match self {
            Self::MemoryObject { .. } => "MemoryObject (zero-copy)",
            Self::Heap(_) => "heap canvas (fallback)",
        }
    }

    fn mem_cap(&self) -> Option<CapId> {
        match self {
            Self::MemoryObject { cap, .. } => Some(*cap),
            Self::Heap(_) => None,
        }
    }

    fn pixels(&self) -> &[u32] {
        match self {
            Self::MemoryObject { va, .. } => unsafe {
                slice::from_raw_parts(*va as *const u32, SURFACE_PIXEL_COUNT)
            },
            Self::Heap(v) => v.as_slice(),
        }
    }

    fn pixels_mut(&mut self) -> &mut [u32] {
        match self {
            Self::MemoryObject { va, .. } => unsafe {
                slice::from_raw_parts_mut(*va as *mut u32, SURFACE_PIXEL_COUNT)
            },
            Self::Heap(v) => v.as_mut_slice(),
        }
    }

    fn release(self) {
        if let Self::MemoryObject { cap, va, len } = self {
            let _ = cairn::__rt::with_runtime(|rt| {
                let unmap_ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_MEM_UNMAP,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: unmap_ud,
                    args: [va, len, 0, 0],
                    ..Sqe::default()
                });
                let close_ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_CLOSE,
                    cap_or_grant: cap.raw(),
                    user_data: close_ud,
                    ..Sqe::default()
                });
            });
        }
    }
}

/// Optional `fb-svc` peer channel passed via launch properties for interactive graphical mode.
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

fn write_demo_session(grid: &mut TermGrid) {
    grid.write_str("\x1b[1;36mCAIRN OS // Graphical Terminal Emulator (term)\x1b[0m\r\n");
    grid.write_str(
        "\x1b[90m------------------------------------------------------------------------\x1b[0m\r\n",
    );
    grid.write_str("Surface  : \x1b[32m80x25 cells\x1b[0m (\x1b[33m640x400 BGRX8888\x1b[0m)\r\n");
    grid.write_str(
        "Protocol : \x1b[34mcairn.fb.v1\x1b[0m zero-copy RO MemoryObject + dirty-rect present\r\n",
    );
    grid.write_str(
        "Security : \x1b[1;31m[SYSTEM]\x1b[0m \x1b[1;34m[USER]\x1b[0m \x1b[1;33m[UNTRUSTED / L2]\x1b[0m  SAK: Ctrl+]\r\n\r\n",
    );

    // Emit enough lines to exercise scrollback ring buffering as well as ANSI SGR colors.
    for i in 1..=22u32 {
        let color = 31 + (i % 6);
        grid.write_str(&format!(
            "\x1b[{color}m[{i:02}]\x1b[0m cairn-term: ANSI SGR palette + dirty-rect raster check\r\n"
        ));
    }
    grid.write_str("\x1b[1;32mcairn@term\x1b[0m:\x1b[1;34m/\x1b[0m$ ");
}

fn run_interactive(
    fb: &mut FbServiceClient,
    grid: &mut TermGrid,
    surface: &mut SurfaceBuffer,
    title: &str,
) -> Result<()> {
    let mem_cap = surface
        .mem_cap()
        .ok_or(Error::NotAvailable("MemoryObject backing"))?;

    let surface_id = cairn::__rt::try_with_runtime(|rt| {
        let sys: &mut SystemRing = &mut rt.sys;
        let sid = fb
            .surface_create(sys, TERM_PIXEL_W, TERM_PIXEL_H, TrustTier::User, title)
            .map_err(Error::Errno)?;
        let token = 0x5445_524D_0000_0000u64 | (sid as u64);
        fb.surface_attach_mem(sys, sid, TERM_PIXEL_W, TERM_PIXEL_H, mem_cap, token)
            .map_err(Error::Errno)?;
        Ok(sid)
    })?;

    grid.write_str("\x1b[1;36mCairn OS Graphical Terminal\x1b[0m  (Esc or Ctrl+D to exit)\r\n");
    grid.write_str("\x1b[1;32mcairn@term\x1b[0m:\x1b[1;34m/\x1b[0m$ ");

    let mut line_buf = String::new();
    let mut events = [FbInputEvent::default(); 16];

    loop {
        let dirty = {
            let mut canvas = Canvas::new(
                TERM_PIXEL_W,
                TERM_PIXEL_H,
                TERM_PIXEL_W,
                surface.pixels_mut(),
            );
            grid.render_to_canvas(&mut canvas)
        };
        if let Some(r) = dirty {
            let _ = cairn::__rt::with_runtime(|rt| {
                let _ = fb.surface_present(&mut rt.sys, surface_id, r.x, r.y, r.width, r.height);
            });
        }

        let n = cairn::__rt::with_runtime(|rt| {
            fb.poll_input(&mut rt.sys, surface_id, &mut events)
                .unwrap_or(0)
        })
        .unwrap_or(0);

        if n == 0 {
            time::sleep_ms(16);
            continue;
        }

        let mut should_exit = false;
        for ev in &events[..n] {
            if ev.kind != fb_input_kind::KEY || !ev.pressed() {
                continue;
            }
            if ev.code == KEY_ESC || (ev.ctrl() && ev.ascii() == Some(0x04)) {
                should_exit = true;
                break;
            }
            if ev.code == KEY_PAGEUP {
                grid.scroll_up(5);
                continue;
            }
            if ev.code == KEY_PAGEDOWN {
                grid.scroll_down(5);
                continue;
            }
            if let Some(ch) = ev.ascii() {
                match ch {
                    b'\n' | b'\r' => {
                        grid.write_str("\r\n");
                        let cmd = line_buf.trim();
                        if cmd == "exit" || cmd == "quit" {
                            should_exit = true;
                            break;
                        } else if cmd == "clear" {
                            grid.write_str("\x1b[2J\x1b[H");
                        } else if !cmd.is_empty() {
                            grid.write_str(&format!("\x1b[36mecho:\x1b[0m {cmd}\r\n"));
                        }
                        line_buf.clear();
                        grid.write_str("\x1b[1;32mcairn@term\x1b[0m:\x1b[1;34m/\x1b[0m$ ");
                    }
                    0x08 | 0x7F => {
                        if line_buf.pop().is_some() {
                            grid.put_char('\x08');
                        }
                    }
                    0x20..=0x7E => {
                        let c = ch as char;
                        line_buf.push(c);
                        grid.put_char(c);
                    }
                    _ => {}
                }
            }
        }
        if should_exit {
            break;
        }
    }

    let _ = cairn::__rt::with_runtime(|rt| {
        let _ = fb.surface_destroy(&mut rt.sys, surface_id);
    });
    Ok(())
}

#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    let mut force_demo = false;
    let mut title = String::from("term");

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" => force_demo = true,
            "--help" | "-h" => {
                println!("Usage: term [--demo] [--title <name>]");
                println!(
                    "  80x25 (640x400) graphical terminal emulator over cairn.fb.v1 MemoryObject surfaces."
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

    let mut surface = SurfaceBuffer::allocate();
    let mut grid = TermGrid::new();

    if !force_demo {
        if let Some(mut fb) = connect_fb_from_env() {
            let res = run_interactive(&mut fb, &mut grid, &mut surface, &title);
            surface.release();
            return res;
        }
    }

    // Standalone / --demo verification mode: render initial ANSI frame + incremental dirty update.
    write_demo_session(&mut grid);
    let initial_dirty = {
        let mut canvas = Canvas::new(
            TERM_PIXEL_W,
            TERM_PIXEL_H,
            TERM_PIXEL_W,
            surface.pixels_mut(),
        );
        grid.render_to_canvas(&mut canvas)
    };

    // Write one incremental command onto the prompt row to verify tight dirty-rect tracking.
    grid.write_str("uname -a");
    let incr_dirty = {
        let mut canvas = Canvas::new(
            TERM_PIXEL_W,
            TERM_PIXEL_H,
            TERM_PIXEL_W,
            surface.pixels_mut(),
        );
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

    surface.release();
    Ok(())
}
