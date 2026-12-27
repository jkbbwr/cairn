#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Cairn OS standalone VT100/ANSI graphical terminal emulator (`term`).
//!
//! Renders a dynamically resizable VT100/ANSI terminal grid (`TermGrid`) into its own
//! `MemoryObject` pixel surface using `cairn_gpu::Canvas`:
//! - **Interactive mode**: when connected to `fb-svc` (`cairn.fb.v1`) via launch properties,
//!   creates a tiled `TrustTier::User` compositor surface, transfers its `MemoryObject`
//!   read-only (`READ | MAP`) via `OP_CAP_SEND`, handles `INPUT_EVENT_RESIZE` dynamically,
//!   presents incremental dirty rectangles via `SURFACE_PRESENT`, and runs a full
//!   interactive Cairn shell (line editing, history, scrollback, built-ins `ls`/`cat`/
//!   `store`/`env`/`sys`/`help`/`clear`/`exit`, and spawning any Cairn program via
//!   `cairn::std::process::Command`).
//! - **Standalone / `--demo` mode**: allocates a `MemoryObject` (falling back to a heap
//!   pixel buffer when unavailable), renders a full ANSI-colored Cairn terminal session +
//!   incremental dirty-rect update, and reports surface geometry, backing, dirty rect,
//!   scrollback depth, and deterministic FNV-1a pixel checksum to stdout.

extern crate alloc;

mod grid;

use core::ptr::NonNull;
use core::slice;

use cairn::prelude::*;
use cairn::std::{env, fs, process::Command, store, sys, time};
use cairn_abi::{
    ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, cap_rights, opcode,
};
use cairn_gpu::Canvas;
use cairn_rt::{SlabView, SystemRing};
use cairn_svc::fb::{FbInputEvent, FbServiceClient, fb_input_kind};

use crate::grid::{
    CELL_H, CELL_W, TERM_COLS, TERM_PIXEL_H, TERM_PIXEL_W, TERM_ROWS, TermGrid, fnv1a_pixels,
};

// Evdev keycodes for line editing, history, and scrollback navigation.
const KEY_BACKSPACE: u32 = 14;
const KEY_HOME: u32 = 102;
const KEY_UP: u32 = 103;
const KEY_PAGEUP: u32 = 104;
const KEY_LEFT: u32 = 105;
const KEY_RIGHT: u32 = 106;
const KEY_END: u32 = 107;
const KEY_DOWN: u32 = 108;
const KEY_PAGEDOWN: u32 = 109;
const KEY_DELETE: u32 = 111;

const MAX_HISTORY: usize = 64;
const MAX_SURFACE_W: u32 = 1920;
const MAX_SURFACE_H: u32 = 1200;

/// Visual prompt prefix length (`"cairn@term:/$ "` = 14 columns).
const PROMPT_STR: &str = "\x1b[1;32mcairn@term\x1b[0m:\x1b[1;34m/\x1b[0m$ ";
const PROMPT_VISIBLE_COLS: usize = 14;

/// Pixel buffer backing the graphical terminal (`MemoryObject` zero-copy or heap fallback).
struct SurfaceBuffer {
    width: u32,
    height: u32,
    backing: SurfaceBacking,
}

enum SurfaceBacking {
    MemoryObject { cap: CapId, va: u64, len: u64 },
    Heap(Vec<u32>),
}

impl SurfaceBuffer {
    /// Allocates a `MemoryObject` sized for `(width, height)` BGRX8888 pixels via
    /// `OP_MEM_ALLOC` + `OP_MEM_MAP(va=0)` RW, falling back cleanly to a heap `Vec<u32>`.
    fn allocate(width: u32, height: u32) -> Self {
        let width = width.max(CELL_W);
        let height = height.max(CELL_H);
        let pixel_count = (width as usize).saturating_mul(height as usize);
        let byte_len = pixel_count.saturating_mul(4);
        let pages = (byte_len as u64).div_ceil(PAGE_SIZE as u64).max(1);

        let mem_res = cairn::__rt::with_runtime(|rt| {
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
            Some((cap, map_cqe.aux64, map_cqe.result as u64))
        })
        .flatten();

        let backing = match mem_res {
            Some((cap, va, len)) => SurfaceBacking::MemoryObject { cap, va, len },
            None => SurfaceBacking::Heap(vec![0u32; pixel_count]),
        };
        Self {
            width,
            height,
            backing,
        }
    }

    #[inline]
    fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    #[inline]
    fn pixel_count(&self) -> usize {
        (self.width as usize) * (self.height as usize)
    }

    fn backing_name(&self) -> &'static str {
        match self.backing {
            SurfaceBacking::MemoryObject { .. } => "MemoryObject (zero-copy)",
            SurfaceBacking::Heap(_) => "heap canvas (fallback)",
        }
    }

    fn mem_cap(&self) -> Option<CapId> {
        match self.backing {
            SurfaceBacking::MemoryObject { cap, .. } => Some(cap),
            SurfaceBacking::Heap(_) => None,
        }
    }

    fn pixels(&self) -> &[u32] {
        let count = self.pixel_count();
        match &self.backing {
            SurfaceBacking::MemoryObject { va, .. } => unsafe {
                slice::from_raw_parts(*va as *const u32, count)
            },
            SurfaceBacking::Heap(v) => v.as_slice(),
        }
    }

    fn pixels_mut(&mut self) -> &mut [u32] {
        let count = self.pixel_count();
        match &mut self.backing {
            SurfaceBacking::MemoryObject { va, .. } => unsafe {
                slice::from_raw_parts_mut(*va as *mut u32, count)
            },
            SurfaceBacking::Heap(v) => v.as_mut_slice(),
        }
    }

    fn release(self) {
        if let SurfaceBacking::MemoryObject { cap, va, len } = self.backing {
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

/// Interactive line editor with cursor positioning and command history.
struct LineEditor {
    buf: Vec<char>,
    cursor: usize,
    history: Vec<String>,
    hist_idx: Option<usize>,
    draft: String,
}

impl LineEditor {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            cursor: 0,
            history: Vec::new(),
            hist_idx: None,
            draft: String::new(),
        }
    }

    fn as_string(&self) -> String {
        self.buf.iter().collect()
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn clear_line(&mut self) {
        self.buf.clear();
        self.cursor = 0;
        self.hist_idx = None;
        self.draft.clear();
    }

    fn insert(&mut self, ch: char) {
        self.buf.insert(self.cursor, ch);
        self.cursor += 1;
    }

    fn backspace(&mut self) -> bool {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.buf.remove(self.cursor);
            true
        } else {
            false
        }
    }

    fn delete_at_cursor(&mut self) -> bool {
        if self.cursor < self.buf.len() {
            self.buf.remove(self.cursor);
            true
        } else {
            false
        }
    }

    fn move_left(&mut self) -> bool {
        if self.cursor > 0 {
            self.cursor -= 1;
            true
        } else {
            false
        }
    }

    fn move_right(&mut self) -> bool {
        if self.cursor < self.buf.len() {
            self.cursor += 1;
            true
        } else {
            false
        }
    }

    fn move_home(&mut self) -> bool {
        if self.cursor != 0 {
            self.cursor = 0;
            true
        } else {
            false
        }
    }

    fn move_end(&mut self) -> bool {
        if self.cursor != self.buf.len() {
            self.cursor = self.buf.len();
            true
        } else {
            false
        }
    }

    fn kill_to_start(&mut self) -> bool {
        if self.cursor > 0 {
            self.buf.drain(..self.cursor);
            self.cursor = 0;
            true
        } else {
            false
        }
    }

    fn kill_to_end(&mut self) -> bool {
        if self.cursor < self.buf.len() {
            self.buf.truncate(self.cursor);
            true
        } else {
            false
        }
    }

    fn push_history(&mut self, cmd: &str) {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.history.last().map(String::as_str) != Some(trimmed) {
            if self.history.len() >= MAX_HISTORY {
                self.history.remove(0);
            }
            self.history.push(String::from(trimmed));
        }
        self.hist_idx = None;
        self.draft.clear();
    }

    fn history_up(&mut self) -> bool {
        if self.history.is_empty() {
            return false;
        }
        let next = match self.hist_idx {
            None => {
                self.draft = self.as_string();
                self.history.len() - 1
            }
            Some(0) => return false,
            Some(i) => i - 1,
        };
        self.hist_idx = Some(next);
        self.buf = self.history[next].chars().collect();
        self.cursor = self.buf.len();
        true
    }

    fn history_down(&mut self) -> bool {
        let Some(cur) = self.hist_idx else {
            return false;
        };
        if cur + 1 < self.history.len() {
            let next = cur + 1;
            self.hist_idx = Some(next);
            self.buf = self.history[next].chars().collect();
            self.cursor = self.buf.len();
        } else {
            self.hist_idx = None;
            self.buf = self.draft.chars().collect();
            self.cursor = self.buf.len();
            self.draft.clear();
        }
        true
    }

    /// Redraws the current prompt line and positions the VT100 cursor cleanly.
    fn render_line(&self, grid: &mut TermGrid) {
        let text = self.as_string();
        grid.write_str("\r");
        grid.write_str(PROMPT_STR);
        grid.write_str(&text);
        grid.write_str("\x1b[K");
        let target_col = (PROMPT_VISIBLE_COLS + self.cursor + 1).min(grid.cols());
        grid.write_str(&format!("\x1b[{target_col}G"));
    }
}

/// Splits a shell command line into tokens, supporting single and double quotes.
fn split_shell_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    for ch in line.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                has_token = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                has_token = true;
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if has_token {
                    args.push(core::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(cur);
    }
    args
}

/// Writes arbitrary program output to `grid`, translating bare `\n` into `\r\n`.
fn write_output_crlf(grid: &mut TermGrid, bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    let mut prev_cr = false;
    for ch in text.chars() {
        if ch == '\n' && !prev_cr {
            grid.put_char('\r');
        }
        grid.put_char(ch);
        prev_cr = ch == '\r';
    }
    if !text.is_empty() && !text.ends_with('\n') {
        grid.write_str("\r\n");
    }
}

/// Executes one interactive command inside the graphical terminal.
/// Returns `true` if the shell should exit.
fn execute_command(grid: &mut TermGrid, line: &str, fb: Option<&mut FbServiceClient>) -> bool {
    let mut tokens = split_shell_args(line);
    if tokens.is_empty() {
        return false;
    }
    let background = if tokens.last().map(String::as_str) == Some("&") {
        tokens.pop();
        true
    } else {
        false
    };
    if tokens.is_empty() {
        return false;
    }
    let cmd = tokens[0].as_str();
    let rest = &tokens[1..];

    match cmd {
        "exit" | "quit" => return true,
        "clear" => {
            grid.write_str("\x1b[2J\x1b[H");
        }
        "open" => {
            if let Some(target) = rest.first().map(String::as_str) {
                if let Some(fb_client) = fb {
                    let res = cairn::__rt::with_runtime(|rt| {
                        fb_client.request_spawn_named(&mut rt.sys, target)
                    });
                    match res {
                        Some(Ok(())) => {
                            let mode = if background { " &" } else { "" };
                            grid.write_str(&format!("\x1b[32m[gui]\x1b[0m requested '{target}'{mode}\r\n"));
                        }
                        Some(Err(e)) => {
                            grid.write_str(&format!("\x1b[31m[gui] open '{target}' failed: errno {e}\x1b[0m\r\n"));
                        }
                        None => {
                            grid.write_str("\x1b[31m[gui] runtime unavailable\x1b[0m\r\n");
                        }
                    }
                } else {
                    grid.write_str("\x1b[33mopen: compositor not attached\x1b[0m\r\n");
                }
            } else {
                grid.write_str("\x1b[33musage: open <app>\x1b[0m\r\n");
            }
        }
        "help" => {
            grid.write_str("\x1b[1;36mCairn Graphical Terminal Shell\x1b[0m\r\n");
            grid.write_str("  \x1b[1;32mBuilt-ins:\x1b[0m\r\n");
            grid.write_str("    ls [path]             List files/directories (default /)\r\n");
            grid.write_str("    cat <path>            Print file contents\r\n");
            grid.write_str("    store [ls|get|put|snaps]  Inspect cairn-store objects\r\n");
            grid.write_str("    env [set K V|unset K] View or edit domain environment\r\n");
            grid.write_str("    sys                   Live Ring-0 telemetry (CPUs, RAM, traps)\r\n");
            grid.write_str("    open <app>            Launch any GUI app by name\r\n");
            grid.write_str("    echo [args...]        Echo arguments\r\n");
            grid.write_str("    clear / help / exit   Screen control & exit\r\n");
            grid.write_str("  \x1b[1;32mDesktop shortcuts:\x1b[0m\r\n");
            grid.write_str("    [CAIRN] / Alt+Space   Open App Launcher / Start Menu\r\n");
            grid.write_str("    Super+Enter/A/C/M     Spawn Term / Tracker / Clock / Monitor\r\n");
            grid.write_str("    Super+HJKL / Space / F Focus / Swap Master / Fullscreen\r\n");
            grid.write_str("    Super+Q / Alt+1..3    Close window / Switch workspace\r\n");
        }
        "echo" => {
            let joined = rest.join(" ");
            grid.write_str(&joined);
            grid.write_str("\r\n");
        }
        "ls" => {
            let path = rest.first().map(String::as_str).unwrap_or("/");
            match fs::read_dir(path) {
                Ok(entries) => {
                    if entries.is_empty() {
                        grid.write_str("\x1b[90m(empty directory)\x1b[0m\r\n");
                    } else {
                        for e in entries {
                            if e.is_dir {
                                grid.write_str(&format!("\x1b[1;34m{}/\x1b[0m\r\n", e.name));
                            } else {
                                grid.write_str(&format!(
                                    "{:<28} \x1b[90m{:>8} B\x1b[0m\r\n",
                                    e.name, e.size
                                ));
                            }
                        }
                    }
                }
                Err(e) => {
                    grid.write_str(&format!("\x1b[31mls: {path}: {e}\x1b[0m\r\n"));
                }
            }
        }
        "cat" => {
            let Some(path) = rest.first().map(String::as_str) else {
                grid.write_str("\x1b[33musage: cat <path>\x1b[0m\r\n");
                return false;
            };
            match fs::read_to_string(path) {
                Ok(text) => write_output_crlf(grid, text.as_bytes()),
                Err(e) => grid.write_str(&format!("\x1b[31mcat: {path}: {e}\x1b[0m\r\n")),
            }
        }
        "store" => {
            let sub = rest.first().map(String::as_str).unwrap_or("ls");
            match sub {
                "ls" | "list" => match store::list() {
                    Ok(objs) => {
                        if objs.is_empty() {
                            grid.write_str("\x1b[90m(cairn-store empty)\x1b[0m\r\n");
                        } else {
                            for o in objs {
                                let seal = if o.sealed {
                                    "\x1b[33m[sealed]\x1b[0m"
                                } else {
                                    "\x1b[90m[mut]\x1b[0m"
                                };
                                grid.write_str(&format!(
                                    "#{:<3} {:<24} {:>7} B {}\r\n",
                                    o.id, o.name, o.size, seal
                                ));
                            }
                        }
                    }
                    Err(e) => grid.write_str(&format!("\x1b[31mstore ls: {e}\x1b[0m\r\n")),
                },
                "get" => {
                    let Some(name) = rest.get(1).map(String::as_str) else {
                        grid.write_str("\x1b[33musage: store get <name>\x1b[0m\r\n");
                        return false;
                    };
                    match store::get_string(name) {
                        Ok(s) => write_output_crlf(grid, s.as_bytes()),
                        Err(e) => grid.write_str(&format!("\x1b[31mstore get {name}: {e}\x1b[0m\r\n")),
                    }
                }
                "put" => {
                    if rest.len() < 3 {
                        grid.write_str("\x1b[33musage: store put <name> <text...>\x1b[0m\r\n");
                        return false;
                    }
                    let name = rest[1].as_str();
                    let body = rest[2..].join(" ");
                    match store::put(name, body.as_bytes()) {
                        Ok(()) => grid.write_str(&format!(
                            "\x1b[32mstored\x1b[0m '{name}' ({} B)\r\n",
                            body.len()
                        )),
                        Err(e) => grid.write_str(&format!("\x1b[31mstore put {name}: {e}\x1b[0m\r\n")),
                    }
                }
                "snaps" => match store::snap_list() {
                    Ok(snaps) => {
                        if snaps.is_empty() {
                            grid.write_str("\x1b[90m(no snapshots)\x1b[0m\r\n");
                        } else {
                            for s in snaps {
                                grid.write_str(&format!(
                                    "snap #{:<3} {:<20} ({} objects)\r\n",
                                    s.id, s.name, s.object_count
                                ));
                            }
                        }
                    }
                    Err(e) => grid.write_str(&format!("\x1b[31mstore snaps: {e}\x1b[0m\r\n")),
                },
                _ => {
                    grid.write_str("\x1b[33musage: store [ls|get <name>|put <name> <val>|snaps]\x1b[0m\r\n");
                }
            }
        }
        "env" => match rest.first().map(String::as_str) {
            None => {
                let vars = env::vars();
                if vars.is_empty() {
                    grid.write_str("\x1b[90m(no env vars set)\x1b[0m\r\n");
                } else {
                    for (k, v) in vars {
                        grid.write_str(&format!("\x1b[36m{k}\x1b[0m={v}\r\n"));
                    }
                }
            }
            Some("set") if rest.len() >= 3 => {
                let val = rest[2..].join(" ");
                env::set_var(&rest[1], val);
            }
            Some("unset") if rest.len() >= 2 => {
                let _ = env::remove_var(&rest[1]);
            }
            _ => {
                grid.write_str("\x1b[33musage: env | env set <KEY> <VAL> | env unset <KEY>\x1b[0m\r\n");
            }
        },
        "sys" => match sys::telemetry() {
            Ok(t) => {
                let used_frames = t.total_frames.saturating_sub(t.free_frames);
                let used_mib = used_frames / 256;
                let total_mib = t.total_frames / 256;
                let up_s = t.uptime_ns / 1_000_000_000;
                grid.write_str("\x1b[1;36mCairn Ring-0 Telemetry\x1b[0m\r\n");
                grid.write_str(&format!(
                    "  CPUs    : {} online  |  IOMMU: {}\r\n",
                    t.online_cpus,
                    sys::iommu_kind_name(t.iommu_kind)
                ));
                grid.write_str(&format!(
                    "  Memory  : {} / {} MiB  (free {} frames, slab {} frames)\r\n",
                    used_mib, total_mib, t.free_frames, t.slab_frames
                ));
                grid.write_str(&format!(
                    "  Domains : {}  |  VCores: {}/{} running  |  Uptime: {}s\r\n",
                    t.active_domains, t.running_vcores, t.active_vcores, up_s
                ));
                grid.write_str(&format!(
                    "  Counters: traps={}  sqpoll_ops={}  qsbr_epoch={}\r\n",
                    t.trap_total_count, t.sqpoll_total_ops, t.qsbr_epoch
                ));
            }
            Err(e) => grid.write_str(&format!("\x1b[31msys: {e}\x1b[0m\r\n")),
        },
        _ => {
            let mut command = Command::new(cmd);
            command.args(rest.iter().map(String::as_str));
            match command.output() {
                Ok(out) => {
                    if !out.stdout.is_empty() {
                        write_output_crlf(grid, &out.stdout);
                    }
                    if out.status != 0 {
                        grid.write_str(&format!("\x1b[33m[exit {}]\x1b[0m\r\n", out.status));
                    }
                }
                Err(Error::NotAvailable(_)) if fb.is_some() => {
                    // Under fb-svc, delegate unknown app launches generically to the compositor/supervisor
                    // without hardcoding GUI app names inside `term`.
                    if let Some(fb_client) = fb {
                        let res = cairn::__rt::with_runtime(|rt| {
                            fb_client.request_spawn_named(&mut rt.sys, cmd)
                        });
                        match res {
                            Some(Ok(())) => {
                                let mode = if background { " &" } else { "" };
                                grid.write_str(&format!("\x1b[32m[gui]\x1b[0m launching '{cmd}'{mode}\r\n"));
                            }
                            Some(Err(e)) => {
                                grid.write_str(&format!("\x1b[31mterm: {cmd}: launch error ({e})\x1b[0m\r\n"));
                            }
                            None => {
                                grid.write_str("\x1b[31mterm: runtime unavailable\x1b[0m\r\n");
                            }
                        }
                    }
                }
                Err(e) => {
                    grid.write_str(&format!("\x1b[31mterm: {cmd}: {e}\x1b[0m\r\n"));
                }
            }
        }
    }
    false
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
        "Security : \x1b[1;31m[SYSTEM]\x1b[0m \x1b[1;34m[USER]\x1b[0m \x1b[1;35m[UNTRUSTED / L2]\x1b[0m  SAK: Ctrl+]\r\n\r\n",
    );

    // Emit enough lines to exercise scrollback ring buffering as well as ANSI SGR colors.
    for i in 1..=22u32 {
        let color = 31 + (i % 6);
        grid.write_str(&format!(
            "\x1b[{color}m[{i:02}]\x1b[0m cairn-term: ANSI SGR palette + dirty-rect raster check\r\n"
        ));
    }
    grid.write_str(PROMPT_STR);
}

fn handle_resize_event(
    fb: &mut FbServiceClient,
    surface_id: u32,
    grid: &mut TermGrid,
    surface: &mut SurfaceBuffer,
    attach_seq: &mut u64,
    new_w_px: u32,
    new_h_px: u32,
) {
    let clamped_w = new_w_px.clamp(CELL_W, MAX_SURFACE_W);
    let clamped_h = new_h_px.clamp(CELL_H, MAX_SURFACE_H);
    if !grid.resize(clamped_w, clamped_h) {
        return;
    }
    let (pix_w, pix_h) = grid.pixel_size();
    if (pix_w, pix_h) == surface.size() {
        grid.mark_all_dirty();
        return;
    }
    let new_buf = SurfaceBuffer::allocate(pix_w, pix_h);
    let Some(new_cap) = new_buf.mem_cap() else {
        new_buf.release();
        return;
    };
    *attach_seq = attach_seq.wrapping_add(1);
    let token = 0x5445_524D_0000_0000u64 | (*attach_seq << 16) | (surface_id as u64);
    let attached = cairn::__rt::with_runtime(|rt| {
        fb.surface_attach_mem(&mut rt.sys, surface_id, pix_w, pix_h, new_cap, token)
            .is_ok()
    })
    .unwrap_or(false);
    if attached {
        let old = core::mem::replace(surface, new_buf);
        old.release();
        grid.mark_all_dirty();
    } else {
        new_buf.release();
    }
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
    let (init_w, init_h) = surface.size();
    let mut attach_seq: u64 = 1;

    let surface_id = cairn::__rt::try_with_runtime(|rt| {
        let sys: &mut SystemRing = &mut rt.sys;
        let sid = fb
            .surface_create(sys, init_w, init_h, TrustTier::User, title)
            .map_err(Error::Errno)?;
        let token = 0x5445_524D_0000_0000u64 | (attach_seq << 16) | (sid as u64);
        fb.surface_attach_mem(sys, sid, init_w, init_h, mem_cap, token)
            .map_err(Error::Errno)?;
        Ok(sid)
    })?;

    // Check actual assigned tile content dimensions right away so we fit the compositor tile.
    if let Some(Ok((tile_w, tile_h))) =
        cairn::__rt::with_runtime(|rt| fb.surface_resize_info(&mut rt.sys, surface_id))
    {
        if tile_w >= CELL_W && tile_h >= CELL_H {
            handle_resize_event(
                fb,
                surface_id,
                grid,
                surface,
                &mut attach_seq,
                tile_w,
                tile_h,
            );
        }
    }

    grid.write_str("\x1b[1;36mCairn OS VT100 Graphical Terminal\x1b[0m  (type 'help', Ctrl+D to exit)\r\n");
    grid.write_str(PROMPT_STR);

    let mut editor = LineEditor::new();
    let mut events = [FbInputEvent::default(); 16];

    loop {
        let (surf_w, surf_h) = surface.size();
        let dirty = {
            let mut canvas = Canvas::new(surf_w, surf_h, surf_w, surface.pixels_mut());
            grid.render_to_canvas(&mut canvas)
        };
        if let Some(r) = dirty {
            let _ = cairn::__rt::with_runtime(|rt| {
                let _ = fb.surface_present(&mut rt.sys, surface_id, r.x, r.y, r.width, r.height);
            });
        }

        let poll_res = cairn::__rt::with_runtime(|rt| {
            fb.poll_input(&mut rt.sys, surface_id, &mut events)
        });
        let n = match poll_res {
            Some(Ok(count)) => count,
            Some(Err(_)) => {
                // Surface was closed by compositor chrome ([x] button or Super+Q).
                break;
            }
            None => break,
        };

        if n == 0 {
            time::sleep_ms(16);
            continue;
        }

        let mut should_exit = false;
        for ev in &events[..n] {
            if ev.kind == fb_input_kind::RESIZE {
                if ev.x > 0 && ev.y > 0 {
                    handle_resize_event(
                        fb,
                        surface_id,
                        grid,
                        surface,
                        &mut attach_seq,
                        ev.x as u32,
                        ev.y as u32,
                    );
                }
                continue;
            }
            if ev.kind == fb_input_kind::POINTER_SCROLL {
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

            // Scrollback navigation (Shift+PgUp/PgDn or plain PgUp/PgDn).
            if ev.code == KEY_PAGEUP {
                grid.scroll_up(5);
                continue;
            }
            if ev.code == KEY_PAGEDOWN {
                grid.scroll_down(5);
                continue;
            }

            // Any other key resets scrollback back to live bottom.
            grid.scroll_reset();

            // Cursor & history navigation keys.
            match ev.code {
                KEY_LEFT => {
                    if editor.move_left() {
                        editor.render_line(grid);
                    }
                    continue;
                }
                KEY_RIGHT => {
                    if editor.move_right() {
                        editor.render_line(grid);
                    }
                    continue;
                }
                KEY_HOME => {
                    if editor.move_home() {
                        editor.render_line(grid);
                    }
                    continue;
                }
                KEY_END => {
                    if editor.move_end() {
                        editor.render_line(grid);
                    }
                    continue;
                }
                KEY_UP => {
                    if editor.history_up() {
                        editor.render_line(grid);
                    }
                    continue;
                }
                KEY_DOWN => {
                    if editor.history_down() {
                        editor.render_line(grid);
                    }
                    continue;
                }
                KEY_DELETE => {
                    if editor.delete_at_cursor() {
                        editor.render_line(grid);
                    }
                    continue;
                }
                KEY_BACKSPACE => {
                    if editor.backspace() {
                        editor.render_line(grid);
                    }
                    continue;
                }
                _ => {}
            }

            // Control key shortcuts & printable ASCII input.
            if let Some(ch) = ev.ascii() {
                match ch {
                    0x01 if ev.ctrl() => {
                        // Ctrl+A -> Home
                        if editor.move_home() {
                            editor.render_line(grid);
                        }
                    }
                    0x05 if ev.ctrl() => {
                        // Ctrl+E -> End
                        if editor.move_end() {
                            editor.render_line(grid);
                        }
                    }
                    0x03 => {
                        // Ctrl+C -> interrupt current line
                        grid.write_str("^C\r\n");
                        editor.clear_line();
                        grid.write_str(PROMPT_STR);
                    }
                    0x04 => {
                        // Ctrl+D -> exit when line is empty, else delete-forward
                        if editor.is_empty() {
                            should_exit = true;
                            break;
                        } else if editor.delete_at_cursor() {
                            editor.render_line(grid);
                        }
                    }
                    0x0B => {
                        // Ctrl+K -> kill to end of line
                        if editor.kill_to_end() {
                            editor.render_line(grid);
                        }
                    }
                    0x0C => {
                        // Ctrl+L -> clear screen and redraw prompt
                        grid.write_str("\x1b[2J\x1b[H");
                        editor.render_line(grid);
                    }
                    0x15 => {
                        // Ctrl+U -> kill to start of line
                        if editor.kill_to_start() {
                            editor.render_line(grid);
                        }
                    }
                    b'\n' | b'\r' => {
                        grid.write_str("\r\n");
                        let cmd_line = editor.as_string();
                        editor.push_history(&cmd_line);
                        editor.clear_line();
                        if execute_command(grid, &cmd_line, Some(fb)) {
                            should_exit = true;
                            break;
                        }
                        grid.write_str(PROMPT_STR);
                    }
                    0x08 | 0x7F => {
                        if editor.backspace() {
                            editor.render_line(grid);
                        }
                    }
                    0x20..=0x7E => {
                        editor.insert(ch as char);
                        editor.render_line(grid);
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

#[cfg(not(test))]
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
                    "  VT100/ANSI graphical terminal emulator over cairn.fb.v1 MemoryObject surfaces."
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

    let mut surface = SurfaceBuffer::allocate(TERM_PIXEL_W, TERM_PIXEL_H);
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
    let (surf_w, surf_h) = surface.size();
    let initial_dirty = {
        let mut canvas = Canvas::new(surf_w, surf_h, surf_w, surface.pixels_mut());
        grid.render_to_canvas(&mut canvas)
    };

    // Write one incremental command onto the prompt row to verify tight dirty-rect tracking.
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

    surface.release();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_tokenizer_and_line_editor_history() {
        assert_eq!(
            split_shell_args("echo \"hello world\" 'foo bar' baz"),
            vec!["echo", "hello world", "foo bar", "baz"]
        );
        assert!(split_shell_args("   ").is_empty());

        let mut ed = LineEditor::new();
        for ch in "abc".chars() {
            ed.insert(ch);
        }
        assert!(ed.move_left());
        ed.insert('X');
        assert_eq!(ed.as_string(), "abXc");
        assert!(ed.backspace());
        assert_eq!(ed.as_string(), "abc");
        assert!(ed.move_home());
        assert!(ed.delete_at_cursor());
        assert_eq!(ed.as_string(), "bc");
        assert!(ed.move_end());
        ed.push_history("first");
        ed.push_history("second");
        ed.clear_line();
        ed.insert('d');
        assert!(ed.history_up());
        assert_eq!(ed.as_string(), "second");
        assert!(ed.history_up());
        assert_eq!(ed.as_string(), "first");
        assert!(ed.history_down());
        assert_eq!(ed.as_string(), "second");
        assert!(ed.history_down());
        assert_eq!(ed.as_string(), "d");
    }
}
